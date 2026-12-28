# Changing who the source secrets are encrypted to: rotating flake.kix.identity
# between two plugin identities, adding an extraRecipient, and revoking one.
# Needs no VM: the whole path under test is seal's, and a fake plugin stands in
# for the token.
{
  lib,
  runCommand,
  buildGoModule,
  jq,
  gnutar,
  age,
  kix,
}:
let
  plugin = import ./fixtures/age-plugin-kixtest { inherit buildGoModule; };

  hostPubkey = lib.removeSuffix "\n" (builtins.readFile ./fixtures/host.pub);
  hostKey = ./fixtures/host.key;
  extraRecipient = lib.removeSuffix "\n" (builtins.readFile ./fixtures/id.pub);
  extraIdentity = ./fixtures/id.txt;
  payload = "rotate-me";
in
runCommand "kix-rotate-plugin-identity"
  {
    nativeBuildInputs = [
      kix
      plugin
      jq
      gnutar
      age
    ];
  }
  ''
    set -euo pipefail
    export HOME=$PWD

    age-plugin-kixtest -keygen 0000000000000000000000000000000000000000000000000000000000000001 > idA.txt
    age-plugin-kixtest -keygen 0000000000000000000000000000000000000000000000000000000000000002 > idB.txt

    mkdir -p secrets cache

    cat > write-payload <<'EOF'
    #!/bin/sh
    printf '%s' "${payload}" > "$1"
    EOF
    chmod +x write-payload

    cat > dump <<'EOF'
    #!/bin/sh
    cp "$1" "$DUMP_TO"
    EOF
    chmod +x dump

    EDITOR=$PWD/write-payload kix edit -i idA.txt secrets/test.age

    manifest() {
      cat > manifest.json <<EOF
    {
      "identity": "$1",
      "cache": "$PWD/cache",
      "extraRecipients": [''${2-}],
      "profiles": ["$PWD/profile.json"]
    }
    EOF
    }

    cat > profile.json <<EOF
    {
      "hostName": "machine",
      "hostPubkey": "${hostPubkey}",
      "secrets": {
        "test": {
          "file": "$PWD/secrets/test.age",
          "sourcePath": "$PWD/secrets/test.age"
        }
      }
    }
    EOF

    echo "--- first seal records the identity and writes host age+tar bundle"
    manifest idA.txt
    kix seal --manifest manifest.json
    jq -e '.identity | startswith("plugin:kixtest:")' cache/.recipients.json > /dev/null
    test ! -e cache/.master.age
    test -f cache/machine.age
    test -f cache/machine.json
    orig_src="$(jq -r '.secrets.test' cache/machine.json)"
    orig_bundle_hash="$(sha256sum cache/machine.age | awk '{print $1}')"

    echo "--- bundle is directly decryptable with standard age + tar"
    [ "$(age -d -i ${hostKey} cache/machine.age | tar -xO .kix/host)" = "machine" ]
    [ "$(age -d -i ${hostKey} cache/machine.age | tar -xO secrets/test)" = "${payload}" ]

    echo "--- rotating without --old-identity is refused"
    manifest idB.txt
    if kix seal --manifest manifest.json 2> rotate.err; then
      echo "FAIL: seal accepted a rotated plugin identity" >&2
      exit 1
    fi
    grep -q -- '--old-identity' rotate.err

    echo "--- rotating with --old-identity re-encrypts source, keeps unchanged bundle stable"
    kix seal --manifest manifest.json --old-identity idA.txt
    [ "$(sha256sum cache/machine.age | awk '{print $1}')" = "$orig_bundle_hash" ]
    [ "$(jq -r '.secrets.test' cache/machine.json)" != "$orig_src" ]

    DUMP_TO=$PWD/out EDITOR=$PWD/dump kix edit -i idB.txt secrets/test.age
    [ "$(cat out)" = "${payload}" ]

    if EDITOR=$PWD/dump DUMP_TO=$PWD/stale kix edit -i idA.txt secrets/test.age 2> /dev/null; then
      echo "FAIL: the old identity still reads the source secret" >&2
      exit 1
    fi

    echo "--- the extra recipient cannot read the source yet"
    if DUMP_TO=$PWD/nope EDITOR=$PWD/dump kix edit -i ${extraIdentity} secrets/test.age 2> /dev/null; then
      echo "FAIL: a recipient that was never added could read the source" >&2
      exit 1
    fi

    echo "--- adding an extraRecipient re-encrypts source, keeps unchanged bundle stable"
    manifest idB.txt '"${extraRecipient}"'
    kix seal --manifest manifest.json
    jq -e --arg r '${extraRecipient}' '.extraRecipients | index($r) != null' cache/.recipients.json > /dev/null
    [ "$(sha256sum cache/machine.age | awk '{print $1}')" = "$orig_bundle_hash" ]

    DUMP_TO=$PWD/extra EDITOR=$PWD/dump kix edit -i ${extraIdentity} secrets/test.age
    [ "$(cat extra)" = "${payload}" ]

    DUMP_TO=$PWD/still EDITOR=$PWD/dump kix edit -i idB.txt secrets/test.age
    [ "$(cat still)" = "${payload}" ]

    echo "--- removing extraRecipient re-encrypts source and updates bundle when plaintext changed"
    printf 'new-secret-value' | kix edit -i idB.txt -r '${extraRecipient}' --stdin secrets/test.age
    manifest idB.txt
    kix seal --manifest manifest.json
    updated_bundle_hash="$(sha256sum cache/machine.age | awk '{print $1}')"
    [ "$updated_bundle_hash" != "$orig_bundle_hash" ]
    [ "$(age -d -i ${hostKey} cache/machine.age | tar -xO secrets/test)" = "new-secret-value" ]

    echo "--- --rekey re-encrypts host bundle even when source is unchanged"
    kix seal --manifest manifest.json --host machine --rekey
    [ "$(sha256sum cache/machine.age | awk '{print $1}')" != "$updated_bundle_hash" ]
    [ "$(age -d -i ${hostKey} cache/machine.age | tar -xO secrets/test)" = "new-secret-value" ]

    touch $out
  ''

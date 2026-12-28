# Changing who the source secrets are encrypted to: rotating flake.kix.identity
# between two plugin identities, and adding an extraRecipient. Needs no VM: the
# whole path under test is seal's, and a fake plugin stands in for the token.
{
  lib,
  runCommand,
  buildGoModule,
  jq,
  kix,
}:
let
  plugin = buildGoModule {
    pname = "age-plugin-kixtest";
    version = "0";

    src = ./fixtures/age-plugin-kixtest;

    vendorHash = "sha256-6JBArN7ee+wSgk9MDs5L5yHDjoabkYexkCL4GFQ//Nc=";
  };

  hostPubkey = lib.removeSuffix "\n" (builtins.readFile ./fixtures/host.pub);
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

    echo "--- first seal records the identity and creates v3 single-KEM cache"
    manifest idA.txt
    kix seal --manifest manifest.json
    grep -q '^identity plugin:kixtest:' cache/.recipients
    test -f cache/.master.age
    test -f cache/machine/.key.age
    test -f cache/machine/test.kix
    test -f cache/machine/.index.json
    orig_digest="$(jq -r '.secrets.test.digest' cache/machine/.index.json)"
    orig_blob_hash="$(sha256sum cache/machine/test.kix | awk '{print $1}')"

    echo "--- rotating without --old-identity is refused"
    manifest idB.txt
    if kix seal --manifest manifest.json 2> rotate.err; then
      echo "FAIL: seal accepted a rotated plugin identity" >&2
      exit 1
    fi
    grep -q -- '--old-identity' rotate.err

    echo "--- rotating with --old-identity re-encrypts source + .master.age, keeps host blob & digest stable"
    kix seal --manifest manifest.json --old-identity idA.txt
    [ "$(jq -r '.secrets.test.digest' cache/machine/.index.json)" = "$orig_digest" ]
    [ "$(sha256sum cache/machine/test.kix | awk '{print $1}')" = "$orig_blob_hash" ]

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

    echo "--- adding an extraRecipient re-encrypts source + .master.age, keeps host blob & digest stable"
    manifest idB.txt '"${extraRecipient}"'
    kix seal --manifest manifest.json
    grep -q '^recipient ${extraRecipient}$' cache/.recipients
    [ "$(jq -r '.secrets.test.digest' cache/machine/.index.json)" = "$orig_digest" ]
    [ "$(sha256sum cache/machine/test.kix | awk '{print $1}')" = "$orig_blob_hash" ]

    DUMP_TO=$PWD/extra EDITOR=$PWD/dump kix edit -i ${extraIdentity} secrets/test.age
    [ "$(cat extra)" = "${payload}" ]

    DUMP_TO=$PWD/still EDITOR=$PWD/dump kix edit -i idB.txt secrets/test.age
    [ "$(cat still)" = "${payload}" ]

    touch $out
  ''

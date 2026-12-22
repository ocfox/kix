# Seals a secret at build time, then boots a machine that deploys it.
# ./fixtures holds throwaway keys, committed so they are readable at eval time.
{ lib, ... }:
let
  hostPubkey = builtins.readFile ./fixtures/ssh_host_ed25519_key.pub;
  secretFile = ./fixtures/test.age;
  earlyFile = ./fixtures/early.age;
  payload = "s3cr3t-payload";
  earlyPayload = "early-payload";
in
{
  name = "kix-deploy";

  nodes.machine =
    { config, pkgs, ... }:
    let
      kix = config.kix.package;

      # Hand-written rather than config.kix.profile: that depends on cacheRoot,
      # which is what this produces.
      sealProfile = pkgs.writeText "seal-profile.json" (
        builtins.toJSON {
          hostName = "machine";
          inherit hostPubkey;
          secrets = {
            test.file = secretFile;
            early.file = earlyFile;
          };
        }
      );

      sealedCache = pkgs.runCommand "kix-test-cache" { } ''
        mkdir -p "$out"
        cat > manifest.json <<EOF
        {
          "identity": "${./fixtures/id.txt}",
          "cache": "$out",
          "extraRecipients": [],
          "profiles": ["${sealProfile}"]
        }
        EOF
        ${lib.getExe kix} seal --manifest manifest.json
      '';
    in
    {
      imports = [ ../module ];

      services.userborn.enable = true;

      users.users.kixtest = {
        isSystemUser = true;
        group = "kixtest";
      };
      users.groups.kixtest = { };

      environment.etc."ssh/ssh_host_ed25519_key" = {
        source = ./fixtures/ssh_host_ed25519_key;
        mode = "0600";
      };

      # A plain service with no explicit dependency on kix-activate: it must
      # still find its secret already deployed on boot via sysinit.target.
      systemd.services.kix-consumer = {
        wantedBy = [ "multi-user.target" ];
        unitConfig.ConditionPathExists = config.kix.secrets.test.path;
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          User = "kixtest";
          Group = "kixtest";
          ExecStart = "${pkgs.coreutils}/bin/cat ${config.kix.secrets.test.path}";
        };
      };

      kix = {
        internal.cacheRoot = "${sealedCache}";
        inherit hostPubkey;
        hostKeys = [
          {
            path = "/etc/ssh/ssh_host_ed25519_key";
            type = "ed25519";
          }
        ];
        secrets = {
          test = {
            file = secretFile;
            owner = "kixtest";
            mode = "0400";
          };
          # Mixed with an ordinary secret on purpose: each unit must deploy only
          # its own set.
          early = {
            file = earlyFile;
            beforeUserborn = true;
          };
        };
      };
    };

  testScript = ''
    machine.wait_for_unit("kix-activate.service")
    machine.wait_for_unit("multi-user.target")

    # Consumers must not need explicit after/wants on kix-activate.service.
    machine.succeed("systemctl is-active kix-consumer.service")

    # Verify the ordering contract directly so regressions surface even when a
    # VM boot happens to win the race. This node uses userborn, which aliases
    # systemd-sysusers.service, so systemd reports the canonical unit name.
    before_activate = machine.succeed("systemctl show -p Before --value kix-activate.service").split()
    for unit in ("sysinit.target", "sysinit-reactivation.target"):
        assert unit in before_activate, f"missing {unit} in Before={before_activate}"
    after_activate = machine.succeed("systemctl show -p After --value kix-activate.service").split()
    for unit in ("local-fs.target", "userborn.service"):
        assert unit in after_activate, f"missing {unit} in After={after_activate}"
    before_early = machine.succeed("systemctl show -p Before --value kix-activate-before-user.service").split()
    for unit in ("userborn.service", "sysinit-reactivation.target"):
        assert unit in before_early, f"missing {unit} in early Before={before_early}"
    after_early = machine.succeed("systemctl show -p After --value kix-activate-before-user.service").split()
    assert "systemd-remount-fs.service" in after_early, f"missing systemd-remount-fs.service in early After={after_early}"

    machine.succeed("test -f /run/kix/test")
    assert machine.succeed("cat /run/kix/test") == "${payload}"

    # The early unit ran before sysusers and deployed only its own secret; the
    # ordinary one must not have been written into a tree that did not exist yet.
    machine.succeed("systemctl is-active kix-activate-before-user.service")
    assert machine.succeed("cat /run/kix-for-user/early") == "${earlyPayload}"
    machine.succeed("test ! -e /run/kix-for-user/test")
    machine.succeed("test ! -e /run/kix/early")

    # group is the owner's primary group, i.e. the default, not set below.
    assert machine.succeed("stat -c %U:%G:%a /run/kix/test").strip() == "kixtest:kixtest:400"

    machine.succeed("test -L /run/kix")
    machine.succeed("stat -f -c %T /run/kix.d | grep -q ramfs")

    # A mount point that exists but has nothing mounted on it must be remounted,
    # not silently used as a plain tmpfs directory under /run.
    machine.succeed("umount /run/kix.d")
    machine.succeed("test -d /run/kix.d")
    assert "ramfs" not in machine.succeed("stat -f -c %T /run/kix.d")
    machine.succeed("systemctl restart kix-activate.service")
    machine.succeed("stat -f -c %T /run/kix.d | grep -q ramfs")
    assert machine.succeed("cat /run/kix/test") == "${payload}"

    # Restarting the unit repeatedly must keep /run/kix pointing at a usable
    # generation. The ENOENT watcher is opportunistic: it cannot report a false
    # positive, but the window it looks for is far too narrow for a shell loop
    # to hit reliably, so it is not a regression test for the atomic swap --
    # verified by confirming it still passes against the racy version.
    machine.succeed("""
      rm -f /tmp/enoent /tmp/stop
      ( until test -e /tmp/stop; do cat /run/kix/test >/dev/null 2>&1 || touch /tmp/enoent; done ) &
      reader=$!
      for _ in 1 2 3; do systemctl restart kix-activate.service; done
      touch /tmp/stop
      wait $reader
      test ! -e /tmp/enoent
    """)

    assert machine.succeed("cat /run/kix/test") == "${payload}"

    # Old generations hold a full copy of every plaintext on ramfs, so exactly
    # one must survive an activation no matter how many have been created.
    generations = machine.succeed("ls /run/kix.d/normal | wc -l").strip()
    assert generations == "1", f"{generations} generation directories left, want 1"
    assert machine.succeed("readlink /run/kix") == machine.succeed(
        "ls -d /run/kix.d/normal/*"
    )
  '';
}

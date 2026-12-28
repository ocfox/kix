# Seals secrets at build time with post-quantum age keys, then boots a NixOS
# machine running kix oneshot sync onto declaratively mounted noswap tmpfs:
# - Gen 1: credential-only consumer (`DynamicUser` + `kixCredentials`, ZERO
#   `materialize` secrets and ZERO `kix.secrets.<id>` declaration).
# - Live switch to Gen 2 (`switch-to-configuration switch`): adds a second
#   `kixCredentials` consumer AND the host's first non-root `materialize = true`
#   secret without any manual intervention.
# - Live switch back to Gen 1: verifies stale secret cleanup.
{ lib, ... }:
let
  hostPubkey = lib.removeSuffix "\n" (builtins.readFile ./fixtures/host.pub);
  secretFile = ./fixtures/test.age;
  materializedSecretFile = ./fixtures/mat.age;
  payload = "s3cr3t-payload";
  materializedPayload = "early-payload";
in
{
  name = "kix-sync";

  nodes.machine =
    { config, pkgs, ... }:
    let
      kix = config.kix.package;

      sealProfile = pkgs.writeText "seal-profile.json" (
        builtins.toJSON {
          hostName = "machine";
          inherit hostPubkey;
          secrets = {
            test.file = secretFile;
            mat.file = materializedSecretFile;
            mat_only.file = materializedSecretFile;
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
        ${lib.getExe kix} --non-interactive seal --manifest manifest.json
      '';
    in
    {
      imports = [ ../nix/nixos-module.nix ];

      services.userborn.enable = true;

      users.users.kixtest = {
        isSystemUser = true;
        group = "kixtest";
      };
      users.groups.kixtest = { };

      environment.etc."kix/host.key" = {
        source = ./fixtures/host.key;
        mode = "0600";
      };

      # Primary modern consumer: DynamicUser + kixCredentials, ZERO
      # `kix.secrets.test` declaration anywhere!
      systemd.services.kix-cred-consumer = {
        wantedBy = [ "multi-user.target" ];
        kixCredentials.secret = "test";
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          DynamicUser = true;
          ExecStart = "${pkgs.writeShellScript "check-cred" ''
            set -euo pipefail
            test "$(cat "$CREDENTIALS_DIRECTORY/secret")" = "${payload}"
          ''}";
        };
      };

      kix = {
        internal.cacheRoot = "${sealedCache}";
        internal.secretsDir = ./fixtures;
        inherit hostPubkey;
        hostKeys = [ { path = "/etc/kix/host.key"; } ];
      };

      # Gen 2: live-switch target adding the first non-root materialized secret
      # and a second credential consumer.
      specialisation.with-mat.configuration = {
        systemd.services.kix-mat-consumer = {
          wantedBy = [ "multi-user.target" ];
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
            User = "kixtest";
            Group = "kixtest";
            ExecStart = "${pkgs.writeShellScript "check-mat" ''
              set -euo pipefail
              test "$(cat ${config.kix.filesDir}/mat)" = "${materializedPayload}"
            ''}";
          };
        };

        systemd.services.kix-cred-consumer-2 = {
          wantedBy = [ "multi-user.target" ];
          kixCredentials.second = "mat";
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
            DynamicUser = true;
            ExecStart = "${pkgs.writeShellScript "check-cred-2" ''
              set -euo pipefail
              test "$(cat "$CREDENTIALS_DIRECTORY/second")" = "${materializedPayload}"
            ''}";
          };
        };

        kix.secrets.mat = {
          file = materializedSecretFile;
          materialize = true;
          owner = "kixtest";
          mode = "0400";
        };

        # Materialize-only secret (not referenced by any kixCredentials):
        # must appear in filesDir only, never duplicated into credstoreDir.
        kix.secrets.mat_only = {
          file = materializedSecretFile;
          materialize = true;
          owner = "kixtest";
          mode = "0400";
        };
      };
    };

  testScript = ''
    machine.wait_for_unit("kix.service")
    machine.wait_for_unit("multi-user.target")

    # Gen 1: credential consumer works, credstore is 0700 noswap,noexec tmpfs, no filesDir yet.
    machine.succeed("systemctl is-active kix-cred-consumer.service")
    cred_mount = machine.succeed("grep ' /run/credstore ' /proc/self/mountinfo")
    assert " - tmpfs " in cred_mount, f"expected tmpfs mount, got: {cred_mount}"
    assert "noswap" in cred_mount, f"expected noswap option, got: {cred_mount}"
    assert "noexec" in cred_mount, f"expected noexec option, got: {cred_mount}"
    assert machine.succeed("stat -c %U:%G:%a /run/credstore").strip() == "root:root:700"
    assert machine.succeed("stat -c %U:%G:%a /run/credstore/test").strip() == "root:root:400"
    machine.succeed("test ! -e /run/kix-files/mat")

    # Non-root user cannot read /run/credstore/test.
    machine.fail("su -s /bin/sh kixtest -c 'cat /run/credstore/test'")

    # Live switch to Gen 2: adds non-root materialized secret + second credential consumer
    # + materialize-only secret. Unchanged `test` must be skipped incrementally.
    gen1 = machine.succeed("readlink -f /run/current-system").strip()
    machine.succeed("/run/current-system/specialisation/with-mat/bin/switch-to-configuration switch")

    machine.succeed("systemctl is-active kix-cred-consumer.service")
    machine.succeed("systemctl is-active kix-cred-consumer-2.service")
    machine.succeed("systemctl is-active kix-mat-consumer.service")

    files_mount = machine.succeed("grep ' /run/kix-files ' /proc/self/mountinfo")
    assert " - tmpfs " in files_mount, f"expected tmpfs mount, got: {files_mount}"
    assert "noswap" in files_mount, f"expected noswap option, got: {files_mount}"
    assert "noexec" in files_mount, f"expected noexec option, got: {files_mount}"
    assert machine.succeed("stat -c %U:%G:%a /run/kix-files").strip() == "root:root:751"
    assert machine.succeed("stat -c %U:%G:%a /run/kix-files/mat").strip() == "kixtest:kixtest:400"
    assert machine.succeed("cat /run/kix-files/mat") == "${materializedPayload}"
    assert machine.succeed("stat -c %U:%G:%a /run/credstore/mat").strip() == "root:root:400"

    assert machine.succeed("stat -c %U:%G:%a /run/kix-files/mat_only").strip() == "kixtest:kixtest:400"
    assert machine.succeed("cat /run/kix-files/mat_only") == "${materializedPayload}"
    machine.succeed("test ! -e /run/credstore/mat_only")

    kix_log = machine.succeed("journalctl -u kix.service --no-pager")
    assert "(1 unchanged)" in kix_log, f"expected incremental skip in kix log, got:\n{kix_log}"

    # Live switch back to Gen 1: stale secrets removed cleanly, test stays readable.
    # Use `test` to skip grub-install on the VM's virtual root disk.
    machine.succeed(f"{gen1}/bin/switch-to-configuration test")
    machine.succeed("systemctl is-active kix-cred-consumer.service")
    machine.succeed("test ! -e /run/credstore/mat")
    machine.succeed("test ! -e /run/kix-files/mat")
    machine.succeed("test ! -e /run/kix-files/mat_only")
    assert machine.succeed("stat -c %U:%G:%a /run/credstore/test").strip() == "root:root:400"
  '';
}

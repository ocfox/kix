# Seals secrets at build time with post-quantum age keys, then boots a NixOS
# machine running kix v2 with systemd socket activation:
# - `kix.socket` owns 0600 AF_UNIX sockets; `kix.service` activates lazily on
#   first credential fetch (and exits cleanly after idle timeout).
# - Primary path: `systemd.services.<unit>.kixCredentials` (`DynamicUser = true`,
#   zero global plaintext).
# - Non-root clients are rejected by socket permissions / SO_PEERCRED.
# - Compatibility path: `legacyFile = true` materializes a secret onto the
#   declaratively mounted `systemd.mounts` `tmpfs` with `noswap`.
{ lib, ... }:
let
  hostPubkey = lib.removeSuffix "\n" (builtins.readFile ./fixtures/host.pub);
  secretFile = ./fixtures/test.age;
  legacySecretFile = ./fixtures/early.age;
  payload = "s3cr3t-payload";
  legacyPayload = "early-payload";
in
{
  name = "kix-v2-socket";

  nodes.machine =
    { config, pkgs, ... }:
    let
      kix = config.kix.package;

      sealProfile = pkgs.writeText "seal-profile.json" (
        builtins.toJSON {
          hostName = "machine";
          inherit hostPubkey;
          secrets = {
            cred.file = secretFile;
            legacy.file = legacySecretFile;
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

      environment.systemPackages = [ pkgs.python3 ];

      # Primary modern consumer: DynamicUser + kixCredentials syntax sugar.
      systemd.services.kix-cred-consumer = {
        wantedBy = [ "multi-user.target" ];
        kixCredentials.secret = "cred";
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

      # Legacy file consumer: explicitly opts into `legacyFile = true`.
      systemd.services.kix-legacy-consumer = {
        wantedBy = [ "multi-user.target" ];
        requires = [ config.kix.secrets.legacy.fileUnit ];
        after = [ config.kix.secrets.legacy.fileUnit ];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          User = "kixtest";
          Group = "kixtest";
          ExecStart = "${pkgs.writeShellScript "check-legacy" ''
            set -euo pipefail
            test "$(cat ${config.kix.secrets.legacy.path})" = "${legacyPayload}"
          ''}";
        };
      };

      kix = {
        internal.cacheRoot = "${sealedCache}";
        inherit hostPubkey;
        hostKeys = [ { path = "/etc/kix/host.key"; } ];
        secrets = {
          cred = {
            file = secretFile;
          };
          legacy = {
            file = legacySecretFile;
            legacyFile = true;
            owner = "kixtest";
            mode = "0400";
          };
        };
      };
    };

  testScript = ''
    machine.wait_for_unit("kix.socket")
    machine.wait_for_unit("multi-user.target")

    # Both modern LoadCredential consumer and legacy file consumer must succeed.
    machine.succeed("systemctl is-active kix-cred-consumer.service")
    machine.succeed("systemctl is-active kix-legacy-consumer.service")

    # Verify socket permissions and zero global plaintext for primary secret.
    assert machine.succeed("stat -c %U:%G:%a /run/kix/sock").strip() == "root:root:700"
    assert machine.succeed("stat -c %U:%G:%a /run/kix/sock/cred").strip() == "root:root:600"
    machine.succeed("test ! -e /run/kix/files/cred")

    # Verify non-root user cannot connect to credential socket.
    machine.fail(
        "su -s /bin/sh kixtest -c \"python3 -c 'import socket; s=socket.socket(socket.AF_UNIX); s.connect(\\\"/run/kix/sock/cred\\\")'\""
    )

    # Verify legacy file is materialized on the declaratively mounted noswap tmpfs.
    mount_line = machine.succeed("grep ' /run/kix/files ' /proc/self/mountinfo")
    assert " - tmpfs " in mount_line, f"expected tmpfs mount, got: {mount_line}"
    assert "noswap" in mount_line, f"expected noswap option, got: {mount_line}"
    assert machine.succeed("stat -c %U:%G:%a /run/kix/files/legacy").strip() == "kixtest:kixtest:400"
    assert machine.succeed("cat /run/kix/files/legacy") == "${legacyPayload}"

    # Restarting kix.service keeps kix.socket held by PID 1 and re-activates cleanly.
    machine.succeed("systemctl stop kix.service")
    machine.succeed("systemctl is-active kix.socket")
    machine.succeed("systemctl restart kix-cred-consumer.service")
    machine.succeed("systemctl is-active kix-cred-consumer.service")
    machine.succeed("systemctl is-active kix.service")
  '';
}

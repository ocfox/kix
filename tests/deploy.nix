# Seals secrets at build time with post-quantum age keys, then boots a NixOS
# machine running kix v2 with systemd socket activation:
# - Primary path: `systemd.services.<unit>.kixCredentials` auto-registers the
#   secret without a separate `kix.secrets.<id> = { };` declaration.
# - `kix.socket` owns 0600 AF_UNIX sockets; `kix.service` activates lazily on
#   first credential fetch.
# - Non-root clients are rejected by socket permissions / SO_PEERCRED.
# - Materialized path: `materialize = true` deploys before `sysinit.target` onto
#   the declaratively mounted `systemd.mounts` `tmpfs` with `noswap` — zero
#   `requires`/`after` boilerplate on the consumer unit.
{ lib, ... }:
let
  hostPubkey = lib.removeSuffix "\n" (builtins.readFile ./fixtures/host.pub);
  secretFile = ./fixtures/test.age;
  materializedSecretFile = ./fixtures/early.age;
  payload = "s3cr3t-payload";
  materializedPayload = "early-payload";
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
            test.file = secretFile;
            mat.file = materializedSecretFile;
            early.file = materializedSecretFile;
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

      users.users.kixearly = {
        isNormalUser = true;
        hashedPasswordFile = config.kix.secrets.early.path;
      };

      environment.etc."kix/host.key" = {
        source = ./fixtures/host.key;
        mode = "0600";
      };

      environment.systemPackages = [ pkgs.python3 ];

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

      # Materialized consumer: NO manual requires/after on any kix file unit!
      systemd.services.kix-mat-consumer = {
        wantedBy = [ "multi-user.target" ];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          User = "kixtest";
          Group = "kixtest";
          ExecStart = "${pkgs.writeShellScript "check-mat" ''
            set -euo pipefail
            test "$(cat ${config.kix.secrets.mat.path})" = "${materializedPayload}"
          ''}";
        };
      };

      kix = {
        internal.cacheRoot = "${sealedCache}";
        internal.secretsDir = ./fixtures;
        inherit hostPubkey;
        hostKeys = [ { path = "/etc/kix/host.key"; } ];
        secrets = {
          mat = {
            file = materializedSecretFile;
            materialize = true;
            owner = "kixtest";
            mode = "0400";
          };
          early = {
            file = materializedSecretFile;
            materialize = true;
            beforeUserborn = true;
          };
        };
      };
    };

  testScript = ''
    machine.wait_for_unit("kix.socket")
    machine.wait_for_unit("multi-user.target")

    # Both modern LoadCredential consumer and materialized consumer must succeed.
    machine.succeed("systemctl is-active kix-cred-consumer.service")
    machine.succeed("systemctl is-active kix-mat-consumer.service")

    # Verify socket permissions and zero global plaintext for credential secret.
    assert machine.succeed("stat -c %U:%G:%a /run/kix/sock").strip() == "root:root:700"
    assert machine.succeed("stat -c %U:%G:%a /run/kix/sock/test").strip() == "root:root:600"
    machine.succeed("test ! -e /run/kix/files/test")

    # Verify non-root user cannot connect to credential socket.
    machine.fail(
        "su -s /bin/sh kixtest -c \"python3 -c 'import socket; s=socket.socket(socket.AF_UNIX); s.connect(\\\"/run/kix/sock/test\\\")'\""
    )

    # Verify materialized file lives on the declaratively mounted noswap tmpfs.
    mount_line = machine.succeed("grep ' /run/kix/files ' /proc/self/mountinfo")
    assert " - tmpfs " in mount_line, f"expected tmpfs mount, got: {mount_line}"
    assert "noswap" in mount_line, f"expected noswap option, got: {mount_line}"
    assert machine.succeed("stat -c %U:%G:%a /run/kix/files/mat").strip() == "kixtest:kixtest:400"
    assert machine.succeed("cat /run/kix/files/mat") == "${materializedPayload}"

    # Verify beforeUserborn secret ran ahead of userborn.service and populated hashedPasswordFile,
    # while ordinary materialized secrets do NOT block userborn.service.
    userborn_requires = machine.succeed("systemctl show -p Requires --value userborn.service")
    assert "kix-file-early.service" in userborn_requires, f"expected kix-file-early in Requires: {userborn_requires}"
    assert "kix-file-mat.service" not in userborn_requires, f"unexpected kix-file-mat in Requires: {userborn_requires}"
    early_before = machine.succeed("systemctl show -p Before --value kix-file-early.service")
    assert "userborn.service" in early_before, f"expected userborn.service in Before: {early_before}"
    machine.succeed("grep -q '^kixearly:${materializedPayload}:' /etc/shadow")

    # Verify stopping kix.service keeps kix.socket held by PID 1 and re-activates cleanly.
    machine.succeed("systemctl stop kix.service")
    machine.succeed("systemctl is-active kix.socket")
    machine.succeed("systemctl restart kix-cred-consumer.service")
    machine.succeed("systemctl is-active kix-cred-consumer.service")
    machine.succeed("systemctl is-active kix.service")
  '';
}

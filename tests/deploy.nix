# Seals secrets at build time with post-quantum age keys, then boots a NixOS
# machine running kix-sync onto a single 0700 root:root noswap,noexec tmpfs:
# - Gen 1: one credential consumer (`DynamicUser` + `kixCredentials`).
# - Live switch to Gen 2: adds a second secret read via `config.kix.secrets.<id>.path`
#   AND a second `kixCredentials` consumer; verifies `/run/kix` does not remount
#   and unchanged `test` is skipped incrementally.
# - Live switch back to Gen 1: verifies stale secret cleanup.
{ lib, ... }:
let
  hostPubkey = lib.removeSuffix "\n" (builtins.readFile ./fixtures/host.pub);
  secretFile = ./fixtures/test.age;
  secondSecretFile = ./fixtures/mat.age;
  payload = "s3cr3t-payload";
  secondPayload = "early-payload";
  updatedPayload = "rotated-payload";
in
{
  name = "kix-sync";

  nodes.machine =
    { pkgs, ... }:
    let
      kix = pkgs.callPackage ../nix/package.nix { };

      sealProfile = pkgs.writeText "seal-profile.json" (
        builtins.toJSON {
          hostName = "machine";
          inherit hostPubkey;
          secrets = {
            test.file = secretFile;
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

      secondProfile = pkgs.writeText "seal-profile-2.json" (
        builtins.toJSON {
          hostName = "machine";
          inherit hostPubkey;
          secrets = {
            test.file = secretFile;
            second.file = secondSecretFile;
          };
        }
      );

      secondCache = pkgs.runCommand "kix-test-cache-2" { } ''
        mkdir -p "$out"
        cat > manifest.json <<EOF
        {
          "identity": "${./fixtures/id.txt}",
          "cache": "$out",
          "extraRecipients": [],
          "profiles": ["${secondProfile}"]
        }
        EOF
        ${lib.getExe kix} --non-interactive seal --manifest manifest.json
      '';
    in
    {
      imports = [ ../nix/nixos-module.nix ];

      users.users.kixtest = {
        isSystemUser = true;
        group = "kixtest";
      };
      users.groups.kixtest = { };

      environment.etc."kix/host.key" = {
        source = ./fixtures/host.key;
        mode = "0600";
      };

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
        hostKeys = [ "/etc/kix/host.key" ];
      };

      specialisation.with-second.configuration =
        { config, ... }:
        {
          kix.internal.cacheRoot = lib.mkForce "${secondCache}";
          kix.secrets.second.file = secondSecretFile;

          systemd.services.kix-root-consumer = {
            wantedBy = [ "multi-user.target" ];
            after = [ "kix.service" ];
            wants = [ "kix.service" ];
            restartTriggers = [ config.kix.secrets.second.digest ];
            serviceConfig = {
              Type = "oneshot";
              RemainAfterExit = true;
              ExecStart = "${pkgs.writeShellScript "check-root" ''
                set -euo pipefail
                test "$(cat ${config.kix.secrets.second.path})" = "${secondPayload}"
              ''}";
            };
          };

          systemd.services.kix-cred-consumer-2 = {
            wantedBy = [ "multi-user.target" ];
            kixCredentials.second = "second";
            serviceConfig = {
              Type = "oneshot";
              RemainAfterExit = true;
              DynamicUser = true;
              ExecStart = "${pkgs.writeShellScript "check-cred-2" ''
                set -euo pipefail
                test "$(cat "$CREDENTIALS_DIRECTORY/second")" = "${secondPayload}"
              ''}";
            };
          };
        };

      specialisation.rotated-test.configuration =
        let
          updatedTestAge = pkgs.runCommand "updated-test-age" { nativeBuildInputs = [ kix ]; } ''
            printf '%s' '${updatedPayload}' | kix --non-interactive edit -i ${./fixtures/id.txt} --stdin "$out"
          '';
          updatedProfile = pkgs.writeText "updated-profile.json" (
            builtins.toJSON {
              hostName = "machine";
              inherit hostPubkey;
              secrets.test.file = "${updatedTestAge}";
            }
          );
          updatedCache = pkgs.runCommand "kix-test-cache-updated" { } ''
            mkdir -p "$out"
            cat > manifest.json <<EOF
            {
              "identity": "${./fixtures/id.txt}",
              "cache": "$out",
              "extraRecipients": [],
              "profiles": ["${updatedProfile}"]
            }
            EOF
            ${lib.getExe kix} --non-interactive seal --manifest manifest.json
          '';
        in
        {
          kix.internal.cacheRoot = lib.mkForce "${updatedCache}";
          kix.secrets.test.file = updatedTestAge;
          systemd.services.kix-cred-consumer.serviceConfig.ExecStart =
            lib.mkForce "${pkgs.writeShellScript "check-cred-updated" ''
              set -euo pipefail
              test "$(cat "$CREDENTIALS_DIRECTORY/secret")" = "${updatedPayload}"
            ''}";
        };
    };

  testScript = ''
    machine.wait_for_unit("kix.service")
    machine.wait_for_unit("multi-user.target")

    # Gen 1: single 0700 root:root noswap,noexec tmpfs at /run/kix, flat 0400 files.
    machine.succeed("systemctl is-active kix-cred-consumer.service")
    rt_mount = machine.succeed("grep ' /run/kix ' /proc/self/mountinfo")
    assert " - tmpfs " in rt_mount, f"expected tmpfs mount, got: {rt_mount}"
    assert "noswap" in rt_mount, f"expected noswap option, got: {rt_mount}"
    assert "noexec" in rt_mount, f"expected noexec option, got: {rt_mount}"
    assert machine.succeed("stat -c %U:%G:%a /run/kix").strip() == "root:root:700"
    assert machine.succeed("stat -c %U:%G:%a /run/kix/test").strip() == "root:root:400"
    assert machine.succeed("stat -c %U:%G:%a /run/kix/.state").strip() == "root:root:600"

    # Non-root user cannot enter /run/kix.
    machine.fail("su -s /bin/sh kixtest -c 'cat /run/kix/test'")

    # Live switch to Gen 2: /run/kix must not remount, unchanged `test` must be
    # skipped, and `kix-cred-consumer` must NOT restart because its digest is unchanged.
    mount_id_before = rt_mount.split()[0]
    cred_inv_before = machine.succeed("systemctl show -p InvocationID --value kix-cred-consumer.service").strip()
    gen1 = machine.succeed("readlink -f /run/current-system").strip()
    machine.succeed("/run/current-system/specialisation/with-second/bin/switch-to-configuration switch")

    machine.succeed("systemctl is-active kix-cred-consumer.service")
    machine.succeed("systemctl is-active kix-cred-consumer-2.service")
    machine.succeed("systemctl is-active kix-root-consumer.service")

    cred_inv_after = machine.succeed("systemctl show -p InvocationID --value kix-cred-consumer.service").strip()
    assert cred_inv_after == cred_inv_before, f"unchanged consumer restarted on switch ({cred_inv_before} -> {cred_inv_after})"

    rt_mount_after = machine.succeed("grep ' /run/kix ' /proc/self/mountinfo")
    assert rt_mount_after.split()[0] == mount_id_before, "expected /run/kix not to remount on switch"
    assert machine.succeed("stat -c %U:%G:%a /run/kix/second").strip() == "root:root:400"

    kix_log = machine.succeed("journalctl -u kix.service --no-pager")
    assert "(1 unchanged)" in kix_log, f"expected incremental skip in kix log, got:\n{kix_log}"

    # Live switch back to Gen 1: stale secret removed cleanly, `test` stays intact,
    # and `kix-cred-consumer` still keeps its InvocationID.
    machine.succeed(f"{gen1}/bin/switch-to-configuration test")
    machine.succeed("systemctl is-active kix-cred-consumer.service")
    cred_inv_gen1_again = machine.succeed("systemctl show -p InvocationID --value kix-cred-consumer.service").strip()
    assert cred_inv_gen1_again == cred_inv_before, "unchanged consumer restarted on rollback"
    machine.succeed("test ! -e /run/kix/second")
    assert machine.succeed("stat -c %U:%G:%a /run/kix/test").strip() == "root:root:400"

    # Live switch to updated `test`: kix.service reloads, consumer restarts and reads new plaintext.
    machine.succeed(f"{gen1}/specialisation/rotated-test/bin/switch-to-configuration test")
    machine.succeed("systemctl is-active kix-cred-consumer.service")
    cred_inv_updated = machine.succeed("systemctl show -p InvocationID --value kix-cred-consumer.service").strip()
    assert cred_inv_updated != cred_inv_before, "consumer did not restart after its secret changed"
  '';
}

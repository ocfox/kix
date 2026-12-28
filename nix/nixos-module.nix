{
  config,
  pkgs,
  lib,
  utils,
  ...
}:
let
  inherit (lib)
    types
    mkOption
    isPath
    readFile
    literalMD
    warn
    literalExpression
    ;

  cfg = config.kix;

  # Read the per-host cache index once for assertions and bundle hash checks.
  cacheIndexPath = "${cfg.internal.cacheRoot}/${config.networking.hostName}.json";
  cacheIndex =
    if cfg.internal.cacheRoot != null && builtins.pathExists cacheIndexPath then
      builtins.fromJSON (readFile cacheIndexPath)
    else
      null;

  srcHashFor =
    id:
    let
      srcFile = cfg.internal.adminProfile.secrets.${id}.file;
    in
    if builtins.pathExists srcFile then builtins.hashFile "sha256" srcFile else "";

  # Auto-discover secret IDs referenced via `systemd.services.<unit>.kixCredentials`
  # so credential-only consumers never need a redundant `kix.secrets.<id> = { };`.
  credentialSecretIds = lib.unique (
    lib.flatten (
      lib.mapAttrsToList (
        unit: svc: if unit == "kix" then [ ] else lib.attrValues (svc.kixCredentials or { })
      ) config.systemd.services
    )
  );

  allSecretIds = lib.unique (lib.attrNames cfg.secrets ++ credentialSecretIds);
  hasAnySecrets = allSecretIds != [ ];

  adminSecretById =
    id:
    let
      rawFile =
        if cfg.secrets ? ${id} then
          cfg.secrets.${id}.file
        else if cfg.internal.secretsDir == null then
          throw ''
            kix: `flake.kix.secretsDir` is unset, so the .age file for secret ${id}
            cannot be located. Import the module through `config.flake.kix.nixosModule`,
            or declare `kix.secrets.${id}.file` explicitly.
          ''
        else
          cfg.internal.secretsDir + "/${id}.age";
      f = toString rawFile;
      prefix = "${cfg.internal.flakeRoot}/";
      inFlake = cfg.internal.flakeRoot != null && lib.hasPrefix prefix f;
    in
    {
      file =
        if lib.hasPrefix builtins.storeDir f && builtins.pathExists f then
          builtins.path { path = f; }
        else
          f;
      sourcePath = if inFlake then lib.removePrefix prefix f else null;
    };

  discoveredHostPub =
    if cfg.internal.secretsDir != null then
      "${cfg.internal.secretsDir}/hosts/${config.networking.hostName}.pub"
    else
      null;
  hasDiscoveredHostPub = discoveredHostPub != null && builtins.pathExists discoveredHostPub;

  isValidSecretId =
    id:
    builtins.match "[A-Za-z0-9._-]+" id != null
    && !lib.hasPrefix "." id
    && builtins.stringLength id <= 92;

  isValidHostName =
    name:
    builtins.match "[A-Za-z0-9._-]+" name != null
    && !lib.hasPrefix "." name
    && builtins.stringLength name <= 253;

  isValidCredName =
    name: builtins.match "[A-Za-z0-9._-]+" name != null && name != "." && name != "..";

  hasTsvControl = s: builtins.match ".*[\t\n\r].*" s != null;

  isPqHost = lib.hasPrefix "age1pq1" (lib.trim cfg.hostPubkey);
  usePlugins = cfg.plugins != [ ] || !isPqHost;

  tmpfsSizeType = types.addCheck types.str (s: builtins.match "[0-9]+[KMGTPkmg]?" s != null) // {
    description = "tmpfs size (e.g. 16M, 64M, 1G)";
  };

  secretType = types.submodule (submod: {
    options = {
      file = mkOption {
        type = types.path;
        default =
          let
            id = submod.config._module.args.name;
          in
          if cfg.internal.secretsDir == null then
            throw ''
              kix: `flake.kix.secretsDir` is unset, so the .age file for secret ${id}
              cannot be located. Import the module through `config.flake.kix.nixosModule`,
              or set `kix.secrets.${id}.file` explicitly.
            ''
          else
            cfg.internal.secretsDir + "/${id}.age";
        defaultText = literalExpression "<flake.kix.secretsDir>/\${name}.age";
        description = "Age file the secret is loaded from.";
      };

      digest = mkOption {
        type = types.str;
        readOnly = true;
        default = cacheIndex.secrets.${submod.config._module.args.name} or "";
        description = "SHA-256 hex digest of the sealed source `.age` ciphertext.";
      };

      path = mkOption {
        type = types.str;
        readOnly = true;
        default = "${cfg.runtimeDir}/${submod.config._module.args.name}";
        description = "Path to the decrypted `0400 root:root` file under `kix.runtimeDir` (for root readers such as `EnvironmentFile=` or WireGuard `privateKeyFile`).";
      };
    };
  });

  absoluteNoTrailingSlash =
    types.addCheck types.str (
      s:
      lib.hasPrefix "/" s
      && !lib.hasSuffix "/" s
      && !lib.hasInfix "/../" s
      && !lib.hasSuffix "/.." s
      && builtins.match "/[A-Za-z0-9._/-]+" s != null
    )
    // {
      description = "absolute path without a trailing slash, .., or special characters";
    };
in
{
  options = {
    kix = {
      syncPackage = mkOption {
        type = types.package;
        default = pkgs.callPackage ./package.nix {
          package = "kix-sync";
          withPlugins = usePlugins;
        };
        defaultText = literalMD "`kix-sync` (or `kix-sync-plugins` when `kix.plugins != []` or `hostPubkey` is not `age1pq1`)";
        description = "The host runtime binary executed by `kix.service`.";
      };

      hostPubkey = mkOption {
        type = with types; coercedTo path (x: if isPath x then readFile x else x) str;
        default =
          if hasDiscoveredHostPub then
            readFile discoveredHostPub
          else
            throw ''
              kix: `kix.hostPubkey` is unset and no pubkey was found at
              <secretsDir>/hosts/${config.networking.hostName}.pub.
            '';
        defaultText = literalExpression "readFile <flake.kix.secretsDir>/hosts/\${hostName}.pub";
        example = literalExpression "./secrets/hosts/myhost.pub";
        description = ''
          Post-quantum host public key (`age1pq1...`) or plugin recipient that
          secrets are sealed to. Auto-discovered from `<secretsDir>/hosts/<hostName>.pub`.
        '';
      };

      hostKeys = mkOption {
        type = types.listOf types.str;
        default = [ "/var/lib/kix/host.key" ];
        description = ''
          Host private keys (PQ `AGE-SECRET-KEY-PQ-1...` or plugin identity such
          as `age-plugin-tpm`) tried by `kix.service` when syncing secrets.
        '';
      };

      plugins = mkOption {
        type = types.listOf types.package;
        default = [ ];
        example = literalExpression "[ pkgs.age-plugin-tpm ]";
        description = "Additional age plugin packages exposed on `kix.service`'s `PATH`.";
      };

      runtimeDir = mkOption {
        type = absoluteNoTrailingSlash;
        default = "/run/kix";
        description = "Declarative `0700 root:root` `noswap,noexec` tmpfs mount point holding `0400 root:root` decrypted secrets and `.state`.";
      };

      filesTmpfsSize = mkOption {
        type = tmpfsSizeType;
        default = "32M";
        description = "Maximum size of the noswap,noexec tmpfs mount used by kix.";
      };

      secrets = mkOption {
        type = types.attrsOf secretType;
        default = { };
        description = ''
          Explicit secret declarations (only needed for root-readable `.path`
          consumers or custom `.file` paths; credential-only secrets are
          auto-registered from `systemd.services.<unit>.kixCredentials`).
        '';
      };

      internal = {
        cacheRoot = mkOption {
          internal = true;
          type = types.nullOr types.str;
          default = null;
        };

        secretsDir = mkOption {
          internal = true;
          type = types.nullOr types.path;
          default = null;
        };

        flakeRoot = mkOption {
          internal = true;
          type = types.nullOr types.str;
          default = null;
        };

        cacheInStore = mkOption {
          internal = true;
          readOnly = true;
          type = types.path;
          default =
            let
              path = "${cfg.internal.cacheRoot}/${config.networking.hostName}.age";
            in
            if cfg.internal.cacheRoot == null then
              throw ''
                kix: `flake.kix.cache` is unset, so the sealed secrets cannot be located.
                Import the module through `config.flake.kix.nixosModule`.
              ''
            else if builtins.pathExists path then
              builtins.path { inherit path; }
            else
              warn ''
                kix: cache bundle not found: ${path}; run `seal` first, or the build will fail.
              '' pkgs.emptyDirectory;
        };

        adminProfile = mkOption {
          internal = true;
          readOnly = true;
          type = types.attrs;
          default = {
            hostName = config.networking.hostName;
            inherit (cfg) hostPubkey;
            secrets = lib.genAttrs allSecretIds adminSecretById;
          };
        };

        profileFile = mkOption {
          internal = true;
          readOnly = true;
          type = types.package;
          default = pkgs.writeText "kix-profile-${config.networking.hostName}.tsv" (
            lib.concatStringsSep "\n" (
              [
                "H\t${config.networking.hostName}\t${cacheIndex.bundleSha256 or ""}\t${cfg.internal.cacheInStore}"
              ]
              ++ map (k: "K\t${k}") cfg.hostKeys
              ++ map (id: "S\t${id}\t${cacheIndex.secrets.${id} or (srcHashFor id)}") allSecretIds
            )
            + "\n"
          );
        };

        adminProfileFile = mkOption {
          internal = true;
          readOnly = true;
          type = types.package;
          default = pkgs.writeText "kix-admin-profile-${config.networking.hostName}.json" (
            builtins.toJSON cfg.internal.adminProfile
          );
        };
      };
    };

    systemd.services = mkOption {
      type = types.attrsOf (
        types.submodule (svc: {
          options.kixCredentials = mkOption {
            type = types.attrsOf types.str;
            default = { };
            example = literalExpression ''{ password = "restic"; }'';
            description = ''
              Map from credential name (inside `$CREDENTIALS_DIRECTORY`) to kix
              secret ID. Automatically registers the secret, wires
              `serviceConfig.LoadCredential`, and appends the cache digest to
              `restartTriggers`.
            '';
          };

          config = lib.mkIf (svc.config.kixCredentials != { } && svc.config._module.args.name != "kix") {
            requires = [ "kix.service" ];
            after = [ "kix.service" ];
            serviceConfig.LoadCredential = lib.mapAttrsToList (
              credName: secretId: "${credName}:${cfg.runtimeDir}/${secretId}"
            ) svc.config.kixCredentials;
            restartTriggers = lib.filter (d: d != "") (
              lib.mapAttrsToList (_: id: cacheIndex.secrets.${id} or "") svc.config.kixCredentials
            );
          };
        })
      );
    };
  };

  config =
    let
      profileFile = cfg.internal.profileFile;
      hostPubkeySha = builtins.hashString "sha256" (lib.trim cfg.hostPubkey);
      bundlePath = "${cfg.internal.cacheRoot}/${config.networking.hostName}.age";
      cacheReady =
        cacheIndex != null
        && (cacheIndex.version or null) == 1
        && (cacheIndex.hostPubkeySha256 or "") == hostPubkeySha
        && builtins.pathExists bundlePath
        && (cacheIndex.bundleSha256 or "") == builtins.hashFile "sha256" bundlePath;

      sealAssertionsFor =
        id:
        let
          srcFile = cfg.internal.adminProfile.secrets.${id}.file;
          srcExists = builtins.pathExists srcFile;
          expectedSrc = cacheIndex.secrets.${id} or "";
        in
        if !srcExists then
          {
            assertion = false;
            message = ''
              kix: secret "${id}" is declared for host "${config.networking.hostName}" but ${toString srcFile} does not exist in the flake source.
              If it already exists in your working tree, run `git add`. Otherwise run: nix run .#kix-edit -- ${id}
            '';
          }
        else
          {
            assertion = cacheReady && expectedSrc == builtins.hashFile "sha256" srcFile;
            message = ''
              kix: secret "${id}" is not sealed (or stale) for host "${config.networking.hostName}".
              Run: nix run .#kix-seal -- --host ${config.networking.hostName}
            '';
          };

      invalidSecretIds = lib.filter (id: !isValidSecretId id) allSecretIds;
      badHostKeyPaths = lib.filter (k: k == "" || hasTsvControl k) cfg.hostKeys;
      badCredNames = lib.unique (
        lib.flatten (
          lib.mapAttrsToList (
            unit: svc:
            if unit == "kix" then
              [ ]
            else
              lib.filter (n: !isValidCredName n) (lib.attrNames (svc.kixCredentials or { }))
          ) config.systemd.services
        )
      );
      kixSelfCreds = (config.systemd.services.kix.kixCredentials or { }) != { };
    in
    {
      assertions =
        map (id: {
          assertion = false;
          message = ''
            Invalid kix secret ID "${id}": must be 1..=92 chars matching [A-Za-z0-9._-]+ and not start with ".".
          '';
        }) invalidSecretIds
        ++ map (n: {
          assertion = false;
          message = ''
            Invalid kixCredentials name "${n}": must match [A-Za-z0-9._-]+ and not be "." or "..".
          '';
        }) badCredNames
        ++ lib.optional kixSelfCreds {
          assertion = false;
          message = "kix: systemd.services.kix cannot declare kixCredentials (circular dependency).";
        }
        ++ lib.optional (!isValidHostName config.networking.hostName) {
          assertion = false;
          message = "kix: invalid networking.hostName ${builtins.toJSON config.networking.hostName} (must match [A-Za-z0-9._-]+, not start with \".\", and be <= 253 bytes).";
        }
        ++ map (k: {
          assertion = false;
          message = "kix: invalid hostKey path ${builtins.toJSON k} (empty or contains tabs/newlines).";
        }) badHostKeyPaths
        ++ lib.optional hasAnySecrets {
          assertion = cacheReady;
          message = ''
            kix: sealed cache is missing, outdated, or sealed for a different hostPubkey for "${config.networking.hostName}".
            Run: nix run .#kix-seal -- --host ${config.networking.hostName}
          '';
        }
        ++ lib.optionals (hasAnySecrets && cacheReady) (map sealAssertionsFor allSecretIds);

      # Seal verification runs directly in `assertions` via `builtins.hashFile "sha256"`.
      # Single declarative 0700 root:root noswap,noexec tmpfs mount holding 0400 root:root
      # decrypted secrets and `.state`.
      systemd.mounts = lib.optional hasAnySecrets {
        description = "kix noswap tmpfs";
        what = "tmpfs";
        where = cfg.runtimeDir;
        type = "tmpfs";
        options = "noswap,noexec,size=${cfg.filesTmpfsSize},mode=0700,nosuid,nodev";
        wantedBy = [ "local-fs.target" ];
        before = [ "local-fs.target" ];
        unitConfig.DefaultDependencies = "no";
      };

      systemd.services.kix =
        let
          syncCmd = lib.concatStringsSep " " (
            map utils.escapeSystemdExecArg [
              (lib.getExe cfg.syncPackage)
              "--profile"
              "${profileFile}"
              "--runtime-dir"
              cfg.runtimeDir
            ]
          );
        in
        {
          enable = hasAnySecrets;
          description = "Decrypt kix secrets onto noswap tmpfs";
          wantedBy = [ "sysinit.target" ];
          requiredBy = [ "sysinit-reactivation.target" ];
          after = [ "local-fs.target" ];
          before = [
            "sysinit.target"
            "sysinit-reactivation.target"
          ];
          unitConfig = {
            DefaultDependencies = "no";
            RequiresMountsFor = [ cfg.runtimeDir ];
          };
          # Reload instead of stop+start so `requires = [ "kix.service" ]` on consumers
          # stays fail-closed without cascading restarts to unchanged secrets.
          reloadIfChanged = true;
          path = cfg.plugins;
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
            ExecStart = syncCmd;
            ExecReload = syncCmd;

            # Hardening: only reads hostKeys and writes 0400 root:root files to runtimeDir.
            NoNewPrivileges = true;
            LimitCORE = 0;
            LimitMEMLOCK = "128M";
            UMask = "0077";
            PrivateTmp = true;
            PrivateNetwork = true;
            PrivateDevices = !usePlugins;
            ProtectSystem = "strict";
            ProtectHome = true;
            ProtectClock = true;
            ProtectHostname = true;
            ProtectKernelLogs = true;
            ProtectControlGroups = true;
            ProtectKernelTunables = true;
            ProtectKernelModules = true;
            ProtectProc = "invisible";
            ProcSubset = "pid";
            MemoryDenyWriteExecute = true;
            RestrictNamespaces = true;
            RestrictSUIDSGID = true;
            LockPersonality = true;
            RestrictRealtime = true;
            SystemCallArchitectures = "native";
            SystemCallFilter = [
              "@system-service"
              "~@privileged"
            ];
            RestrictAddressFamilies = if usePlugins then [ "AF_UNIX" ] else "";
            ReadWritePaths = [ cfg.runtimeDir ];
            CapabilityBoundingSet = "";
          };
        };
    };
}

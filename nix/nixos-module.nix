{
  config,
  pkgs,
  lib,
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
  users = config.users.users;

  # Cache filenames have the shape `<id>-<64-char SHA-256 hex>`.
  cacheEntries =
    if cfg.internal.cacheRoot == null then { } else builtins.readDir cfg.internal.cacheInStore;

  digestFor =
    id:
    let
      prefix = "${id}-";
      matches = lib.filter (
        name:
        lib.hasPrefix prefix name && builtins.match "[0-9a-f]{64}" (lib.removePrefix prefix name) != null
      ) (lib.attrNames cacheEntries);
    in
    if lib.length matches == 1 then lib.removePrefix prefix (builtins.head matches) else "";

  # Duplicate filenames only collide on disk when materialized under filesDir.
  # Credential sockets are keyed by attribute ID, so they are unique by construction.
  duplicateFileNames =
    let
      materialized = lib.filterAttrs (_: s: s.legacyFile) cfg.secrets;
      claims = lib.groupBy (id: materialized.${id}.name) (lib.attrNames materialized);
    in
    lib.filterAttrs (_: ids: lib.length ids > 1) claims;

  hasNonRootLegacyFile = lib.any (s: s.legacyFile && (s.owner != "root" || s.group != "root")) (
    lib.attrValues cfg.secrets
  );

  # Wire projection shipped to the host. Deliberately omits `file` and
  # `sourcePath` so source ciphertexts and flake paths never enter the closure.
  hostSecret = s: {
    inherit (s)
      name
      mode
      owner
      group
      legacyFile
      ;
    path = lib.optionalString s.legacyFile s.path;
  };

  adminSecret =
    s:
    let
      f = toString s.file;
      prefix = "${cfg.internal.flakeRoot}/";
      inFlake = cfg.internal.flakeRoot != null && lib.hasPrefix prefix f;
    in
    hostSecret s
    // {
      file =
        if lib.hasPrefix builtins.storeDir f && builtins.pathExists f then
          builtins.path { path = f; }
        else
          f;
      sourcePath = if inFlake then lib.removePrefix prefix f else null;
    };

  secretType = types.submodule (submod: {
    options = {
      name = mkOption {
        type = types.str;
        default = submod.config._module.args.name;
        defaultText = literalExpression "the attribute name";
        description = "Filename used when `legacyFile = true`.";
      };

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

      legacyFile = mkOption {
        type = types.bool;
        default = false;
        description = ''
          Materialize this secret to a file on a declaratively mounted noswap
          tmpfs via `kix-file-<id>.service`. Enable only for upstream consumers
          that cannot load credentials from an AF_UNIX socket via `LoadCredential=`.
        '';
      };

      socket = mkOption {
        type = types.str;
        readOnly = true;
        default = "${cfg.socketDir}/${submod.config._module.args.name}";
        description = ''
          AF_UNIX credential socket path owned by `kix.socket` (mode 0600 root:root).
          Prefer `systemd.services.<unit>.kixCredentials` or pass directly to
          `LoadCredential = "<cred>:${submod.config.socket}"`.
        '';
      };

      digest = mkOption {
        type = types.str;
        readOnly = true;
        default = digestFor submod.config._module.args.name;
        description = ''
          Public SHA-256 hex digest of the sealed cache entry. Automatically wired
          into `restartTriggers` when using `kixCredentials`.
        '';
      };

      fileUnit = mkOption {
        type = types.nullOr types.str;
        readOnly = true;
        default =
          if submod.config.legacyFile then "kix-file-${submod.config._module.args.name}.service" else null;
        description = "Systemd unit that materializes this secret when `legacyFile = true`.";
      };

      path = mkOption {
        type = types.str;
        readOnly = true;
        default =
          let
            id = submod.config._module.args.name;
          in
          if submod.config.legacyFile then
            "${cfg.filesDir}/${submod.config.name}"
          else
            throw ''
              kix: `kix.secrets.${id}.path` was read, but `legacyFile` is false.
              Prefer `systemd.services.<unit>.kixCredentials."<name>" = "${id}";` (zero global plaintext).
              If this consumer requires a filesystem path, set `kix.secrets.${id}.legacyFile = true;`.
            '';
        description = "Materialized secret path (requires `legacyFile = true`).";
      };

      mode = mkOption {
        type = types.strMatching "0?[0-7]{3}";
        default = "0400";
        description = "Permissions mode when `legacyFile = true`.";
      };

      owner = mkOption {
        type = types.str;
        default = "root";
        description = "Owner user when `legacyFile = true`.";
      };

      group = mkOption {
        type = types.str;
        default = users.${submod.config.owner}.group or "root";
        defaultText = literalExpression ''the owner's primary group, or "root"'';
        description = "Owner group when `legacyFile = true`.";
      };
    };
  });

  absoluteNoTrailingSlash =
    types.addCheck types.str (s: lib.hasPrefix "/" s && !lib.hasSuffix "/" s)
    // {
      description = "absolute path without a trailing slash";
    };

  legacySecrets = lib.filterAttrs (_: s: s.legacyFile) cfg.secrets;
  hasSecrets = cfg.secrets != { };
  hasLegacySecrets = legacySecrets != { };
in
{
  options = {
    kix = {
      package = mkOption {
        type = types.package;
        default = pkgs.callPackage ./package.nix { };
        defaultText = literalMD "`kix` built from this flake's source with your own nixpkgs";
        description = "The kix package used at build and runtime.";
      };

      hostPubkey = mkOption {
        type = with types; coercedTo path (x: if isPath x then readFile x else x) str;
        example = literalExpression "./secrets/hosts/myhost.pub";
        description = ''
          Post-quantum host public key (`age1pq1...`) or plugin recipient that
          secrets are sealed to.
        '';
      };

      hostKeys = mkOption {
        type = types.listOf types.attrs;
        default = [ { path = "/var/lib/kix/host.key"; } ];
        description = ''
          Host private keys (PQ `AGE-SECRET-KEY-PQ-1...` or plugin identity such
          as `age-plugin-tpm`) tried lazily when `kix.service` serves a credential request.
        '';
      };

      plugins = mkOption {
        type = types.listOf types.package;
        default = [ ];
        example = literalExpression "[ pkgs.age-plugin-tpm ]";
        description = ''
          Additional age plugin packages exposed on `kix.service`'s `PATH`
          (for example `pkgs.age-plugin-tpm` for TPM2-bound host keys).
        '';
      };

      socketDir = mkOption {
        type = absoluteNoTrailingSlash;
        default = "/run/kix/sock";
        description = "Directory holding per-secret 0600 AF_UNIX credential sockets.";
      };

      filesDir = mkOption {
        type = absoluteNoTrailingSlash;
        default = "/run/kix/files";
        description = "Declarative noswap tmpfs mount point for secrets with `legacyFile = true`.";
      };

      filesTmpfsSize = mkOption {
        type = types.str;
        default = "16M";
        description = "Maximum size of the noswap tmpfs mounted at `kix.filesDir`.";
      };

      secrets = mkOption {
        type = types.attrsOf secretType;
        default = { };
        description = "Attrset of secrets.";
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
              path = "${cfg.internal.cacheRoot}/${config.networking.hostName}";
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
                kix: cache path not found: ${path}; run `seal` first, or the build will fail.
              '' pkgs.emptyDirectory;
        };

        profile = mkOption {
          internal = true;
          readOnly = true;
          type = types.attrs;
          default = {
            hostName = config.networking.hostName;
            inherit (cfg) hostPubkey;
            inherit (cfg.internal) cacheInStore;
            hostKeys = map (k: { inherit (k) path; }) cfg.hostKeys;
            secrets = lib.mapAttrs (_: hostSecret) cfg.secrets;
          };
        };

        adminProfile = mkOption {
          internal = true;
          readOnly = true;
          type = types.attrs;
          default = cfg.internal.profile // {
            secrets = lib.mapAttrs (_: adminSecret) cfg.secrets;
          };
        };

        profileFile = mkOption {
          internal = true;
          readOnly = true;
          type = types.package;
          default = pkgs.writeText "kix-profile-${config.networking.hostName}.json" (
            builtins.toJSON cfg.internal.profile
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
            example = literalExpression ''{ "config.yaml" = "concord"; }'';
            description = ''
              Map from credential name (inside `$CREDENTIALS_DIRECTORY`) to kix
              secret ID (declared under `kix.secrets`). Automatically wires
              `serviceConfig.LoadCredential` and appends the secret digest to
              `restartTriggers`.
            '';
          };

          config = lib.mkIf (svc.config.kixCredentials != { }) {
            serviceConfig.LoadCredential = lib.mapAttrsToList (
              credName: secretId:
              let
                sock =
                  if cfg.secrets ? ${secretId} then
                    cfg.secrets.${secretId}.socket
                  else
                    "${cfg.socketDir}/${secretId}";
              in
              "${credName}:${sock}"
            ) svc.config.kixCredentials;
            restartTriggers = lib.filter (d: d != "") (
              lib.mapAttrsToList (
                _: secretId: if cfg.secrets ? ${secretId} then cfg.secrets.${secretId}.digest else ""
              ) svc.config.kixCredentials
            );
          };
        })
      );
    };
  };

  config =
    let
      profileFile = cfg.internal.profileFile;

      checkSealed =
        pkgs.runCommandLocal "kix-seal-check-${config.networking.hostName}" { }
          "${lib.getExe cfg.package} check --profile ${cfg.internal.adminProfileFile} > $out";

      fileServices = lib.mapAttrs' (
        id: s:
        lib.nameValuePair "kix-file-${id}" {
          description = "Materialize kix secret ${id} onto noswap tmpfs";
          wantedBy = [ "multi-user.target" ];
          wants = [ "kix.socket" ];
          after = [
            "kix.socket"
            "local-fs.target"
          ]
          ++ lib.optionals (s.owner != "root" || s.group != "root") [
            "systemd-sysusers.service"
            "userborn.service"
          ];
          unitConfig.RequiresMountsFor = [ cfg.filesDir ];
          restartTriggers = lib.optional (s.digest != "") s.digest;
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
            ExecStart = lib.concatStringsSep " " [
              (lib.getExe cfg.package)
              "materialize"
              "--socket"
              (lib.escapeShellArg s.socket)
              "--dest"
              (lib.escapeShellArg s.path)
              "--mode"
              (lib.escapeShellArg s.mode)
              "--owner"
              (lib.escapeShellArg s.owner)
              "--group"
              (lib.escapeShellArg s.group)
            ];
          };
        }
      ) legacySecrets;
      # Collect any kixCredentials referencing an undeclared secret ID.
      missingCredentialSecrets = lib.flatten (
        lib.mapAttrsToList (
          unit: svc:
          lib.mapAttrsToList (
            credName: secretId:
            lib.optional (!(cfg.secrets ? ${secretId})) {
              assertion = false;
              message = ''
                systemd.services.${unit}.kixCredentials.${credName} references undeclared secret "${secretId}".
                Declare `kix.secrets.${secretId} = { };`.
              '';
            }
          ) (svc.kixCredentials or { })
        ) config.systemd.services
      );
      invalidSecretIds = lib.filter (
        id: builtins.match "[A-Za-z0-9._-]+" id == null || lib.stringLength "${cfg.socketDir}/${id}" >= 108
      ) (lib.attrNames cfg.secrets);
    in
    {
      assertions =
        missingCredentialSecrets
        ++ map (id: {
          assertion = false;
          message = ''
            Invalid kix secret ID "${id}": must match [A-Za-z0-9._-]+ and keep
            "${cfg.socketDir}/${id}" shorter than 108 bytes (AF_UNIX sun_path limit).
          '';
        }) invalidSecretIds
        ++ lib.optional hasNonRootLegacyFile {
          assertion = config.systemd.sysusers.enable || config.services.userborn.enable;
          message = "Non-root `legacyFile = true` kix secrets require `systemd.sysusers` or `services.userborn`.";
        }
        ++ map (dup: {
          assertion = false;
          message = ''
            More than one `legacyFile = true` kix secret is materialized as ${dup}: ${
              lib.concatStringsSep ", " duplicateFileNames.${dup}
            }.
            Give them different `name`s, or one will overwrite the other.
          '';
        }) (lib.attrNames duplicateFileNames);

      system.checks = [ checkSealed ];

      # Declarative noswap tmpfs (Linux >= 6.4), only mounted when at least one
      # secret opts into `legacyFile = true`.
      systemd.mounts = lib.mkIf hasLegacySecrets [
        {
          description = "kix noswap tmpfs for legacy file secrets";
          what = "tmpfs";
          where = cfg.filesDir;
          type = "tmpfs";
          options = "noswap,size=${cfg.filesTmpfsSize},mode=0751,nosuid,nodev";
          wantedBy = [ "local-fs.target" ];
          before = [ "local-fs.target" ];
          unitConfig.DefaultDependencies = "no";
        }
      ];

      # PID 1 owns the 0600 AF_UNIX sockets; kix.service is activated lazily on
      # first credential fetch and exits cleanly after 30s idle.
      systemd.sockets.kix = lib.mkIf hasSecrets {
        description = "kix per-secret AF_UNIX credential sockets";
        wantedBy = [ "sysinit.target" ];
        requiredBy = [ "sysinit-reactivation.target" ];
        after = [ "local-fs.target" ];
        before = [
          "sysinit.target"
          "sysinit-reactivation.target"
        ];
        unitConfig.DefaultDependencies = "no";
        listenStreams = map (id: "${cfg.socketDir}/${id}") (lib.attrNames cfg.secrets);
        # Restart the socket when cacheInStore/profile changes so a warm
        # kix.service (within its 30s idle window) never serves stale entries.
        restartTriggers = [ profileFile ];
        socketConfig = {
          SocketMode = "0600";
          DirectoryMode = "0700";
          Accept = false;
          RemoveOnStop = true;
        };
      };

      systemd.services = lib.mkIf hasSecrets (
        {
          kix = {
            description = "kix per-secret AF_UNIX credential provider";
            requires = [ "kix.socket" ];
            after = [ "kix.socket" ];
            unitConfig.DefaultDependencies = "no";
            path = cfg.plugins;
            serviceConfig = {
              Type = "simple";
              ExecStart = "${lib.getExe cfg.package} serve --profile ${profileFile}";
              Restart = "on-failure";
              RestartSec = "1s";

              # Hardening: only reads hostKeys and serves inherited AF_UNIX sockets.
              NoNewPrivileges = true;
              PrivateTmp = true;
              PrivateNetwork = true;
              ProtectSystem = "strict";
              ProtectHome = true;
              ProtectControlGroups = true;
              ProtectKernelTunables = true;
              ProtectKernelModules = true;
              ProtectProc = "invisible";
              ProcSubset = "pid";
              MemoryDenyWriteExecute = true;
              RestrictSUIDSGID = true;
              LockPersonality = true;
              RestrictRealtime = true;
              RestrictAddressFamilies = [ "AF_UNIX" ];
              CapabilityBoundingSet = [ ];
              AmbientCapabilities = [ ];
            };
          };
        }
        // fileServices
      );
    };
}

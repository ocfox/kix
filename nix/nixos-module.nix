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

  # Secrets explicitly declared with `materialize = true`.
  # Intentionally derived ONLY from `cfg.secrets` (never `config.systemd.services`)
  # so dynamic `kix-file-<id>` unit keys never form an evaluation cycle with
  # `kixCredentials` collection below.
  materializedSecrets = lib.filterAttrs (_: s: s.materialize) cfg.secrets;
  hasMaterialized = materializedSecrets != { };

  # Auto-discover secret IDs referenced via `systemd.services.<unit>.kixCredentials`
  # so credential-only consumers never need a redundant `kix.secrets.<id> = { };`.
  credentialSecretIds = lib.unique (
    lib.flatten (
      lib.mapAttrsToList (
        unit: svc:
        if unit == "kix" || lib.hasPrefix "kix-file-" unit then
          [ ]
        else
          lib.attrValues (svc.kixCredentials or { })
      ) config.systemd.services
    )
  );

  allSecretIds = lib.unique (lib.attrNames cfg.secrets ++ credentialSecretIds);
  hasAnySecrets = allSecretIds != [ ];

  # Wire projection for a secret (explicit or auto-registered via kixCredentials).
  # Deliberately omits `file` and `sourcePath` so source ciphertexts and flake
  # paths never enter host closures.
  implicitHostSecret = id: {
    name = id;
    mode = "0400";
    owner = "root";
    group = "root";
    materialize = false;
    path = "";
  };

  hostSecretById =
    id:
    if cfg.secrets ? ${id} then
      let
        s = cfg.secrets.${id};
      in
      {
        inherit (s)
          name
          mode
          owner
          group
          materialize
          ;
        path = lib.optionalString s.materialize s.path;
      }
    else
      implicitHostSecret id;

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
    hostSecretById id
    // {
      file =
        if lib.hasPrefix builtins.storeDir f && builtins.pathExists f then
          builtins.path { path = f; }
        else
          f;
      sourcePath = if inFlake then lib.removePrefix prefix f else null;
    };

  # Duplicate filenames only collide on disk when materialized under filesDir.
  # Credential sockets are keyed by attribute ID, so they are unique by construction.
  duplicateFileNames =
    let
      claims = lib.groupBy (id: materializedSecrets.${id}.name) (lib.attrNames materializedSecrets);
    in
    lib.filterAttrs (_: ids: lib.length ids > 1) claims;

  hasNonRootMaterialized = lib.any (s: s.owner != "root" || s.group != "root") (
    lib.attrValues materializedSecrets
  );

  discoveredHostPub =
    if cfg.internal.secretsDir != null then
      "${cfg.internal.secretsDir}/hosts/${config.networking.hostName}.pub"
    else
      null;
  hasDiscoveredHostPub = discoveredHostPub != null && builtins.pathExists discoveredHostPub;

  secretType = types.submodule (submod: {
    options = {
      name = mkOption {
        type = types.str;
        default = submod.config._module.args.name;
        defaultText = literalExpression "the attribute name";
        description = "Filename used when `materialize = true`.";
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

      materialize = mkOption {
        type = types.bool;
        default = false;
        description = ''
          Materialize this secret to a file on a declaratively mounted noswap
          tmpfs before `sysinit.target`. Enable only for upstream modules that
          cannot load credentials from an AF_UNIX socket via `LoadCredential=`.
        '';
      };

      beforeUserborn = mkOption {
        type = types.bool;
        default = false;
        description = ''
          Order this materialized secret before `userborn.service` and
          `systemd-sysusers.service` (for `users.users.<name>.hashedPasswordFile`).
          Requires `materialize = true` and `owner = "root"` / `group = "root"`.
        '';
      };

      socket = mkOption {
        type = types.str;
        readOnly = true;
        default = "${cfg.socketDir}/${submod.config._module.args.name}";
        description = "AF_UNIX credential socket path owned by `kix.socket` (mode 0600 root:root).";
      };

      digest = mkOption {
        type = types.str;
        readOnly = true;
        default = digestFor submod.config._module.args.name;
        description = "Public SHA-256 hex digest of the sealed cache entry.";
      };

      path = mkOption {
        type = types.str;
        readOnly = true;
        default =
          let
            id = submod.config._module.args.name;
          in
          if submod.config.materialize then
            "${cfg.filesDir}/${submod.config.name}"
          else
            throw ''
              kix: `kix.secrets.${id}.path` was read, but `materialize` is false.
              Prefer `systemd.services.<unit>.kixCredentials."<name>" = "${id}";` (zero global plaintext).
              If this consumer requires a filesystem path, set `kix.secrets.${id}.materialize = true;`.
            '';
        description = "Materialized secret path (requires `materialize = true`).";
      };

      mode = mkOption {
        type = types.strMatching "0?[0-7]{3}";
        default = "0400";
        description = "Permissions mode when `materialize = true`.";
      };

      owner = mkOption {
        type = types.str;
        default = "root";
        description = "Owner user when `materialize = true`.";
      };

      group = mkOption {
        type = types.str;
        default = users.${submod.config.owner}.group or "root";
        defaultText = literalExpression ''the owner's primary group, or "root"'';
        description = "Owner group when `materialize = true`.";
      };
    };
  });

  absoluteNoTrailingSlash =
    types.addCheck types.str (s: lib.hasPrefix "/" s && !lib.hasSuffix "/" s)
    // {
      description = "absolute path without a trailing slash";
    };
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
        description = "Additional age plugin packages exposed on `kix.service`'s `PATH`.";
      };

      socketDir = mkOption {
        type = absoluteNoTrailingSlash;
        default = "/run/kix/sock";
        description = "Directory holding per-secret 0600 AF_UNIX credential sockets.";
      };

      filesDir = mkOption {
        type = absoluteNoTrailingSlash;
        default = "/run/kix/files";
        description = "Declarative noswap tmpfs mount point for secrets with `materialize = true`.";
      };

      filesTmpfsSize = mkOption {
        type = types.str;
        default = "16M";
        description = "Maximum size of the noswap tmpfs mounted at `kix.filesDir`.";
      };

      secrets = mkOption {
        type = types.attrsOf secretType;
        default = { };
        description = ''
          Explicit secret declarations (only needed for `materialize = true`,
          custom `.file` paths, or permissions; credential-only secrets are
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
            secrets = lib.genAttrs allSecretIds hostSecretById;
          };
        };

        adminProfile = mkOption {
          internal = true;
          readOnly = true;
          type = types.attrs;
          default = cfg.internal.profile // {
            secrets = lib.genAttrs allSecretIds adminSecretById;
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
              secret ID. Automatically registers the secret, wires
              `serviceConfig.LoadCredential`, and appends the cache digest to
              `restartTriggers`.
            '';
          };

          config = lib.mkIf (svc.config.kixCredentials != { }) {
            serviceConfig.LoadCredential = lib.mapAttrsToList (
              credName: secretId: "${credName}:${cfg.socketDir}/${secretId}"
            ) svc.config.kixCredentials;
            restartTriggers = lib.filter (d: d != "") (
              lib.mapAttrsToList (_: digestFor) svc.config.kixCredentials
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

      hasBeforeUserborn = lib.any (s: s.beforeUserborn) (lib.attrValues materializedSecrets);

      earlyUserTargets =
        lib.optionals config.services.userborn.enable [ "userborn.service" ]
        ++ lib.optionals config.systemd.sysusers.enable [ "systemd-sysusers.service" ];

      # Ordered before sysinit.target & sysinit-reactivation.target so upstream
      # consumers never need manual requires/after boilerplate on file units.
      # Only generated for secrets that explicitly set `materialize = true`.
      # `beforeUserborn` secrets drop `local-fs.target` because userborn runs
      # before `systemd-tmpfiles-setup-dev.service` -> `local-fs-pre.target`.
      fileServices = lib.mapAttrs' (
        id: s:
        lib.nameValuePair "kix-file-${id}" {
          description = "Materialize kix secret ${id} onto noswap tmpfs";
          wantedBy = [ "sysinit.target" ];
          requiredBy = [
            "sysinit-reactivation.target"
          ]
          ++ lib.optionals s.beforeUserborn earlyUserTargets;
          wants = [ "kix.socket" ];
          after = [
            "kix.socket"
          ]
          ++ lib.optional (!s.beforeUserborn) "local-fs.target"
          ++ lib.optionals (s.owner != "root" || s.group != "root") [
            "systemd-sysusers.service"
            "userborn.service"
          ];
          before = [
            "sysinit.target"
            "sysinit-reactivation.target"
          ]
          ++ lib.optionals s.beforeUserborn [
            "userborn.service"
            "systemd-sysusers.service"
          ];
          unitConfig = {
            DefaultDependencies = "no";
            RequiresMountsFor = [ cfg.filesDir ];
          };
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
      ) materializedSecrets;

      invalidSecretIds = lib.filter (
        id: builtins.match "[A-Za-z0-9._-]+" id == null || lib.stringLength "${cfg.socketDir}/${id}" >= 108
      ) allSecretIds;

      invalidBeforeUserborn = lib.filterAttrs (
        _: s: s.beforeUserborn && (!s.materialize || s.owner != "root" || s.group != "root")
      ) cfg.secrets;
    in
    {
      assertions =
        map (id: {
          assertion = false;
          message = ''
            Invalid kix secret ID "${id}": must match [A-Za-z0-9._-]+ and keep
            "${cfg.socketDir}/${id}" shorter than 108 bytes (AF_UNIX sun_path limit).
          '';
        }) invalidSecretIds
        ++ map (id: {
          assertion = false;
          message = ''
            `kix.secrets.${id}.beforeUserborn = true` requires `materialize = true`
            and `owner = "root"` / `group = "root"` (to avoid a cycle with userborn/sysusers).
          '';
        }) (lib.attrNames invalidBeforeUserborn)
        ++ lib.optional hasNonRootMaterialized {
          assertion = config.systemd.sysusers.enable || config.services.userborn.enable;
          message = "Non-root `materialize = true` kix secrets require `systemd.sysusers` or `services.userborn`.";
        }
        ++ map (dup: {
          assertion = false;
          message = ''
            More than one `materialize = true` kix secret is materialized as ${dup}: ${
              lib.concatStringsSep ", " duplicateFileNames.${dup}
            }.
            Give them different `name`s, or one will overwrite the other.
          '';
        }) (lib.attrNames duplicateFileNames);

      system.checks = lib.optional hasAnySecrets checkSealed;

      # Declarative noswap tmpfs (Linux >= 6.4), only mounted when at least one
      # secret explicitly sets `materialize = true`.
      systemd.mounts = lib.mkIf hasMaterialized [
        {
          description = "kix noswap tmpfs for materialized secrets";
          what = "tmpfs";
          where = cfg.filesDir;
          type = "tmpfs";
          options = "noswap,size=${cfg.filesTmpfsSize},mode=0751,nosuid,nodev";
          wantedBy = [ "local-fs.target" ];
          before = [ "local-fs.target" ];
          unitConfig.DefaultDependencies = "no";
        }
      ];

      # Static unit keys (`kix`) keep the module DAG cycle-free while
      # auto-collecting secrets from `systemd.services.<unit>.kixCredentials`.
      systemd.sockets.kix = {
        enable = hasAnySecrets;
        description = "kix per-secret AF_UNIX credential sockets";
        wantedBy = [ "sysinit.target" ];
        requiredBy = [ "sysinit-reactivation.target" ];
        # Wait for the materialized tmpfs mount when enabled so systemd creates
        # the shared parent dir (e.g. /run/kix) with traversable mode instead
        # of socketConfig.DirectoryMode = "0700".
        after =
          lib.optional (!hasBeforeUserborn) "local-fs.target"
          ++ lib.optional hasMaterialized "${utils.escapeSystemdPath cfg.filesDir}.mount";
        before = [
          "sysinit.target"
          "sysinit-reactivation.target"
        ];
        unitConfig.DefaultDependencies = "no";
        listenStreams = map (id: "${cfg.socketDir}/${id}") allSecretIds;
        restartTriggers = [ profileFile ];
        socketConfig = {
          SocketMode = "0600";
          DirectoryMode = "0700";
          Accept = false;
          RemoveOnStop = true;
        };
      };

      # `beforeUserborn` secrets run before `systemd-tmpfiles-setup-dev.service`,
      # so `kix.service` must avoid `PrivateTmp` (which pulls in tmp/local-fs).
      systemd.services = {
        kix = {
          enable = hasAnySecrets;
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
            PrivateTmp = !hasBeforeUserborn;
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
      // fileServices;
    };
}

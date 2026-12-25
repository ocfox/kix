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

  # Cache filenames have the shape `<id>-<64-char blake2b-256 hex>`.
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
          Materialize this secret to a file on a noswap tmpfs via a per-secret
          `kix-file-<id>.service` unit. Enable only for upstream consumers that
          cannot load credentials from an AF_UNIX socket via `LoadCredential=`.
        '';
      };

      socket = mkOption {
        type = types.str;
        readOnly = true;
        default = "${cfg.socketDir}/${submod.config._module.args.name}";
        description = ''
          AF_UNIX credential socket path served by `kix-credd` (mode 0600 root:root).
          Pass directly to systemd's `LoadCredential="<cred>:${submod.config.socket}"`.
        '';
      };

      digest = mkOption {
        type = types.str;
        readOnly = true;
        default = digestFor submod.config._module.args.name;
        description = ''
          Public BLAKE2b-256 hex digest of the sealed cache entry. Pass to
          `systemd.services.<unit>.restartTriggers` so only affected units restart
          when a secret changes.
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
              Prefer `LoadCredential = "<name>:${submod.config.socket}"` (zero global plaintext).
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
in
{
  options.kix = {
    package = mkOption {
      type = types.package;
      default = pkgs.callPackage ../package.nix { };
      defaultText = literalMD "`kix` built from this flake's source with your own nixpkgs";
      description = "The kix package used at build and runtime.";
    };

    hostPubkey = mkOption {
      type = with types; coercedTo path (x: if isPath x then readFile x else x) str;
      example = literalExpression "./secrets/host1.pub";
      description = ''
        Host public key that secrets are sealed to.
        e.g. "ssh-ed25519 AAAAC3Nz...", "age1qyqsz...", or "age1pq1..."
      '';
    };

    hostKeys = mkOption {
      type = types.listOf types.attrs;
      default = config.services.openssh.hostKeys;
      defaultText = literalExpression "config.services.openssh.hostKeys";
      description = ''
        Host private keys (SSH, native age, or plugin identity) tried lazily
        when `kix-credd` serves a credential request.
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
      description = "noswap tmpfs mount point for secrets with `legacyFile = true`.";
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
          inherit (cfg) hostPubkey socketDir;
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
          requires = [ "kix-credd.service" ];
          after = [
            "kix-credd.service"
            "local-fs.target"
          ]
          ++ lib.optionals (s.owner != "root" || s.group != "root") [
            "systemd-sysusers.service"
            "userborn.service"
          ];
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
              "--mount-point"
              (lib.escapeShellArg cfg.filesDir)
              "--size"
              (lib.escapeShellArg cfg.filesTmpfsSize)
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
    in
    {
      assertions =
        lib.optional hasNonRootLegacyFile {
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

      # Starts in ~2ms: binds 0600 AF_UNIX sockets and notifies READY=1 without
      # reading host keys or decrypting anything until a unit connects.
      systemd.services = lib.mkIf (cfg.secrets != { }) (
        {
          kix-credd = {
            description = "kix per-secret AF_UNIX credential provider";
            wantedBy = [ "sysinit.target" ];
            requiredBy = [ "sysinit-reactivation.target" ];
            after = [ "local-fs.target" ];
            before = [
              "sysinit.target"
              "sysinit-reactivation.target"
            ];
            unitConfig.DefaultDependencies = "no";
            serviceConfig = {
              Type = "notify";
              ExecStart = "${lib.getExe cfg.package} credd --profile ${profileFile}";
              Restart = "on-failure";
              RestartSec = "1s";
            };
          };
        }
        // fileServices
      );
    };
}

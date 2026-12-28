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

  # Read the public v3 index once (O(1) lookup for digests and pure-Nix seal verification).
  cacheIndexPath = "${cfg.internal.cacheInStore}/.index.json";
  cacheIndex =
    if cfg.internal.cacheRoot != null && builtins.pathExists cacheIndexPath then
      builtins.fromJSON (readFile cacheIndexPath)
    else
      null;

  digestFor = id: cacheIndex.secrets.${id}.digest or "";

  # Secrets explicitly declared with `materialize = true`.
  materializedSecrets = lib.filterAttrs (_: s: s.materialize) cfg.secrets;
  hasMaterialized = materializedSecrets != { };

  # Auto-discover secret IDs referenced via `systemd.services.<unit>.kixCredentials`
  # so credential-only consumers never need a redundant `kix.secrets.<id> = { };`.
  credentialSecretIds = lib.unique (
    lib.flatten (
      lib.mapAttrsToList (
        unit: svc: if unit == "kix" then [ ] else lib.attrValues (svc.kixCredentials or { })
      ) config.systemd.services
    )
  );

  hasCredentialSecrets = credentialSecretIds != [ ];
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
    credential = true;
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
        credential = lib.elem id credentialSecretIds;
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
  # Credstore entries are keyed by attribute ID, so they are unique by construction.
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
          tmpfs (`kix.filesDir`) before `sysinit.target`. Enable only for
          consumers that cannot use `LoadCredential=` (such as user services
          or upstream options requiring a filesystem path).
        '';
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
        description = "The kix admin CLI package.";
      };

      syncPackage = mkOption {
        type = types.package;
        default = pkgs.callPackage ./kix-sync.nix { withPlugins = cfg.plugins != [ ]; };
        defaultText = literalMD "`kix-sync` (minimal PQ-only host runtime, or `kix-sync-plugins` when `kix.plugins != []`)";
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
        type = types.listOf types.attrs;
        default = [ { path = "/var/lib/kix/host.key"; } ];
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

      credstoreDir = mkOption {
        type = absoluteNoTrailingSlash;
        default = "/run/credstore";
        description = "Declarative noswap tmpfs mount point (0700 root:root) for `LoadCredential=` secrets.";
      };

      filesDir = mkOption {
        type = absoluteNoTrailingSlash;
        default = "/run/kix-files";
        description = "Declarative noswap tmpfs mount point (0751 root:root) for secrets with `materialize = true`.";
      };

      filesTmpfsSize = mkOption {
        type = types.str;
        default = "16M";
        description = "Maximum size of the noswap tmpfs mounts used by kix.";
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
          default = pkgs.writeText "kix-profile-${config.networking.hostName}.tsv" (
            lib.concatStringsSep "\n" (
              [
                "H\t${config.networking.hostName}\t${
                  toString (cacheIndex.epoch or 1)
                }\t${cfg.internal.cacheInStore}"
              ]
              ++ map (k: "K\t${k.path}") cfg.hostKeys
              ++ map (
                id:
                let
                  s = hostSecretById id;
                  d = digestFor id;
                  cred = if s.credential then "1" else "0";
                  mat = if s.materialize then "1" else "0";
                in
                "S\t${id}\t${d}\t${cred}\t${mat}\t${s.mode}\t${s.owner}\t${s.group}\t${s.path}"
              ) allSecretIds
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

          config = lib.mkIf (svc.config.kixCredentials != { }) {
            wants = [ "kix.service" ];
            after = [ "kix.service" ];
            serviceConfig.LoadCredential = lib.mapAttrsToList (
              credName: secretId: "${credName}:${cfg.credstoreDir}/${secretId}"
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
      hostPubkeySha = builtins.hashString "sha256" (lib.trim cfg.hostPubkey);
      cacheReady =
        cacheIndex != null
        && (cacheIndex.version or null) == 3
        && (cacheIndex.hostPubkeySha256 or "") == hostPubkeySha;

      sealAssertionsFor =
        id:
        let
          srcFile = cfg.internal.adminProfile.secrets.${id}.file;
          srcExists = builtins.pathExists srcFile;
          expectedSrc = cacheIndex.secrets.${id}.src or "";
          blobExists = builtins.pathExists "${cfg.internal.cacheInStore}/${id}.kix";
        in
        if !srcExists then
          {
            assertion = false;
            message = ''
              kix: secret "${id}" is declared for host "${config.networking.hostName}" but ${toString srcFile} does not exist.
              Run: nix run .#kix-edit -- ${id}
            '';
          }
        else
          {
            assertion = cacheReady && blobExists && expectedSrc == builtins.hashFile "sha256" srcFile;
            message = ''
              kix: secret "${id}" is not sealed (or stale) for host "${config.networking.hostName}".
              Run: nix run .#kix-seal -- --host ${config.networking.hostName}
            '';
          };

      invalidSecretIds = lib.filter (id: builtins.match "[A-Za-z0-9._-]+" id == null) allSecretIds;
    in
    {
      assertions =
        map (id: {
          assertion = false;
          message = ''
            Invalid kix secret ID "${id}": must match [A-Za-z0-9._-]+.
          '';
        }) invalidSecretIds
        ++ lib.optional hasAnySecrets {
          assertion = cacheReady;
          message = ''
            kix: v3 sealed cache is missing, outdated, or sealed for a different hostPubkey for "${config.networking.hostName}".
            Run: nix run .#kix-seal -- --host ${config.networking.hostName}
          '';
        }
        ++ lib.optionals (hasAnySecrets && cacheReady) (map sealAssertionsFor allSecretIds)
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

      # Pure-Nix seal verification runs directly in `assertions` above via
      # `builtins.hashFile "sha256"` (zero check derivation, zero adminProfile build).

      # Declarative noswap tmpfs mounts (Linux >= 6.4):
      # - credstoreDir (0700 root:root) backs native `LoadCredential=` consumers.
      # - filesDir (0751 root:root) is mounted only when `materialize = true` is used.
      systemd.mounts =
        lib.optional hasCredentialSecrets {
          description = "kix noswap tmpfs for systemd credentials";
          what = "tmpfs";
          where = cfg.credstoreDir;
          type = "tmpfs";
          options = "noswap,noexec,size=${cfg.filesTmpfsSize},mode=0700,nosuid,nodev";
          wantedBy = [ "local-fs.target" ];
          before = [ "local-fs.target" ];
          unitConfig.DefaultDependencies = "no";
        }
        ++ lib.optional hasMaterialized {
          description = "kix noswap tmpfs for materialized secrets";
          what = "tmpfs";
          where = cfg.filesDir;
          type = "tmpfs";
          options = "noswap,noexec,size=${cfg.filesTmpfsSize},mode=0751,nosuid,nodev";
          wantedBy = [ "local-fs.target" ];
          before = [ "local-fs.target" ];
          unitConfig.DefaultDependencies = "no";
        };

      systemd.services.kix = {
        enable = hasAnySecrets;
        description = "Decrypt kix secrets onto noswap tmpfs";
        wantedBy = [ "sysinit.target" ];
        requiredBy = [ "sysinit-reactivation.target" ];
        after = [
          "local-fs.target"
        ]
        ++ lib.optionals hasNonRootMaterialized [
          "systemd-sysusers.service"
          "userborn.service"
        ];
        before = [
          "sysinit.target"
          "sysinit-reactivation.target"
        ];
        unitConfig = {
          DefaultDependencies = "no";
          RequiresMountsFor =
            lib.optional hasCredentialSecrets cfg.credstoreDir ++ lib.optional hasMaterialized cfg.filesDir;
        };
        restartTriggers = [ profileFile ];
        path = cfg.plugins;
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          RuntimeDirectory = "kix";
          RuntimeDirectoryMode = "0700";
          RuntimeDirectoryPreserve = "yes";
          ExecStart = lib.concatStringsSep " " [
            (lib.getExe cfg.syncPackage)
            "--profile"
            profileFile
            "--credstore-dir"
            (lib.escapeShellArg cfg.credstoreDir)
            "--state-file"
            "/run/kix/synced"
          ];

          # Hardening: only reads hostKeys and writes sealed secrets to tmpfs.
          NoNewPrivileges = true;
          LimitCORE = 0;
          LimitMEMLOCK = "64M";
          UMask = "0077";
          PrivateTmp = true;
          PrivateNetwork = true;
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
          RestrictSUIDSGID = true;
          LockPersonality = true;
          RestrictRealtime = true;
          SystemCallArchitectures = "native";
          RestrictAddressFamilies = [ "AF_UNIX" ];
          ReadWritePaths = [
            "/run/kix"
          ]
          ++ lib.optional hasCredentialSecrets cfg.credstoreDir
          ++ lib.optional hasMaterialized cfg.filesDir;
          CapabilityBoundingSet = lib.optionals hasNonRootMaterialized [ "CAP_CHOWN" ];
        };
      };
    };
}

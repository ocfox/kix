# `kixSrc` is applied by kix's own flake via `importApply`, so this module can
# reach kix's source without dragging in kix's nixpkgs.
{ kixSrc }:
{
  lib,
  self,
  config,
  flake-parts-lib,
  ...
}:
let
  inherit (lib) mkOption types;

  cfg = config.flake.kix;

  relativePath =
    types.addCheck types.str (
      s: lib.hasPrefix "./" s && !lib.hasInfix "/../" s && !lib.hasSuffix "/.." s
    )
    // {
      description = "path string relative to the flake root, starting with ./ (no ..)";
    };

  inStore = rel: "${self}/${lib.removePrefix "./" rel}";

  flakeSubdir =
    let
      root = "${self.sourceInfo.outPath}";
    in
    if "${self}" == root then
      ""
    else if lib.hasPrefix "${root}/" "${self}" then
      lib.removePrefix "${root}/" "${self}"
    else
      throw "kix: flake path ${self} is not under repository root ${root}";

  kixNodes = lib.filter (v: v.config ? kix) (lib.attrValues cfg.nodes);

  identityIsPlaintextKeyInStore =
    p:
    lib.hasPrefix builtins.storeDir p
    && builtins.pathExists p
    && (
      let
        raw = builtins.readFile p;
        # Strip leading UTF-8 BOM (U+FEFF) if present.
        stripped = lib.removePrefix (builtins.fromJSON ''"\ufeff"'') raw;
      in
      lib.any (
        line:
        let
          t = lib.trim line;
        in
        lib.hasPrefix "AGE-SECRET-KEY-" t
        || (lib.hasPrefix "-----BEGIN" t && !lib.hasPrefix "-----BEGIN AGE ENCRYPTED FILE-----" t)
      ) (lib.splitString "\n" stripped)
    );

  identity =
    if cfg.identity == null then
      throw "kix: `flake.kix.identity` is unset; set it to the age identity used to decrypt your secrets."
    else if identityIsPlaintextKeyInStore "${cfg.identity}" then
      throw ''
        kix: `flake.kix.identity` points at a bare age secret key inside the flake source.
        It is therefore committed to your repository and world readable in /nix/store,
        and it decrypts every secret kix manages.

        Point the option at an absolute path outside the flake instead, as a string so
        Nix does not copy it into the store:

            flake.kix.identity = "/home/you/.config/age/kix-identity.txt";

        A plugin identity (AGE-PLUGIN-*) is safe to keep in the flake: it names a slot
        on a hardware token rather than holding key material.
      ''
    else
      "${cfg.identity}";
in
{
  options = {
    flake = flake-parts-lib.mkSubmoduleOptions {
      kix = mkOption {
        type = types.submodule (_: {
          options = {
            nodes = mkOption {
              type = types.lazyAttrsOf types.unspecified;
              default = self.nixosConfigurations;
              defaultText = lib.literalExpression "self.nixosConfigurations";
            };
            identity = mkOption {
              type = with types; nullOr path;
              default = null;
              example = "/home/you/.config/age/kix-identity.txt";
              description = "Age identity used to decrypt the source .age files.";
            };
            cache = mkOption {
              type = relativePath;
              default = "${cfg.secretsDir}/cache";
              defaultText = lib.literalMD ''`"<secretsDir>/cache"`'';
              description = ''
                Where `seal` writes the per-host sealed secrets, relative to the
                flake root. This directory must be committed: the NixOS module
                locates it inside the flake source in the store.
              '';
            };
            secretsDir = mkOption {
              type = relativePath;
              default = "./secrets";
              description = ''
                Directory containing the source .age files, relative to the flake
                root. Relative rather than a store path because `edit` and `seal`
                write to it in your working tree.
              '';
            };
            extraRecipients = mkOption {
              type = with types; listOf str;
              default = [ ];
              example = [ "age1pq1..." ];
              description = ''
                Additional recipients that `edit` encrypts source .age files to,
                on top of the recipient derived from {option}`flake.kix.identity`.
              '';
            };

            nixosModule = mkOption {
              type = types.unspecified;
              readOnly = true;
              description = ''
                The kix NixOS module, pre-wired with the settings above. Import
                this instead of `inputs.kix.nixosModules.default` so the NixOS
                module never has to reach back into flake outputs.
              '';
              default =
                { ... }:
                {
                  imports = [ (kixSrc + "/nix/nixos-module.nix") ];
                  kix.internal.cacheRoot = inStore cfg.cache;
                  kix.internal.secretsDir = inStore cfg.secretsDir;
                  kix.internal.flakeRoot = "${self}";
                };
            };
          };
        });
        default = { };
      };
    };
  };

  config.perSystem =
    { pkgs, ... }:
    let
      kix = pkgs.callPackage (kixSrc + "/nix/package.nix") { };

      repoManifest = {
        inherit identity;
        inherit (cfg) cache secretsDir extraRecipients;
      };

      sealManifest = pkgs.writeText "kix-manifest.json" (
        builtins.toJSON (
          repoManifest // { profiles = map (n: n.config.kix.internal.adminProfileFile) kixNodes; }
        )
      );

      # Lazy per-host manifests so `kix-seal --host <name>` never evaluates
      # unrelated NixOS configurations.
      hostManifests = lib.mapAttrs (
        name: node:
        if node.config ? kix then
          pkgs.writeText "kix-manifest-${name}.json" (
            builtins.toJSON (
              repoManifest
              // {
                singleHost = true;
                profiles = [ node.config.kix.internal.adminProfileFile ];
              }
            )
          )
        else
          throw "kix: host ${name} does not import kix nixosModule"
      ) cfg.nodes;

      editManifest = pkgs.writeText "kix-manifest.json" (builtins.toJSON repoManifest);

      enterFlake = ''
        root="$(git rev-parse --show-toplevel)"/${lib.escapeShellArg flakeSubdir}
        if [ ! -e "$root/flake.nix" ]; then
          echo "kix: no flake.nix in $root" >&2
          echo "kix: paths resolve against the flake this command was built from" >&2
          exit 1
        fi
        cd "$root"
      '';

      # Does not interpolate `${sealManifest}` so building `kix-seal` itself
      # never forces evaluation of unrelated hosts when `--host <name>` is used.
      seal = pkgs.writeShellApplication {
        name = "kix-seal";
        runtimeInputs = [ pkgs.git ];
        passthru = {
          manifest = sealManifest;
          inherit hostManifests;
        };
        text = ''
          ${enterFlake}
          target_host=""
          host_count=0
          expect_host=0
          end_of_opts=0
          forward_args=()
          for arg in "$@"; do
            if [ "$end_of_opts" -eq 0 ] && [ "$arg" = "--" ]; then
              end_of_opts=1
              forward_args+=("$arg")
            elif [ "$end_of_opts" -eq 1 ]; then
              forward_args+=("$arg")
            elif [ "$expect_host" -eq 1 ]; then
              target_host="$arg"
              host_count=$((host_count + 1))
              expect_host=0
            elif [ "$arg" = "--host" ]; then
              expect_host=1
            elif [[ "$arg" == --host=* ]]; then
              target_host="''${arg#--host=}"
              host_count=$((host_count + 1))
            else
              forward_args+=("$arg")
            fi
          done
          if [ "$host_count" -eq 1 ] && [ -n "$target_host" ]; then
            if [[ ! "$target_host" =~ ^[A-Za-z0-9._-]+$ ]] || [[ "$target_host" == .* ]]; then
              echo "kix: invalid host name: $target_host" >&2
              exit 1
            fi
            # Strip `--host` because `hostManifests.<attr>` already holds only that
            # host, avoiding mismatches when attr name != `networking.hostName`.
            manifest="$(nix build --no-link --print-out-paths ".#kix-seal.hostManifests.\"$target_host\"")"
            exec ${lib.getExe kix} seal --manifest "$manifest" "''${forward_args[@]}"
          fi
          manifest="$(nix build --no-link --print-out-paths ".#kix-seal.manifest")"
          exec ${lib.getExe kix} seal --manifest "$manifest" "$@"
        '';
      };

      status = pkgs.writeShellApplication {
        name = "kix-status";
        runtimeInputs = [ pkgs.git ];
        text = ''
          ${enterFlake}
          exec ${lib.getExe kix} status --manifest ${sealManifest} "$@"
        '';
      };

      # Do not `cd "$root"` so relative CLI paths (`./foo.age`, `-i ./id.txt`,
      # `--manifest ./m.json`) resolve naturally against the caller's PWD.
      edit = pkgs.writeShellApplication {
        name = "kix-edit";
        runtimeInputs = [ pkgs.git ];
        text = ''
          extra_args=()
          if root="$(git rev-parse --show-toplevel 2>/dev/null)"; then
            root="$root"/${lib.escapeShellArg flakeSubdir}
            if [ ! -e "$root/flake.nix" ]; then
              echo "kix: no flake.nix in $root" >&2
              echo "kix: paths resolve against the flake this command was built from" >&2
              exit 1
            fi
            extra_args=(
              --secrets-dir "$root"/${lib.escapeShellArg (lib.removePrefix "./" cfg.secretsDir)}
              --flake-root "$root"
            )
          fi
          exec ${lib.getExe kix} edit --manifest ${editManifest} "''${extra_args[@]}" "$@"
        '';
      };
    in
    {
      packages = {
        kix-seal = seal;
        kix-status = status;
        kix-edit = edit;
      };

      apps = {
        kix-seal = {
          type = "app";
          program = lib.getExe seal;
          meta.description = "Re-encrypt kix secrets for each host";
        };
        kix-status = {
          type = "app";
          program = lib.getExe status;
          meta.description = "Inspect kix seal state (read-only, no keys needed)";
        };
        kix-edit = {
          type = "app";
          program = lib.getExe edit;
          meta.description = "Create or edit an encrypted kix secret (supports piped stdin)";
        };
      };
    };

  _file = __curPos.file;
}

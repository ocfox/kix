{
  description = "kix — secret manager for NixOS built on age and systemd credentials";

  inputs = {
    flake-parts.url = "github:hercules-ci/flake-parts";
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    treefmt-nix = {
      url = "github:numtide/treefmt-nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    inputs@{ flake-parts, ... }:
    flake-parts.lib.mkFlake { inherit inputs; } (
      { flake-parts-lib, ... }:
      let
        inherit (flake-parts-lib) importApply;
        flakeModules.default = importApply ./nix/flake-module.nix { kixSrc = ./.; };
      in
      {
        imports = [ inputs.treefmt-nix.flakeModule ];

        systems = [
          "x86_64-linux"
          "aarch64-linux"
        ];

        perSystem =
          {
            pkgs,
            lib,
            self',
            ...
          }:
          {
            packages = rec {
              default = pkgs.callPackage ./nix/package.nix { };
              kix = default;
              kix-sync = pkgs.callPackage ./nix/package.nix { package = "kix-sync"; };
              kix-sync-plugins = pkgs.callPackage ./nix/package.nix {
                package = "kix-sync";
                withPlugins = true;
              };
            };

            apps.default = {
              type = "app";
              program = lib.getExe self'.packages.default;
              meta.description = "Secret manager for NixOS built on age and systemd credentials";
            };

            devShells.default = pkgs.mkShell {
              packages = with pkgs; [
                cargo
                rustc
                rust-analyzer
                clippy
                rustfmt
                gcc
              ];
            };

            treefmt = {
              projectRootFile = "flake.nix";
              programs.nixfmt.enable = true;
              programs.rustfmt.enable = true;
            };

            checks.evalModule = pkgs.callPackage ./tests/eval-module.nix {
              inherit (inputs) flake-parts nixpkgs;
              inherit (pkgs.stdenv.hostPlatform) system;
              kixFlakeModule = flakeModules.default;
            };
            checks.nixos = pkgs.testers.runNixOSTest ./tests/deploy.nix;
            checks.rotate = pkgs.callPackage ./tests/rotate.nix { kix = self'.packages.kix; };
            checks.pin = pkgs.callPackage ./tests/pin.nix { kix = self'.packages.kix; };
            checks.syncPlugins = self'.packages.kix-sync-plugins;
          };

        flake = {
          inherit flakeModules;

          overlays.default = final: _prev: {
            kix = final.callPackage ./nix/package.nix { };
            kix-sync = final.callPackage ./nix/package.nix { package = "kix-sync"; };
            kix-sync-plugins = final.callPackage ./nix/package.nix {
              package = "kix-sync";
              withPlugins = true;
            };
          };

          nixosModules = rec {
            default = ./nix/nixos-module.nix;
            kix = default;
          };
        };
      }
    );
}

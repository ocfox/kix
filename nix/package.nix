{
  lib,
  rustPlatform,
  package ? "kix",
  withPlugins ? false,
}:
let
  manifest = lib.importTOML ../Cargo.toml;
  isSync = package == "kix-sync";
  pname = if isSync && withPlugins then "kix-sync-plugins" else package;
in
rustPlatform.buildRustPackage {
  inherit pname;
  version = manifest.workspace.package.version;

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions (
      [
        ../Cargo.toml
        ../Cargo.lock
        ../crates
      ]
      ++ lib.optionals (!isSync) [
        ../tests/fixtures/id.txt
        ../tests/fixtures/test.age
        ../tests/fixtures/host.key
      ]
    );
  };

  cargoLock.lockFile = ../Cargo.lock;
  cargoBuildFlags = [
    "--package"
    package
  ]
  ++ lib.optionals (isSync && withPlugins) [
    "--features"
    "plugins"
  ];
  cargoTestFlags =
    if isSync then
      [
        "--package"
        "kix-format"
        "--package"
        "kix-sync"
      ]
      ++ lib.optionals withPlugins [
        "--features"
        "plugins"
      ]
    else
      [
        "--package"
        "kix"
      ];

  meta = {
    description =
      if isSync then
        "Host sync binary for kix"
      else
        "Secret manager for NixOS built on age and systemd credentials";
    homepage = "https://github.com/ocfox/kix";
    license = lib.licenses.mit;
    mainProgram = package;
  };
}

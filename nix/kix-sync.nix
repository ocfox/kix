{
  lib,
  rustPlatform,
  pkg-config,
  withPlugins ? false,
}:

rustPlatform.buildRustPackage {
  pname = if withPlugins then "kix-sync-plugins" else "kix-sync";
  version = "3.0.0";

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../crates
      ../src
    ];
  };

  cargoLock.lockFile = ../Cargo.lock;
  cargoBuildFlags = [
    "--package"
    "kix-sync"
  ]
  ++ lib.optionals withPlugins [
    "--features"
    "plugins"
  ];
  cargoTestFlags = [
    "--package"
    "kix-format"
    "--package"
    "kix-sync"
  ];

  nativeBuildInputs = [
    pkg-config
  ];

  meta = {
    description = "Minimal host runtime for kix v3 secrets";
    homepage = "https://github.com/ocfox/kix";
    license = lib.licenses.mit;
    mainProgram = "kix-sync";
  };
}

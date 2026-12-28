{
  lib,
  rustPlatform,
  pkg-config,
}:

rustPlatform.buildRustPackage {
  pname = "kix";
  version = "3.0.0";

  src = lib.fileset.toSource {
    root = ../.;
    fileset = lib.fileset.unions [
      ../Cargo.toml
      ../Cargo.lock
      ../crates
      ../src
      ../tests/fixtures/id.txt
      ../tests/fixtures/test.age
      ../tests/fixtures/host.key
    ];
  };

  cargoLock.lockFile = ../Cargo.lock;
  cargoBuildFlags = [
    "--package"
    "kix"
  ];
  cargoTestFlags = [
    "--workspace"
  ];

  nativeBuildInputs = [
    pkg-config
  ];

  meta = {
    description = "Secret manager for NixOS built on age and systemd credentials";
    homepage = "https://github.com/ocfox/kix";
    license = lib.licenses.mit;
    mainProgram = "kix";
  };
}

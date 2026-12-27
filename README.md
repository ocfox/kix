# kix

> Secret manager for NixOS, built on `age` (PQ native keys, optional plugin support) and systemd credentials.

Secrets live in your repository as `.age` files encrypted to **you**. `seal` re-encrypts each one to every **host's** key into a committed cache. At boot and on `switch`, the `kix.service` oneshot atomically decrypts host secrets onto declaratively mounted `noswap` tmpfs (`/run/credstore/<id>` for native `LoadCredential=`, plus `/run/kix-files/<name>` when `materialize = true`), cleans up removed secrets, and exits.

Does not accept SSH, classic X25519, or `age1tag1` keys, and does not support secrets needed before `local-fs.target` (such as `hashedPasswordFile`).

## Requires

- [flake-parts](https://flake.parts) (for `flakeModules.default`)
- Linux ≥ 6.4 (for `tmpfs` `noswap`)
- `systemd.sysusers.enable = true` or `services.userborn.enable = true` (only for non-root `materialize = true` secrets)
- Optional: any `age-plugin-*` binary (plus `services.pcscd.enable = true` for smartcards, or `security.tpm2.enable = true` for TPM2) — see [MANUAL.md](MANUAL.md) for trade-offs

See [MANUAL.md](MANUAL.md) for quickstart, options, commands, and security notes.

MIT · Inspired by [vaultix](https://github.com/milieuim/vaultix) and [rage](https://github.com/str4d/rage).

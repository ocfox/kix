# kix

> Post-quantum secret manager for NixOS, built on `age` and systemd socket-activated credentials.

Secrets live in your repository as `.age` files encrypted to **you**. `seal` re-encrypts each one to every **host's** key into a committed cache. At runtime `kix.socket` holds `0600` per-secret sockets under `/run/kix/sock/<id>`, and `kix.service` wakes lazily to stream plaintext straight into PID 1's `$CREDENTIALS_DIRECTORY`, exiting after 30s idle.

No SSH or classic X25519 keys. No global `kix-activate` barrier, no `beforeUserborn` tree, no unbounded `ramfs`. Pre-`local-fs.target` / `beforeUserborn` secrets (e.g. `users.users.<name>.hashedPasswordFile`) are intentionally not supported; `kix.socket` and `kix.service` always run after `local-fs.target` with `PrivateTmp = true`.

## Requires

- [flake-parts](https://flake.parts) (for `flakeModules.default`)
- Linux ≥ 6.4 (for `tmpfs` `noswap` when using `materialize = true`)
- `systemd.sysusers.enable = true` or `services.userborn.enable = true` (only for non-root `materialize = true` secrets)
- `security.tpm2.enable = true` and `kix.plugins = [ pkgs.age-plugin-tpm ]` (only for TPM2 host keys)
- `services.pcscd.enable = true` (on the admin machine, only for smartcard/YubiKey plugins)

See [MANUAL.md](MANUAL.md) for setup, options, commands, and security notes.

MIT · Inspired by [vaultix](https://github.com/milieuim/vaultix) and [rage](https://github.com/str4d/rage).

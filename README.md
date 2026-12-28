# kix

> Secret manager for NixOS, built on `age` (PQ native keys, optional plugin support) and systemd credentials.

Secrets live in your repository as `.age` files encrypted to **you**. `seal` derives a per-host key from `cache/.master.age`, seals it once to each host's key (`cache/<host>/.key.kix`), and encrypts each secret into `cache/<host>/<id>.kix` alongside `.index.json`. At boot and on `switch`, `kix-sync` unlocks the host key once, decrypts changed secrets onto `noswap,noexec` tmpfs (`/run/credstore/<id>` for `LoadCredential=`, `/run/kix-files/<name>` for `materialize = true`), cleans up removed secrets, and exits.

Does not accept SSH, classic X25519, or `age1tag1` keys, and does not support secrets needed before `local-fs.target` (such as `hashedPasswordFile`).

## Requires

- [flake-parts](https://flake.parts) (for `flakeModules.default`)
- Linux ≥ 6.12 (for `tmpfs` `noswap,noexec` and modern memory hardening)
- `systemd.sysusers.enable = true` or `services.userborn.enable = true` (only for non-root `materialize = true` secrets)
- Optional: any `age-plugin-*` binary (plus `services.pcscd.enable = true` for smartcards, or `security.tpm2.enable = true` for TPM2) — see [MANUAL.md](MANUAL.md) for trade-offs

See [MANUAL.md](MANUAL.md) for quickstart, options, commands, and security notes.

MIT · Inspired by [vaultix](https://github.com/milieuim/vaultix) and [rage](https://github.com/str4d/rage).

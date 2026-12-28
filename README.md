# kix

> Secret manager for NixOS, built on `age` (PQ native keys, optional plugin support) and systemd credentials.

Secrets live in your repository as `.age` files encrypted to **you**. `seal` derives a per-host key from a wrapped repo key (`cache/.master.age`), seals **once** to each host's key (`cache/<host>/.key.age`), and encrypts each secret with `XChaCha20-Poly1305` (`cache/<host>/<id>.kix`, 48 B overhead) alongside a public `.index.json`. At boot and on `switch`, `kix.service` runs a single KEM decapsulation, incrementally decrypts changed secrets onto declaratively mounted `noswap,noexec` tmpfs (`/run/credstore/<id>` for `LoadCredential=`, `/run/kix-files/<name>` for `materialize = true`), cleans up removed secrets, and exits.

No backward compatibility with older cache formats or legacy keys (SSH, classic X25519, `age1tag1`), and no support for secrets needed before `local-fs.target` (such as `hashedPasswordFile`).

## Requires

- [flake-parts](https://flake.parts) (for `flakeModules.default`)
- Linux ≥ 6.12 (for `tmpfs` `noswap,noexec` and modern memory hardening)
- `systemd.sysusers.enable = true` or `services.userborn.enable = true` (only for non-root `materialize = true` secrets)
- Optional: any `age-plugin-*` binary (plus `services.pcscd.enable = true` for smartcards, or `security.tpm2.enable = true` for TPM2) — see [MANUAL.md](MANUAL.md) for trade-offs

See [MANUAL.md](MANUAL.md) for quickstart, options, commands, and security notes.

MIT · Inspired by [vaultix](https://github.com/milieuim/vaultix) and [rage](https://github.com/str4d/rage).

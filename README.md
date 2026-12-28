# kix

> Secret manager for NixOS, built on `age` and systemd credentials.

Secrets live in your repository as `.age` files encrypted to **you**. `seal` packs each host's secrets into a single standard `age` ciphertext wrapping a POSIX ustar tar archive (`cache/<host>.age`) alongside public metadata (`cache/<host>.json`). At boot and on `switch`, `kix-sync` verifies and decrypts changed bundles onto a `0700 root:root` `noswap,noexec` tmpfs at `/run/kix/<id>` (`0400 root:root`), cleans up removed secrets, and exits.

Does not accept SSH, classic X25519, or `age1tag1` keys, and does not support secrets needed before `local-fs.target` (such as `hashedPasswordFile`).

## Requires

- [flake-parts](https://flake.parts) (for `flakeModules.default`)
- Linux ≥ 6.12 (for `tmpfs` `noswap,noexec` and `statmount`)
- Optional: any `age-plugin-*` binary (plus `services.pcscd.enable = true` for smartcards, or `security.tpm2.enable = true` for TPM2) — see [MANUAL.md](MANUAL.md) for trade-offs

See [MANUAL.md](MANUAL.md) for usage and options, and [SPEC.md](SPEC.md) for the cache and bundle format.

MIT · Inspired by [vaultix](https://github.com/milieuim/vaultix) and [rage](https://github.com/str4d/rage).

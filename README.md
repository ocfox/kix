# kix

> Secret manager for NixOS, built on `age` (PQ native keys, optional plugin support) and systemd socket-activated credentials.

Secrets live in your repository as `.age` files encrypted to **you**. `seal` re-encrypts each one to every **host's** key into a committed cache. At runtime `kix.socket` holds `0600` per-secret sockets under `/run/kix/sock/<id>`, and `kix.service` wakes lazily to stream plaintext straight into PID 1's `$CREDENTIALS_DIRECTORY`, exiting after 30s idle.

No SSH, classic X25519, or `age1tag1` keys. No global `kix-activate` barrier, no unbounded `ramfs`, and no pre-`local-fs.target` / `hashedPasswordFile` secrets.

```nix
systemd.services.cloudflared = {
  kixCredentials.token = "cloudflared";
  serviceConfig.ExecStart = "${pkgs.cloudflared}/bin/cloudflared tunnel run --token-file %d/token";
};
```

```sh
nix run .#kix-edit -- cloudflared --seal   # create/edit and seal in memory
nix run .#kix-seal                    # seal all hosts / refresh recipients
```

## Requires

- [flake-parts](https://flake.parts) (for `flakeModules.default`)
- Linux ≥ 6.4 (for `tmpfs` `noswap` when using `materialize = true`)
- `systemd.sysusers.enable = true` or `services.userborn.enable = true` (only for non-root `materialize = true` secrets)
- Optional: any `age-plugin-*` binary (plus `services.pcscd.enable = true` for smartcards, or `security.tpm2.enable = true` for TPM2) — see [MANUAL.md](MANUAL.md) for trade-offs

See [MANUAL.md](MANUAL.md) for quickstart, options, commands, and security notes.

MIT · Inspired by [vaultix](https://github.com/milieuim/vaultix) and [rage](https://github.com/str4d/rage).

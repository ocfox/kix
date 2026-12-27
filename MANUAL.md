# kix Manual

Reference documentation for `kix` v2 (Rust, PQ-only, systemd socket-activated credentials).

## Requirements

- [flake-parts](https://flake.parts) for `flakeModules.default` (`nixosModules.default` itself does not depend on `flake-parts`).
- **Linux ≥ 6.4** for `tmpfs` `noswap` when any secret sets `materialize = true`.
- **`systemd.sysusers.enable = true`** or **`services.userborn.enable = true`** (only when a `materialize = true` secret has a non-root `owner` or `group`).
- **`security.tpm2.enable = true`** and **`kix.plugins = [ pkgs.age-plugin-tpm ]`** (only for TPM2-bound host keys).
- **`services.pcscd.enable = true`** on the admin machine (only for YubiKey / smartcard plugins).
- Any `age-plugin-*` binary used by your admin identity must be on `PATH`.

## Architecture

1. **Source secrets** (`flake.kix.secretsDir`, committed): `.age` files encrypted to your admin identity plus `flake.kix.extraRecipients`.
2. **Sealed cache** (`flake.kix.cache/<host>/<id>-<sha256>`, committed): `kix-seal` decrypts each distinct source secret once (serially, so hardware tokens prompt minimally) and re-encrypts it per host in parallel.
3. **Runtime delivery**:
   - `kix.socket` is owned by PID 1 and creates `0700 root:root` `/run/kix/sock/` with `0600 root:root` per-secret sockets `/run/kix/sock/<id>`.
   - `kix.service` (`kix serve`) activates lazily on first connect, maps each inherited fd to its secret ID via `local_addr()` path basename (independent of fd order), verifies `SO_PEERCRED` (`uid == 0`), decrypts into `Zeroizing<Vec<u8>>`, streams plaintext to PID 1's `$CREDENTIALS_DIRECTORY`, and exits after 30s idle.
   - `kix.socket` restarts when `cacheInStore` / `profileFile` changes so a warm `kix.service` never serves stale entries.
4. **Build gate**: `system.checks` runs `kix check` against `adminProfile` so unsealed secrets fail the build without leaking source `.age` paths into the host closure.

## Keys & Plugins

### Admin identity (`flake.kix.identity`)

Keep plaintext identities **outside** the flake as an absolute string path so Nix never copies them into `/nix/store`:

```sh
age-keygen -pq -o ~/.config/age/kix-identity.txt
age-keygen -pq | age -p -o ~/.config/age/kix-identity.txt
```

Hardware plugin stubs (`AGE-PLUGIN-*`) hold no key material and may live in the flake:

```nix
flake.kix.identity = inputs.self + "/secrets/age-yubikey-identity-abcd1234.txt";
```

`kix` refuses identity files containing more than one identity; put backup keys in `flake.kix.extraRecipients`.

### Host keys: software PQ vs TPM2

| | Software PQ (e.g. VPS) | TPM2 (e.g. workstation) |
| :--- | :--- | :--- |
| Generate | `age-keygen -pq -o /var/lib/kix/host.key`<br>`age-keygen -y /var/lib/kix/host.key > secrets/hosts/<host>.pub` | `age-plugin-tpm --generate -o /var/lib/kix/host.key`<br>`age-plugin-tpm --tpm-recipient --convert /var/lib/kix/host.key > secrets/hosts/<host>.pub` |
| On disk | Plaintext `AGE-SECRET-KEY-PQ-1...` (`0600 root:root`) | TPM2-wrapped blob + plugin stub (unusable off that board) |
| NixOS | Default `kix.hostKeys` already points at `/var/lib/kix/host.key` | Enable `security.tpm2.enable = true` and set `kix.plugins = [ pkgs.age-plugin-tpm ]` |
| Rotation / loss | Migrate `host.key`, or regenerate and run `kix-seal --host <host>` | Regenerate on new board and run `kix-seal --host <host>` (sources remain safe) |

> Do not configure a PIN on headless TPM2 host keys, or unattended boot will hang waiting for input.

### Recipient label rules (`extraRecipients` vs hosts)

`age` requires every recipient in a single ciphertext to share the same label set (e.g. `postquantum` for `age1pq1...`, vs empty/classic labels for `age-plugin-yubikey`'s `piv-p256`).

- **`extraRecipients`** must match `flake.kix.identity`'s label set (for example, a second YubiKey alongside a YubiKey admin identity). For `age-plugin-yubikey`, use the `age1yubikey1...` plugin recipient printed under `Legacy recipient` (classic native `age1tag1...` recipients are disabled in `kix` v2).
- **Host caches** are encrypted separately per host, so admin (`age-plugin-yubikey`), VPS hosts (`age1pq1...`), and TPM2 hosts (`age1tpm1...`) mix freely in the same repository.

## Options Reference

### Flake options (`flake.kix`)

| Option | Default | Description |
| :--- | :--- | :--- |
| `identity` | `null` (required) | Path to single admin identity (absolute string for plaintext keys, or plugin stub path). |
| `secretsDir` | `"./secrets"` | Source `.age` directory relative to flake root. |
| `cache` | `"${secretsDir}/cache"` | Sealed per-host cache directory relative to flake root (auto `git add -N` on seal). |
| `extraRecipients` | `[ ]` | Additional recipients encrypted onto every source `.age` file. |
| `nodes` | `self.nixosConfigurations` | Host configurations scanned by `kix-seal` / `kix-status`. |
| `nixosModule` | *(read-only)* | Pre-wired NixOS module to import in each host. |

### NixOS options (`kix`)

| Option | Default | Description |
| :--- | :--- | :--- |
| `hostPubkey` | `<secretsDir>/hosts/<host>.pub` | `age1pq1...` / `age1tagpq1...` / plugin recipient (auto-discovered if present). |
| `hostKeys` | `[ { path = "/var/lib/kix/host.key"; } ]` | Private keys tried lazily by `kix.service`. |
| `plugins` | `[ ]` | Plugin packages added to `kix.service`'s `PATH`. |
| `socketDir` | `"/run/kix/sock"` | Directory holding `0600` per-secret sockets. |
| `filesDir` | `"/run/kix/files"` | Declarative `systemd.mounts` `tmpfs,noswap` mount point for `materialize = true`. |
| `filesTmpfsSize` | `"16M"` | Size limit of the `noswap` `tmpfs`. |

### Per-secret options (`kix.secrets.<id>`)

Secret IDs must match `[A-Za-z0-9._-]+` and keep `${kix.socketDir}/${id}` under 108 bytes (`AF_UNIX` `sun_path` limit).

| Option | Default | Description |
| :--- | :--- | :--- |
| `file` | `<secretsDir>/<id>.age` | Source `.age` file (files outside the flake are read but never rewritten). |
| `materialize` | `false` | Opt into materializing onto `filesDir` before `sysinit.target` (no consumer wiring needed). |
| `name` | `<id>` | Filename under `filesDir` when `materialize = true`. |
| `owner` | `"root"` | Owner user when `materialize = true`. |
| `group` | owner's primary group or `"root"` | Owner group when `materialize = true`. |
| `mode` | `"0400"` | Octal mode (`0000`–`0777`) when `materialize = true`. |
| `socket` | *(read-only)* | `${kix.socketDir}/${id}`. |
| `digest` | *(read-only)* | Public SHA-256 hex digest of the sealed cache entry. |
| `path` | *(read-only)* | `${kix.filesDir}/${name}` (throws at eval time unless `materialize = true`). |

### Systemd helper (`systemd.services.<unit>.kixCredentials`)

Maps credential names inside `$CREDENTIALS_DIRECTORY` to secret IDs, automatically registering the secret, wiring `serviceConfig.LoadCredential`, and appending `digest` to `restartTriggers` — no separate `kix.secrets.<id> = { };` needed:

```nix
systemd.services.concord = {
  kixCredentials."config.yaml" = "concord";
  serviceConfig = {
    DynamicUser = true;
    ExecStart = "${pkgs.concord}/bin/concord run -c %d/config.yaml";
  };
};
```

### Materialized file bridge (`materialize = true`)

Use only for upstream NixOS modules that cannot read `LoadCredential=` sockets (`EnvironmentFile=`, `passwordFile`, `privateKeyFile`). Materialized units run before `sysinit.target` and `sysinit-reactivation.target`, so consumers need no extra `requires`/`after` lines:

```nix
kix.secrets.cf-dns = {
  materialize = true;
  mode = "0640";
};

security.acme.certs."example.com".environmentFile = config.kix.secrets.cf-dns.path;
```

> **Intentional non-goal: `beforeUserborn` / pre-`local-fs.target` secrets.**
> `kix` does not support ordering secrets before `userborn.service` or `systemd-sysusers.service` (such as `users.users.<name>.hashedPasswordFile`). Because `userborn.service` runs ahead of `local-fs.target`, supporting it would pull `kix.socket` and `kix.service` before `local-fs.target` and force disabling `PrivateTmp`. Manage user password hashes outside `kix` (for example with `initialHashedPassword` or an external file).

## CLI Reference

Global flag: `--non-interactive` fails immediately instead of prompting for PINs, passphrases, or confirmations (recommended for CI and agents).

- **`kix-edit <name|path> [--stdin] [--seal] [-i identity] [-r recipient]...`**
  - Bare names resolve to `<secretsDir>/<name>.age`.
  - Without `--stdin`, decrypts into `$XDG_RUNTIME_DIR` or `/dev/shm` and opens `$VISUAL` (falling back to `$EDITOR`, then `vim`).
  - With `--stdin`, reads plaintext directly into `Zeroizing<Vec<u8>>` and writes atomically (no editor or temp file).
  - With `--seal`, lazily builds `.#kix-seal.manifest` and seals directly from memory after saving (no second hardware token touch or host evaluation on plain `kix-edit`).
- **`kix-seal [--host <name>]... [--old-identity <path>]`**
  - Full seal refreshes source files if `extraRecipients` or `identity` changed, cleans stale cache entries, decrypts each distinct secret once, and seals per host in parallel.
  - `--host <name>` seals only the specified host(s) and skips global recipient refresh.
- **`kix-status [--host <name>]... [--json]`**
  - Strictly read-only: reads no private keys and no plaintext. Reports `sealed`, `needs_seal`, or `missing_source` per `(host, secret)`.

## Security Model

- Sources and cache are committed and world-readable in `/nix/store`.
- Host `profile.json` omits `file` and `sourcePath`; source `.age` files never enter host closures.
- `kix.service` runs with `CapabilityBoundingSet = [ ]`, `AmbientCapabilities = [ ]`, `NoNewPrivileges`, `PrivateTmp`, `PrivateNetwork`, `ProtectSystem = "strict"`, `ProtectHome`, `ProtectControlGroups`, `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectProc = "invisible"`, `ProcSubset = "pid"`, `MemoryDenyWriteExecute`, `RestrictSUIDSGID`, `LockPersonality`, `RestrictRealtime`, and `RestrictAddressFamilies = [ "AF_UNIX" ]`.
- Sockets live in `0700 root:root` `/run/kix/sock` with mode `0600 root:root` and `SO_PEERCRED` (`uid == 0`) verification.
- `kix-edit` cannot prevent your editor from writing swap, undo, or backup files to disk.
- Losing `flake.kix.identity` with `extraRecipients = [ ]` means every source secret must be regenerated; per-host sealed entries cannot recover the sources.

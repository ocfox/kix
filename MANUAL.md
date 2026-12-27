# kix Manual

Reference documentation for `kix` v2 (Rust, systemd socket-activated credentials). Native non-PQ formats (SSH, X25519, `age1tag1`) are disabled; external `age-plugin-*` keys inherit the plugin's own cryptography.

## Quickstart (existing NixOS flake)

Wire `kix` into your `flake-parts` flake and import `config.flake.kix.nixosModule` into each NixOS host:

```nix
# flake.nix
{
  inputs.kix.url = "github:ocfox/kix";

  outputs = inputs@{ flake-parts, ... }:
    flake-parts.lib.mkFlake { inherit inputs; } {
      imports = [ inputs.kix.flakeModules.default ];

      flake.kix.identity = "/home/you/.config/age/kix-identity.txt";

      flake.nixosConfigurations.myhost = inputs.nixpkgs.lib.nixosSystem {
        system = "x86_64-linux";
        modules = [
          ({ config, ... }: {
            imports = [ config.flake.kix.nixosModule ];
          })
          ./hosts/myhost.nix
        ];
      };
    };
}
```

1. Generate your admin identity (keep plaintext keys outside the flake):
   ```sh
   age-keygen -pq -o ~/.config/age/kix-identity.txt
   ```
2. Generate each host's key on the host and commit only its `.pub` file:
   ```sh
   sudo mkdir -p /var/lib/kix
   sudo age-keygen -pq -o /var/lib/kix/host.key
   sudo age-keygen -y /var/lib/kix/host.key > secrets/hosts/myhost.pub
   ```
3. Reference the secret in a service (`kixCredentials` registers it automatically):
   ```nix
   systemd.services.cloudflared = {
     kixCredentials.token = "cloudflared";
     serviceConfig = {
       DynamicUser = true;
       ExecStart = "${pkgs.cloudflared}/bin/cloudflared tunnel run --token-file %d/token";
     };
   };
   ```
4. Create, seal, commit, and deploy:
   ```sh
   nix run .#kix-edit -- cloudflared --seal
   git add secrets/
   sudo nixos-rebuild switch --flake .#myhost
   ```

## Requirements

- [flake-parts](https://flake.parts) for `flakeModules.default` (`nixosModules.default` itself does not depend on `flake-parts`).
- **Linux ≥ 6.4** for `tmpfs` `noswap` when any secret sets `materialize = true`.
- **`systemd.sysusers.enable = true`** or **`services.userborn.enable = true`** (only when a `materialize = true` secret has a non-root `owner` or `group`).
- Optional: any `age-plugin-*` binary used by your admin identity must be on `PATH` (plus `services.pcscd.enable = true` for YubiKey / smartcards, or `security.tpm2.enable = true` and `kix.plugins` for TPM2 host keys).

## Architecture

1. **Source secrets** (`flake.kix.secretsDir`, committed): `.age` files encrypted to your admin identity plus `flake.kix.extraRecipients`.
2. **Sealed cache** (`flake.kix.cache/<host>/<id>-<sha256>`, committed): `kix-seal` decrypts each distinct source secret once (serially, so hardware tokens prompt minimally) and re-encrypts it per host in parallel.
3. **Runtime delivery**:
   - `kix.socket` is owned by PID 1 and creates `0700 root:root` `/run/kix/sock/` with `0600 root:root` per-secret sockets `/run/kix/sock/<id>`.
   - `kix.service` (`kix serve`) activates lazily on first connect, verifies `SO_PEERCRED` (`uid == 0`), decrypts into `Zeroizing<Vec<u8>>`, streams plaintext to PID 1's `$CREDENTIALS_DIRECTORY`, and exits after 30s idle.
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

### Rotating `flake.kix.identity`

Update `flake.kix.identity` to the new key, then run a full seal passing `--old-identity`:

```sh
nix run .#kix-seal -- --old-identity /path/to/old-identity.txt
```

This re-encrypts all in-flake source `.age` files to the new identity (plus `extraRecipients`) and updates `cache/.recipients`.

### Host keys (default: software PQ)

Generate a post-quantum key on the host and commit its public key at `secrets/hosts/<host>.pub` (auto-discovered):

```sh
age-keygen -pq -o /var/lib/kix/host.key
age-keygen -y /var/lib/kix/host.key > secrets/hosts/<host>.pub
```

Default `kix.hostKeys` already points at `/var/lib/kix/host.key` (`0600 root:root`). If a host key is lost or rotated, regenerate it and run `nix run .#kix-seal -- --host <host>` (source secrets remain safe).

> **Optional: TPM2 host keys (`age-plugin-tpm`).**
> Only useful if you want motherboard binding on a host without LUKS full-disk encryption; it uses classic P-256 (not PQ), adds plugin latency/breakage risk, and offers little extra protection over LUKS against live root compromise.
>
> To use it, enable `security.tpm2.enable = true`, add `kix.plugins = [ pkgs.age-plugin-tpm ]`, and pass `--tpm-recipient` (1.0.1 defaults to `age1tag1...`, which `kix` v2 rejects):
> ```sh
> age-plugin-tpm --generate -o /var/lib/kix/host.key
> age-plugin-tpm --tpm-recipient --convert /var/lib/kix/host.key > secrets/hosts/<host>.pub
> ```
> Do not set a PIN on headless TPM2 host keys: `kix serve` passes `NoCallbacks`, so PIN-protected keys fail immediately. Note that `age-plugin-tpm 1.0.1` is marked `broken` on nixpkgs with `age >= 1.4` (upstream `age-plugin-tpm#51`; fixed in `v1.1.0`).

### Recipient label rules (`extraRecipients` vs hosts)

`age` requires every recipient in a single ciphertext to share the same label set (e.g. `postquantum` for `age1pq1...`, vs empty/classic labels for `age-plugin-yubikey`).

- **`extraRecipients`** must match `flake.kix.identity`'s label set (for example, a second YubiKey alongside a YubiKey admin identity). For `age-plugin-yubikey`, use the `age1yubikey1...` plugin recipient printed under `Legacy recipient` (classic native `age1tag1...` recipients are disabled in `kix` v2).
- **Host caches** are encrypted separately per host, so admin (`age-plugin-yubikey`), PQ hosts (`age1pq1...`), and TPM2 hosts (`age1tpm1...`) mix freely in the same repository.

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

Secret IDs must match `[A-Za-z0-9._-]+` and keep `${kix.socketDir}/${id}` under 108 bytes (`AF_UNIX` `sun_path` limit). Prefer one secret per ID; if two hosts reuse an ID with different `file` paths, `seal` keeps them separate by source path.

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

Maps credential names inside `$CREDENTIALS_DIRECTORY` to secret IDs, automatically registering the secret, wiring `serviceConfig.LoadCredential`, and appending `digest` to `restartTriggers` — no separate `kix.secrets.<id> = { };` needed.

### Materialized file bridge (`materialize = true`)

Use only for upstream NixOS modules that cannot read `LoadCredential=` sockets (`EnvironmentFile=`, `passwordFile`, `privateKeyFile`). Materialized units run before `sysinit.target` and `sysinit-reactivation.target`, so consumers need no extra `requires`/`after` lines:

```nix
kix.secrets.cf-dns = {
  materialize = true;
  mode = "0640";
};

security.acme.certs."example.com".environmentFile = config.kix.secrets.cf-dns.path;
```

> Pre-`local-fs.target` / `beforeUserborn` secrets (such as `users.users.<name>.hashedPasswordFile`) are intentionally not supported; manage user password hashes outside `kix` (e.g. `initialHashedPassword`).

## CLI Reference

Global flag: `--non-interactive` fails immediately instead of prompting for PINs, passphrases, or confirmations (recommended for CI and agents).

- **`kix-edit <name|path> [--stdin] [--seal] [-i identity] [-r recipient]...`**
  - Bare names resolve to `<secretsDir>/<name>.age`.
  - Without `--stdin`, decrypts into `$XDG_RUNTIME_DIR` or `/dev/shm` and opens `$VISUAL` (falling back to `$EDITOR`, then `vim`).
  - With `--stdin`, reads plaintext directly into `Zeroizing<Vec<u8>>` and writes atomically (no editor or temp file).
  - With `--seal`, requires running inside the flake's git repo with `nix` on `PATH`; changes directory to the flake root (so relative paths resolve against it), lazily builds `.#kix-seal.manifest`, and seals directly from memory after saving (no second hardware token touch or host evaluation on plain `kix-edit`).
- **`kix-seal [--host <name>]... [--old-identity <path>]`**
  - Full seal refreshes source files if `extraRecipients` or `identity` changed, cleans stale cache entries, decrypts each distinct secret once, and seals per host in parallel.
  - `--host <name>` seals only the specified host(s) and skips global recipient refresh.
- **`kix-status [--host <name>]... [--json]`**
  - Strictly read-only: reads no private keys and no plaintext. Reports `sealed`, `needs_seal`, or `missing_source` per `(host, secret)`.

## Security Model

- Sources and cache are committed and world-readable in `/nix/store`.
- Native `kix` v2 keys (`age1pq1...`, `age1tagpq1...`) are post-quantum. External plugins inherit the plugin's cryptography: current `age-plugin-yubikey` (PIV) and `age-plugin-tpm` use **classic P-256**, not PQ. For committed source files in public/long-lived repos, weigh YubiKey's protection against live laptop key theft against a passphrase-protected `age-keygen -pq` key's quantum resistance.
- On hosts with LUKS full-disk encryption, `age-plugin-tpm` offers minimal security gain over a `0600 root:root` software `age-keygen -pq` key (it does not protect against live root compromise).
- Host `profile.json` omits `file` and `sourcePath`; source `.age` files never enter host closures.
- `kix.service` runs as `root` (to read `0600 root:root` `hostKeys`) with `CapabilityBoundingSet = [ ]`, `AmbientCapabilities = [ ]`, `NoNewPrivileges`, `PrivateTmp`, `PrivateNetwork`, `ProtectSystem = "strict"`, `ProtectHome`, `ProtectControlGroups`, `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectProc = "invisible"`, `ProcSubset = "pid"`, `MemoryDenyWriteExecute`, `RestrictSUIDSGID`, `LockPersonality`, `RestrictRealtime`, and `RestrictAddressFamilies = [ "AF_UNIX" ]`.
- Sockets live in `0700 root:root` `/run/kix/sock` with mode `0600 root:root` and `SO_PEERCRED` (`uid == 0`) verification.
- `kix-edit` cannot prevent your editor from writing swap, undo, or backup files to disk.
- Losing `flake.kix.identity` with `extraRecipients = [ ]` means every source secret must be regenerated; per-host sealed entries cannot recover the sources.

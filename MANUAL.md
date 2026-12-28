# kix Manual

Reference documentation for `kix` (NixOS secrets via `age` and systemd credentials). Native non-PQ formats (SSH, X25519, `age1tag1`) are disabled; external `age-plugin-*` keys inherit the plugin's own cryptography.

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
   systemd.services.restic = {
     kixCredentials.password = "restic";
     serviceConfig = {
       DynamicUser = true;
       ExecStart = "${pkgs.restic}/bin/restic --password-file %d/password backup /srv";
     };
   };
   ```
4. Create, seal, commit, and deploy:
   ```sh
   nix run .#kix-edit -- restic --seal
   git add secrets/
   sudo nixos-rebuild switch --flake .#myhost
   ```

## Requirements

- [flake-parts](https://flake.parts) for `flakeModules.default` (`nixosModules.default` itself does not depend on `flake-parts`).
- **Linux ≥ 6.4** for `tmpfs` `noswap` when any secret sets `materialize = true`.
- **`systemd.sysusers.enable = true`** or **`services.userborn.enable = true`** (only when a `materialize = true` secret has a non-root `owner` or `group`).
- Optional: any `age-plugin-*` binary used by your admin identity must be on `PATH` (plus `services.pcscd.enable = true` for YubiKey / smartcards, or `security.tpm2.enable = true` and `kix.plugins` for TPM2 host keys).

## Architecture

1. **Source secrets** (`flake.kix.secretsDir`, committed): standard `.age` files encrypted to your admin identity plus `flake.kix.extraRecipients`.
2. **Sealed cache v3** (`flake.kix.cache`, committed, no v2 compatibility):
   - `.master.age`: wraps a 32-byte repo key `K_repo` to `identity + extraRecipients`.
   - `<host>/.key.kix`: 1200-byte binary `KIXK` X-Wing envelope for software PQ hosts (zero `age`/`hpke` at host runtime), or `<host>/.key.age` for plugin/`age1tagpq1` hosts.
   - `<host>/<id>.kix`: `KIX3 | epoch(4) | nonce(24) | XChaCha20-Poly1305(pt, k_i, AAD) | tag(16)` — **48 B overhead** instead of ~1.5 KB PQ headers.
   - `<host>/.index.json`: public `{ version, epoch, hostPubkeySha256, secrets: { <id>: { src, digest } } }` where `src = sha256(source_ct)` and `digest = HMAC-SHA256(k_commit, host || id || pt)`.
3. **Zero-derivation build gate**: Nix `assertions` verify `.index.json` and every secret's `src` directly via `builtins.hashFile "sha256"` — no `kix-seal-check` derivation and no `adminProfile` built on hosts.
4. **Minimal host runtime (`kix-sync`)**:
   - Default software PQ hosts run `kix-sync` (separate Cargo workspace binary, ~617 KB stripped, zero `age`/`hpke`/`p256`/`fluent`/`i18n-embed`/`clap`/`serde`/`serde_json`/`tempfile`), reading a tab-separated profile and state file (`/run/kix/synced`).
   - Hosts with `kix.plugins != []` automatically switch to `kix-sync-plugins` (`--features plugins`).
   - `kix.service` (`oneshot`, `RemainAfterExit=true`) locks process memory (`PR_SET_DUMPABLE=0`, best-effort `mlockall`, `MADV_DONTDUMP`), decrypts the host key envelope at most once per sync (0 times if nothing changed), decrypts only dirty `.kix` blobs in memory, and atomically writes them onto declaratively mounted `noswap,noexec` tmpfs:
     - `kix.credstoreDir` (`/run/credstore`, `0700 root:root`) only for secrets referenced by `kixCredentials`.
     - `kix.filesDir` (`/run/kix-files`, `0751 root:root`, mounted only when any secret sets `materialize = true`) for filesystem-path or non-root user consumers.
   - Tracks `{ digest, mode, owner, group }` per output path in `/run/kix/synced` so `switch` skips unchanged secrets and deletes removed ones cleanly.
   - Rotating `flake.kix.identity` or changing `extraRecipients` re-wraps `.master.age` and source `.age` files while keeping `K_repo`, host `.kix` blobs, and public `digest` values stable (**zero spurious service restarts**).
   - No resident daemon or `AF_UNIX` sockets; exits immediately after syncing.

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
> To use it, enable `security.tpm2.enable = true`, add `kix.plugins = [ pkgs.age-plugin-tpm ]`, and pass `--tpm-recipient` (1.0.1 defaults to `age1tag1...`, which `kix` rejects):
> ```sh
> age-plugin-tpm --generate -o /var/lib/kix/host.key
> age-plugin-tpm --tpm-recipient --convert /var/lib/kix/host.key > secrets/hosts/<host>.pub
> ```
> Do not set a PIN on headless TPM2 host keys: non-interactive boot cannot answer prompts, so PIN-protected keys fail immediately. Note that `age-plugin-tpm 1.0.1` is marked `broken` on nixpkgs with `age >= 1.4` (upstream `age-plugin-tpm#51`; fixed in `v1.1.0`).

### Recipient label rules (`extraRecipients` vs hosts)

`age` requires every recipient in a single ciphertext to share the same label set (e.g. `postquantum` for `age1pq1...`, vs empty/classic labels for `age-plugin-yubikey`).

- **`extraRecipients`** must match `flake.kix.identity`'s label set (for example, a second YubiKey alongside a YubiKey admin identity). For `age-plugin-yubikey`, use the `age1yubikey1...` plugin recipient printed under `Legacy recipient` (classic native `age1tag1...` recipients are disabled in `kix`).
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
| `hostKeys` | `[ { path = "/var/lib/kix/host.key"; } ]` | Private keys tried by `kix.service` when syncing secrets. |
| `plugins` | `[ ]` | Plugin packages added to `kix.service`'s `PATH`. |
| `credstoreDir` | `"/run/credstore"` | Declarative `systemd.mounts` `tmpfs,noswap` mount point (`0700 root:root`) for `LoadCredential=` secrets. |
| `filesDir` | `"/run/kix-files"` | Declarative `systemd.mounts` `tmpfs,noswap` mount point (`0751 root:root`) for `materialize = true`. |
| `filesTmpfsSize` | `"16M"` | Size limit of the `noswap` `tmpfs` mounts. |

### Per-secret options (`kix.secrets.<id>`)

Secret IDs must match `[A-Za-z0-9._-]+`. Prefer one secret per ID; if two hosts reuse an ID with different `file` paths, `seal` keeps them separate by source path.

| Option | Default | Description |
| :--- | :--- | :--- |
| `file` | `<secretsDir>/<id>.age` | Source `.age` file (files outside the flake are read but never rewritten). |
| `materialize` | `false` | Opt into materializing onto `filesDir` before `sysinit.target`. |
| `name` | `<id>` | Filename under `filesDir` when `materialize = true`. |
| `owner` | `"root"` | Owner user when `materialize = true`. |
| `group` | owner's primary group or `"root"` | Owner group when `materialize = true`. |
| `mode` | `"0400"` | Octal mode (`0000`–`0777`) when `materialize = true`. |
| `digest` | *(read-only)* | Public SHA-256 hex digest of the sealed cache entry. |
| `path` | *(read-only)* | `${kix.filesDir}/${name}` (throws at eval time unless `materialize = true`). |

### Systemd helper (`systemd.services.<unit>.kixCredentials`)

Maps credential names inside `$CREDENTIALS_DIRECTORY` to secret IDs, automatically registering the secret, wiring `serviceConfig.LoadCredential`, ordering after `kix.service`, and appending `digest` to `restartTriggers` — no separate `kix.secrets.<id> = { };` needed.

### Materialized file bridge (`materialize = true`)

Use for user services or upstream NixOS modules that cannot read `LoadCredential=` (`EnvironmentFile=`, `passwordFile`, `privateKeyFile`). `kix.service` runs before `sysinit.target` and `sysinit-reactivation.target`, so consumers need no extra `requires`/`after` lines:

```nix
kix.secrets.acme-dns = {
  materialize = true;
  mode = "0640";
};

security.acme.certs."example.com".environmentFile = config.kix.secrets.acme-dns.path;
```

> Secrets needed before `local-fs.target` (such as `users.users.<name>.hashedPasswordFile`) are not supported; manage user password hashes outside `kix` (e.g. `initialHashedPassword`).

## CLI Reference

Global flag: `--non-interactive` fails immediately instead of prompting for PINs, passphrases, or confirmations (useful for scripts and CI).

- **`kix-edit <name|path> [--stdin] [--seal] [-i identity] [-r recipient]...`**
  - Bare names resolve to `<secretsDir>/<name>.age`.
  - Without `--stdin`, decrypts into `$XDG_RUNTIME_DIR` or `/dev/shm` and opens `$VISUAL` (falling back to `$EDITOR`, then `vim`).
  - With `--stdin`, reads plaintext from stdin and writes atomically without an editor or temp file.
  - With `--seal`, requires running inside the flake's git repo with `nix` on `PATH`; changes directory to the flake root (so relative paths resolve against it), lazily builds `.#kix-seal.manifest`, and seals from memory after saving.
- **`kix-seal [--host <name>]... [--rekey] [--old-identity <path>]`**
  - Full seal refreshes source files and `.master.age` if `extraRecipients` or `identity` changed (preserving `K_repo`, host `.kix` blobs, and public `digest` values), cleans stale cache entries, decrypts each distinct secret once, and seals per host.
  - `--host <name>` lazily evaluates only that host's manifest when passed once, and skips global recipient refresh.
  - `--rekey` bumps the host epoch, derives a fresh `k_host`, re-wraps `.key.age`, and re-encrypts all `.kix` blobs for the target host(s) (use after host key compromise).
- **`kix-status [--host <name>]... [--json]`**
  - Strictly read-only: reads no private keys and no plaintext. Reports `sealed`, `needs_seal`, or `missing_source` per `(host, secret)`.

## Security Model

- Sources and cache are committed and world-readable in `/nix/store`.
- Native `kix` keys (`age1pq1...`, `age1tagpq1...`) are post-quantum. External plugins inherit the plugin's cryptography: current `age-plugin-yubikey` (PIV) and `age-plugin-tpm` use **classic P-256**, not PQ. For committed source files in public/long-lived repos, weigh YubiKey's protection against live laptop key theft against a passphrase-protected `age-keygen -pq` key's quantum resistance.
- On hosts with LUKS full-disk encryption, `age-plugin-tpm` offers minimal security gain over a `0600 root:root` software `age-keygen -pq` key (it does not protect against live root compromise).
- Host `profile.json` omits `file` and `sourcePath`; source `.age` files never enter host closures.
- `kix.service` runs as `root` (to read `0600 root:root` `hostKeys`) with `NoNewPrivileges`, `PrivateTmp`, `PrivateNetwork`, `ProtectSystem = "strict"`, `ProtectHome`, `MemoryDenyWriteExecute`, and `RestrictAddressFamilies = [ "AF_UNIX" ]`; `CAP_CHOWN` is granted only when non-root `materialize = true` secrets are declared (see `nix/nixos-module.nix` for the full sandbox config).
- Credentials live in `0700 root:root` `/run/credstore` (`noswap` tmpfs, mode `0400 root:root`); materialized files live in separate `0751 root:root` `/run/kix-files` (`noswap` tmpfs).
- `kix-edit` cannot prevent your editor from writing swap, undo, or backup files to disk.
- Losing `flake.kix.identity` with `extraRecipients = [ ]` means every source secret must be regenerated; per-host sealed entries cannot recover the sources.

# kix Manual

Reference for `kix` (NixOS secrets via `age` and systemd credentials). Built-in non-PQ key formats (SSH, X25519, `age1tag1`) are rejected; external `age-plugin-*` keys use whatever cryptography the plugin provides.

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
   `%d` is systemd's shorthand for `$CREDENTIALS_DIRECTORY` (expanded in `ExecStart=`; inside shell scripts, use `"$CREDENTIALS_DIRECTORY/password"`).
4. Create, seal, commit, and deploy:
   ```sh
   nix run .#kix-edit -- restic --seal
   git add secrets/
   sudo nixos-rebuild switch --flake .#myhost
   ```

## Requirements

- [flake-parts](https://flake.parts) for `flakeModules.default` (`nixosModules.default` itself does not depend on `flake-parts`).
- **Linux ≥ 6.12** for `tmpfs` `noswap,noexec` and `statmount`.
- Optional: any `age-plugin-*` binary used by your admin identity must be on `PATH` (plus `services.pcscd.enable = true` for YubiKey / smartcards, or `security.tpm2.enable = true` and `kix.plugins` for TPM2 host keys).

## Architecture

1. **Source secrets** (`flake.kix.secretsDir`, committed): `.age` files encrypted to your admin identity plus `flake.kix.extraRecipients`.
2. **Sealed cache** (`flake.kix.cache`, committed):
   - `.recipients.json`: admin-only stamp recording the last full seal's `identity` and `extraRecipients`.
   - `<host>.age`: standard `age` ciphertext encrypted directly to the host's public key, wrapping a POSIX ustar tar archive (`.kix/host` + `secrets/<id>`).
   - `<host>.json`: `{ version, hostPubkeySha256, bundleSha256, secrets: { <id>: "<src_sha256>" } }` where `src_sha256 = sha256(source_ct)`.
3. **Build check**: Nix `assertions` check `<host>.json`, `hostPubkeySha256`, `bundleSha256`, and each secret's `src` via `builtins.hashFile "sha256"`. Only `<host>.age` (and the generated TSV profile) enters `<host>`'s store closure.
4. **Runtime (`kix-sync`)**:
   - Hosts run `kix-sync` (standard `age`, no `clap`, `serde`, `tempfile`, `pinentry`, or `age/plugin`), reading a tab-separated profile (`H`/`K`/`S`) and state file (`/run/kix/.state`). Hosts with `kix.plugins != []` or a non-`age1pq1` `hostPubkey` (such as `age1tagpq1`) switch to `kix-sync-plugins`.
   - `kix.service` (`oneshot`, `RemainAfterExit=true`) disables core dumps (`PR_SET_DUMPABLE=0`), tries to lock memory (`mlockall`), and checks via `statx`/`statmount` that `kix.runtimeDir` is a dedicated `tmpfs` mountpoint (`mnt_root == "/"`, `mnt_point == runtimeDir`) with `noexec,nosuid,nodev,noswap`.
   - When `/run/kix/.state` matches, `kix-sync` skips reading and decrypting `<host>.age`. Otherwise it verifies `bundleSha256` and `.kix/host`, streams the tar archive one secret at a time, skips files whose contents already match, stages changed files into `.kix-tmp-*`, and renames them into place as `0400 root:root`.
   - Tracks `{ B -> bundleSha256, S -> id: srcSha256 }` in `/run/kix/.state` so `switch` skips unchanged secrets and deletes removed ones cleanly.
   - Changing `extraRecipients` or `identity` re-encrypts source `.age` files in memory before committing while keeping unchanged `<host>.age` bundles intact.
   - No resident daemon or `AF_UNIX` listener; exits after syncing.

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

- Update `flake.kix.identity` / `flake.kix.extraRecipients` and run:
  ```sh
  nix run .#kix-seal -- --old-identity /path/to/old-identity.txt
  ```
  (omit `--old-identity` if only adding or removing an `extraRecipients` entry). Source `.age` files are re-encrypted in memory before committing; host bundles are only re-encrypted when a host's plaintext, secret set, or `hostPubkey` changed.

### Host keys (default: software PQ)

Generate a post-quantum key on the host and commit its public key at `secrets/hosts/<host>.pub` (auto-discovered):

```sh
age-keygen -pq -o /var/lib/kix/host.key
age-keygen -y /var/lib/kix/host.key > secrets/hosts/<host>.pub
```

Default `kix.hostKeys` already points at `/var/lib/kix/host.key` (`0600 root:root`). Replacing `hostPubkey` automatically re-encrypts that host's `<host>.age` bundle on `nix run .#kix-seal -- --host <host>` (source secrets remain safe).

> **Optional: TPM2-sealed PQ host key (`LoadCredentialEncrypted=`).**
> To bind a host key to a TPM2 chip while keeping post-quantum `age1pq1` keys and the plugin-free `kix-sync` binary, seal `/var/lib/kix/host.key` with `systemd-creds encrypt`, pass `LoadCredentialEncrypted=host.key:/var/lib/kix/host.key.cred` in `systemd.services.kix.serviceConfig`, and set `kix.hostKeys = [ "/run/credentials/kix.service/host.key" ];`.
>
> **Optional: TPM2 host keys (`age-plugin-tpm`).**
> Only useful if you want motherboard binding on a host without LUKS full-disk encryption; it uses classic P-256 (not PQ), adds plugin latency/breakage risk, and offers little extra protection over LUKS against live root compromise.
>
> Enable `security.tpm2.enable = true`, add `kix.plugins = [ pkgs.age-plugin-tpm ]`, and pass `--tpm-recipient` (1.0.1+ defaults to `age1tag1...`, which `kix` rejects):
> ```sh
> age-plugin-tpm --generate -o /var/lib/kix/host.key
> age-plugin-tpm --tpm-recipient --convert /var/lib/kix/host.key > secrets/hosts/<host>.pub
> ```
> Do not set a PIN on headless TPM2 host keys: non-interactive boot cannot answer prompts. Plugin hosts that depend on late services such as `pcscd.socket` (smartcards) or udev-created device nodes should add explicit ordering on `systemd.services.kix` (by default `kix.service` runs before `sysinit.target`).

### Recipient label rules (`extraRecipients` vs hosts)

`age` requires every recipient in a single ciphertext to share the same label set (e.g. `postquantum` for `age1pq1...`, vs empty/classic labels for `age-plugin-yubikey`).

- **`extraRecipients`** must match `flake.kix.identity`'s label set (for example, a second YubiKey alongside a YubiKey admin identity). For `age-plugin-yubikey`, use the `age1yubikey1...` plugin recipient printed under `Legacy recipient`.
- **Host caches** are encrypted separately per host, so admin (`age-plugin-yubikey`), PQ hosts (`age1pq1...`), and TPM2 hosts (`age1tpm1...`) mix freely.

## Options Reference

### Flake options (`flake.kix`)

| Option | Default | Description |
| :--- | :--- | :--- |
| `identity` | `null` (required) | Path to single admin identity (absolute string for plaintext keys, or plugin stub path). |
| `secretsDir` | `"./secrets"` | Source `.age` directory relative to flake root (no `..`). |
| `cache` | `"${secretsDir}/cache"` | Sealed per-host cache directory relative to flake root (auto `git add -N` on seal). |
| `extraRecipients` | `[ ]` | Additional recipients encrypted onto every source `.age` file. |
| `nodes` | `self.nixosConfigurations` | Host configurations scanned by `kix-seal` / `kix-status`. |
| `nixosModule` | *(read-only)* | Pre-wired NixOS module to import in each host. |

### NixOS options (`kix`)

| Option | Default | Description |
| :--- | :--- | :--- |
| `hostPubkey` | `<secretsDir>/hosts/<host>.pub` | `age1pq1...` / `age1tagpq1...` / plugin recipient (auto-discovered if present). |
| `hostKeys` | `[ "/var/lib/kix/host.key" ]` | Private keys tried by `kix.service` when syncing secrets. |
| `plugins` | `[ ]` | Plugin packages added to `kix.service`'s `PATH` (selects `kix-sync-plugins`). |
| `runtimeDir` | `"/run/kix"` | Declarative `0700 root:root` `tmpfs,noswap,noexec` mount point holding `0400 root:root` secrets and `.state`. |
| `filesTmpfsSize` | `"32M"` | Size limit of the `noswap,noexec` `tmpfs` mount (sized for staging temp files up to `MAX_SECRET_BYTES = 16M`). |

### Per-secret options (`kix.secrets.<id>`)

Secret IDs must be 1–92 bytes matching `[A-Za-z0-9._-]+` and cannot start with `.`.

| Option | Default | Description |
| :--- | :--- | :--- |
| `file` | `<secretsDir>/<id>.age` | Source `.age` file (files outside the flake are read but never rewritten). |
| `digest` | *(read-only)* | SHA-256 hex digest of the sealed source `.age` ciphertext. |
| `path` | *(read-only)* | `${kix.runtimeDir}/${id}` (`0400 root:root`, for root readers such as `EnvironmentFile=` or WireGuard `privateKeyFile`). |

### Systemd helper (`systemd.services.<unit>.kixCredentials`)

Maps credential names inside `$CREDENTIALS_DIRECTORY` to secret IDs, automatically registers the secret, sets `serviceConfig.LoadCredential`, adds `requires = [ "kix.service" ]` and `after = [ "kix.service" ]`, and adds `digest` to `restartTriggers`.

### Root-readable file path (`config.kix.secrets.<id>.path`)

For upstream NixOS modules where PID 1 or root reads the file directly (`EnvironmentFile=`, WireGuard `privateKeyFile`), read `config.kix.secrets.<id>.path` (`0400 root:root`). On live `switch`, add `config.kix.secrets.<id>.digest` to the consuming unit's `restartTriggers` if you want it restarted on secret updates.

> Non-root `systemd.user.services` cannot read `/run/kix` (`0700 root:root`). Manage personal user secrets via `~/.config/<app>/secret` (`0600`) or `systemd-creds --user` / `LoadCredentialEncrypted=`, or run a dedicated user-level `kix-sync` instance writing to `$XDG_RUNTIME_DIR/kix`.
>
> Secrets needed before `local-fs.target` (such as `users.users.<name>.hashedPasswordFile`) are not supported; use `initialHashedPassword`.

## CLI Reference

Global flag: `--non-interactive` fails immediately instead of prompting for PINs, passphrases, or confirmations.

- **`kix-edit <name|path> [--stdin] [--seal] [-i identity] [-r recipient]...`**
  - Bare names resolve to `<secretsDir>/<name>.age`; relative paths containing `/` or ending in `.age` resolve against the caller's working directory before entering the flake root.
  - Supports multi-word `$VISUAL` / `$EDITOR` (e.g. `code --wait`).
  - With `--stdin`, reads plaintext from stdin and writes atomically without an editor or temp file.
  - With `--seal`, defers building `.#kix-seal.manifest` until after a change is saved and seals from memory.
- **`kix-seal [--host <name>]... [--rekey] [--old-identity <path>]`**
  - Full seal refreshes source files if `extraRecipients` or `identity` changed, decrypts each distinct secret once, and packs each changed host into `<host>.age` + `<host>.json`.
  - `--host <name>` lazily evaluates only that host's manifest when passed once (matched by `nixosConfigurations.<attr>`), and skips global recipient refresh. Multiple `--host` flags match by `networking.hostName`; keep attribute names and `networking.hostName` identical if mixing both.
  - `--rekey` re-encrypts the target host bundle(s) even when source ciphertexts are unchanged.
- **`kix-status [--host <name>]... [--json]`**
  - Read-only: never reads private keys or plaintext. Reports `sealed`, `needs_seal`, or `missing_source` per `(host, secret)`.

## Security Model

- Sources and cache are committed and world-readable in `/nix/store`.
- Built-in keys (`age1pq1...`, `age1tagpq1...`) are post-quantum. Current `age-plugin-yubikey` (PIV) and `age-plugin-tpm` use **classic P-256**, not PQ.
- On hosts with LUKS full-disk encryption, `age-plugin-tpm` offers minimal gain over a `0600 root:root` `age-keygen -pq` key (it does not protect against live root compromise).
- Host TSV profiles omit `file` and `sourcePath`; source `.age` files never enter host closures.
- `kix.service` runs as `root` with `NoNewPrivileges`, `LimitCORE=0`, `LimitMEMLOCK=128M`, `UMask=0077`, `PrivateTmp`, `PrivateNetwork`, `PrivateDevices` (when plugins are unused), `RestrictNamespaces`, `ProtectSystem="strict"`, `ProtectHome`, `ProtectClock`, `ProtectHostname`, `ProtectKernelLogs`, `MemoryDenyWriteExecute`, `SystemCallArchitectures="native"`, and `SystemCallFilter = [ "@system-service" "~@privileged" ]`. `CapabilityBoundingSet=` is always empty (tested with `age-plugin-yubikey` + `pcscd` and `age-plugin-tpm` + `/dev/tpmrm0`); `RestrictAddressFamilies=` is empty unless plugins are used (which adds `AF_UNIX`). On `switch`, `kix.service` reloads via `reloadIfChanged` / `ExecReload=` so unchanged consumers keep running.
- All decrypted secrets live in `0700 root:root` `/run/kix` (`noswap,noexec` tmpfs) with mode `0400 root:root`; `.state` is `0600 root:root`.
- `kix-edit` cannot prevent your editor from writing swap, undo, or backup files to disk.
- Losing `flake.kix.identity` with `extraRecipients = [ ]` means every source secret must be regenerated; per-host sealed entries cannot recover the sources.

# kix

> Post-quantum secret manager for NixOS, built on `age` and systemd socket-activated credentials.

Secrets live in your repository as `.age` files encrypted to **you**. `seal` re-encrypts each one to every **host's** key into a committed cache. At runtime `kix.socket` holds `0600` per-secret sockets under `/run/kix/sock/<id>`, and `kix.service` wakes lazily to stream plaintext straight into PID 1's `$CREDENTIALS_DIRECTORY` before exiting after 30s idle.

No SSH or classic X25519 keys. No global `kix-activate` barrier, no `beforeUserborn` tree, no unbounded `ramfs`.

Requires [flake-parts](https://flake.parts), NixOS with systemd (≥ 250), and
Linux ≥ 6.4 (for `tmpfs` `noswap` when using `legacyFile = true`). Non-root
`legacyFile` secrets also require `systemd.sysusers` or `services.userborn`.

## Setup

### 1. Keys

```sh
# Admin identity (keep outside the flake, or use a YubiKey plugin stub)
age-keygen -pq -o ~/.config/age/kix-identity.txt
age-keygen -pq | age -p -o ~/.config/age/kix-identity.txt
age-plugin-yubikey

# Host key on each machine (software PQ, or TPM2-bound)
age-keygen -pq -o /var/lib/kix/host.key
age-keygen -y /var/lib/kix/host.key > secrets/hosts/<host>.pub

# Or with TPM2 (no PIN so headless boot never blocks)
age-plugin-tpm --generate -o /var/lib/kix/host.key
age-plugin-tpm --convert /var/lib/kix/host.key > secrets/hosts/<host>.pub
```

### 2. Flake

```nix
{
  imports = [ inputs.kix.flakeModules.default ];

  flake.kix = {
    identity = "/home/you/.config/age/kix-identity.txt"; # absolute string, or plugin stub path
    secretsDir = "./secrets";                            # source .age files
    cache = "./secrets/cache";                           # sealed output (commit it)
    extraRecipients = [ ];                               # backup recipients for sources
  };
}
```

### 3. Host

```nix
{
  imports = [ config.flake.kix.nixosModule ];

  kix.hostPubkey = ./secrets/hosts/myhost.pub;
  kix.hostKeys = [ { path = "/var/lib/kix/host.key"; } ]; # default
  kix.plugins = [ ];                                      # e.g. [ pkgs.age-plugin-tpm ]

  kix.secrets.my-secret = { };

  # Primary path: zero global plaintext, DynamicUser-friendly, auto restartTriggers
  systemd.services.my-service = {
    kixCredentials."config.yaml" = "my-secret";
    serviceConfig = {
      DynamicUser = true;
      ExecStart = "${pkgs.my-service}/bin/my-service -c %d/config.yaml";
    };
  };
}
```

For upstream NixOS modules that only accept file paths (`EnvironmentFile`, `passwordFile`, `privateKeyFile`), opt into a declaratively mounted `tmpfs,noswap`:

```nix
kix.secrets.cf-dns = {
  legacyFile = true;
  owner = "root";
  mode = "0640";
};

systemd.services.my-acme = {
  requires = [ config.kix.secrets.cf-dns.fileUnit ];
  after = [ config.kix.secrets.cf-dns.fileUnit ];
};
```

## Commands

```sh
nix run .#kix-edit -- my-secret                        # edit <secretsDir>/my-secret.age
nix run .#kix-edit -- my-secret --stdin < secret.txt   # write from stdin (no editor/temp file)
nix run .#kix-edit -- my-secret --seal                 # edit, then run kix-seal
nix run .#kix-seal                                     # re-encrypt for all hosts
nix run .#kix-seal -- --host kumo                      # seal a single host
nix run .#kix-seal -- --old-identity /path/to/old.txt  # rotate flake.kix.identity
nix run .#kix-status                                   # read-only seal state (no keys needed)
nix run .#kix-status -- --json                         # machine-readable output for agents/CI
```

Pass `--non-interactive` to fail immediately instead of prompting in CI or agent runs.

## Security notes

- Commit both `secretsDir` and `cache`; `system.checks` fails builds if any declared secret is unsealed.
- Plaintext only lives inside PID 1's `$CREDENTIALS_DIRECTORY` (or a `noswap` `tmpfs` for `legacyFile = true`).
- `kix-edit` decrypts into `$XDG_RUNTIME_DIR` or `/dev/shm` when using `$EDITOR`; your editor's own swap/undo/backup files are outside kix's control.
- Losing `flake.kix.identity` with `extraRecipients = [ ]` means every source secret must be regenerated; sealed host entries cannot recover the sources.

MIT · Inspired by [vaultix](https://github.com/milieuim/vaultix) and [rage](https://github.com/str4d/rage).

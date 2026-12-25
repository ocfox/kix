# kix (v2 — Rust)

Modern, experimental secret manager for NixOS built on `age` (`age1pq1...`,
plugins, and SSH host keys) and systemd `LoadCredential=` `AF_UNIX` sockets.

Secrets live in your repository as `.age` files encrypted to **you**. `seal`
re-encrypts each one to every **host's** public key into a cache committed
alongside the sources. At runtime `kix-credd` binds one `0600 root:root`
`AF_UNIX` socket per secret under `/run/kix/sock/<id>` and decrypts lazily only
when PID 1 connects to populate a service's private `$CREDENTIALS_DIRECTORY`.

No global `kix-activate` barrier, no `beforeUserborn` dual tree, no unbounded
`ramfs`, and deterministic zeroization via Rust `Zeroizing`.

Requires [flake-parts](https://flake.parts) and Linux ≥ 6.4 (for `tmpfs`
`noswap` when using `legacyFile = true`).

## Usage

Create an identity outside the flake:

```
age-keygen -o ~/.config/age/kix-identity.txt              # PQ/X25519 age key
age-keygen | age -p -o ~/.config/age/kix-identity.txt     # passphrase-protected
age-plugin-yubikey                                        # YubiKey slot
```

Configure in your flake inside `mkFlake`:

```nix
{
  imports = [ inputs.kix.flakeModules.default ];

  flake.kix = {
    identity = "/home/you/.config/age/kix-identity.txt";  # absolute string
    secretsDir = "./secrets";
    cache = "./secrets/cache";
    extraRecipients = [ ];
  };
}
```

In each host, import `config.flake.kix.nixosModule`:

```nix
{
  imports = [ config.flake.kix.nixosModule ];

  kix.hostPubkey = ./secrets/hosts/myhost.pub;
  kix.hostKeys = [ { path = "/var/lib/kix/host.key"; } ];

  kix.secrets.my-secret = { };
}
```

### Primary path: `LoadCredential=` (zero global plaintext)

```nix
systemd.services.my-service = {
  serviceConfig = {
    DynamicUser = true;
    LoadCredential = "config.yaml:${config.kix.secrets.my-secret.socket}";
    ExecStart = "${pkgs.my-service}/bin/my-service -c %d/config.yaml";
  };
  restartTriggers = [ config.kix.secrets.my-secret.digest ];
};
```

### Opt-in bridge: `legacyFile = true` (`tmpfs,noswap`)

Only for upstream NixOS modules that cannot consume `AF_UNIX` sockets (e.g.
`EnvironmentFile=`, `passwordFile`, `privateKeyFile`):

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

```
nix run .#kix-edit -- secrets/my-secret.age   # create or edit a secret
nix run .#kix-seal                            # re-encrypt for every host
nix run .#kix-seal -- --old-identity /path/to/old-identity.txt
```

Thanks [vaultix](https://github.com/milieuim/vaultix) and [rage](https://github.com/str4d/rage).

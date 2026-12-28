mod fsutil;
mod mem;

use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use kix_format::{
    KEY_LEN, PQ_HOST_KEY_NAME, decapsulate_host_key, decrypt_blob, parse_pq_identity_file_bytes,
    secret_blob_name,
};
use zeroize::Zeroizing;

#[cfg(feature = "plugins")]
use kix_format::{PLUGIN_HOST_KEY_NAME, decode_age_envelope};

struct Profile {
    host_name: String,
    epoch: u32,
    cache_dir: String,
    host_keys: Vec<String>,
    secrets: Vec<SecretSpec>,
}

struct SecretSpec {
    id: String,
    digest: String,
    credential: bool,
    materialize: bool,
    mode: String,
    owner: String,
    group: String,
    path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SyncedEntry {
    digest: String,
    mode: String,
    owner: String,
    group: String,
}

struct Target {
    path: String,
    spec: SyncedEntry,
    is_credential: bool,
}

fn main() {
    if let Err(err) = run() {
        eprintln!("Error: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    mem::harden_process();
    let (profile_path, credstore_dir, state_file) = parse_args()?;
    let profile = load_profile(&profile_path)?;

    let cred_dir = Path::new(&credstore_dir);
    let has_credentials = profile.secrets.iter().any(|s| s.credential);
    if has_credentials {
        fs::create_dir_all(cred_dir).map_err(|e| format!("creating {cred_dir:?}: {e}"))?;
        fs::set_permissions(cred_dir, Permissions::from_mode(0o700))
            .map_err(|e| format!("chmod {cred_dir:?}: {e}"))?;
    }

    let cache_dir = Path::new(&profile.cache_dir);
    let previous = load_state(Path::new(&state_file));
    let mut host_key: Option<(u32, Zeroizing<[u8; KEY_LEN]>)> = None;

    let mut ids = fsutil::IdCache::default();
    let mut managed: BTreeMap<String, SyncedEntry> = BTreeMap::new();
    let mut synced_creds = 0usize;
    let mut synced_files = 0usize;
    let mut unchanged = 0usize;

    for secret in &profile.secrets {
        let mut targets = Vec::new();
        if secret.credential {
            let cred_dest = cred_dir.join(&secret.id);
            let cred_dest_str = cred_dest
                .to_str()
                .ok_or_else(|| format!("non-UTF-8 credential path {cred_dest:?}"))?;
            targets.push(Target {
                path: cred_dest_str.to_owned(),
                spec: SyncedEntry {
                    digest: secret.digest.clone(),
                    mode: "0400".to_owned(),
                    owner: "root".to_owned(),
                    group: "root".to_owned(),
                },
                is_credential: true,
            });
        }
        if secret.materialize {
            if secret.path.is_empty() {
                return Err(format!(
                    "materialized secret {:?} has empty path",
                    secret.id
                ));
            }
            targets.push(Target {
                path: secret.path.clone(),
                spec: SyncedEntry {
                    digest: secret.digest.clone(),
                    mode: secret.mode.clone(),
                    owner: secret.owner.clone(),
                    group: secret.group.clone(),
                },
                is_credential: false,
            });
        }
        if targets.is_empty() {
            continue;
        }

        let dirty: Vec<bool> = targets
            .iter()
            .map(|t| previous.get(&t.path) != Some(&t.spec) || !Path::new(&t.path).exists())
            .collect();

        if !dirty.iter().any(|&d| d) {
            unchanged += targets.len();
            for t in targets {
                managed.insert(t.path, t.spec);
            }
            continue;
        }

        let (epoch, hk) = match &host_key {
            Some((e, k)) => (*e, k),
            None => {
                let loaded = unlock_host_key(cache_dir, &profile)?;
                let (e, k) = host_key.insert(loaded);
                (*e, &*k)
            }
        };

        let blob_path = cache_dir.join(secret_blob_name(&secret.id));
        let blob = fs::read(&blob_path).map_err(|e| format!("reading {blob_path:?}: {e}"))?;
        let plaintext = decrypt_blob(hk, &profile.host_name, &secret.id, epoch, &blob)?;
        mem::mark_dontdump(&plaintext);

        for (t, need_write) in targets.into_iter().zip(dirty) {
            if need_write {
                fsutil::write_atomic(
                    &t.path,
                    &plaintext,
                    &t.spec.mode,
                    &t.spec.owner,
                    &t.spec.group,
                    &mut ids,
                )?;
                if t.is_credential {
                    synced_creds += 1;
                } else {
                    synced_files += 1;
                }
            } else {
                unchanged += 1;
            }
            managed.insert(t.path, t.spec);
        }
    }

    for old_path in previous.keys() {
        if managed.contains_key(old_path) {
            continue;
        }
        let p = Path::new(old_path);
        match fs::remove_file(p) {
            Ok(()) => eprintln!("kix-sync: removed stale secret {old_path}"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => eprintln!("kix-sync: warning: failed to remove stale secret {old_path}: {e}"),
        }
    }

    save_state(Path::new(&state_file), &managed, &mut ids)?;
    eprintln!(
        "kix-sync: synced {synced_creds} credential(s), {synced_files} materialized file(s) ({unchanged} unchanged)"
    );
    Ok(())
}

fn parse_args() -> Result<(String, String, String), String> {
    let mut profile = None;
    let mut credstore_dir = "/run/credstore".to_owned();
    let mut state_file = "/run/kix/synced".to_owned();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--profile" => profile = Some(args.next().ok_or("--profile requires a value")?),
            "--credstore-dir" => {
                credstore_dir = args.next().ok_or("--credstore-dir requires a value")?;
            }
            "--state-file" => state_file = args.next().ok_or("--state-file requires a value")?,
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    let profile = profile.ok_or("missing required --profile <path>")?;
    Ok((profile, credstore_dir, state_file))
}

/// Parses the tab-separated host profile generated by Nix:
/// - `H\t<hostName>\t<epoch>\t<cacheDir>`
/// - `K\t<hostKeyPath>`
/// - `S\t<id>\t<digest>\t<cred:0|1>\t<mat:0|1>\t<mode>\t<owner>\t<group>\t<path>`
fn load_profile(path: &str) -> Result<Profile, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("reading profile {path:?}: {e}"))?;
    let mut host_name = None;
    let mut epoch = None;
    let mut cache_dir = None;
    let mut host_keys = Vec::new();
    let mut secrets = Vec::new();

    for (idx, line) in text.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        match cols.as_slice() {
            ["H", h, e, c] => {
                host_name = Some((*h).to_owned());
                epoch = Some(
                    e.parse::<u32>()
                        .map_err(|err| format!("line {}: invalid epoch {e:?}: {err}", idx + 1))?,
                );
                cache_dir = Some((*c).to_owned());
            }
            ["K", p] => host_keys.push((*p).to_owned()),
            ["S", id, digest, cred, mat, mode, owner, group, dest] => secrets.push(SecretSpec {
                id: (*id).to_owned(),
                digest: (*digest).to_owned(),
                credential: *cred == "1",
                materialize: *mat == "1",
                mode: (*mode).to_owned(),
                owner: (*owner).to_owned(),
                group: (*group).to_owned(),
                path: (*dest).to_owned(),
            }),
            _ => return Err(format!("line {}: malformed profile record", idx + 1)),
        }
    }

    Ok(Profile {
        host_name: host_name.ok_or("profile missing H header record")?,
        epoch: epoch.ok_or("profile missing epoch")?,
        cache_dir: cache_dir.ok_or("profile missing cacheDir")?,
        host_keys,
        secrets,
    })
}

fn unlock_host_key(
    cache_dir: &Path,
    profile: &Profile,
) -> Result<(u32, Zeroizing<[u8; KEY_LEN]>), String> {
    let pq_env = cache_dir.join(PQ_HOST_KEY_NAME);
    if pq_env.exists() {
        let env_bytes =
            fs::read(&pq_env).map_err(|e| format!("reading host key envelope {pq_env:?}: {e}"))?;
        let mut ids = Vec::new();
        for path in &profile.host_keys {
            match fs::read(path) {
                Ok(raw) => {
                    let raw = Zeroizing::new(raw);
                    mem::mark_dontdump(&raw);
                    match parse_pq_identity_file_bytes(&raw) {
                        Ok(parsed) => ids.extend(parsed),
                        Err(e) => eprintln!("kix-sync: warning: skipping host key {path:?}: {e}"),
                    }
                }
                Err(e) => eprintln!("kix-sync: warning: skipping host key {path:?}: {e}"),
            }
        }
        if ids.is_empty() {
            return Err("no usable PQ host key found".to_owned());
        }
        return decapsulate_host_key(&ids, &profile.host_name, profile.epoch, &env_bytes);
    }

    #[cfg(feature = "plugins")]
    {
        let age_env = cache_dir.join(PLUGIN_HOST_KEY_NAME);
        if age_env.exists() {
            return unlock_plugin_host_key(&age_env, profile);
        }
    }

    Err(format!(
        "no host key envelope found in {cache_dir:?} (expected {PQ_HOST_KEY_NAME} or plugin build)"
    ))
}

#[cfg(feature = "plugins")]
fn unlock_plugin_host_key(
    key_path: &Path,
    profile: &Profile,
) -> Result<(u32, Zeroizing<[u8; KEY_LEN]>), String> {
    use std::io::Read;

    use age::{Decryptor, Identity, NoCallbacks, plugin, pq};

    let encrypted =
        fs::read(key_path).map_err(|e| format!("reading host key envelope {key_path:?}: {e}"))?;
    let mut ids: Vec<Box<dyn Identity + Send + Sync>> = Vec::new();
    for path in &profile.host_keys {
        let Ok(raw) = fs::read(path) else {
            eprintln!("kix-sync: warning: skipping unreadable host key {path:?}");
            continue;
        };
        let raw = Zeroizing::new(raw);
        mem::mark_dontdump(&raw);
        let Ok(text) = std::str::from_utf8(&raw) else {
            continue;
        };
        for line in text.lines() {
            let line = line.trim_end_matches('\r');
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Ok(id) = line.parse::<pq::Identity>() {
                ids.push(Box::new(id));
            } else if let Ok(id) = line.parse::<plugin::Identity>()
                && let Ok(p) = plugin::IdentityPluginV1::new(
                    id.plugin(),
                    std::slice::from_ref(&id),
                    NoCallbacks,
                )
            {
                ids.push(Box::new(p));
            }
        }
    }
    if ids.is_empty() {
        return Err("no usable host key found".to_owned());
    }
    let decryptor = Decryptor::new_buffered(encrypted.as_slice())
        .map_err(|e| format!("reading {key_path:?}: {e}"))?;
    let refs: Vec<&dyn Identity> = ids.iter().map(|i| i.as_ref() as &dyn Identity).collect();
    let mut stream = decryptor
        .decrypt(refs.into_iter())
        .map_err(|e| format!("decrypting {key_path:?}: {e}"))?;
    let mut plain = Zeroizing::new(Vec::with_capacity(64));
    stream
        .read_to_end(&mut plain)
        .map_err(|e| format!("reading decrypted host key envelope: {e}"))?;
    mem::mark_dontdump(&plain);
    let (epoch, key) = decode_age_envelope(&plain)?;
    if epoch != profile.epoch {
        return Err(format!(
            "host key envelope epoch mismatch (envelope {epoch}, profile {})",
            profile.epoch
        ));
    }
    Ok((epoch, key))
}

fn load_state(path: &Path) -> BTreeMap<String, SyncedEntry> {
    let Ok(text) = fs::read_to_string(path) else {
        return BTreeMap::new();
    };
    let mut out = BTreeMap::new();
    for line in text.lines() {
        let mut parts = line.split('\t');
        if let (Some(p), Some(digest), Some(mode), Some(owner), Some(group), None) = (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) {
            out.insert(
                p.to_owned(),
                SyncedEntry {
                    digest: digest.to_owned(),
                    mode: mode.to_owned(),
                    owner: owner.to_owned(),
                    group: group.to_owned(),
                },
            );
        }
    }
    out
}

fn save_state(
    path: &Path,
    managed: &BTreeMap<String, SyncedEntry>,
    ids: &mut fsutil::IdCache,
) -> Result<(), String> {
    let mut out = String::new();
    for (p, e) in managed {
        out.push_str(p);
        out.push('\t');
        out.push_str(&e.digest);
        out.push('\t');
        out.push_str(&e.mode);
        out.push('\t');
        out.push_str(&e.owner);
        out.push('\t');
        out.push_str(&e.group);
        out.push('\n');
    }
    fsutil::write_atomic(
        path.to_str().ok_or("non-UTF-8 state path")?,
        out.as_bytes(),
        "0600",
        "root",
        "root",
        ids,
    )
}

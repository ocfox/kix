use std::collections::BTreeMap;
use std::fs::{self, Permissions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use age::Identity;
use anyhow::{Context, Result, anyhow};
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

use crate::config::Profile;
use crate::crypto::{decrypt_age, parse_host_key_identities};
use crate::materialize::{IdCache, write_secret_file};
use crate::v3::{
    HOST_KEY_NAME, HostIndex, INDEX_NAME, KEY_LEN, decode_host_envelope, decrypt_blob,
    secret_blob_name,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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

/// Decrypts all dirty sealed secrets for this host using a single KEM
/// decapsulation of `.key.age` followed by per-secret XChaCha20-Poly1305
/// decryption onto declaratively mounted `noswap,noexec` tmpfs.
pub fn run_sync(profile_path: &str, credstore_dir: &str, state_file: &str) -> Result<()> {
    crate::mem::harden_process();
    let profile = Profile::load(profile_path)?;
    let cred_dir = Path::new(credstore_dir);
    let has_credentials = profile.secrets.values().any(|s| s.credential);
    if has_credentials {
        fs::create_dir_all(cred_dir).with_context(|| format!("creating {cred_dir:?}"))?;
        fs::set_permissions(cred_dir, Permissions::from_mode(0o700))
            .with_context(|| format!("chmod {cred_dir:?}"))?;
    }

    let cache_dir = Path::new(&profile.cache_in_store);
    let index = HostIndex::load_required(&cache_dir.join(INDEX_NAME))?;
    let previous = load_state(Path::new(state_file));

    // Decrypt `.key.age` lazily and at most once per sync invocation.
    let mut host_key: Option<(u32, Zeroizing<[u8; KEY_LEN]>)> = None;

    let mut ids = IdCache::default();
    let mut managed: BTreeMap<String, SyncedEntry> = BTreeMap::new();
    let mut synced_creds = 0usize;
    let mut synced_files = 0usize;
    let mut unchanged = 0usize;

    for (id, secret) in &profile.secrets {
        let entry = index.secrets.get(id).ok_or_else(|| {
            anyhow!(
                "{id:?} was not sealed for host {:?}, or the build is older than the cache",
                profile.host_name
            )
        })?;

        let mut targets = Vec::new();
        if secret.credential {
            let cred_dest = cred_dir.join(id);
            let cred_dest_str = cred_dest
                .to_str()
                .ok_or_else(|| anyhow!("non-UTF-8 credential path {cred_dest:?}"))?;
            targets.push(Target {
                path: cred_dest_str.to_owned(),
                spec: SyncedEntry {
                    digest: entry.digest.clone(),
                    mode: "0400".to_owned(),
                    owner: "root".to_owned(),
                    group: "root".to_owned(),
                },
                is_credential: true,
            });
        }

        if secret.materialize {
            if secret.path.is_empty() {
                return Err(anyhow!("materialized secret {id:?} has empty path"));
            }
            targets.push(Target {
                path: secret.path.clone(),
                spec: SyncedEntry {
                    digest: entry.digest.clone(),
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
            .map(|t| is_dirty(&previous, &t.path, &t.spec))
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
                let loaded = unlock_host_key(cache_dir, &profile, index.epoch)?;
                let (e, k) = host_key.insert(loaded);
                (*e, &*k)
            }
        };

        let blob_path = cache_dir.join(secret_blob_name(id));
        let blob =
            fs::read(&blob_path).with_context(|| format!("reading cache blob {blob_path:?}"))?;
        let plaintext = decrypt_blob(hk, &profile.host_name, id, epoch, &blob)?;
        crate::mem::mark_dontdump(&plaintext);

        for (t, need_write) in targets.into_iter().zip(dirty) {
            if need_write {
                write_secret_file(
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
            Ok(()) => eprintln!("kix: removed stale secret {old_path}"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => eprintln!("kix: warning: failed to remove stale secret {old_path}: {e}"),
        }
    }

    save_state(Path::new(state_file), &managed)?;
    eprintln!(
        "kix: synced {synced_creds} credential(s), {synced_files} materialized file(s) ({unchanged} unchanged)"
    );
    Ok(())
}

fn unlock_host_key(
    cache_dir: &Path,
    profile: &Profile,
    expected_epoch: u32,
) -> Result<(u32, Zeroizing<[u8; KEY_LEN]>)> {
    let identities = load_host_identities(profile);
    let key_path = cache_dir.join(HOST_KEY_NAME);
    let encrypted =
        fs::read(&key_path).with_context(|| format!("reading host key envelope {key_path:?}"))?;
    let raw = decrypt_age(&encrypted, &identities).map_err(|_| {
        let key_list = if profile.host_keys.is_empty() {
            "none configured".to_owned()
        } else {
            profile
                .host_keys
                .iter()
                .map(|k| k.path.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        };
        anyhow!(
            "no host key can decrypt host key envelope {key_path:?}: it was sealed to {:?}, \
             but none of this host's keys ({key_list}) matches",
            profile.host_pubkey.trim()
        )
    })?;
    crate::mem::mark_dontdump(&raw);
    let (epoch, key) = decode_host_envelope(&raw)?;
    if epoch != expected_epoch {
        return Err(anyhow!(
            "host key envelope epoch mismatch (envelope {epoch}, index {expected_epoch})"
        ));
    }
    Ok((epoch, key))
}

fn is_dirty(previous: &BTreeMap<String, SyncedEntry>, path: &str, spec: &SyncedEntry) -> bool {
    previous.get(path) != Some(spec) || !Path::new(path).exists()
}

fn load_host_identities(profile: &Profile) -> Vec<Box<dyn Identity + Send + Sync>> {
    let mut all = Vec::new();
    for hk in &profile.host_keys {
        match parse_host_key_identities(Path::new(&hk.path)) {
            Ok(ids) => all.extend(ids),
            Err(e) => eprintln!("kix: warning: skipping host key {:?}: {e:#}", hk.path),
        }
    }
    all
}

fn load_state(path: &Path) -> BTreeMap<String, SyncedEntry> {
    let Ok(data) = fs::read_to_string(path) else {
        return BTreeMap::new();
    };
    serde_json::from_str(&data).unwrap_or_default()
}

fn save_state(path: &Path, managed: &BTreeMap<String, SyncedEntry>) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| anyhow!("invalid state file path {path:?}"))?;
    fs::create_dir_all(parent).with_context(|| format!("creating {parent:?}"))?;

    let json = serde_json::to_vec(managed).context("serializing kix sync state")?;
    let mut tmp = NamedTempFile::new_in(parent)
        .with_context(|| format!("creating temp state file in {parent:?}"))?;
    tmp.write_all(&json)
        .with_context(|| format!("writing state file {path:?}"))?;
    tmp.as_file()
        .set_permissions(Permissions::from_mode(0o600))
        .with_context(|| format!("chmod {path:?}"))?;
    tmp.persist(path)
        .map_err(|e| e.error)
        .with_context(|| format!("installing state file {path:?}"))?;
    Ok(())
}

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
use crate::crypto::{
    decrypt_age, index_cache_entries, lookup_cache_entry, parse_host_key_identities,
};
use crate::materialize::{IdCache, write_secret_file};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SyncedEntry {
    entry: String,
    mode: String,
    owner: String,
    group: String,
}

struct Target {
    path: String,
    spec: SyncedEntry,
    is_credential: bool,
}

/// Decrypts all sealed secrets for this host onto the declaratively mounted
/// `noswap,noexec` tmpfs (`/run/credstore/<id>` for `LoadCredential=` and
/// explicit `secret.path` destinations when `materialize = true`), skipping
/// unchanged entries and removing stale files previously managed by `kix`.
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

    let cache_names = read_cache_names(Path::new(&profile.cache_in_store))?;
    let cache_index = index_cache_entries(&cache_names);
    let previous = load_state(Path::new(state_file));

    // Lazy-load host keys only when at least one secret needs decryption.
    let mut host_identities: Option<Vec<Box<dyn Identity + Send + Sync>>> = None;

    let mut ids = IdCache::default();
    let mut managed: BTreeMap<String, SyncedEntry> = BTreeMap::new();
    let mut synced_creds = 0usize;
    let mut synced_files = 0usize;
    let mut unchanged = 0usize;

    for (id, secret) in &profile.secrets {
        let entry = lookup_cache_entry(&cache_index, id).with_context(|| {
            format!(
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
                    entry: entry.to_owned(),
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
                    entry: entry.to_owned(),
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

        let identities = host_identities.get_or_insert_with(|| load_host_identities(&profile));
        let enc_path = Path::new(&profile.cache_in_store).join(entry);
        let encrypted =
            fs::read(&enc_path).with_context(|| format!("reading cache entry {enc_path:?}"))?;
        let plaintext = decrypt_with_identities(&encrypted, identities, &profile, id)?;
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

fn is_dirty(previous: &BTreeMap<String, SyncedEntry>, path: &str, spec: &SyncedEntry) -> bool {
    previous.get(path) != Some(spec) || !Path::new(path).exists()
}

fn read_cache_names(dir: &Path) -> Result<Vec<String>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut names = Vec::new();
    for entry in fs::read_dir(dir).with_context(|| format!("reading cache dir {dir:?}"))? {
        let entry = entry?;
        if let Ok(name) = entry.file_name().into_string() {
            names.push(name);
        }
    }
    Ok(names)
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

fn decrypt_with_identities(
    encrypted: &[u8],
    identities: &[Box<dyn Identity + Send + Sync>],
    profile: &Profile,
    secret_id: &str,
) -> Result<Zeroizing<Vec<u8>>> {
    if let Ok(plain) = decrypt_age(encrypted, identities) {
        return Ok(plain);
    }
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
    Err(anyhow!(
        "no host key can decrypt secret {secret_id:?}: it was sealed to {:?}, \
         but none of this host's keys ({key_list}) matches",
        profile.host_pubkey.trim()
    ))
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

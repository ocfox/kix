use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Context, Result, bail};
use zeroize::Zeroizing;

use crate::config::{Manifest, Profile};
use crate::crypto::{
    KixCallbacks, decrypt_age, encrypt_age, parse_recipient, parse_single_identity_file, sha256_hex,
};
use crate::index::{
    FORMAT_VERSION, HostIndex, INDEX_NAME, IndexEntry, KEY_LEN, MASTER_KEY_NAME, compute_digest,
    derive_commit_key, derive_host_key, encapsulate_host_key, encode_age_envelope, encrypt_blob,
    host_key_name, parse_pq_recipient, secret_blob_name,
};
use crate::recipients::{load_or_init_repo_key, refresh_recipients, report_foreign};

pub fn run_seal(
    manifest_path: &str,
    old_identity_path: Option<&str>,
    hosts: &[String],
    rekey: bool,
    non_interactive: bool,
) -> Result<()> {
    eprintln!("kix: sealing...");
    let manifest = Manifest::load(manifest_path)?;
    let callbacks = KixCallbacks::new(non_interactive);
    let master = parse_single_identity_file(&manifest.identity, callbacks.clone())
        .context("parsing identity")?;
    let all_profiles = Profile::load_all(&manifest.profiles)?;
    if all_profiles.is_empty() {
        bail!("manifest has no host profiles to seal; run `nix run .#kix-seal`");
    }
    let profiles: Vec<Profile> = if hosts.is_empty() {
        all_profiles
    } else {
        let filtered: Vec<Profile> = all_profiles
            .into_iter()
            .filter(|p| hosts.iter().any(|h| h == &p.host_name))
            .collect();
        if filtered.is_empty() {
            bail!("no matching host(s) found for {hosts:?}");
        }
        filtered
    };

    let mut ciphertexts: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for p in &profiles {
        for (id, s) in &p.secrets {
            let src = s.seal_source();
            if ciphertexts.contains_key(src) {
                continue;
            }
            match fs::read(src) {
                Ok(data) => {
                    ciphertexts.insert(src.to_owned(), data);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    bail!(
                        "secret {id:?} is declared but {src} does not exist:\n\n\
                         \x20   nix run .#kix-edit -- {id}"
                    );
                }
                Err(e) => return Err(e).with_context(|| format!("reading secret {id:?} ({src})")),
            }
        }
    }

    // Recipient refresh touches shared source files + `.master.age`, so run it only on full seals.
    let mut to_add: Vec<PathBuf> = Vec::new();
    let (repo_key, foreign, reencrypted_sources) = if hosts.is_empty() {
        let res = refresh_recipients(
            &manifest,
            &master,
            old_identity_path,
            &profiles,
            &mut ciphertexts,
            callbacks.clone(),
        )?;
        if res.master_written {
            to_add.push(Path::new(&manifest.cache).join(MASTER_KEY_NAME));
        }
        if res.stamp_written {
            to_add.push(Path::new(&manifest.cache).join(crate::recipients::STAMP_NAME));
        }
        (res.repo_key, res.foreign, res.reencrypted_sources)
    } else {
        let (key, written) = load_or_init_repo_key(&manifest, &master, callbacks.clone())?;
        if written {
            to_add.push(Path::new(&manifest.cache).join(MASTER_KEY_NAME));
        }
        (key, Vec::new(), BTreeSet::new())
    };

    let src_hashes: BTreeMap<String, String> = ciphertexts
        .iter()
        .map(|(src, ct)| (src.clone(), sha256_hex(ct)))
        .collect();

    // Plan per-host epoch, key envelope updates, and which secrets actually need AEAD sealing.
    struct HostPlan {
        epoch: u32,
        pubkey_sha: String,
        need_key_envelope: bool,
        prev_index: Option<HostIndex>,
        to_seal: BTreeMap<String, String>, // id -> source path
        index_only_updates: bool,
    }

    let mut host_plans: BTreeMap<String, HostPlan> = BTreeMap::new();
    let mut needed_sources: BTreeMap<String, String> = BTreeMap::new(); // src -> representative id

    for p in &profiles {
        let host_dir = Path::new(&manifest.cache).join(&p.host_name);
        let prev_index = HostIndex::load(&host_dir.join(INDEX_NAME))?;
        let pubkey_sha = sha256_hex(p.host_pubkey.trim().as_bytes());
        let key_path = host_dir.join(host_key_name(&p.host_pubkey));

        let (epoch, force_blobs) = match (&prev_index, rekey) {
            (Some(prev), true) => (prev.epoch.saturating_add(1), true),
            (Some(prev), false) => (prev.epoch, false),
            (None, _) => (1, true),
        };

        let need_key_envelope = force_blobs
            || !key_path.exists()
            || prev_index
                .as_ref()
                .is_none_or(|prev| prev.host_pubkey_sha256 != pubkey_sha);

        let mut to_seal = BTreeMap::new();
        let mut index_only_updates = false;
        for (id, s) in &p.secrets {
            let src = s.seal_source();
            let blob_path = host_dir.join(secret_blob_name(id));
            let prev_entry = prev_index.as_ref().and_then(|i| i.secrets.get(id));
            let src_hash = &src_hashes[src];

            let needs_blob = force_blobs || !blob_path.exists() || prev_entry.is_none();
            let src_changed = prev_entry.is_none_or(|e| e.src != *src_hash);

            if needs_blob || (src_changed && !reencrypted_sources.contains(src)) {
                to_seal.insert(id.clone(), src.to_owned());
                needed_sources
                    .entry(src.to_owned())
                    .or_insert_with(|| id.clone());
            } else if src_changed {
                // Source ciphertext only changed because admin recipients rotated;
                // keep the existing AEAD blob and public digest intact!
                index_only_updates = true;
            }
        }

        host_plans.insert(
            p.host_name.clone(),
            HostPlan {
                epoch,
                pubkey_sha,
                need_key_envelope,
                prev_index,
                to_seal,
                index_only_updates,
            },
        );
    }

    // Decrypt each distinct source secret that needs sealing exactly once.
    let plaintexts = if needed_sources.is_empty() {
        BTreeMap::new()
    } else if master.is_plugin() {
        let master_id = master.to_age_identity(callbacks.clone())?;
        decrypt_once_serial(&ciphertexts, &needed_sources, master_id)?
    } else {
        let master_id = master.to_age_identity(callbacks.clone())?;
        decrypt_once_parallel(&ciphertexts, &needed_sources, master_id)?
    };

    // Seal each host: 1× PQ/plugin key envelope when needed + fast XChaCha20-Poly1305 blobs.
    for p in &profiles {
        let hp = &host_plans[&p.host_name];
        let host_dir = Path::new(&manifest.cache).join(&p.host_name);
        let host_key = derive_host_key(&repo_key, &p.host_name, hp.epoch);
        let commit_key = derive_commit_key(&repo_key, &p.host_name);

        let mut dir_ready = false;
        let ensure_dir = |ready: &mut bool| -> Result<()> {
            if !*ready {
                fs::create_dir_all(&host_dir)
                    .with_context(|| format!("creating cache dir {host_dir:?}"))?;
                *ready = true;
            }
            Ok(())
        };

        if hp.need_key_envelope {
            ensure_dir(&mut dir_ready)?;
            let env_bytes = write_host_key_envelope(
                &p.host_name,
                &p.host_pubkey,
                hp.epoch,
                &host_key,
                callbacks.clone(),
            )?;
            let env_path = host_dir.join(host_key_name(&p.host_pubkey));
            crate::edit::write_file_atomic(&env_path, &env_bytes, 0o644)
                .with_context(|| format!("writing {env_path:?}"))?;
            to_add.push(env_path);
            eprintln!(
                "kix: sealed host key -> {} (epoch {})",
                p.host_name, hp.epoch
            );
        }

        let mut new_entries = BTreeMap::new();
        for (id, s) in &p.secrets {
            let src = s.seal_source();
            let src_hash = src_hashes[src].clone();
            if hp.to_seal.contains_key(id) {
                ensure_dir(&mut dir_ready)?;
                let pt = &plaintexts[src];
                let blob = encrypt_blob(&host_key, &p.host_name, id, hp.epoch, pt)
                    .map_err(anyhow::Error::msg)
                    .with_context(|| format!("encrypting {id:?} for host {:?}", p.host_name))?;
                let dst = host_dir.join(secret_blob_name(id));
                crate::edit::write_file_atomic(&dst, &blob, 0o644)
                    .with_context(|| format!("writing {dst:?}"))?;
                let digest = compute_digest(&commit_key, &p.host_name, id, pt);
                new_entries.insert(
                    id.clone(),
                    IndexEntry {
                        src: src_hash,
                        digest,
                    },
                );
                to_add.push(dst);
                eprintln!("kix: sealed {id} -> {}", p.host_name);
            } else {
                let prev = hp
                    .prev_index
                    .as_ref()
                    .and_then(|i| i.secrets.get(id))
                    .expect("unsealed entry must have previous index entry");
                new_entries.insert(
                    id.clone(),
                    IndexEntry {
                        src: src_hash,
                        digest: prev.digest.clone(),
                    },
                );
            }
        }

        let new_index = HostIndex {
            version: FORMAT_VERSION,
            epoch: hp.epoch,
            host_pubkey_sha256: hp.pubkey_sha.clone(),
            secrets: new_entries,
        };

        let index_path = host_dir.join(INDEX_NAME);
        let index_changed = hp.prev_index.as_ref() != Some(&new_index)
            || hp.need_key_envelope
            || !hp.to_seal.is_empty()
            || hp.index_only_updates;

        if index_changed {
            ensure_dir(&mut dir_ready)?;
            new_index.save_atomic(&index_path)?;
            to_add.push(index_path);
        }

        // Remove stale `.kix` blobs only after all replacements and the new index are written.
        let mut keep: BTreeSet<String> = p.secrets.keys().map(|id| secret_blob_name(id)).collect();
        keep.insert(host_key_name(&p.host_pubkey).to_owned());
        keep.insert(INDEX_NAME.to_owned());
        cleanup_host_dir(&host_dir, &keep)?;
    }

    if to_add.is_empty() {
        eprintln!("kix: seal complete (everything up to date)");
    } else {
        git_intent_to_add_many(&to_add);
        eprintln!("kix: seal complete");
    }
    report_foreign(&foreign);
    Ok(())
}

fn cleanup_host_dir(host_dir: &Path, keep: &BTreeSet<String>) -> Result<()> {
    let entries = match fs::read_dir(host_dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e).with_context(|| format!("reading cache dir {host_dir:?}")),
    };
    for entry in entries {
        let entry = entry?;
        let path = entry.path();
        if path.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !keep.contains(name)
            && let Err(e) = fs::remove_file(&path)
        {
            eprintln!("kix: warning: removing outdated cache entry {path:?}: {e}");
        }
    }
    Ok(())
}

/// Best-effort batched `git add -N` so newly sealed cache entries are
/// immediately visible to Nix flake evaluation without racing on `.git/index.lock`.
pub fn git_intent_to_add_many(paths: &[PathBuf]) {
    let existing: Vec<&PathBuf> = paths.iter().filter(|p| p.exists()).collect();
    if existing.is_empty() {
        return;
    }
    match std::process::Command::new("git")
        .args(["add", "-N", "--"])
        .args(&existing)
        .output()
    {
        Ok(out) if out.status.success() => {}
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr);
            let lower = stderr.to_ascii_lowercase();
            if !lower.contains("not a git repository") && !lower.contains("is outside repository") {
                eprintln!(
                    "kix: warning: git add -N failed ({}): {}",
                    out.status,
                    stderr.trim()
                );
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => eprintln!("kix: warning: failed to run git add -N: {e}"),
    }
}

/// Seals a single already-decrypted secret directly from memory to every host
/// that declares it — avoids a second hardware token touch right after `kix edit`.
pub fn seal_in_memory(
    manifest_path: &str,
    target_path: &Path,
    ciphertext: &[u8],
    plaintext: &[u8],
    non_interactive: bool,
) -> Result<()> {
    let manifest = Manifest::load(manifest_path)?;
    if manifest.profiles.is_empty() {
        bail!("manifest has no host profiles to seal; run `nix run .#kix-seal`");
    }
    let callbacks = KixCallbacks::new(non_interactive);
    let master = parse_single_identity_file(&manifest.identity, callbacks.clone())
        .context("parsing identity")?;
    let (repo_key, master_written) = load_or_init_repo_key(&manifest, &master, callbacks.clone())?;
    let profiles = Profile::load_all(&manifest.profiles)?;
    let canon_target = fs::canonicalize(target_path).unwrap_or_else(|_| target_path.to_path_buf());
    let src_hash = sha256_hex(ciphertext);

    let mut to_add: Vec<PathBuf> = Vec::new();
    if master_written {
        to_add.push(Path::new(&manifest.cache).join(MASTER_KEY_NAME));
    }

    for p in &profiles {
        let host_dir = Path::new(&manifest.cache).join(&p.host_name);
        let matching_ids: Vec<String> = p
            .secrets
            .iter()
            .filter_map(|(id, s)| {
                let src = Path::new(s.seal_source());
                let canon_src = fs::canonicalize(src).unwrap_or_else(|_| src.to_path_buf());
                (canon_src == canon_target).then(|| id.clone())
            })
            .collect();
        if matching_ids.is_empty() {
            continue;
        }

        let mut index = HostIndex::load(&host_dir.join(INDEX_NAME))?.unwrap_or_else(|| HostIndex {
            version: FORMAT_VERSION,
            epoch: 1,
            host_pubkey_sha256: String::new(),
            secrets: BTreeMap::new(),
        });
        let pubkey_sha = sha256_hex(p.host_pubkey.trim().as_bytes());
        let host_key: Zeroizing<[u8; KEY_LEN]> =
            derive_host_key(&repo_key, &p.host_name, index.epoch);
        let commit_key = derive_commit_key(&repo_key, &p.host_name);

        fs::create_dir_all(&host_dir)
            .with_context(|| format!("creating cache dir {host_dir:?}"))?;

        let env_name = host_key_name(&p.host_pubkey);
        let env_path = host_dir.join(env_name);
        if !env_path.exists() || index.host_pubkey_sha256 != pubkey_sha {
            let env_bytes = write_host_key_envelope(
                &p.host_name,
                &p.host_pubkey,
                index.epoch,
                &host_key,
                callbacks.clone(),
            )?;
            crate::edit::write_file_atomic(&env_path, &env_bytes, 0o644)?;
            index.host_pubkey_sha256 = pubkey_sha;
            to_add.push(env_path);
        }

        for id in matching_ids {
            let blob = encrypt_blob(&host_key, &p.host_name, &id, index.epoch, plaintext)
                .map_err(anyhow::Error::msg)
                .with_context(|| format!("encrypting {id:?} for host {:?}", p.host_name))?;
            let dst = host_dir.join(secret_blob_name(&id));
            crate::edit::write_file_atomic(&dst, &blob, 0o644)?;
            let digest = compute_digest(&commit_key, &p.host_name, &id, plaintext);
            index.secrets.insert(
                id.clone(),
                IndexEntry {
                    src: src_hash.clone(),
                    digest,
                },
            );
            to_add.push(dst);
            eprintln!("kix: sealed {id} -> {}", p.host_name);
        }

        let index_path = host_dir.join(INDEX_NAME);
        index.save_atomic(&index_path)?;
        to_add.push(index_path);
    }

    if !to_add.is_empty() {
        to_add.push(target_path.to_path_buf());
        git_intent_to_add_many(&to_add);
    }
    Ok(())
}

fn decrypt_once_serial(
    ciphertexts: &BTreeMap<String, Vec<u8>>,
    needed: &BTreeMap<String, String>,
    identity: Box<dyn age::Identity + Send + Sync>,
) -> Result<BTreeMap<String, Zeroizing<Vec<u8>>>> {
    let ids = vec![identity];
    let mut plaintexts = BTreeMap::new();
    for (src, secret_id) in needed {
        let plain = decrypt_age(&ciphertexts[src], &ids)
            .with_context(|| format!("decrypting {secret_id:?} ({src})"))?;
        plaintexts.insert(src.clone(), plain);
    }
    Ok(plaintexts)
}

fn decrypt_once_parallel(
    ciphertexts: &BTreeMap<String, Vec<u8>>,
    needed: &BTreeMap<String, String>,
    identity: Box<dyn age::Identity + Send + Sync>,
) -> Result<BTreeMap<String, Zeroizing<Vec<u8>>>> {
    let work: Vec<(&str, &str)> = needed
        .iter()
        .map(|(src, id)| (src.as_str(), id.as_str()))
        .collect();
    if work.is_empty() {
        return Ok(BTreeMap::new());
    }
    let worker_count = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(work.len());
    let next = AtomicUsize::new(0);
    let out: Mutex<BTreeMap<String, Zeroizing<Vec<u8>>>> = Mutex::new(BTreeMap::new());
    let first_err: Mutex<Option<anyhow::Error>> = Mutex::new(None);
    let ids = vec![identity];

    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            let work = &work;
            let next = &next;
            let ids = &ids;
            let out = &out;
            let first_err = &first_err;
            scope.spawn(move || {
                loop {
                    if first_err.lock().unwrap().is_some() {
                        break;
                    }
                    let idx = next.fetch_add(1, Ordering::Relaxed);
                    let Some(&(src, secret_id)) = work.get(idx) else {
                        break;
                    };
                    match decrypt_age(&ciphertexts[src], ids) {
                        Ok(plain) => {
                            out.lock().unwrap().insert(src.to_owned(), plain);
                        }
                        Err(e) => {
                            let mut slot = first_err.lock().unwrap();
                            if slot.is_none() {
                                *slot =
                                    Some(e.context(format!("decrypting {secret_id:?} ({src})")));
                            }
                            break;
                        }
                    }
                }
            });
        }
    });

    if let Some(err) = first_err.into_inner().unwrap() {
        return Err(err);
    }
    Ok(out.into_inner().unwrap())
}

fn write_host_key_envelope(
    host_name: &str,
    host_pubkey: &str,
    epoch: u32,
    host_key: &[u8; KEY_LEN],
    callbacks: KixCallbacks,
) -> Result<Vec<u8>> {
    if host_pubkey.trim().starts_with("age1pq1") {
        let pk = parse_pq_recipient(host_pubkey)
            .map_err(|e| anyhow::anyhow!("parsing host {host_name:?} PQ recipient: {e}"))?;
        encapsulate_host_key(&pk, host_name, epoch, host_key)
            .map_err(|e| anyhow::anyhow!("encapsulating host key for {host_name:?}: {e}"))
    } else {
        let recip = parse_recipient(host_pubkey, callbacks)
            .with_context(|| format!("parsing host {host_name:?} recipient"))?;
        let env = encode_age_envelope(epoch, host_key);
        encrypt_age(&*env, &[recip])
            .with_context(|| format!("encrypting host key for {host_name:?}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleanup_host_dir_keeps_only_listed_entries() {
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join("old.kix");
        let keep_blob = dir.path().join("db.kix");
        let keep_key = dir.path().join(crate::index::PQ_HOST_KEY_NAME);
        let keep_idx = dir.path().join(INDEX_NAME);

        fs::write(&old, b"old").unwrap();
        fs::write(&keep_blob, b"new").unwrap();
        fs::write(&keep_key, b"key").unwrap();
        fs::write(&keep_idx, b"{}").unwrap();

        let keep: BTreeSet<String> = ["db.kix", crate::index::PQ_HOST_KEY_NAME, INDEX_NAME]
            .into_iter()
            .map(str::to_owned)
            .collect();
        cleanup_host_dir(dir.path(), &keep).unwrap();

        assert!(!old.exists());
        assert!(keep_blob.exists());
        assert!(keep_key.exists());
        assert!(keep_idx.exists());
    }
}

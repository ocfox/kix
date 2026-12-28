use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use anyhow::{Context, Result, anyhow, bail};
use zeroize::Zeroizing;

use crate::config::{Manifest, Profile};
use crate::crypto::{
    KixCallbacks, cache_entry_name, decrypt_age, encrypt_age, is_cache_entry_for_id,
    parse_recipient, parse_single_identity_file,
};
use crate::recipients::{refresh_recipients, report_foreign};

type HostPlan = BTreeMap<String, (String, PathBuf)>;

pub fn run_seal(
    manifest_path: &str,
    old_identity_path: Option<&str>,
    hosts: &[String],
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

    // Recipient refresh touches shared source files, so run it only on full seals.
    let foreign = if hosts.is_empty() {
        refresh_recipients(
            &manifest,
            &master,
            old_identity_path,
            &profiles,
            &mut ciphertexts,
            callbacks.clone(),
        )?
    } else {
        Vec::new()
    };

    let mut plan: BTreeMap<String, HostPlan> = BTreeMap::new();
    let mut current: BTreeSet<PathBuf> = BTreeSet::new();
    for p in &profiles {
        let host_plan = plan.entry(p.host_name.clone()).or_default();
        for (id, s) in &p.secrets {
            let src = s.seal_source().to_owned();
            let dest = Path::new(&manifest.cache)
                .join(&p.host_name)
                .join(cache_entry_name(id, &ciphertexts[&src], &p.host_pubkey));
            current.insert(dest.clone());
            host_plan.insert(id.clone(), (src, dest));
        }
    }

    let mut missing: BTreeMap<String, HostPlan> = BTreeMap::new();
    for (host_id, host_plan) in &plan {
        for (id, (src, path)) in host_plan {
            if !path.exists() {
                missing
                    .entry(host_id.clone())
                    .or_default()
                    .insert(id.clone(), (src.clone(), path.clone()));
            }
        }
    }

    if missing.is_empty() {
        cleanup_stale_cache(&manifest.cache, &profiles, &current)?;
        eprintln!("kix: seal complete (everything up to date)");
        report_foreign(&foreign);
        return Ok(());
    }

    let host_pubkeys: BTreeMap<String, String> = profiles
        .iter()
        .map(|p| (p.host_name.clone(), p.host_pubkey.clone()))
        .collect();

    // Decrypt each distinct secret exactly once. Serialize for plugin identities
    // so hardware tokens see a single predictable sequence (and single PIN prompt);
    // parallelize for software PQ identities.
    let plaintexts = if master.is_plugin() {
        let master_id = master.to_age_identity(callbacks.clone())?;
        decrypt_once_serial(&ciphertexts, &missing, master_id)?
    } else {
        decrypt_once_parallel(&ciphertexts, &missing, &master, &callbacks)?
    };

    // Encrypt missing entries across a bounded worker pool (pure CPU for PQ hosts).
    let (plugin_hosts, pq_jobs) = partition_encrypt_jobs(&missing, &host_pubkeys);
    let errors: Mutex<Vec<anyhow::Error>> = Mutex::new(Vec::new());
    let sealed_paths: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
    let next_job = AtomicUsize::new(0);
    let worker_count = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1)
        .min(pq_jobs.len());

    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            let pq_jobs = &pq_jobs;
            let host_pubkeys = &host_pubkeys;
            let plaintexts = &plaintexts;
            let errors = &errors;
            let sealed_paths = &sealed_paths;
            let next_job = &next_job;
            let cb = callbacks.clone();
            scope.spawn(move || {
                let mut recip_cache: BTreeMap<&str, [Box<dyn age::Recipient + Send>; 1]> =
                    BTreeMap::new();
                loop {
                    let idx = next_job.fetch_add(1, Ordering::Relaxed);
                    let Some(job) = pq_jobs.get(idx) else {
                        break;
                    };
                    if !recip_cache.contains_key(job.host_id) {
                        match parse_recipient(&host_pubkeys[job.host_id], cb.clone()) {
                            Ok(r) => {
                                recip_cache.insert(job.host_id, [r]);
                            }
                            Err(e) => {
                                errors
                                    .lock()
                                    .unwrap()
                                    .push(anyhow!("parsing host {:?} recipient: {e}", job.host_id));
                                continue;
                            }
                        }
                    }
                    let recips = &recip_cache[job.host_id];
                    match write_sealed_entry(
                        &plaintexts[job.src],
                        recips,
                        job.host_id,
                        job.id,
                        job.dst,
                    ) {
                        Ok(()) => {
                            sealed_paths.lock().unwrap().push(job.dst.to_path_buf());
                            eprintln!("kix: sealed {} -> {}", job.id, job.host_id);
                        }
                        Err(e) => errors.lock().unwrap().push(e),
                    }
                }
            });
        }

        for (host_id, secs) in &plugin_hosts {
            let host_pubkey = &host_pubkeys[*host_id];
            let plaintexts = &plaintexts;
            let errors = &errors;
            let sealed_paths = &sealed_paths;
            let cb = callbacks.clone();
            scope.spawn(move || {
                let recip = match parse_recipient(host_pubkey, cb) {
                    Ok(r) => r,
                    Err(e) => {
                        errors
                            .lock()
                            .unwrap()
                            .push(anyhow!("parsing host {host_id:?} recipient: {e}"));
                        return;
                    }
                };
                let recips = [recip];
                for (id, (src, dst)) in *secs {
                    match write_sealed_entry(&plaintexts[src], &recips, host_id, id, dst) {
                        Ok(()) => {
                            sealed_paths.lock().unwrap().push(dst.clone());
                            eprintln!("kix: sealed {id} -> {host_id}");
                        }
                        Err(e) => errors.lock().unwrap().push(e),
                    }
                }
            });
        }
    });

    let errs = errors.into_inner().unwrap();
    if !errs.is_empty() {
        let msgs: Vec<String> = errs.iter().map(ToString::to_string).collect();
        bail!("{}", msgs.join("\n"));
    }

    // Only delete outdated cache entries once every replacement is safely written.
    cleanup_stale_cache(&manifest.cache, &profiles, &current)?;

    let mut to_add = sealed_paths.into_inner().unwrap();
    if hosts.is_empty() {
        let stamp_path = Path::new(&manifest.cache).join(crate::recipients::STAMP_NAME);
        if stamp_path.exists() {
            to_add.push(stamp_path);
        }
    }
    git_intent_to_add_many(&to_add);
    eprintln!("kix: seal complete");
    report_foreign(&foreign);
    Ok(())
}

struct EncryptJob<'a> {
    host_id: &'a str,
    id: &'a str,
    src: &'a str,
    dst: &'a Path,
}

fn is_plugin_recipient(s: &str) -> bool {
    let s = s.trim();
    s.starts_with("age1")
        && !s.starts_with("age1pq1")
        && !s.starts_with("age1tagpq1")
        && s.matches('1').count() > 1
}

fn partition_encrypt_jobs<'a>(
    missing: &'a BTreeMap<String, HostPlan>,
    host_pubkeys: &BTreeMap<String, String>,
) -> (Vec<(&'a str, &'a HostPlan)>, Vec<EncryptJob<'a>>) {
    let mut plugin_hosts = Vec::new();
    let mut pq_jobs = Vec::new();
    for (host_id, secs) in missing {
        if is_plugin_recipient(&host_pubkeys[host_id]) {
            plugin_hosts.push((host_id.as_str(), secs));
        } else {
            for (id, (src, dst)) in secs {
                pq_jobs.push(EncryptJob {
                    host_id: host_id.as_str(),
                    id: id.as_str(),
                    src: src.as_str(),
                    dst: dst.as_path(),
                });
            }
        }
    }
    (plugin_hosts, pq_jobs)
}

fn write_sealed_entry(
    plaintext: &[u8],
    recips: &[Box<dyn age::Recipient + Send>],
    host_id: &str,
    id: &str,
    dst: &Path,
) -> Result<()> {
    let encrypted = encrypt_age(plaintext, recips)
        .with_context(|| format!("encrypting {id:?} for host {host_id:?}"))?;
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating cache dir for {id:?}"))?;
    }
    crate::edit::write_file_atomic(dst, &encrypted, 0o644)
        .with_context(|| format!("writing {dst:?}"))
}

fn cleanup_stale_cache(
    cache_root: &str,
    profiles: &[Profile],
    current: &BTreeSet<PathBuf>,
) -> Result<()> {
    for p in profiles {
        let host_dir = Path::new(cache_root).join(&p.host_name);
        let entries = match fs::read_dir(&host_dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e).with_context(|| format!("reading cache dir {host_dir:?}")),
        };
        for entry in entries {
            let entry = entry?;
            let path = entry.path();
            if path.is_dir() {
                continue;
            }
            if !current.contains(&path)
                && let Err(e) = fs::remove_file(&path)
            {
                eprintln!("kix: warning: removing outdated cache entry {path:?}: {e}");
            }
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
/// that declares it — avoids a second YubiKey touch right after `kix edit`.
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
    let profiles = Profile::load_all(&manifest.profiles)?;
    let callbacks = KixCallbacks::new(non_interactive);
    let canon_target = fs::canonicalize(target_path).unwrap_or_else(|_| target_path.to_path_buf());

    let mut to_add: Vec<PathBuf> = Vec::new();
    for p in &profiles {
        for (id, s) in &p.secrets {
            let src = Path::new(s.seal_source());
            let canon_src = fs::canonicalize(src).unwrap_or_else(|_| src.to_path_buf());
            if canon_src != canon_target {
                continue;
            }
            let recip = parse_recipient(&p.host_pubkey, callbacks.clone())
                .with_context(|| format!("parsing host {:?} recipient", p.host_name))?;
            let host_dir = Path::new(&manifest.cache).join(&p.host_name);
            let dst = host_dir.join(cache_entry_name(id, ciphertext, &p.host_pubkey));
            fs::create_dir_all(&host_dir)
                .with_context(|| format!("creating cache dir for {id:?}"))?;
            let host_ct = encrypt_age(plaintext, &[recip])
                .with_context(|| format!("encrypting {id:?} for host {:?}", p.host_name))?;
            crate::edit::write_file_atomic(&dst, &host_ct, 0o644)?;
            remove_stale_cache_entries(&host_dir, id, &dst);
            to_add.push(dst);
            eprintln!("kix: sealed {id} -> {}", p.host_name);
        }
    }
    if !to_add.is_empty() {
        to_add.push(target_path.to_path_buf());
        git_intent_to_add_many(&to_add);
    }
    Ok(())
}

fn remove_stale_cache_entries(host_dir: &Path, id: &str, keep: &Path) {
    let Ok(entries) = fs::read_dir(host_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path == keep || path.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if is_cache_entry_for_id(name, id)
            && let Err(e) = fs::remove_file(&path)
        {
            eprintln!("kix: warning: removing outdated cache entry {path:?}: {e}");
        }
    }
}

fn decrypt_once_serial(
    ciphertexts: &BTreeMap<String, Vec<u8>>,
    missing: &BTreeMap<String, HostPlan>,
    identity: Box<dyn age::Identity + Send + Sync>,
) -> Result<BTreeMap<String, Zeroizing<Vec<u8>>>> {
    let ids = vec![identity];
    let mut plaintexts = BTreeMap::new();
    for secs in missing.values() {
        for (secret_id, (src, _)) in secs {
            if plaintexts.contains_key(src) {
                continue;
            }
            let plain = decrypt_age(&ciphertexts[src], &ids)
                .with_context(|| format!("decrypting {secret_id:?} ({src})"))?;
            plaintexts.insert(src.clone(), plain);
        }
    }
    Ok(plaintexts)
}

fn decrypt_once_parallel(
    ciphertexts: &BTreeMap<String, Vec<u8>>,
    missing: &BTreeMap<String, HostPlan>,
    master: &crate::crypto::LoadedIdentity,
    callbacks: &KixCallbacks,
) -> Result<BTreeMap<String, Zeroizing<Vec<u8>>>> {
    let mut unique: BTreeMap<&str, &str> = BTreeMap::new();
    for secs in missing.values() {
        for (secret_id, (src, _)) in secs {
            unique.entry(src.as_str()).or_insert(secret_id.as_str());
        }
    }
    let work: Vec<(&str, &str)> = unique.into_iter().collect();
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

    let master_id = master.to_age_identity(callbacks.clone())?;
    let ids = vec![master_id];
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remove_stale_cache_entries_only_deletes_matching_id() {
        let dir = tempfile::tempdir().unwrap();
        let old = dir.path().join(format!("db-{}", "a".repeat(64)));
        let keep = dir.path().join(format!("db-{}", "b".repeat(64)));
        let sibling = dir.path().join(format!("db-backup-{}", "c".repeat(64)));

        fs::write(&old, b"old").unwrap();
        fs::write(&keep, b"new").unwrap();
        fs::write(&sibling, b"sibling").unwrap();

        remove_stale_cache_entries(dir.path(), "db", &keep);

        assert!(!old.exists());
        assert!(keep.exists());
        assert!(sibling.exists());
    }
}

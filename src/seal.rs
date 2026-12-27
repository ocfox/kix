use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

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
            bail!("no matching host(s) found for {:?}", hosts);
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

    for p in &profiles {
        let host_dir = Path::new(&manifest.cache).join(&p.host_name);
        let entries = match fs::read_dir(&host_dir) {
            Ok(e) => e,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e).with_context(|| format!("reading cache dir {:?}", host_dir)),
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
                eprintln!(
                    "kix: warning: removing outdated cache entry {:?}: {e}",
                    path
                );
            }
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
        eprintln!("kix: seal complete (everything up to date)");
        report_foreign(&foreign);
        return Ok(());
    }

    let host_pubkeys: BTreeMap<String, String> = profiles
        .iter()
        .map(|p| (p.host_name.clone(), p.host_pubkey.clone()))
        .collect();

    // Decrypt each distinct secret exactly once, serially (plugin/YubiKey friendly).
    let master_id = master.to_age_identity(callbacks.clone())?;
    let plaintexts = decrypt_once(&ciphertexts, &missing, master_id)?;

    // Encrypt per host in parallel (pure CPU).
    let errors: Mutex<Vec<anyhow::Error>> = Mutex::new(Vec::new());
    let sealed_paths: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for (host_id, secs) in &missing {
            let host_pubkey = &host_pubkeys[host_id];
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
                for (id, (src, dst)) in secs {
                    let encrypted = match encrypt_age(&plaintexts[src], &recips) {
                        Ok(ct) => ct,
                        Err(e) => {
                            errors
                                .lock()
                                .unwrap()
                                .push(anyhow!("encrypting {id:?} for host {host_id:?}: {e}"));
                            continue;
                        }
                    };
                    if let Some(parent) = dst.parent()
                        && let Err(e) = fs::create_dir_all(parent)
                    {
                        errors
                            .lock()
                            .unwrap()
                            .push(anyhow!("creating cache dir for {id:?}: {e}"));
                        continue;
                    }
                    if let Err(e) = crate::edit::write_file_atomic(dst, &encrypted, 0o644) {
                        errors
                            .lock()
                            .unwrap()
                            .push(anyhow!("writing {:?}: {e}", dst));
                        continue;
                    }
                    sealed_paths.lock().unwrap().push(dst.clone());
                    eprintln!("kix: sealed {id} -> {host_id}");
                }
            });
        }
    });

    let errs = errors.into_inner().unwrap();
    if !errs.is_empty() {
        let msgs: Vec<String> = errs.iter().map(|e| e.to_string()).collect();
        bail!("{}", msgs.join("\n"));
    }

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
            if !stderr.to_ascii_lowercase().contains("not a git repository") {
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
    let entries = match fs::read_dir(host_dir) {
        Ok(e) => e,
        Err(_) => return,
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
            eprintln!(
                "kix: warning: removing outdated cache entry {:?}: {e}",
                path
            );
        }
    }
}

fn decrypt_once(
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

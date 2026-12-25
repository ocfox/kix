use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use anyhow::{Context, Result, anyhow, bail};
use zeroize::Zeroizing;

use crate::config::{Manifest, Profile};
use crate::crypto::{
    KixCallbacks, cache_entry_name, decrypt_age, encrypt_age, parse_recipient,
    parse_single_identity_file,
};
use crate::recipients::{refresh_recipients, report_foreign};

type HostPlan = BTreeMap<String, PathBuf>;

pub fn run_seal(manifest_path: &str, old_identity_path: Option<&str>) -> Result<()> {
    eprintln!("kix: sealing...");
    let manifest = Manifest::load(manifest_path)?;
    let callbacks = KixCallbacks::new();
    let master = parse_single_identity_file(&manifest.identity, callbacks.clone())
        .context("parsing identity")?;
    let profiles = Profile::load_all(&manifest.profiles)?;

    let mut ciphertexts: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for p in &profiles {
        for (id, s) in &p.secrets {
            let src = s.seal_source();
            match fs::read(src) {
                Ok(data) => {
                    ciphertexts.insert(id.clone(), data);
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    bail!(
                        "secret {id:?} is declared but {src} does not exist:\n\n\
                         \x20   nix run .#kix-edit -- {src}"
                    );
                }
                Err(e) => return Err(e).with_context(|| format!("reading secret {id:?} ({src})")),
            }
        }
    }

    let foreign = refresh_recipients(
        &manifest,
        &master,
        old_identity_path,
        &profiles,
        &mut ciphertexts,
        callbacks.clone(),
    )?;

    // Build plan: host -> {secret_id -> dest_path}
    let mut plan: BTreeMap<String, HostPlan> = BTreeMap::new();
    let mut current: BTreeSet<PathBuf> = BTreeSet::new();
    for p in &profiles {
        let host_plan = plan.entry(p.host_name.clone()).or_default();
        for id in p.secrets.keys() {
            let dest = Path::new(&manifest.cache)
                .join(&p.host_name)
                .join(cache_entry_name(id, &ciphertexts[id], &p.host_pubkey));
            current.insert(dest.clone());
            host_plan.insert(id.clone(), dest);
        }
    }

    // Remove outdated cache entries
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

    // Determine missing entries
    let mut missing: BTreeMap<String, HostPlan> = BTreeMap::new();
    for (host_id, host_plan) in &plan {
        for (id, path) in host_plan {
            if !path.exists() {
                missing
                    .entry(host_id.clone())
                    .or_default()
                    .insert(id.clone(), path.clone());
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
    std::thread::scope(|scope| {
        for (host_id, secs) in &missing {
            let host_pubkey = &host_pubkeys[host_id];
            let plaintexts = &plaintexts;
            let errors = &errors;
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
                for (id, dst) in secs {
                    let encrypted = match encrypt_age(&plaintexts[id], &recips) {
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

    eprintln!("kix: seal complete");
    report_foreign(&foreign);
    Ok(())
}

fn decrypt_once(
    ciphertexts: &BTreeMap<String, Vec<u8>>,
    missing: &BTreeMap<String, HostPlan>,
    identity: Box<dyn age::Identity + Send + Sync>,
) -> Result<BTreeMap<String, Zeroizing<Vec<u8>>>> {
    let ids = vec![identity];
    let mut plaintexts = BTreeMap::new();
    for secs in missing.values() {
        for secret_id in secs.keys() {
            if plaintexts.contains_key(secret_id) {
                continue;
            }
            let plain = decrypt_age(&ciphertexts[secret_id], &ids)
                .with_context(|| format!("decrypting {secret_id:?}"))?;
            plaintexts.insert(secret_id.clone(), plain);
        }
    }
    Ok(plaintexts)
}

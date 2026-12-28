use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result, bail};
use kix_format::{
    FORMAT_VERSION, MAX_BUNDLE_BYTES, MAX_SECRET_BYTES, MAX_SOURCE_CT_BYTES, bundle_age_name,
    bundle_index_name, encode_bundle_tar, is_valid_host_name, is_valid_secret_id,
    read_file_bounded,
};
use zeroize::Zeroizing;

use crate::config::{Manifest, Profile};
use crate::crypto::{
    KixCallbacks, decrypt_age, encrypt_age, parse_recipient, parse_single_identity_file,
    sha256_hex, validate_recipient,
};
use crate::index::HostIndex;
use crate::recipients::{
    prepare_init_stamp, refresh_recipients, report_foreign, warn_if_recipients_stale, write_stamp,
};

fn resolve_under(base_dir: Option<&Path>, raw: &str) -> PathBuf {
    let p = Path::new(raw);
    if p.is_relative()
        && let Some(base) = base_dir
    {
        return base.join(p);
    }
    p.to_path_buf()
}

struct HostTarget<'a> {
    profile: &'a Profile,
    pubkey_sha: String,
    need_bundle: bool,
    prev_index: Option<HostIndex>,
    /// Secret ID -> source map key (`seal_source()` string or resolved path).
    secret_keys: Vec<(String, String)>,
}

struct StagedHost {
    host_name: String,
    bundle_write: Option<(PathBuf, Vec<u8>)>,
    index_write: Option<(PathBuf, HostIndex)>,
}

struct SealPlan {
    cache_dir: PathBuf,
    pending_sources: Vec<(String, Vec<u8>)>,
    pending_stamp: Option<Vec<u8>>,
    foreign: Vec<String>,
    hosts: Vec<StagedHost>,
    extra_git_paths: Vec<PathBuf>,
    quiet_if_empty: bool,
}

fn validate_profile(p: &Profile) -> Result<()> {
    if !is_valid_host_name(&p.host_name) {
        bail!("invalid host name {:?}", p.host_name);
    }
    validate_recipient(&p.host_pubkey)
        .with_context(|| format!("validating host {:?} hostPubkey", p.host_name))?;
    for id in p.secrets.keys() {
        if !is_valid_secret_id(id) {
            bail!("invalid secret id {id:?} for host {:?}", p.host_name);
        }
    }
    Ok(())
}

fn validate_profiles(profiles: &[Profile]) -> Result<()> {
    for p in profiles {
        validate_profile(p)?;
    }
    Ok(())
}

fn stage_plan(
    targets: Vec<HostTarget<'_>>,
    cache_dir: &Path,
    ciphertexts: &BTreeMap<String, Vec<u8>>,
    src_hashes: &BTreeMap<String, String>,
    mut plaintexts: BTreeMap<String, Zeroizing<Vec<u8>>>,
    master: &crate::crypto::LoadedIdentity,
    callbacks: &KixCallbacks,
) -> Result<Vec<StagedHost>> {
    let mut needed_sources: BTreeMap<String, String> = BTreeMap::new();
    for t in &targets {
        if t.need_bundle {
            for (id, key) in &t.secret_keys {
                if !plaintexts.contains_key(key) {
                    needed_sources
                        .entry(key.clone())
                        .or_insert_with(|| id.clone());
                }
            }
        }
    }
    if !needed_sources.is_empty() {
        let master_id = master.to_age_identity(callbacks.clone())?;
        let extra = decrypt_once_serial(ciphertexts, &needed_sources, master_id)?;
        plaintexts.extend(extra);
    }

    let mut staged = Vec::with_capacity(targets.len());
    for t in targets {
        let bundle_path = cache_dir.join(bundle_age_name(&t.profile.host_name));
        let index_path = cache_dir.join(bundle_index_name(&t.profile.host_name));

        let mut new_secrets = BTreeMap::new();
        for (id, key) in &t.secret_keys {
            new_secrets.insert(id.clone(), src_hashes[key].clone());
        }

        let (bundle_write, bundle_sha256) = if t.need_bundle {
            let mut entries: BTreeMap<String, &[u8]> = BTreeMap::new();
            for (id, key) in &t.secret_keys {
                let pt = &plaintexts[key];
                if pt.len() > MAX_SECRET_BYTES {
                    bail!("secret {id:?} exceeds maximum allowed size ({MAX_SECRET_BYTES} bytes)");
                }
                entries.insert(id.clone(), pt.as_slice());
            }
            let ct = build_host_bundle(
                &t.profile.host_name,
                &t.profile.host_pubkey,
                &entries,
                callbacks.clone(),
            )?;
            let sha = sha256_hex(&ct);
            (Some((bundle_path, ct)), sha)
        } else {
            let sha = t
                .prev_index
                .as_ref()
                .expect("unchanged host has previous index")
                .bundle_sha256
                .clone();
            (None, sha)
        };

        let new_index = HostIndex {
            version: FORMAT_VERSION,
            host_pubkey_sha256: t.pubkey_sha,
            bundle_sha256,
            secrets: new_secrets,
        };
        let index_changed = t.prev_index.as_ref() != Some(&new_index) || t.need_bundle;
        let index_write = index_changed.then_some((index_path, new_index));

        staged.push(StagedHost {
            host_name: t.profile.host_name.clone(),
            bundle_write,
            index_write,
        });
    }
    Ok(staged)
}

fn commit_plan(plan: SealPlan) -> Result<()> {
    let mut to_add: Vec<PathBuf> = Vec::new();
    for (src_path, reencrypted) in plan.pending_sources {
        crate::edit::write_file_atomic(Path::new(&src_path), &reencrypted, 0o644)
            .with_context(|| format!("writing {src_path:?}"))?;
        eprintln!("kix: re-encrypted {src_path}");
    }
    if let Some(stamp_bytes) = plan.pending_stamp {
        write_stamp(&plan.cache_dir, &stamp_bytes)?;
        to_add.push(plan.cache_dir.join(crate::recipients::STAMP_NAME));
    }

    for sh in plan.hosts {
        let mut wrote = false;
        if let Some((bundle_path, ct)) = sh.bundle_write {
            fs::create_dir_all(&plan.cache_dir)
                .with_context(|| format!("creating cache dir {:?}", plan.cache_dir))?;
            crate::edit::write_file_atomic(&bundle_path, &ct, 0o644)
                .with_context(|| format!("writing {bundle_path:?}"))?;
            to_add.push(bundle_path);
            wrote = true;
        }
        if let Some((index_path, new_index)) = sh.index_write {
            fs::create_dir_all(&plan.cache_dir)
                .with_context(|| format!("creating cache dir {:?}", plan.cache_dir))?;
            new_index.save_atomic(&index_path)?;
            to_add.push(index_path);
        }
        if wrote {
            eprintln!("kix: sealed {}", sh.host_name);
        }
    }

    to_add.extend(plan.extra_git_paths);
    if !to_add.is_empty() {
        git_intent_to_add_many(&plan.cache_dir, &to_add);
        if !plan.quiet_if_empty {
            eprintln!("kix: seal complete");
        }
    } else if !plan.quiet_if_empty {
        eprintln!("kix: seal complete (everything up to date)");
    }
    report_foreign(&plan.foreign);
    Ok(())
}

pub fn run_seal(
    manifest_path: &str,
    old_identity_path: Option<&str>,
    hosts: &[String],
    rekey: bool,
    non_interactive: bool,
) -> Result<()> {
    eprintln!("kix: sealing...");
    let manifest = Manifest::load(manifest_path)?;
    let is_partial = !hosts.is_empty() || manifest.single_host;
    let callbacks = KixCallbacks::new(non_interactive);
    let master = parse_single_identity_file(&manifest.identity, callbacks.clone())
        .context("parsing identity")?;
    let all_profiles = Profile::load_all(&manifest.profiles)?;
    if all_profiles.is_empty() {
        bail!("manifest has no host profiles to seal; run `nix run .#kix-seal`");
    }
    let profiles = crate::config::filter_profiles(all_profiles, hosts)?;

    // Validate recipient syntax before reading or decrypting secrets so invalid
    // entries (e.g. `age1tag1...`) fail immediately without triggering a token touch.
    for r in &manifest.extra_recipients {
        validate_recipient(r).with_context(|| format!("validating extraRecipient {r:?}"))?;
    }
    validate_profiles(&profiles)?;

    let mut ciphertexts: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    for p in &profiles {
        for (id, s) in &p.secrets {
            let src = s.seal_source();
            if ciphertexts.contains_key(src) {
                continue;
            }
            match read_file_bounded(Path::new(src), MAX_SOURCE_CT_BYTES) {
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

    let cache_dir = Path::new(&manifest.cache);
    let refresh = if !is_partial {
        refresh_recipients(
            &manifest,
            &master,
            old_identity_path,
            &profiles,
            &mut ciphertexts,
            callbacks.clone(),
        )?
    } else {
        warn_if_recipients_stale(cache_dir, &manifest, &master);
        crate::recipients::RefreshResult {
            pending_stamp: prepare_init_stamp(cache_dir, &manifest, &master)?,
            ..Default::default()
        }
    };

    let src_hashes: BTreeMap<String, String> = ciphertexts
        .iter()
        .map(|(src, ct)| (src.clone(), sha256_hex(ct)))
        .collect();

    let mut targets = Vec::with_capacity(profiles.len());
    for p in &profiles {
        let index_path = cache_dir.join(bundle_index_name(&p.host_name));
        let bundle_path = cache_dir.join(bundle_age_name(&p.host_name));
        let prev_index = HostIndex::load(&index_path)?;
        let pubkey_sha = sha256_hex(p.host_pubkey.trim().as_bytes());
        let bundle_sha = match read_file_bounded(&bundle_path, MAX_BUNDLE_BYTES) {
            Ok(data) => Some(sha256_hex(&data)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e).with_context(|| format!("reading bundle {bundle_path:?}")),
        };

        let mut need_bundle = rekey
            || prev_index.as_ref().is_none_or(|prev| {
                prev.host_pubkey_sha256 != pubkey_sha
                    || bundle_sha.as_deref() != Some(prev.bundle_sha256.as_str())
                    || prev.secrets.len() != p.secrets.len()
            });

        let secret_keys: Vec<(String, String)> = p
            .secrets
            .iter()
            .map(|(id, s)| (id.clone(), s.seal_source().to_owned()))
            .collect();

        if !need_bundle && let Some(prev) = &prev_index {
            for (id, src) in &secret_keys {
                let src_hash = &src_hashes[src];
                let Some(prev_src) = prev.secrets.get(id) else {
                    need_bundle = true;
                    break;
                };
                if prev_src == src_hash {
                    continue;
                }
                let pure_recipient_rewrite = refresh.reencrypted_sources.contains(src)
                    && refresh.old_src_hashes.get(src) == Some(prev_src);
                if !pure_recipient_rewrite {
                    need_bundle = true;
                    break;
                }
            }
        }

        targets.push(HostTarget {
            profile: p,
            pubkey_sha,
            need_bundle,
            prev_index,
            secret_keys,
        });
    }

    let hosts = stage_plan(
        targets,
        cache_dir,
        &ciphertexts,
        &src_hashes,
        refresh.plaintexts,
        &master,
        &callbacks,
    )?;

    commit_plan(SealPlan {
        cache_dir: cache_dir.to_path_buf(),
        pending_sources: refresh.pending_sources,
        pending_stamp: refresh.pending_stamp,
        foreign: refresh.foreign,
        hosts,
        extra_git_paths: Vec::new(),
        quiet_if_empty: false,
    })
}

/// Re-seals a single just-edited secret into every host bundle that declares it.
/// Anchors relative `cache`/`source_path` to `flake_root`, stages all host
/// writes in memory before touching disk, and reuses the unlocked `master` and
/// `callbacks`.
pub fn seal_in_memory(
    manifest_path: &str,
    flake_root: Option<&Path>,
    target_path: &Path,
    ciphertext: &[u8],
    plaintext: &[u8],
    master: &crate::crypto::LoadedIdentity,
    callbacks: &KixCallbacks,
) -> Result<()> {
    if plaintext.len() > MAX_SECRET_BYTES {
        bail!("secret exceeds maximum allowed size ({MAX_SECRET_BYTES} bytes)");
    }
    let manifest = Manifest::load(manifest_path)?;
    if manifest.profiles.is_empty() {
        bail!("manifest has no host profiles to seal; run `nix run .#kix-seal`");
    }
    let profiles = Profile::load_all(&manifest.profiles)?;
    let cache_dir = resolve_under(flake_root, &manifest.cache);
    let canon_target = fs::canonicalize(target_path).unwrap_or_else(|_| target_path.to_path_buf());
    let target_key = canon_target.to_string_lossy().into_owned();

    let mut ciphertexts: BTreeMap<String, Vec<u8>> = BTreeMap::new();
    let mut src_hashes: BTreeMap<String, String> = BTreeMap::new();
    let mut plaintexts: BTreeMap<String, Zeroizing<Vec<u8>>> = BTreeMap::new();
    ciphertexts.insert(target_key.clone(), ciphertext.to_vec());
    src_hashes.insert(target_key.clone(), sha256_hex(ciphertext));
    plaintexts.insert(target_key.clone(), Zeroizing::new(plaintext.to_vec()));

    let mut targets = Vec::new();
    for p in &profiles {
        let matching_ids: BTreeSet<String> = p
            .secrets
            .iter()
            .filter_map(|(id, s)| {
                let src = resolve_under(flake_root, s.seal_source());
                let canon_src = fs::canonicalize(&src).unwrap_or(src);
                (canon_src == canon_target).then(|| id.clone())
            })
            .collect();
        if matching_ids.is_empty() {
            continue;
        }
        validate_profile(p)?;

        let index_path = cache_dir.join(bundle_index_name(&p.host_name));
        let prev_index = HostIndex::load(&index_path)?;
        let pubkey_sha = sha256_hex(p.host_pubkey.trim().as_bytes());
        if let Some(prev) = &prev_index
            && prev.host_pubkey_sha256 != pubkey_sha
        {
            bail!(
                "host {:?} pubkey changed since last seal; run `nix run .#kix-seal -- --host {}` first",
                p.host_name,
                p.host_name
            );
        }

        let mut secret_keys = Vec::with_capacity(p.secrets.len());
        for (id, s) in &p.secrets {
            if matching_ids.contains(id) {
                secret_keys.push((id.clone(), target_key.clone()));
                continue;
            }
            let src = resolve_under(flake_root, s.seal_source());
            let key = src.to_string_lossy().into_owned();
            if !ciphertexts.contains_key(&key) {
                let data = read_file_bounded(&src, MAX_SOURCE_CT_BYTES)
                    .with_context(|| format!("reading sibling secret {id:?} ({key})"))?;
                src_hashes.insert(key.clone(), sha256_hex(&data));
                ciphertexts.insert(key.clone(), data);
            }
            secret_keys.push((id.clone(), key));
        }

        targets.push(HostTarget {
            profile: p,
            pubkey_sha,
            need_bundle: true,
            prev_index,
            secret_keys,
        });
    }

    warn_if_recipients_stale(&cache_dir, &manifest, master);
    let pending_stamp = prepare_init_stamp(&cache_dir, &manifest, master)?;

    if targets.is_empty() {
        eprintln!(
            "kix: warning: no host references {}; run `nix run .#kix-seal` after declaring it",
            target_path.display()
        );
    }

    let hosts = stage_plan(
        targets,
        &cache_dir,
        &ciphertexts,
        &src_hashes,
        plaintexts,
        master,
        callbacks,
    )?;

    commit_plan(SealPlan {
        cache_dir,
        pending_sources: Vec::new(),
        pending_stamp,
        foreign: Vec::new(),
        hosts,
        extra_git_paths: vec![target_path.to_path_buf()],
        quiet_if_empty: true,
    })
}

/// Best-effort batched `git add -N` restricted to paths inside the current
/// git repository so an outside-repo secret file never prevents cache entries
/// from being registered.
pub fn git_intent_to_add_many(cache_dir: &Path, paths: &[PathBuf]) {
    let repo_root = match std::process::Command::new("git")
        .current_dir(cache_dir)
        .args(["rev-parse", "--show-toplevel"])
        .output()
    {
        Ok(out) if out.status.success() => {
            let s = String::from_utf8_lossy(&out.stdout).trim().to_owned();
            if s.is_empty() {
                return;
            }
            fs::canonicalize(s).ok()
        }
        _ => return,
    };
    let Some(repo_root) = repo_root else {
        return;
    };

    let inside: Vec<PathBuf> = paths
        .iter()
        .filter_map(|p| fs::canonicalize(p).ok())
        .filter(|canon| canon.starts_with(&repo_root))
        .collect();
    if inside.is_empty() {
        return;
    }

    match std::process::Command::new("git")
        .current_dir(&repo_root)
        .args(["add", "-N", "--"])
        .args(&inside)
        .output()
    {
        Ok(out) if out.status.success() => {}
        Ok(out) => eprintln!(
            "kix: warning: git add -N failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => eprintln!("kix: warning: git add -N failed: {e}"),
    }
}

fn build_host_bundle(
    host_name: &str,
    host_pubkey: &str,
    entries: &BTreeMap<String, &[u8]>,
    callbacks: KixCallbacks,
) -> Result<Vec<u8>> {
    let tar = encode_bundle_tar(host_name, entries)
        .map_err(anyhow::Error::msg)
        .with_context(|| format!("encoding bundle tar for host {host_name:?}"))?;
    let recip = parse_recipient(host_pubkey, callbacks)
        .with_context(|| format!("parsing host {host_name:?} recipient"))?;
    encrypt_age(&tar, &[recip]).with_context(|| format!("encrypting bundle for {host_name:?}"))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_under_anchors_relative_paths() {
        let root = Path::new("/repo/flake");
        assert_eq!(
            resolve_under(Some(root), "./secrets/cache"),
            PathBuf::from("/repo/flake/./secrets/cache")
        );
        assert_eq!(
            resolve_under(Some(root), "secrets/foo.age"),
            PathBuf::from("/repo/flake/secrets/foo.age")
        );
        assert_eq!(
            resolve_under(Some(root), "/abs/path.age"),
            PathBuf::from("/abs/path.age")
        );
    }

    #[test]
    fn run_seal_validates_host_pubkey_before_reading_secrets() {
        let dir = tempfile::tempdir().unwrap();
        let admin_key = concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/id.txt");
        let profile = dir.path().join("profile.json");
        let missing = dir.path().join("missing.age");
        fs::write(
            &profile,
            serde_json::json!({
                "hostName": "bad",
                "hostPubkey": "age1tag1qft4tssgvt0ne7tvu3wjmwxn8w2uwggw5drwz8z3y62hcxhzgfyesxc3r77",
                "secrets": { "s": { "file": missing } }
            })
            .to_string(),
        )
        .unwrap();
        let manifest = dir.path().join("manifest.json");
        fs::write(
            &manifest,
            serde_json::json!({
                "identity": admin_key,
                "cache": dir.path().join("cache"),
                "extraRecipients": [],
                "profiles": [profile]
            })
            .to_string(),
        )
        .unwrap();

        let err = run_seal(manifest.to_str().unwrap(), None, &[], false, true)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("validating host \"bad\" hostPubkey"),
            "expected pre-validation error, got: {err}"
        );
    }
}

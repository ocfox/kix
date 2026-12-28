use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use age::{Identity, Recipient};
use anyhow::{Context, Result, bail};
use kix_format::FORMAT_VERSION;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::config::{Manifest, Profile};
use crate::crypto::{
    KixCallbacks, LoadedIdentity, decrypt_age, encrypt_age, parse_recipient,
    parse_single_identity_file,
};

pub use kix_format::STAMP_NAME;

#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Stamp {
    version: u32,
    identity: String,
    #[serde(default)]
    extra_recipients: Vec<String>,
}

fn normalize_extras(iter: impl IntoIterator<Item = impl AsRef<str>>) -> Vec<String> {
    let mut extra: Vec<String> = iter
        .into_iter()
        .map(|r| r.as_ref().trim().to_owned())
        .filter(|r| !r.is_empty())
        .collect();
    extra.sort();
    extra.dedup();
    extra
}

impl Stamp {
    fn new(identity: String, extra_recipients: impl IntoIterator<Item = impl AsRef<str>>) -> Self {
        Self {
            version: FORMAT_VERSION,
            identity,
            extra_recipients: normalize_extras(extra_recipients),
        }
    }

    fn parse(data: &str, path: &Path) -> Result<Self> {
        let mut s: Self =
            serde_json::from_str(data).with_context(|| format!("parsing {path:?}"))?;
        if s.version != FORMAT_VERSION {
            bail!(
                "unsupported recipients stamp version {} in {path:?} (expected {FORMAT_VERSION})",
                s.version
            );
        }
        s.extra_recipients = normalize_extras(s.extra_recipients);
        Ok(s)
    }

    fn to_json_bytes(&self) -> Result<Vec<u8>> {
        let mut json = serde_json::to_vec_pretty(self).context("serializing recipients stamp")?;
        json.push(b'\n');
        Ok(json)
    }
}

/// In-memory recipient refresh plan committed only after host bundle staging succeeds.
#[derive(Default)]
pub struct RefreshResult {
    pub pending_sources: Vec<(String, Vec<u8>)>,
    pub pending_stamp: Option<Vec<u8>>,
    pub foreign: Vec<String>,
    pub reencrypted_sources: BTreeSet<String>,
    pub old_src_hashes: BTreeMap<String, String>,
    pub plaintexts: BTreeMap<String, Zeroizing<Vec<u8>>>,
}

/// Prepares `.recipients.json` in memory when it does not yet exist.
pub fn prepare_init_stamp(
    cache_dir: &Path,
    manifest: &Manifest,
    master: &LoadedIdentity,
) -> Result<Option<Vec<u8>>> {
    let stamp_path = cache_dir.join(STAMP_NAME);
    if stamp_path.exists() {
        return Ok(None);
    }
    let want = Stamp::new(master.stamp_name(), &manifest.extra_recipients);
    Ok(Some(want.to_json_bytes()?))
}

/// Warns (without modifying disk) when `.recipients.json` does not match the current
/// manifest during partial seals (`--host` or `kix-edit --seal`).
pub fn warn_if_recipients_stale(cache_dir: &Path, manifest: &Manifest, master: &LoadedIdentity) {
    let stamp_path = cache_dir.join(STAMP_NAME);
    let Ok(data) = fs::read_to_string(&stamp_path) else {
        return;
    };
    let Ok(have) = Stamp::parse(&data, &stamp_path) else {
        eprintln!("kix: warning: could not parse {stamp_path:?}");
        return;
    };
    let want = Stamp::new(master.stamp_name(), &manifest.extra_recipients);
    if have != want {
        eprintln!(
            "kix: warning: recipient set changed since last full seal; run `nix run .#kix-seal` (without --host)"
        );
    }
}

pub fn write_stamp(cache_dir: &Path, json_bytes: &[u8]) -> Result<()> {
    let stamp_path = cache_dir.join(STAMP_NAME);
    if let Some(parent) = stamp_path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {parent:?}"))?;
    }
    crate::edit::write_file_atomic(&stamp_path, json_bytes, 0o644)
        .with_context(|| format!("writing {stamp_path:?}"))
}

pub fn refresh_recipients(
    manifest: &Manifest,
    master: &LoadedIdentity,
    old_identity_path: Option<&str>,
    profiles: &[Profile],
    ciphertexts: &mut BTreeMap<String, Vec<u8>>,
    callbacks: KixCallbacks,
) -> Result<RefreshResult> {
    let stamp_path = Path::new(&manifest.cache).join(STAMP_NAME);
    let want_stamp = Stamp::new(master.stamp_name(), &manifest.extra_recipients);

    let data = match fs::read_to_string(&stamp_path) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Ok(RefreshResult {
                pending_stamp: Some(want_stamp.to_json_bytes()?),
                ..RefreshResult::default()
            });
        }
        Err(e) => return Err(e).with_context(|| format!("reading {stamp_path:?}")),
    };

    let have = Stamp::parse(&data, &stamp_path)?;
    if have == want_stamp {
        return Ok(RefreshResult::default());
    }

    let (want, recips) = recipient_set(manifest, master, callbacks.clone())?;
    let decrypt_loaded = if have.identity != want.identity {
        let old_path = old_identity_path.filter(|s| !s.is_empty()).ok_or_else(|| {
            anyhow::anyhow!(
                "the source secrets are encrypted to {} but flake.kix.identity is now {}, \
                 so re-encrypting them needs the old identity as well as the new one:\n\n\
                 \x20   nix run .#kix-seal -- --old-identity /path/to/old-identity.txt\n\n\
                 you must still hold the old identity; nothing else can read those files",
                have.identity,
                want.identity
            )
        })?;
        let old_id = parse_single_identity_file(old_path, callbacks.clone())
            .context("parsing --old-identity")?;
        eprintln!(
            "kix: identity rotated from {} to {}, re-encrypting source secrets",
            have.identity, want.identity
        );
        old_id
    } else {
        eprintln!("kix: recipient set changed, re-encrypting source secrets");
        master.clone()
    };

    let decrypt_id = decrypt_loaded.to_age_identity(callbacks.clone())?;
    let fallback_id = if have.identity != want.identity {
        Some(master.to_age_identity(callbacks)?)
    } else {
        None
    };

    let primary = vec![decrypt_id];
    let fallback = fallback_id.map(|id| vec![id]);

    let (plan, foreign) = plan_rewrites(profiles);
    let mut pending_sources: Vec<(String, Vec<u8>)> = Vec::with_capacity(plan.len());
    let mut reencrypted_sources = BTreeSet::new();
    let mut old_src_hashes = BTreeMap::new();
    let mut plaintexts = BTreeMap::new();
    if !plan.is_empty() {
        eprintln!("kix: re-encrypting {} source secret file(s)", plan.len());
        if decrypt_loaded.is_plugin() {
            eprintln!(
                "kix: each file is unwrapped separately; the hardware token may ask for {} confirmation(s)",
                plan.len()
            );
        }
        plaintexts = decrypt_rewrites(&plan, ciphertexts, &primary, fallback.as_deref())?;
        for src_path in &plan {
            let plain = &plaintexts[src_path];
            let reencrypted = encrypt_age(plain, &recips)
                .with_context(|| format!("re-encrypting {src_path:?}"))?;
            let old_hash = crate::crypto::sha256_hex(&ciphertexts[src_path]);
            old_src_hashes.insert(src_path.clone(), old_hash);
            ciphertexts.insert(src_path.clone(), reencrypted.clone());
            reencrypted_sources.insert(src_path.clone());
            pending_sources.push((src_path.clone(), reencrypted));
        }
    }

    report_orphan_sources(manifest.secrets_dir.as_deref(), &plan);
    Ok(RefreshResult {
        pending_sources,
        pending_stamp: Some(want.to_json_bytes()?),
        foreign,
        reencrypted_sources,
        old_src_hashes,
        plaintexts,
    })
}

fn report_orphan_sources(secrets_dir: Option<&str>, rewritten: &[String]) {
    let Some(secrets_dir) = secrets_dir.filter(|s| !s.is_empty()).map(Path::new) else {
        return;
    };
    let Ok(entries) = fs::read_dir(secrets_dir) else {
        return;
    };
    let referenced: BTreeSet<std::path::PathBuf> = rewritten
        .iter()
        .map(|p| fs::canonicalize(p).unwrap_or_else(|_| std::path::PathBuf::from(p)))
        .collect();
    let mut orphans = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() && path.extension().and_then(|e| e.to_str()) == Some("age") {
            let canon = fs::canonicalize(&path).unwrap_or_else(|_| path.clone());
            if !referenced.contains(&canon) {
                orphans.push(path);
            }
        }
    }
    orphans.sort();
    if orphans.is_empty() {
        return;
    }
    eprintln!("kix: warning: unreferenced .age file(s) in {secrets_dir:?} were NOT re-encrypted:");
    for o in orphans {
        eprintln!("  - {}", o.display());
    }
}

fn decrypt_with_fallback(
    ct: &[u8],
    primary: &[Box<dyn Identity + Send + Sync>],
    fallback: Option<&[Box<dyn Identity + Send + Sync>]>,
) -> Result<Zeroizing<Vec<u8>>> {
    match decrypt_age(ct, primary) {
        Ok(plain) => Ok(plain),
        Err(primary_err) => match fallback {
            Some(fb) => match decrypt_age(ct, fb) {
                Ok(plain) => Ok(plain),
                Err(fallback_err) => Err(anyhow::anyhow!(
                    "{primary_err:#}; fallback identity also failed: {fallback_err:#}"
                )),
            },
            None => Err(primary_err),
        },
    }
}

fn recipient_set(
    manifest: &Manifest,
    master: &LoadedIdentity,
    callbacks: KixCallbacks,
) -> Result<(Stamp, Vec<Box<dyn Recipient + Send>>)> {
    let mut recips = vec![master.to_age_recipient(callbacks.clone())?];
    let extras = normalize_extras(&manifest.extra_recipients);
    for trimmed in &extras {
        let r = parse_recipient(trimmed, callbacks.clone())
            .with_context(|| format!("parsing recipient {trimmed:?}"))?;
        recips.push(r);
    }
    let stamp = Stamp::new(master.stamp_name(), extras);
    Ok((stamp, recips))
}

fn plan_rewrites(profiles: &[Profile]) -> (Vec<String>, Vec<String>) {
    let mut paths: BTreeSet<String> = BTreeSet::new();
    let mut foreign: Vec<String> = Vec::new();

    for p in profiles {
        for (id, s) in &p.secrets {
            match s.source_path.as_deref() {
                Some(src) if !src.is_empty() => {
                    paths.insert(src.to_owned());
                }
                _ => foreign.push(format!("{id} ({})", s.file)),
            }
        }
    }

    foreign.sort();
    foreign.dedup();
    (paths.into_iter().collect(), foreign)
}

fn decrypt_rewrites(
    plan: &[String],
    ciphertexts: &BTreeMap<String, Vec<u8>>,
    primary: &[Box<dyn Identity + Send + Sync>],
    fallback: Option<&[Box<dyn Identity + Send + Sync>]>,
) -> Result<BTreeMap<String, Zeroizing<Vec<u8>>>> {
    let mut plaintexts = BTreeMap::new();

    for src_path in plan {
        let ct = ciphertexts
            .get(src_path)
            .ok_or_else(|| anyhow::anyhow!("missing ciphertext for {src_path:?}"))?;
        let plain = decrypt_with_fallback(ct, primary, fallback)
            .with_context(|| format!("decrypting {src_path:?} for re-encryption"))?;
        plaintexts.insert(src_path.clone(), plain);
    }
    Ok(plaintexts)
}

pub fn report_foreign(foreign: &[String]) {
    if foreign.is_empty() {
        return;
    }
    eprintln!(
        "kix: warning: not re-encrypted (outside this flake, so new recipients cannot read them):"
    );
    for f in foreign {
        eprintln!("  - {f}");
    }
}

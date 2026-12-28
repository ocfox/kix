use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use age::{Identity, Recipient};
use anyhow::{Context, Result, bail};
use zeroize::Zeroizing;

use crate::config::{Manifest, Profile};
use crate::crypto::{
    KixCallbacks, LoadedIdentity, decrypt_age, encrypt_age, parse_recipient,
    parse_single_identity_file,
};
use crate::index::{KEY_LEN, MASTER_KEY_NAME, generate_random_key};

pub const STAMP_NAME: &str = ".recipients";

#[derive(Debug, Default, Clone, PartialEq, Eq)]
struct Stamp {
    identity: String,
    extra: Vec<String>,
}

impl Stamp {
    fn format(&self) -> String {
        let mut out = String::new();
        if !self.identity.is_empty() {
            out.push_str(&format!("identity {}\n", self.identity));
        }
        for r in &self.extra {
            out.push_str(&format!("recipient {r}\n"));
        }
        out
    }

    fn parse(data: &str) -> Self {
        let mut s = Stamp::default();
        for line in data.lines() {
            let trimmed = line.trim();
            let Some((name, value)) = trimmed.split_once(' ') else {
                continue;
            };
            match name {
                "identity" => value.clone_into(&mut s.identity),
                "recipient" => s.extra.push(value.to_owned()),
                _ => {}
            }
        }
        s
    }
}

pub struct RefreshResult {
    pub repo_key: Zeroizing<[u8; KEY_LEN]>,
    pub master_written: bool,
    pub stamp_written: bool,
    pub foreign: Vec<String>,
    pub reencrypted_sources: BTreeSet<String>,
}

struct Rewrite {
    source_path: String,
}

/// Loads `cache/.master.age` (creating a fresh `K_repo` on first seal).
pub fn load_or_init_repo_key(
    manifest: &Manifest,
    master: &LoadedIdentity,
    callbacks: KixCallbacks,
) -> Result<(Zeroizing<[u8; KEY_LEN]>, bool)> {
    let master_path = Path::new(&manifest.cache).join(MASTER_KEY_NAME);
    if master_path.exists() {
        let ct = fs::read(&master_path).with_context(|| format!("reading {master_path:?}"))?;
        let id = master.to_age_identity(callbacks)?;
        let plain =
            decrypt_age(&ct, &[id]).with_context(|| format!("decrypting {master_path:?}"))?;
        let key = decode_repo_key(&plain, &master_path)?;
        return Ok((key, false));
    }

    let (_, recips) = recipient_set(manifest, master, callbacks)?;
    let key = generate_random_key().map_err(anyhow::Error::msg)?;
    let ct = encrypt_age(&*key, &recips).context("encrypting repo master key")?;
    if let Some(parent) = master_path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {parent:?}"))?;
    }
    crate::edit::write_file_atomic(&master_path, &ct, 0o644)
        .with_context(|| format!("writing {master_path:?}"))?;
    Ok((key, true))
}

fn decode_repo_key(bytes: &[u8], path: &Path) -> Result<Zeroizing<[u8; KEY_LEN]>> {
    if bytes.len() != KEY_LEN {
        bail!(
            "invalid repo master key length in {path:?}: {} (expected {KEY_LEN})",
            bytes.len()
        );
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(bytes);
    Ok(key)
}

pub fn refresh_recipients(
    manifest: &Manifest,
    master: &LoadedIdentity,
    old_identity_path: Option<&str>,
    profiles: &[Profile],
    ciphertexts: &mut BTreeMap<String, Vec<u8>>,
    callbacks: KixCallbacks,
) -> Result<RefreshResult> {
    let (want, recips) = recipient_set(manifest, master, callbacks.clone())?;
    let stamp_path = Path::new(&manifest.cache).join(STAMP_NAME);
    let master_path = Path::new(&manifest.cache).join(MASTER_KEY_NAME);

    let data = match fs::read_to_string(&stamp_path) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let (repo_key, master_written) = load_or_init_repo_key(manifest, master, callbacks)?;
            write_stamp(&stamp_path, &want)?;
            return Ok(RefreshResult {
                repo_key,
                master_written,
                stamp_written: true,
                foreign: Vec::new(),
                reencrypted_sources: BTreeSet::new(),
            });
        }
        Err(e) => return Err(e).with_context(|| format!("reading {stamp_path:?}")),
    };

    let have = Stamp::parse(&data);
    if have == want {
        let (repo_key, master_written) = load_or_init_repo_key(manifest, master, callbacks)?;
        return Ok(RefreshResult {
            repo_key,
            master_written,
            stamp_written: false,
            foreign: Vec::new(),
            reencrypted_sources: BTreeSet::new(),
        });
    }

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

    // Re-wrap the existing K_repo to the new recipient set so host AEAD blobs
    // and public digests remain untouched (zero service restarts).
    let repo_key = if master_path.exists() {
        let ct = fs::read(&master_path).with_context(|| format!("reading {master_path:?}"))?;
        let plain = decrypt_with_fallback(&ct, &primary, fallback.as_deref())
            .with_context(|| format!("decrypting {master_path:?} for re-encryption"))?;
        decode_repo_key(&plain, &master_path)?
    } else {
        generate_random_key().map_err(anyhow::Error::msg)?
    };
    let new_master_ct =
        encrypt_age(&*repo_key, &recips).context("re-encrypting repo master key")?;
    if let Some(parent) = master_path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {parent:?}"))?;
    }
    crate::edit::write_file_atomic(&master_path, &new_master_ct, 0o644)
        .with_context(|| format!("writing {master_path:?}"))?;

    let (plan, foreign) = plan_rewrites(profiles);
    let mut reencrypted_sources = BTreeSet::new();
    if !plan.is_empty() {
        eprintln!("kix: re-encrypting {} source secret file(s)", plan.len());
        if decrypt_loaded.is_plugin() {
            eprintln!(
                "kix: each file is unwrapped separately; the hardware token may ask for {} confirmation(s)",
                plan.len()
            );
        }
        let plaintexts = decrypt_rewrites(&plan, ciphertexts, &primary, fallback.as_deref())?;
        write_rewrites(&plan, &plaintexts, &recips, ciphertexts)?;
        for r in plan {
            reencrypted_sources.insert(r.source_path);
        }
    }

    write_stamp(&stamp_path, &want)?;
    Ok(RefreshResult {
        repo_key,
        master_written: true,
        stamp_written: true,
        foreign,
        reencrypted_sources,
    })
}

fn decrypt_with_fallback(
    ct: &[u8],
    primary: &[Box<dyn Identity + Send + Sync>],
    fallback: Option<&[Box<dyn Identity + Send + Sync>]>,
) -> Result<Zeroizing<Vec<u8>>> {
    decrypt_age(ct, primary).or_else(|primary_err| {
        fallback
            .and_then(|fb| decrypt_age(ct, fb).ok())
            .ok_or(primary_err)
    })
}

fn recipient_set(
    manifest: &Manifest,
    master: &LoadedIdentity,
    callbacks: KixCallbacks,
) -> Result<(Stamp, Vec<Box<dyn Recipient + Send>>)> {
    let mut recips = vec![master.to_age_recipient(callbacks.clone())?];
    let mut extra = Vec::with_capacity(manifest.extra_recipients.len());
    for name in &manifest.extra_recipients {
        let r = parse_recipient(name, callbacks.clone())
            .with_context(|| format!("parsing recipient {name:?}"))?;
        recips.push(r);
        extra.push(name.clone());
    }
    extra.sort();
    let stamp = Stamp {
        identity: master.stamp_name(),
        extra,
    };
    Ok((stamp, recips))
}

fn plan_rewrites(profiles: &[Profile]) -> (Vec<Rewrite>, Vec<String>) {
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

    let plan = paths
        .into_iter()
        .map(|source_path| Rewrite { source_path })
        .collect();
    (plan, foreign)
}

fn decrypt_rewrites(
    plan: &[Rewrite],
    ciphertexts: &BTreeMap<String, Vec<u8>>,
    primary: &[Box<dyn Identity + Send + Sync>],
    fallback: Option<&[Box<dyn Identity + Send + Sync>]>,
) -> Result<BTreeMap<String, Zeroizing<Vec<u8>>>> {
    let mut plaintexts = BTreeMap::new();

    for r in plan {
        let ct = ciphertexts
            .get(&r.source_path)
            .ok_or_else(|| anyhow::anyhow!("missing ciphertext for {:?}", r.source_path))?;
        let plain = decrypt_with_fallback(ct, primary, fallback)
            .with_context(|| format!("decrypting {:?} for re-encryption", r.source_path))?;
        plaintexts.insert(r.source_path.clone(), plain);
    }
    Ok(plaintexts)
}

fn write_rewrites(
    plan: &[Rewrite],
    plaintexts: &BTreeMap<String, Zeroizing<Vec<u8>>>,
    recips: &[Box<dyn Recipient + Send>],
    ciphertexts: &mut BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    for r in plan {
        let plain = &plaintexts[&r.source_path];
        let reencrypted = encrypt_age(plain, recips)
            .with_context(|| format!("re-encrypting {:?}", r.source_path))?;
        crate::edit::write_file_atomic(Path::new(&r.source_path), &reencrypted, 0o644)
            .with_context(|| format!("writing {:?}", r.source_path))?;
        ciphertexts.insert(r.source_path.clone(), reencrypted);
        eprintln!("kix: re-encrypted {}", r.source_path);
    }
    Ok(())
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

fn write_stamp(path: &Path, stamp: &Stamp) -> Result<()> {
    if stamp.identity.is_empty() {
        bail!("refusing to write empty identity stamp");
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {parent:?}"))?;
    }
    fs::write(path, stamp.format()).with_context(|| format!("writing {path:?}"))?;
    Ok(())
}

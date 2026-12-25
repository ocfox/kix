use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use age::{Identity, Recipient};
use anyhow::{Context, Result, bail};
use zeroize::Zeroizing;

use crate::config::{Manifest, Profile};
use crate::crypto::{
    KixCallbacks, LEGACY_PLUGIN_IDENTITY, LoadedIdentity, PLUGIN_STAMP_PREFIX, decrypt_age,
    encrypt_age, parse_recipient, parse_single_identity_file,
};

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
                "identity" => s.identity = value.to_owned(),
                "recipient" => s.extra.push(value.to_owned()),
                _ => {}
            }
        }
        s
    }
}

struct Rewrite {
    source_path: String,
    secret_ids: Vec<String>,
}

pub fn refresh_recipients(
    manifest: &Manifest,
    master: &LoadedIdentity,
    old_identity_path: Option<&str>,
    profiles: &[Profile],
    ciphertexts: &mut BTreeMap<String, Vec<u8>>,
    callbacks: KixCallbacks,
) -> Result<Vec<String>> {
    let (want, recips) = recipient_set(manifest, master, callbacks.clone())?;
    let stamp_path = Path::new(&manifest.cache).join(STAMP_NAME);

    let data = match fs::read_to_string(&stamp_path) {
        Ok(d) => d,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            write_stamp(&stamp_path, &want)?;
            return Ok(Vec::new());
        }
        Err(e) => return Err(e).with_context(|| format!("reading {:?}", stamp_path)),
    };

    let mut have = Stamp::parse(&data);
    let mut upgraded = false;
    if have.identity == LEGACY_PLUGIN_IDENTITY && want.identity.starts_with(PLUGIN_STAMP_PREFIX) {
        have.identity = want.identity.clone();
        upgraded = true;
    }

    if have == want {
        if upgraded {
            eprintln!("kix: upgrading recipient stamp at {}", stamp_path.display());
            write_stamp(&stamp_path, &want)?;
        }
        return Ok(Vec::new());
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

    let (plan, foreign) = plan_rewrites(profiles);
    if plan.is_empty() {
        write_stamp(&stamp_path, &want)?;
        return Ok(foreign);
    }

    eprintln!("kix: re-encrypting {} source secret file(s)", plan.len());
    if decrypt_loaded.is_plugin() {
        eprintln!(
            "kix: each file is unwrapped separately; the hardware token may ask for {} confirmation(s)",
            plan.len()
        );
    }

    let decrypt_id = decrypt_loaded.to_age_identity(callbacks.clone())?;
    let fallback_id = if have.identity != want.identity {
        Some(master.to_age_identity(callbacks)?)
    } else {
        None
    };

    let plaintexts = decrypt_rewrites(&plan, ciphertexts, decrypt_id, fallback_id)?;
    write_rewrites(&plan, &plaintexts, &recips, ciphertexts)?;
    write_stamp(&stamp_path, &want)?;
    Ok(foreign)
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
    let mut by_path: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut foreign: Vec<String> = Vec::new();

    for p in profiles {
        for (id, s) in &p.secrets {
            match s.source_path.as_deref() {
                Some(src) if !src.is_empty() => {
                    by_path.entry(src.to_owned()).or_default().push(id.clone());
                }
                _ => foreign.push(format!("{id} ({})", s.file)),
            }
        }
    }

    foreign.sort();
    foreign.dedup();

    let plan = by_path
        .into_iter()
        .map(|(source_path, mut secret_ids)| {
            secret_ids.sort();
            secret_ids.dedup();
            Rewrite {
                source_path,
                secret_ids,
            }
        })
        .collect();
    (plan, foreign)
}

fn decrypt_rewrites(
    plan: &[Rewrite],
    ciphertexts: &BTreeMap<String, Vec<u8>>,
    decrypt_id: Box<dyn Identity + Send + Sync>,
    fallback_id: Option<Box<dyn Identity + Send + Sync>>,
) -> Result<BTreeMap<String, Zeroizing<Vec<u8>>>> {
    let primary = vec![decrypt_id];
    let fallback = fallback_id.map(|id| vec![id]);
    let mut plaintexts = BTreeMap::new();

    for r in plan {
        let ct = ciphertexts
            .get(&r.secret_ids[0])
            .ok_or_else(|| anyhow::anyhow!("missing ciphertext for {:?}", r.secret_ids[0]))?;
        let plain = match decrypt_age(ct, &primary) {
            Ok(p) => p,
            Err(primary_err) => {
                if let Some(fb) = &fallback {
                    match decrypt_age(ct, fb) {
                        Ok(p) => p,
                        Err(_) => {
                            return Err(primary_err).with_context(|| {
                                format!("decrypting {:?} for re-encryption", r.source_path)
                            });
                        }
                    }
                } else {
                    return Err(primary_err).with_context(|| {
                        format!("decrypting {:?} for re-encryption", r.source_path)
                    });
                }
            }
        };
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
        for id in &r.secret_ids {
            ciphertexts.insert(id.clone(), reencrypted.clone());
        }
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
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {:?}", parent))?;
    }
    fs::write(path, stamp.format()).with_context(|| format!("writing {:?}", path))?;
    if stamp.identity.is_empty() {
        bail!("refusing to write empty identity stamp");
    }
    Ok(())
}

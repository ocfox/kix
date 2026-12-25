use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};

use crate::config::Profile;
use crate::crypto::cache_entry_name;

pub fn run_check(profile_path: &str) -> Result<()> {
    let p = Profile::load(profile_path)?;
    let mut missing = Vec::new();

    for (id, s) in &p.secrets {
        let original = match fs::read(&s.file) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let target = s.seal_source();
                bail!(
                    "secret {id:?} is declared but {} does not exist:\n\n\
                     \x20   nix run .#kix-edit -- {target}\n\n\
                     an uncommitted file is not in the flake source either, so commit it once created",
                    s.file
                );
            }
            Err(e) => {
                return Err(e).with_context(|| format!("reading secret {id:?} ({})", s.file));
            }
        };

        let sealed_path =
            Path::new(&p.cache_in_store).join(cache_entry_name(id, &original, &p.host_pubkey));
        if !sealed_path.exists() {
            missing.push(sealed_path);
        }
    }

    if !missing.is_empty() {
        eprintln!("kix: missing sealed secrets, run seal first:");
        for m in &missing {
            eprintln!("  - {}", m.display());
        }
        bail!("{} secret(s) not sealed", missing.len());
    }

    eprintln!("kix: check complete");
    Ok(())
}

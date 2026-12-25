use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::Serialize;

use crate::config::{Manifest, Profile};
use crate::crypto::cache_entry_name;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StatusReport {
    cache: String,
    stamp_present: bool,
    hosts: BTreeMap<String, Vec<SecretStatus>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct SecretStatus {
    id: String,
    state: &'static str,
    materialize: bool,
    source: String,
}

/// Read-only status inspection: never touches private keys or plaintext.
pub fn run_status(manifest_path: &str, hosts: &[String], as_json: bool) -> Result<()> {
    let manifest = Manifest::load(manifest_path)?;
    let all_profiles = Profile::load_all(&manifest.profiles)?;
    let profiles: Vec<&Profile> = if hosts.is_empty() {
        all_profiles.iter().collect()
    } else {
        all_profiles
            .iter()
            .filter(|p| hosts.iter().any(|h| h == &p.host_name))
            .collect()
    };

    if !hosts.is_empty() && profiles.is_empty() {
        bail!("no matching host(s) found for {:?}", hosts);
    }

    let stamp_present = Path::new(&manifest.cache)
        .join(crate::recipients::STAMP_NAME)
        .exists();
    let mut report_hosts: BTreeMap<String, Vec<SecretStatus>> = BTreeMap::new();

    for p in profiles {
        let host_dir = Path::new(&manifest.cache).join(&p.host_name);
        let mut items = Vec::new();
        for (id, s) in &p.secrets {
            let src = s.seal_source();
            let state = match fs::read(src) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => "missing_source",
                Err(e) => {
                    return Err(e).with_context(|| format!("reading secret {id:?} ({src})"));
                }
                Ok(ct) => {
                    let expected = host_dir.join(cache_entry_name(id, &ct, &p.host_pubkey));
                    if expected.exists() {
                        "sealed"
                    } else {
                        "needs_seal"
                    }
                }
            };
            items.push(SecretStatus {
                id: id.clone(),
                state,
                materialize: s.materialize,
                source: src.to_owned(),
            });
        }
        report_hosts.insert(p.host_name.clone(), items);
    }

    if as_json {
        let report = StatusReport {
            cache: manifest.cache,
            stamp_present,
            hosts: report_hosts,
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&report).context("serializing status report")?
        );
    } else {
        println!(
            "cache: {} (stamp: {})",
            manifest.cache,
            if stamp_present { "present" } else { "missing" }
        );
        for (host, items) in &report_hosts {
            println!("host: {host}");
            for item in items {
                let kind = if item.materialize {
                    "materialize"
                } else {
                    "credential"
                };
                let hint = match item.state {
                    "missing_source" => format!("  -> run: nix run .#kix-edit -- {}", item.id),
                    "needs_seal" => "  -> run: nix run .#kix-seal".to_owned(),
                    _ => String::new(),
                };
                println!("  {:<28} {:<14} {}{hint}", item.id, item.state, kind);
            }
        }
    }

    Ok(())
}

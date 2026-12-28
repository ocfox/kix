use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::Serialize;

use crate::config::{Manifest, Profile};
use crate::crypto::sha256_hex;
use crate::index::{HostIndex, INDEX_NAME, MASTER_KEY_NAME, host_key_name, secret_blob_name};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StatusReport {
    cache: String,
    stamp_present: bool,
    master_present: bool,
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
        bail!("no matching host(s) found for {hosts:?}");
    }

    let stamp_present = Path::new(&manifest.cache)
        .join(crate::recipients::STAMP_NAME)
        .exists();
    let master_present = Path::new(&manifest.cache).join(MASTER_KEY_NAME).exists();
    let mut report_hosts: BTreeMap<String, Vec<SecretStatus>> = BTreeMap::new();

    for p in profiles {
        let host_dir = Path::new(&manifest.cache).join(&p.host_name);
        let index = HostIndex::load(&host_dir.join(INDEX_NAME))?;
        let key_exists = host_dir.join(host_key_name(&p.host_pubkey)).exists();
        let pubkey_sha = sha256_hex(p.host_pubkey.trim().as_bytes());
        let host_ready = master_present
            && key_exists
            && index
                .as_ref()
                .is_some_and(|i| i.host_pubkey_sha256 == pubkey_sha);

        let mut items = Vec::new();
        for (id, s) in &p.secrets {
            let src = s.seal_source();
            let state = match fs::read(src) {
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => "missing_source",
                Err(e) => {
                    return Err(e).with_context(|| format!("reading secret {id:?} ({src})"));
                }
                Ok(ct) => {
                    let blob_exists = host_dir.join(secret_blob_name(id)).exists();
                    let src_matches = index
                        .as_ref()
                        .and_then(|i| i.secrets.get(id))
                        .is_some_and(|e| e.src == sha256_hex(&ct));
                    if host_ready && blob_exists && src_matches {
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
            master_present,
            hosts: report_hosts,
        };
        println!(
            "{}",
            serde_json::to_string_pretty(&report).context("serializing status report")?
        );
    } else {
        println!(
            "cache: {} (stamp: {}, master: {})",
            manifest.cache,
            if stamp_present { "present" } else { "missing" },
            if master_present { "present" } else { "missing" }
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

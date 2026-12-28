use std::collections::{BTreeMap, HashMap};
use std::path::Path;

use anyhow::{Context, Result};
use serde::Serialize;

use kix_format::{
    MAX_BUNDLE_BYTES, MAX_SOURCE_CT_BYTES, bundle_age_name, bundle_index_name, read_file_bounded,
};

use crate::config::{Manifest, Profile};
use crate::crypto::sha256_hex;
use crate::index::HostIndex;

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
    source: String,
}

/// Read-only status inspection: never touches private keys or plaintext.
pub fn run_status(manifest_path: &str, hosts: &[String], as_json: bool) -> Result<()> {
    let manifest = Manifest::load(manifest_path)?;
    let all_profiles = Profile::load_all(&manifest.profiles)?;
    let profiles = crate::config::filter_profiles(all_profiles, hosts)?;

    let cache_dir = Path::new(&manifest.cache);
    let stamp_present = cache_dir.join(crate::recipients::STAMP_NAME).exists();
    let mut src_hash_cache: HashMap<String, Option<String>> = HashMap::new();
    let mut report_hosts: BTreeMap<String, Vec<SecretStatus>> = BTreeMap::new();

    for p in profiles {
        let index = HostIndex::load(&cache_dir.join(bundle_index_name(&p.host_name)))?;
        let bundle_path = cache_dir.join(bundle_age_name(&p.host_name));
        let bundle_sha = match read_file_bounded(&bundle_path, MAX_BUNDLE_BYTES) {
            Ok(data) => Some(sha256_hex(&data)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e).with_context(|| format!("reading bundle {bundle_path:?}")),
        };
        let pubkey_sha = sha256_hex(p.host_pubkey.trim().as_bytes());
        let host_ready = index.as_ref().is_some_and(|i| {
            i.host_pubkey_sha256 == pubkey_sha
                && bundle_sha.as_deref() == Some(i.bundle_sha256.as_str())
        });

        let mut items = Vec::new();
        for (id, s) in &p.secrets {
            let src = s.seal_source();
            let cached_hash = if let Some(h) = src_hash_cache.get(src) {
                h.clone()
            } else {
                let computed = match read_file_bounded(Path::new(src), MAX_SOURCE_CT_BYTES) {
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                    Err(e) => {
                        return Err(e).with_context(|| format!("reading secret {id:?} ({src})"));
                    }
                    Ok(ct) => Some(sha256_hex(&ct)),
                };
                src_hash_cache.insert(src.to_owned(), computed.clone());
                computed
            };

            let state = match cached_hash {
                None => "missing_source",
                Some(src_sha) => {
                    let src_matches = index
                        .as_ref()
                        .and_then(|i| i.secrets.get(id))
                        .is_some_and(|recorded| recorded == &src_sha);
                    if host_ready && src_matches {
                        "sealed"
                    } else {
                        "needs_seal"
                    }
                }
            };
            items.push(SecretStatus {
                id: id.clone(),
                state,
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
            if stamp_present { "present" } else { "missing" },
        );
        for (host, items) in &report_hosts {
            println!("host: {host}");
            for item in items {
                let hint = match item.state {
                    "missing_source" => format!("  -> run: nix run .#kix-edit -- {}", item.id),
                    "needs_seal" => "  -> run: nix run .#kix-seal".to_owned(),
                    _ => String::new(),
                };
                println!("  {:<28} {:<14}{hint}", item.id, item.state);
            }
        }
    }

    Ok(())
}

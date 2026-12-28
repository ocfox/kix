//! Public `.index.json` persistence and re-exports from `kix-format`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
pub use kix_format::{
    FORMAT_VERSION, INDEX_NAME, KEY_LEN, MASTER_KEY_NAME, PLUGIN_HOST_KEY_NAME, PQ_HOST_KEY_NAME,
    compute_digest, derive_commit_key, derive_host_key, encapsulate_host_key, encode_age_envelope,
    encrypt_blob, generate_random_key, parse_pq_recipient, secret_blob_name,
};
use serde::{Deserialize, Serialize};

pub fn host_key_name(host_pubkey: &str) -> &'static str {
    if host_pubkey.trim().starts_with("age1pq1") {
        PQ_HOST_KEY_NAME
    } else {
        PLUGIN_HOST_KEY_NAME
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostIndex {
    pub version: u32,
    pub epoch: u32,
    pub host_pubkey_sha256: String,
    #[serde(default)]
    pub secrets: BTreeMap<String, IndexEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IndexEntry {
    /// SHA-256 hex of the source `.age` ciphertext (matches Nix `builtins.hashFile "sha256"`).
    pub src: String,
    /// Host-keyed HMAC-SHA256 hex of the plaintext (stable across admin recipient rotations).
    pub digest: String,
}

impl HostIndex {
    pub fn load(path: &Path) -> Result<Option<Self>> {
        let data = match fs::read_to_string(path) {
            Ok(d) => d,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e).with_context(|| format!("reading index {path:?}")),
        };
        let idx: Self =
            serde_json::from_str(&data).with_context(|| format!("parsing index {path:?}"))?;
        if idx.version != FORMAT_VERSION {
            bail!(
                "unsupported cache index version {} in {path:?} (expected {FORMAT_VERSION})",
                idx.version
            );
        }
        Ok(Some(idx))
    }

    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        let mut json = serde_json::to_vec_pretty(self).context("serializing cache index")?;
        json.push(b'\n');
        crate::edit::write_file_atomic(path, &json, 0o644)
    }
}

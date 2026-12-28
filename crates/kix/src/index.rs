//! Public per-host `<host>.json` metadata persistence.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use kix_format::{FORMAT_VERSION, is_sha256_hex, is_valid_secret_id};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostIndex {
    pub version: u32,
    pub host_pubkey_sha256: String,
    pub bundle_sha256: String,
    /// Map from secret ID to SHA-256 hex of its source `.age` ciphertext.
    #[serde(default)]
    pub secrets: BTreeMap<String, String>,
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
        if !is_sha256_hex(&idx.host_pubkey_sha256) {
            bail!("invalid hostPubkeySha256 in {path:?}");
        }
        if !is_sha256_hex(&idx.bundle_sha256) {
            bail!("invalid bundleSha256 in {path:?}");
        }
        for (id, src) in &idx.secrets {
            if !is_valid_secret_id(id) {
                bail!("invalid secret id {id:?} in {path:?}");
            }
            if !is_sha256_hex(src) {
                bail!("invalid source SHA-256 for secret {id:?} in {path:?}");
            }
        }
        Ok(Some(idx))
    }

    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        let mut json = serde_json::to_vec_pretty(self).context("serializing cache index")?;
        json.push(b'\n');
        crate::edit::write_file_atomic(path, &json, 0o644)
    }
}

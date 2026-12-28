use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Manifest {
    pub identity: String,
    pub cache: String,
    #[serde(default)]
    pub extra_recipients: Vec<String>,
    #[serde(default)]
    pub profiles: Vec<String>,
}

impl Manifest {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let data =
            fs::read_to_string(path).with_context(|| format!("reading manifest {path:?}"))?;
        serde_json::from_str(&data).with_context(|| format!("parsing manifest {path:?}"))
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    pub host_name: String,
    pub host_pubkey: String,
    #[serde(default)]
    pub host_keys: Vec<HostKey>,
    #[serde(default)]
    pub cache_in_store: String,
    #[serde(default)]
    pub secrets: BTreeMap<String, Secret>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct HostKey {
    pub path: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Secret {
    #[serde(default)]
    pub file: String,
    #[serde(default)]
    pub source_path: Option<String>,
    #[serde(default = "default_true")]
    pub credential: bool,
    #[serde(default)]
    pub materialize: bool,
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default = "default_root")]
    pub owner: String,
    #[serde(default = "default_root")]
    pub group: String,
    #[serde(default)]
    pub path: String,
}

fn default_true() -> bool {
    true
}

fn default_mode() -> String {
    "0400".to_owned()
}

fn default_root() -> String {
    "root".to_owned()
}

impl Secret {
    /// Working-tree copy when inside the flake, falling back to `file`.
    pub fn seal_source(&self) -> &str {
        match self.source_path.as_deref() {
            Some(s) if !s.is_empty() => s,
            _ => &self.file,
        }
    }
}

impl Profile {
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let data = fs::read_to_string(path).with_context(|| format!("reading profile {path:?}"))?;
        serde_json::from_str(&data).with_context(|| format!("parsing profile {path:?}"))
    }

    pub fn load_all(paths: &[String]) -> Result<Vec<Self>> {
        paths.iter().map(Self::load).collect()
    }
}

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use serde::Deserialize;

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Manifest {
    pub identity: String,
    pub cache: String,
    #[serde(default)]
    pub secrets_dir: Option<String>,
    #[serde(default)]
    pub extra_recipients: Vec<String>,
    #[serde(default)]
    pub profiles: Vec<String>,
    #[serde(default)]
    pub single_host: bool,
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
    pub secrets: BTreeMap<String, Secret>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Secret {
    #[serde(default)]
    pub file: String,
    #[serde(default)]
    pub source_path: Option<String>,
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
        let profiles: Vec<Self> = paths.iter().map(Self::load).collect::<Result<_>>()?;
        let mut seen = std::collections::BTreeSet::new();
        for p in &profiles {
            if !seen.insert(&p.host_name) {
                bail!(
                    "duplicate networking.hostName {:?} across host profiles",
                    p.host_name
                );
            }
        }
        Ok(profiles)
    }
}

/// Filters `all` to the requested host names, failing if any requested host is unknown.
pub fn filter_profiles(all: Vec<Profile>, hosts: &[String]) -> Result<Vec<Profile>> {
    if hosts.is_empty() {
        return Ok(all);
    }
    let missing: Vec<&str> = hosts
        .iter()
        .filter(|h| !all.iter().any(|p| &p.host_name == *h))
        .map(String::as_str)
        .collect();
    if !missing.is_empty() {
        bail!("unknown host(s): {}", missing.join(", "));
    }
    Ok(all
        .into_iter()
        .filter(|p| hosts.iter().any(|h| h == &p.host_name))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_duplicate_host_names() {
        let dir = tempfile::tempdir().unwrap();
        let p1 = dir.path().join("a.json");
        let p2 = dir.path().join("b.json");
        let body = r#"{"hostName":"dup","hostPubkey":"age1pq1x","secrets":{}}"#;
        fs::write(&p1, body).unwrap();
        fs::write(&p2, body).unwrap();
        let err = Profile::load_all(&[
            p1.to_string_lossy().into_owned(),
            p2.to_string_lossy().into_owned(),
        ])
        .unwrap_err();
        assert!(err.to_string().contains("duplicate networking.hostName"));
    }
}

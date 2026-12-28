//! kix v3 single-KEM dual-layer AEAD cache container and public index codec.
//!
//! Layout per host in `<cache>/<host>/`:
//! - `.key.age`: 1× PQ/plugin age ciphertext wrapping `epoch_le_u32 || k_host[32]`
//! - `<id>.kix`: `KIX3 | epoch(4 LE) | nonce(24) | XChaCha20-Poly1305(pt) | tag(16)`
//! - `.index.json`: public `{ version, epoch, hostPubkeySha256, secrets: { id: { src, digest } } }`
//!
//! Per repo in `<cache>/`:
//! - `.master.age`: wraps the 32-byte `K_repo` encrypted to `identity + extraRecipients`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::Zeroizing;

pub const FORMAT_VERSION: u32 = 3;
pub const MAGIC: &[u8; 4] = b"KIX3";
pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;
pub const HEADER_LEN: usize = MAGIC.len() + 4 + NONCE_LEN;
pub const ENVELOPE_LEN: usize = 4 + KEY_LEN;

pub const MASTER_KEY_NAME: &str = ".master.age";
pub const HOST_KEY_NAME: &str = ".key.age";
pub const INDEX_NAME: &str = ".index.json";

type HmacSha256 = Hmac<Sha256>;

pub fn secret_blob_name(id: &str) -> String {
    format!("{id}.kix")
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

    pub fn load_required(path: &Path) -> Result<Self> {
        Self::load(path)?
            .ok_or_else(|| anyhow!("missing cache index {path:?}; run `kix seal` first"))
    }

    pub fn save_atomic(&self, path: &Path) -> Result<()> {
        let mut json = serde_json::to_vec_pretty(self).context("serializing cache index")?;
        json.push(b'\n');
        crate::edit::write_file_atomic(path, &json, 0o644)
    }
}

pub fn generate_random_key() -> Result<Zeroizing<[u8; KEY_LEN]>> {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    getrandom::fill(&mut *key).map_err(|e| anyhow!("generating random key: {e}"))?;
    Ok(key)
}

fn hkdf_derive(ikm: &[u8; KEY_LEN], info: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
    let hk = Hkdf::<Sha256>::new(None, ikm);
    let mut out = Zeroizing::new([0u8; KEY_LEN]);
    hk.expand(info, &mut *out)
        .expect("32-byte HKDF-SHA256 output is always valid");
    out
}

pub fn derive_host_key(
    repo_key: &[u8; KEY_LEN],
    host: &str,
    epoch: u32,
) -> Zeroizing<[u8; KEY_LEN]> {
    let mut info = Vec::with_capacity(16 + host.len() + 4);
    info.extend_from_slice(b"kix-v3-host\0");
    info.extend_from_slice(host.as_bytes());
    info.push(0);
    info.extend_from_slice(&epoch.to_le_bytes());
    hkdf_derive(repo_key, &info)
}

pub fn derive_commit_key(repo_key: &[u8; KEY_LEN], host: &str) -> Zeroizing<[u8; KEY_LEN]> {
    let mut info = Vec::with_capacity(16 + host.len());
    info.extend_from_slice(b"kix-v3-commit\0");
    info.extend_from_slice(host.as_bytes());
    hkdf_derive(repo_key, &info)
}

fn derive_secret_key(
    host_key: &[u8; KEY_LEN],
    host: &str,
    secret_id: &str,
    epoch: u32,
) -> Zeroizing<[u8; KEY_LEN]> {
    let mut info = Vec::with_capacity(20 + host.len() + secret_id.len() + 4);
    info.extend_from_slice(b"kix-v3-secret\0");
    info.extend_from_slice(host.as_bytes());
    info.push(0);
    info.extend_from_slice(secret_id.as_bytes());
    info.push(0);
    info.extend_from_slice(&epoch.to_le_bytes());
    hkdf_derive(host_key, &info)
}

fn build_aad(host: &str, secret_id: &str, epoch: u32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(12 + host.len() + secret_id.len() + 4);
    aad.extend_from_slice(b"kix-v3\0");
    aad.extend_from_slice(host.as_bytes());
    aad.push(0);
    aad.extend_from_slice(secret_id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(&epoch.to_le_bytes());
    aad
}

/// Computes a host-scoped keyed commitment over `plaintext` that remains
/// invariant across admin identity and `extraRecipients` rotations.
pub fn compute_digest(
    commit_key: &[u8; KEY_LEN],
    host: &str,
    secret_id: &str,
    plaintext: &[u8],
) -> String {
    let mut mac = <HmacSha256 as HmacKeyInit>::new_from_slice(commit_key)
        .expect("HMAC-SHA256 accepts 32-byte key");
    mac.update(b"kix-v3-digest\0");
    mac.update(host.as_bytes());
    mac.update(b"\0");
    mac.update(secret_id.as_bytes());
    mac.update(b"\0");
    mac.update(plaintext);
    hex::encode(mac.finalize().into_bytes())
}

pub fn encode_host_envelope(epoch: u32, host_key: &[u8; KEY_LEN]) -> Zeroizing<[u8; ENVELOPE_LEN]> {
    let mut buf = Zeroizing::new([0u8; ENVELOPE_LEN]);
    buf[..4].copy_from_slice(&epoch.to_le_bytes());
    buf[4..].copy_from_slice(host_key);
    buf
}

pub fn decode_host_envelope(data: &[u8]) -> Result<(u32, Zeroizing<[u8; KEY_LEN]>)> {
    if data.len() != ENVELOPE_LEN {
        bail!(
            "invalid host key envelope length {} (expected {ENVELOPE_LEN})",
            data.len()
        );
    }
    let epoch = u32::from_le_bytes(data[..4].try_into().expect("4-byte epoch"));
    if epoch == 0 {
        bail!("invalid host key envelope epoch 0");
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&data[4..]);
    Ok((epoch, key))
}

pub fn encrypt_blob(
    host_key: &[u8; KEY_LEN],
    host: &str,
    secret_id: &str,
    epoch: u32,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let sk = derive_secret_key(host_key, host, secret_id, epoch);
    let cipher = XChaCha20Poly1305::new(&Key::from(*sk));
    let mut nonce_bytes = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce_bytes).map_err(|e| anyhow!("generating nonce: {e}"))?;
    let aad = build_aad(host, secret_id, epoch);
    let ct = cipher
        .encrypt(
            &XNonce::from(nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| anyhow!("encrypting v3 blob for {secret_id:?}"))?;

    let mut out = Vec::with_capacity(HEADER_LEN + ct.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&epoch.to_le_bytes());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn decrypt_blob(
    host_key: &[u8; KEY_LEN],
    host: &str,
    secret_id: &str,
    expected_epoch: u32,
    blob: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    if blob.len() < HEADER_LEN + TAG_LEN {
        bail!("truncated v3 blob for {secret_id:?} ({} bytes)", blob.len());
    }
    if &blob[..4] != MAGIC {
        bail!("invalid v3 blob magic for {secret_id:?}");
    }
    let epoch = u32::from_le_bytes(blob[4..8].try_into().expect("4-byte epoch"));
    if epoch != expected_epoch {
        bail!("v3 blob epoch mismatch for {secret_id:?} (got {epoch}, expected {expected_epoch})");
    }
    let nonce_bytes: [u8; NONCE_LEN] = blob[8..HEADER_LEN].try_into().expect("24-byte nonce");
    let nonce = XNonce::from(nonce_bytes);
    let ct = &blob[HEADER_LEN..];

    let sk = derive_secret_key(host_key, host, secret_id, epoch);
    let cipher = XChaCha20Poly1305::new(&Key::from(*sk));
    let aad = build_aad(host, secret_id, epoch);
    let plain = cipher
        .decrypt(&nonce, Payload { msg: ct, aad: &aad })
        .map_err(|_| anyhow!("AEAD authentication failed for {secret_id:?} on host {host:?}"))?;
    Ok(Zeroizing::new(plain))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blob_round_trip_and_overhead() {
        let repo = [7u8; KEY_LEN];
        let hk = derive_host_key(&repo, "node1", 1);
        let pt = b"super-secret-value";
        let blob = encrypt_blob(&hk, "node1", "restic", 1, pt).unwrap();
        assert_eq!(blob.len(), pt.len() + HEADER_LEN + TAG_LEN);
        let dec = decrypt_blob(&hk, "node1", "restic", 1, &blob).unwrap();
        assert_eq!(&*dec, pt);
    }

    #[test]
    fn blob_rejects_swap_and_tamper() {
        let repo = [9u8; KEY_LEN];
        let hk = derive_host_key(&repo, "node1", 1);
        let mut blob = encrypt_blob(&hk, "node1", "db", 1, b"pw").unwrap();

        assert!(decrypt_blob(&hk, "node1", "jwt", 1, &blob).is_err());
        assert!(decrypt_blob(&hk, "node2", "db", 1, &blob).is_err());
        assert!(decrypt_blob(&hk, "node1", "db", 2, &blob).is_err());

        let last = blob.len() - 1;
        blob[last] ^= 1;
        assert!(decrypt_blob(&hk, "node1", "db", 1, &blob).is_err());
    }

    #[test]
    fn keys_and_digests_are_domain_separated() {
        let repo = [1u8; KEY_LEN];
        let hk1 = derive_host_key(&repo, "a", 1);
        let hk2 = derive_host_key(&repo, "a", 2);
        let hkb = derive_host_key(&repo, "b", 1);
        let ck = derive_commit_key(&repo, "a");
        assert_ne!(*hk1, *hk2);
        assert_ne!(*hk1, *hkb);
        assert_ne!(*hk1, *ck);

        let d1 = compute_digest(&ck, "a", "s", b"val");
        let d2 = compute_digest(&ck, "a", "s", b"val");
        let d3 = compute_digest(&ck, "a", "s", b"val2");
        assert_eq!(d1, d2);
        assert_ne!(d1, d3);
        assert_eq!(d1.len(), 64);
    }

    #[test]
    fn host_envelope_round_trip() {
        let hk = [0xab; KEY_LEN];
        let enc = encode_host_envelope(3, &hk);
        let (epoch, dec) = decode_host_envelope(&*enc).unwrap();
        assert_eq!(epoch, 3);
        assert_eq!(*dec, hk);
        assert!(decode_host_envelope(&[0u8; 4]).is_err());
        let zero_epoch = encode_host_envelope(0, &hk);
        assert!(decode_host_envelope(&*zero_epoch).is_err());
    }
}

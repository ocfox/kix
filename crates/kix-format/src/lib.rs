//! Minimal `kix` v3 wire format:
//! - `KIXK` host key envelope (software PQ): `KIXK | epoch(4 LE) | xwing_ct(1120) | nonce(24) | XChaCha20-Poly1305(k_host[32]) | tag(16)`
//! - `KIX3` secret blob: `KIX3 | epoch(4 LE) | nonce(24) | XChaCha20-Poly1305(pt) | tag(16)`
//!
//! Zero dependencies on `age`, `hpke`, `serde`, `clap`, `anyhow`, or `tempfile`.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit as HmacKeyInit, Mac};
use kem::TryDecapsulate;
use sha2::{Digest, Sha256};
use x_wing::{
    CIPHERTEXT_SIZE, Ciphertext, DECAPSULATION_KEY_SIZE, DecapsulationKeyRejectNonContrib,
    ENCAPSULATION_RANDOMNESS_SIZE, EncapsulationKey,
};
use zeroize::Zeroizing;

pub const FORMAT_VERSION: u32 = 3;
pub const BLOB_MAGIC: &[u8; 4] = b"KIX3";
pub const ENV_MAGIC: &[u8; 4] = b"KIXK";

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;
pub const TAG_LEN: usize = 16;
pub const BLOB_HEADER_LEN: usize = BLOB_MAGIC.len() + 4 + NONCE_LEN;
pub const ENV_HEADER_LEN: usize = ENV_MAGIC.len() + 4 + CIPHERTEXT_SIZE + NONCE_LEN;
pub const ENV_TOTAL_LEN: usize = ENV_HEADER_LEN + KEY_LEN + TAG_LEN;
pub const AGE_ENVELOPE_LEN: usize = 4 + KEY_LEN;

pub const MASTER_KEY_NAME: &str = ".master.age";
pub const PQ_HOST_KEY_NAME: &str = ".key.kix";
pub const PLUGIN_HOST_KEY_NAME: &str = ".key.age";
pub const INDEX_NAME: &str = ".index.json";

type HmacSha256 = Hmac<Sha256>;

pub fn secret_blob_name(id: &str) -> String {
    format!("{id}.kix")
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

pub fn generate_random_key() -> Result<Zeroizing<[u8; KEY_LEN]>, String> {
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    getrandom::fill(&mut *key).map_err(|e| format!("generating random key: {e}"))?;
    Ok(key)
}

fn hkdf_derive(ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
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

fn derive_env_key(shared_secret: &[u8], host: &str, epoch: u32) -> Zeroizing<[u8; KEY_LEN]> {
    let mut info = Vec::with_capacity(20 + host.len() + 4);
    info.extend_from_slice(b"kix-v3-host-env\0");
    info.extend_from_slice(host.as_bytes());
    info.push(0);
    info.extend_from_slice(&epoch.to_le_bytes());
    hkdf_derive(shared_secret, &info)
}

fn build_blob_aad(host: &str, secret_id: &str, epoch: u32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(12 + host.len() + secret_id.len() + 4);
    aad.extend_from_slice(b"kix-v3\0");
    aad.extend_from_slice(host.as_bytes());
    aad.push(0);
    aad.extend_from_slice(secret_id.as_bytes());
    aad.push(0);
    aad.extend_from_slice(&epoch.to_le_bytes());
    aad
}

fn build_env_aad(host: &str, epoch: u32) -> Vec<u8> {
    let mut aad = Vec::with_capacity(16 + host.len() + 4);
    aad.extend_from_slice(b"kix-v3-env\0");
    aad.extend_from_slice(host.as_bytes());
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

pub fn encode_age_envelope(
    epoch: u32,
    host_key: &[u8; KEY_LEN],
) -> Zeroizing<[u8; AGE_ENVELOPE_LEN]> {
    let mut buf = Zeroizing::new([0u8; AGE_ENVELOPE_LEN]);
    buf[..4].copy_from_slice(&epoch.to_le_bytes());
    buf[4..].copy_from_slice(host_key);
    buf
}

pub fn decode_age_envelope(data: &[u8]) -> Result<(u32, Zeroizing<[u8; KEY_LEN]>), String> {
    if data.len() != AGE_ENVELOPE_LEN {
        return Err(format!(
            "invalid host key envelope length {} (expected {AGE_ENVELOPE_LEN})",
            data.len()
        ));
    }
    let epoch = u32::from_le_bytes(data[..4].try_into().expect("4-byte epoch"));
    if epoch == 0 {
        return Err("invalid host key envelope epoch 0".to_owned());
    }
    let mut key = Zeroizing::new([0u8; KEY_LEN]);
    key.copy_from_slice(&data[4..]);
    Ok((epoch, key))
}

/// BIP-173 Bech32 without the 90-character length limit (required for `age1pq1...`).
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Bech32Long {}

impl bech32::Checksum for Bech32Long {
    type MidstateRepr = <bech32::Bech32 as bech32::Checksum>::MidstateRepr;
    type CorrectionField = <bech32::Bech32 as bech32::Checksum>::CorrectionField;
    const ROOT_GENERATOR: Self::CorrectionField = bech32::Bech32::ROOT_GENERATOR;
    const ROOT_EXPONENTS: core::ops::RangeInclusive<usize> = bech32::Bech32::ROOT_EXPONENTS;
    const CODE_LENGTH: usize = usize::MAX;
    const CHECKSUM_LENGTH: usize = bech32::Bech32::CHECKSUM_LENGTH;
    const GENERATOR_SH: [Self::MidstateRepr; 5] = bech32::Bech32::GENERATOR_SH;
    const TARGET_RESIDUE: Self::MidstateRepr = bech32::Bech32::TARGET_RESIDUE;
}

fn decode_bech32_long(s: &str) -> Result<(bech32::Hrp, Vec<u8>), String> {
    let parsed = bech32::primitives::decode::CheckedHrpstring::new::<Bech32Long>(s)
        .map_err(|e| format!("invalid bech32 encoding: {e}"))?;
    parsed
        .validate_segwit_padding()
        .map_err(|_| "invalid bech32 padding".to_owned())?;
    Ok((parsed.hrp(), parsed.byte_iter().collect()))
}

/// Parses an `age1pq1...` recipient directly into an X-Wing encapsulation key.
pub fn parse_pq_recipient(s: &str) -> Result<EncapsulationKey, String> {
    let s = s.trim();
    let (hrp, bytes) = decode_bech32_long(s)?;
    if hrp.as_str() != "age1pq" {
        return Err(format!(
            "expected age1pq recipient HRP, got {}",
            hrp.as_str()
        ));
    }
    EncapsulationKey::try_from(bytes.as_slice())
        .map_err(|_| "invalid X-Wing encapsulation key".to_owned())
}

/// Parses an `AGE-SECRET-KEY-PQ-1...` identity line into a non-contributory-checking X-Wing key.
pub fn parse_pq_identity_line(s: &str) -> Result<DecapsulationKeyRejectNonContrib, String> {
    let s = s.trim();
    let (hrp, raw) = decode_bech32_long(s)?;
    let bytes = Zeroizing::new(raw);
    if !hrp.as_str().eq_ignore_ascii_case("age-secret-key-pq-") {
        return Err(format!(
            "expected AGE-SECRET-KEY-PQ- identity HRP, got {}",
            hrp.as_str()
        ));
    }
    if bytes.len() != DECAPSULATION_KEY_SIZE {
        return Err(format!(
            "invalid PQ identity length {} (expected {DECAPSULATION_KEY_SIZE})",
            bytes.len()
        ));
    }
    let mut sk = Zeroizing::new([0u8; DECAPSULATION_KEY_SIZE]);
    sk.copy_from_slice(&bytes);
    Ok(DecapsulationKeyRejectNonContrib::from(*sk))
}

/// Parses all `AGE-SECRET-KEY-PQ-1...` identities in a key file.
pub fn parse_pq_identity_file_bytes(
    data: &[u8],
) -> Result<Vec<DecapsulationKeyRejectNonContrib>, String> {
    if data.starts_with(b"-----BEGIN") {
        return Err("SSH host keys are not supported in kix; use age-keygen -pq".to_owned());
    }
    let text = std::str::from_utf8(data).map_err(|_| "host key is not valid UTF-8".to_owned())?;
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        out.push(parse_pq_identity_line(line)?);
    }
    if out.is_empty() {
        return Err("no PQ identities found in host key file".to_owned());
    }
    Ok(out)
}

/// Seals `host_key` into a 1200-byte binary `KIXK` X-Wing envelope (zero `age`/`hpke` overhead).
pub fn encapsulate_host_key(
    recipient: &EncapsulationKey,
    host: &str,
    epoch: u32,
    host_key: &[u8; KEY_LEN],
) -> Result<Vec<u8>, String> {
    let mut randomness = Zeroizing::new([0u8; ENCAPSULATION_RANDOMNESS_SIZE]);
    getrandom::fill(&mut *randomness).map_err(|e| format!("generating KEM randomness: {e}"))?;
    let (ct, ss) = recipient.encapsulate_deterministic((&*randomness).into());
    let env_key = derive_env_key(ss.as_slice(), host, epoch);

    let mut nonce_bytes = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce_bytes).map_err(|e| format!("generating envelope nonce: {e}"))?;
    let aad = build_env_aad(host, epoch);
    let cipher = XChaCha20Poly1305::new(&Key::from(*env_key));
    let sealed = cipher
        .encrypt(
            &XNonce::from(nonce_bytes),
            Payload {
                msg: host_key,
                aad: &aad,
            },
        )
        .map_err(|_| "encrypting host key envelope".to_owned())?;

    let mut out = Vec::with_capacity(ENV_TOTAL_LEN);
    out.extend_from_slice(ENV_MAGIC);
    out.extend_from_slice(&epoch.to_le_bytes());
    out.extend_from_slice(ct.as_slice());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&sealed);
    Ok(out)
}

/// Unseals a 1200-byte binary `KIXK` X-Wing envelope directly with `x-wing`.
pub fn decapsulate_host_key(
    identities: &[DecapsulationKeyRejectNonContrib],
    host: &str,
    expected_epoch: u32,
    envelope: &[u8],
) -> Result<(u32, Zeroizing<[u8; KEY_LEN]>), String> {
    if envelope.len() != ENV_TOTAL_LEN {
        return Err(format!(
            "invalid KIXK envelope length {} (expected {ENV_TOTAL_LEN})",
            envelope.len()
        ));
    }
    if &envelope[..4] != ENV_MAGIC {
        return Err("invalid KIXK envelope magic".to_owned());
    }
    let epoch = u32::from_le_bytes(envelope[4..8].try_into().expect("4-byte epoch"));
    if epoch == 0 || epoch != expected_epoch {
        return Err(format!(
            "KIXK envelope epoch mismatch (got {epoch}, expected {expected_epoch})"
        ));
    }
    let ct_bytes: [u8; CIPHERTEXT_SIZE] = envelope[8..8 + CIPHERTEXT_SIZE]
        .try_into()
        .expect("1120-byte X-Wing ciphertext");
    let ct = Ciphertext::from(ct_bytes);
    let nonce_bytes: [u8; NONCE_LEN] = envelope[8 + CIPHERTEXT_SIZE..ENV_HEADER_LEN]
        .try_into()
        .expect("24-byte nonce");
    let sealed = &envelope[ENV_HEADER_LEN..];
    let aad = build_env_aad(host, epoch);

    for id in identities {
        let Ok(ss) = id.try_decapsulate(&ct) else {
            continue;
        };
        let env_key = derive_env_key(ss.as_slice(), host, epoch);
        let cipher = XChaCha20Poly1305::new(&Key::from(*env_key));
        if let Ok(plain) = cipher.decrypt(
            &XNonce::from(nonce_bytes),
            Payload {
                msg: sealed,
                aad: &aad,
            },
        ) {
            let plain = Zeroizing::new(plain);
            if plain.len() == KEY_LEN {
                let mut key = Zeroizing::new([0u8; KEY_LEN]);
                key.copy_from_slice(&plain);
                return Ok((epoch, key));
            }
        }
    }
    Err(format!(
        "no host PQ key can decrypt KIXK envelope for host {host:?}"
    ))
}

pub fn encrypt_blob(
    host_key: &[u8; KEY_LEN],
    host: &str,
    secret_id: &str,
    epoch: u32,
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let sk = derive_secret_key(host_key, host, secret_id, epoch);
    let cipher = XChaCha20Poly1305::new(&Key::from(*sk));
    let mut nonce_bytes = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce_bytes).map_err(|e| format!("generating nonce: {e}"))?;
    let aad = build_blob_aad(host, secret_id, epoch);
    let ct = cipher
        .encrypt(
            &XNonce::from(nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| format!("encrypting v3 blob for {secret_id:?}"))?;

    let mut out = Vec::with_capacity(BLOB_HEADER_LEN + ct.len());
    out.extend_from_slice(BLOB_MAGIC);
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
) -> Result<Zeroizing<Vec<u8>>, String> {
    if blob.len() < BLOB_HEADER_LEN + TAG_LEN {
        return Err(format!(
            "truncated v3 blob for {secret_id:?} ({} bytes)",
            blob.len()
        ));
    }
    if &blob[..4] != BLOB_MAGIC {
        return Err(format!("invalid v3 blob magic for {secret_id:?}"));
    }
    let epoch = u32::from_le_bytes(blob[4..8].try_into().expect("4-byte epoch"));
    if epoch != expected_epoch {
        return Err(format!(
            "v3 blob epoch mismatch for {secret_id:?} (got {epoch}, expected {expected_epoch})"
        ));
    }
    let nonce_bytes: [u8; NONCE_LEN] = blob[8..BLOB_HEADER_LEN].try_into().expect("24-byte nonce");
    let ct = &blob[BLOB_HEADER_LEN..];

    let sk = derive_secret_key(host_key, host, secret_id, epoch);
    let cipher = XChaCha20Poly1305::new(&Key::from(*sk));
    let aad = build_blob_aad(host, secret_id, epoch);
    let plain = cipher
        .decrypt(&XNonce::from(nonce_bytes), Payload { msg: ct, aad: &aad })
        .map_err(|_| format!("AEAD authentication failed for {secret_id:?} on host {host:?}"))?;
    Ok(Zeroizing::new(plain))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_ID: &str =
        "AGE-SECRET-KEY-PQ-1XX76JRALNLXDMEW0CRK45QMCCH4X06SE84UN3VPM33W6HWDX0H3SK3ZQFR";
    const TEST_PUB: &str = "age1pq1x34nzsvr0rxjsgdn8zgyhfe8j7ceq5r9rdelkjuh3y235jzxshfg87pzf5zrqtzdxz95paef6caq5aapdmwjjqpjfdyxnzr2zampc3uxy0dg4z2n2gm9su72p0pc3u0jvev55l694v78snxg3yzvcl7yda0eyytqj6a0ec477lnhcy5hzpz4zq3pxanve4cn62gqj3pjy5lqj9c6kyj4v2z8alktn8zh99970x79gjkv7522hv9kfz35zsnxhsx8wwtmu9cy3ftzjgwcp4sshn3llnylnpdsyz5jm72vefv4x5vfwytrefxg4wq3mv42wcrvkj742479zrxzpvp2p3e9fed9f0739vcu80r7ma28qfhnvlv4gfzel9q654dj3zmuvvz893azhxdvs9fxd0r7jzchzcfcs5mkyyjxhw0n2z6dvp9yn9qfdp29h0azxqyjw6v7fhyuzj7zel0uq6j9rd7wgrpz7mf5dnj43jwsgvrc8qcnhy7tu6dkdujuxzkp9xj43xe8h92ktre2a3u3s8mm5mrp9nr9pwkgtz4mdlq9hgn4fps4k57ff6wddn2fy23t47sm20r8km8sd2pcyyafnet8f0dajsrlyjeah4n3mssr6aseevuuskdvq5lzguyvpgwpta742c6698vgutzqgny8usfg0w2he7kq5vyxjd0f9hqg8xk26y9e4th0gezq92q4cpp5p2y9hf5f2cje5l0c3sa3a2qxmm38pxxvhxh99yzmfz0zk7r2s64nnwjhkfgfr3gf8xnmppcgmaykvh5sh6g7vk9790rf8ws0axmr2t7z8aae5fq2029uvcn2ghgt4fu4wgwdc0k0cz52qkvwmuzj8p8k5jgf3xzk5zmrkavjekjrpeq408xz3zxazwkc6tyfmhayrkfpjhwtz5mp8j8guqe43k2q6m2kte03vrw27y3wmqyu5etmt9dnkwcnnpmu9gz9dekfhdevf42ucshphnrk38ra6hx8w5f8q5ru0xdhrjxmwqf6cused7zc5xvq43r0zscjglpwlptpwydhqw64xz7ptjdyeyzpq2zkxtmzg29gzjpvzva4d3l0cenn9xs297wf4y4ukwrunf57xj6pm7nvrkwvtrt8hwcmgv8x7ajw7258ugf9wvkmk4052ekg87tw5vnx8nq2swyzv77v8yqlwsenvamr0zssknwts8rrhfuwj7ykysnq9jxy0uv3kuyt22djszjdtvpz6d0s0kwh8ryynddzud92emeyvvyqktd0jtj7rvvg5gch25v8smlvny3kvn5gagyz475ze2y6q466xqmz2n3hs77lddeqyta2nch5k2u5yacuk9ywnwfdzvyejnucz724hj77hrrmakm7pr3kxsrxq22ejexlud9fy2kdqmkg5yncz7jm5wv2qjk5w5kvcpqsry2yqffh2la52dxfjkjq5rzhjzeyn6dupn0qwtyv7s4lwg3xdarsdlwe2y3tujy480y7z39q259fzx6jhd2j0f5hagqpcpees7hzc2yrk5cy788uk3s7qvp5cpepx24gvws3m2g433exgwppnkjscec8qu4y9z9r7vccexjcjaen42245lmgmxmuavg9alej92322gvvyy2t6267v09ch64y0m53jff0vjj96s0ypk60hr3jw4myd6m5hpn3xjstx7tl2szhpr5qe8jj08ydjc4wy2rch2fhuy3pdfjax5awe9j99ly5hkntzz9fe5zatgjvzdd0kgtxs25njnajyf6ssekp7gelxquusn4pt25czh3scj68kq79wdn5tgm6yvm9nzavrg043x3msnygf8dweknw5jmqd0uvny6ttsn09508k0c55zfnegrm9efhxpfqdkmhh6gjtqmwze9pyyzk3tlhl53k2ykx3qheyty7saeq0d3fzv49zc0k";

    #[test]
    fn kixk_round_trip_and_aad() {
        let pk = parse_pq_recipient(TEST_PUB).unwrap();
        let sk = parse_pq_identity_line(TEST_ID).unwrap();
        let hk = [0x42; KEY_LEN];
        let env = encapsulate_host_key(&pk, "node1", 2, &hk).unwrap();
        assert_eq!(env.len(), ENV_TOTAL_LEN);
        let (epoch, dec) =
            decapsulate_host_key(std::slice::from_ref(&sk), "node1", 2, &env).unwrap();
        assert_eq!(epoch, 2);
        assert_eq!(*dec, hk);

        assert!(decapsulate_host_key(std::slice::from_ref(&sk), "node2", 2, &env).is_err());
        assert!(decapsulate_host_key(&[sk], "node1", 3, &env).is_err());
    }

    #[test]
    fn blob_round_trip_and_swap() {
        let repo = [7u8; KEY_LEN];
        let hk = derive_host_key(&repo, "node1", 1);
        let mut blob = encrypt_blob(&hk, "node1", "db", 1, b"pw").unwrap();
        assert_eq!(blob.len(), 2 + BLOB_HEADER_LEN + TAG_LEN);
        assert_eq!(&*decrypt_blob(&hk, "node1", "db", 1, &blob).unwrap(), b"pw");
        assert!(decrypt_blob(&hk, "node1", "jwt", 1, &blob).is_err());
        assert!(decrypt_blob(&hk, "node2", "db", 1, &blob).is_err());
        assert!(decrypt_blob(&hk, "node1", "db", 2, &blob).is_err());
        *blob.last_mut().unwrap() ^= 1;
        assert!(decrypt_blob(&hk, "node1", "db", 1, &blob).is_err());
    }
}

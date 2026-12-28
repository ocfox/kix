use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use age::armor::ArmoredReader;
use age::cli_common::UiCallbacks;
use age::secrecy::SecretString;
use age::{Callbacks, Decryptor, Encryptor, Identity, NoCallbacks, Recipient, plugin, pq, scrypt};
use anyhow::{Context, Result, anyhow, bail};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const PLUGIN_STAMP_PREFIX: &str = "plugin:";
const ARMOR_HEADER: &str = "-----BEGIN AGE ENCRYPTED FILE-----";
const BINARY_HEADER: &str = "age-encryption.org/v1";
const HASH_HEX_LEN: usize = 64;

/// Terminal/pinentry callbacks that cache secret answers for one CLI invocation.
/// When `non_interactive` is true, any prompt fails immediately instead of
/// blocking on a TTY or pinentry dialog (useful for CI and agents).
#[derive(Clone)]
pub struct KixCallbacks {
    non_interactive: bool,
    cache: Arc<Mutex<HashMap<String, SecretString>>>,
}

impl KixCallbacks {
    pub fn new(non_interactive: bool) -> Self {
        Self {
            non_interactive,
            cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn ask_passphrase(&self, description: &str) -> Option<SecretString> {
        if self.non_interactive {
            eprintln!("kix: non-interactive mode cannot prompt for: {description}");
            return None;
        }
        let mut cache = self.cache.lock().unwrap();
        if let Some(secret) = cache.get(description) {
            return Some(secret.clone());
        }
        let secret = UiCallbacks.request_passphrase(description)?;
        cache.insert(description.to_owned(), secret.clone());
        Some(secret)
    }
}

impl Callbacks for KixCallbacks {
    fn display_message(&self, message: &str) {
        if !self.non_interactive {
            UiCallbacks.display_message(message);
        }
    }

    fn confirm(&self, message: &str, yes_string: &str, no_string: Option<&str>) -> Option<bool> {
        if self.non_interactive {
            eprintln!("kix: non-interactive mode cannot confirm: {message}");
            return None;
        }
        UiCallbacks.confirm(message, yes_string, no_string)
    }

    fn request_public_string(&self, description: &str) -> Option<String> {
        if self.non_interactive {
            eprintln!("kix: non-interactive mode cannot prompt for: {description}");
            return None;
        }
        UiCallbacks.request_public_string(description)
    }

    fn request_passphrase(&self, description: &str) -> Option<SecretString> {
        self.ask_passphrase(description)
    }
}

/// A single post-quantum or plugin identity held by kix.
#[derive(Clone)]
pub enum LoadedIdentity {
    Pq(pq::Identity),
    Plugin { identity: plugin::Identity },
}

impl LoadedIdentity {
    pub fn to_age_identity(
        &self,
        callbacks: KixCallbacks,
    ) -> Result<Box<dyn Identity + Send + Sync>> {
        match self {
            LoadedIdentity::Pq(id) => Ok(Box::new(id.clone())),
            LoadedIdentity::Plugin { identity } => {
                let p = plugin::IdentityPluginV1::new(
                    identity.plugin(),
                    std::slice::from_ref(identity),
                    callbacks,
                )
                .map_err(|e| anyhow!("resolving plugin {:?}: {e}", identity.plugin()))?;
                Ok(Box::new(p))
            }
        }
    }

    pub fn to_age_recipient(&self, callbacks: KixCallbacks) -> Result<Box<dyn Recipient + Send>> {
        match self {
            LoadedIdentity::Pq(id) => Ok(Box::new(id.to_public())),
            LoadedIdentity::Plugin { identity } => {
                let p = plugin::RecipientPluginV1::new(
                    identity.plugin(),
                    &[],
                    std::slice::from_ref(identity),
                    callbacks,
                )
                .map_err(|e| anyhow!("resolving plugin {:?}: {e}", identity.plugin()))?;
                Ok(Box::new(p))
            }
        }
    }

    pub fn stamp_name(&self) -> String {
        match self {
            LoadedIdentity::Pq(id) => id.to_public().to_string(),
            LoadedIdentity::Plugin { identity } => {
                let fp = &sha256_hex(identity.to_string().as_bytes())[..16];
                format!("{PLUGIN_STAMP_PREFIX}{}:{fp}", identity.plugin())
            }
        }
    }

    pub fn is_plugin(&self) -> bool {
        matches!(self, LoadedIdentity::Plugin { .. })
    }
}

fn is_armored(data: &[u8]) -> bool {
    let trimmed = data.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(data);
    trimmed.starts_with(ARMOR_HEADER.as_bytes())
}

fn is_age_encrypted(data: &[u8]) -> bool {
    let trimmed = data.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(data);
    trimmed.starts_with(ARMOR_HEADER.as_bytes()) || trimmed.starts_with(BINARY_HEADER.as_bytes())
}

/// Reads all bytes from `reader` into a `Zeroizing<Vec<u8>>` without leaving
/// unzeroized plaintext behind in abandoned allocations when the buffer grows.
pub fn read_to_end_zeroized(
    mut reader: impl Read,
    initial_cap: usize,
) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(Vec::with_capacity(initial_cap.max(256)));
    let mut chunk = Zeroizing::new([0u8; 8192]);
    loop {
        let n = reader.read(&mut *chunk)?;
        if n == 0 {
            return Ok(out);
        }
        if out.len() + n > out.capacity() {
            let new_cap = (out.capacity() * 2).max(out.len() + n);
            let mut next = Zeroizing::new(Vec::with_capacity(new_cap));
            next.extend_from_slice(&out);
            out = next; // previous allocation is zeroized on drop
        }
        out.extend_from_slice(&chunk[..n]);
    }
}

pub fn parse_single_identity_file(path: &str, callbacks: KixCallbacks) -> Result<LoadedIdentity> {
    let contents = Zeroizing::new(
        fs::read(path).with_context(|| format!("opening identities file {path:?}"))?,
    );
    let ids = parse_identities_bytes(&contents, path, callbacks, true)?;
    if ids.len() > 1 {
        bail!(
            "identities file {path:?} holds {} identities and kix uses one: \
             leave the one it should encrypt to, and list the recipients of the others \
             in flake.kix.extraRecipients",
            ids.len()
        );
    }
    Ok(ids.into_iter().next().expect("non-empty"))
}

fn parse_identities_bytes(
    data: &[u8],
    name: &str,
    callbacks: KixCallbacks,
    allow_encrypted: bool,
) -> Result<Vec<LoadedIdentity>> {
    if is_age_encrypted(data) {
        if !allow_encrypted {
            bail!("identity file {name:?} is encrypted inside an encrypted identity file");
        }
        return parse_encrypted_identity_file(data, name, callbacks);
    }

    if data.starts_with(b"-----BEGIN") {
        bail!(
            "SSH private keys are not supported in kix (non-PQ legacy format); \
             use an age1pq1 identity (age-keygen -pq) or an age plugin"
        );
    }

    let text = std::str::from_utf8(data)
        .with_context(|| format!("identities file {name:?} is not valid UTF-8"))?;
    let mut ids = Vec::new();
    for (idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Ok(id) = line.parse::<pq::Identity>() {
            ids.push(LoadedIdentity::Pq(id));
        } else if let Ok(id) = line.parse::<plugin::Identity>() {
            ids.push(LoadedIdentity::Plugin { identity: id });
        } else if line.starts_with("AGE-SECRET-KEY-1") {
            bail!(
                "line {}: classic X25519 identity is not supported in kix; use age-keygen -pq",
                idx + 1
            );
        } else if line.starts_with("age1") {
            bail!("line {}: apparent recipient in identities file", idx + 1);
        } else {
            bail!("line {}: unknown identity type", idx + 1);
        }
    }
    if ids.is_empty() {
        bail!("no identities found in {name:?}");
    }
    Ok(ids)
}

fn parse_encrypted_identity_file(
    data: &[u8],
    name: &str,
    callbacks: KixCallbacks,
) -> Result<Vec<LoadedIdentity>> {
    let decryptor = Decryptor::new_buffered(ArmoredReader::new(data))
        .map_err(|e| anyhow!("reading encrypted identity file {name:?}: {e}"))?;
    if !decryptor.is_scrypt() {
        bail!("identity file {name:?} is age-encrypted, but not with a passphrase");
    }

    let passphrase = callbacks
        .ask_passphrase(&format!("Unlocking the identity file {name}."))
        .ok_or_else(|| anyhow!("passphrase prompt cancelled for {name:?}"))?;
    let scrypt_id = scrypt::Identity::new(passphrase);
    let mut stream = decryptor
        .decrypt(std::iter::once(&scrypt_id as &dyn Identity))
        .map_err(|_| anyhow!("incorrect passphrase for {name:?}"))?;
    let plain = read_to_end_zeroized(&mut stream, data.len())
        .with_context(|| format!("reading decrypted identity file {name:?}"))?;
    parse_identities_bytes(&plain, name, callbacks, false)
}

/// Parses a host key file for `kix sync` (PQ `AGE-SECRET-KEY-PQ-1...` or plugin identity).
pub fn parse_host_key_identities(path: &Path) -> Result<Vec<Box<dyn Identity + Send + Sync>>> {
    let data =
        Zeroizing::new(fs::read(path).with_context(|| format!("reading host key {path:?}"))?);
    crate::mem::mark_dontdump(&data);
    if data.starts_with(b"-----BEGIN") {
        bail!(
            "SSH host key {path:?} is not supported in kix; use age-keygen -pq or age-plugin-tpm"
        );
    }

    let text = std::str::from_utf8(&data)
        .with_context(|| format!("age host key {path:?} is not valid UTF-8"))?;
    let mut out: Vec<Box<dyn Identity + Send + Sync>> = Vec::new();
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Ok(id) = line.parse::<pq::Identity>() {
            out.push(Box::new(id));
        } else if let Ok(id) = line.parse::<plugin::Identity>() {
            let p =
                plugin::IdentityPluginV1::new(id.plugin(), std::slice::from_ref(&id), NoCallbacks)
                    .map_err(|e| anyhow!("resolving host plugin {:?}: {e}", id.plugin()))?;
            out.push(Box::new(p));
        } else {
            bail!("unsupported or unrecognized identity line in {path:?}");
        }
    }
    if out.is_empty() {
        bail!("no identities found in {path:?}");
    }
    Ok(out)
}

pub fn parse_recipient(s: &str, callbacks: KixCallbacks) -> Result<Box<dyn Recipient + Send>> {
    let s = s.trim();
    if s.starts_with("age1pq1") {
        let r = pq::Recipient::from_str(s).map_err(|e| anyhow!("parsing PQ recipient: {e}"))?;
        return Ok(Box::new(r));
    }
    if s.starts_with("age1tagpq1") {
        let r = age::tagpq::Recipient::from_str(s)
            .map_err(|e| anyhow!("parsing tagpq recipient: {e}"))?;
        return Ok(Box::new(r));
    }
    if s.starts_with("age1tag1") {
        bail!(
            "classic (non-PQ) age1tag1 recipient is disabled in kix: {s:?}\n\
             use an age1pq1/age1tagpq1 recipient, or for age-plugin-yubikey use the \
             plugin recipient (age1yubikey1...) printed under \"Legacy recipient\""
        );
    }
    if s.starts_with("age1") && s.matches('1').count() > 1 {
        let pr = plugin::Recipient::from_str(s)
            .map_err(|e| anyhow!("parsing plugin recipient {s:?}: {e}"))?;
        let plugin_name = pr.plugin().to_owned();
        let r = plugin::RecipientPluginV1::new(&plugin_name, &[pr], &[], callbacks)
            .map_err(|e| anyhow!("resolving plugin for recipient {s:?}: {e}"))?;
        return Ok(Box::new(r));
    }
    bail!("unsupported recipient (kix requires age1pq1, age1tagpq1, or a plugin recipient): {s:?}")
}

pub fn encrypt_age(plaintext: &[u8], recipients: &[Box<dyn Recipient + Send>]) -> Result<Vec<u8>> {
    let refs: Vec<&dyn Recipient> = recipients
        .iter()
        .map(|r| r.as_ref() as &dyn Recipient)
        .collect();
    let encryptor =
        Encryptor::with_recipients(refs.into_iter()).map_err(|e| anyhow!("encrypting: {e}"))?;
    let mut out = Vec::with_capacity(plaintext.len() + 256);
    let mut writer = encryptor
        .wrap_output(&mut out)
        .context("opening age writer")?;
    writer
        .write_all(plaintext)
        .context("writing plaintext to age stream")?;
    writer.finish().context("finishing age stream")?;
    Ok(out)
}

fn decrypt_reader<R: std::io::BufRead>(
    reader: R,
    identities: &[Box<dyn Identity + Send + Sync>],
    initial_cap: usize,
) -> Result<Zeroizing<Vec<u8>>> {
    let decryptor =
        Decryptor::new_buffered(reader).map_err(|e| anyhow!("reading age ciphertext: {e}"))?;
    let refs: Vec<&dyn Identity> = identities
        .iter()
        .map(|i| i.as_ref() as &dyn Identity)
        .collect();
    let mut stream = decryptor
        .decrypt(refs.into_iter())
        .map_err(|e| anyhow!("decrypting: {e}"))?;
    read_to_end_zeroized(&mut stream, initial_cap).context("reading decrypted plaintext")
}

pub fn decrypt_age(
    ciphertext: &[u8],
    identities: &[Box<dyn Identity + Send + Sync>],
) -> Result<Zeroizing<Vec<u8>>> {
    if is_armored(ciphertext) {
        decrypt_reader(ArmoredReader::new(ciphertext), identities, ciphertext.len())
    } else {
        decrypt_reader(ciphertext, identities, ciphertext.len())
    }
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Identifies a source ciphertext sealed to a given host recipient.
pub fn hash_secret(content: &[u8], host_recipient: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(content);
    hasher.update(host_recipient.trim().as_bytes());
    hex::encode(hasher.finalize())
}

pub fn cache_entry_name(id: &str, content: &[u8], host_recipient: &str) -> String {
    format!("{id}-{}", hash_secret(content, host_recipient))
}

/// Extracts `<id>` from a cache entry named `<id>-<64-char SHA-256 hex>`.
pub fn parse_cache_entry_id(name: &str) -> Option<&str> {
    if name.len() <= HASH_HEX_LEN + 1 {
        return None;
    }
    let sep = name.len() - HASH_HEX_LEN - 1;
    let bytes = name.as_bytes();
    if !name.is_char_boundary(sep) || bytes[sep] != b'-' {
        return None;
    }
    if bytes[sep + 1..].iter().all(u8::is_ascii_hexdigit) {
        Some(&name[..sep])
    } else {
        None
    }
}

pub fn is_cache_entry_for_id(name: &str, id: &str) -> bool {
    parse_cache_entry_id(name) == Some(id)
}

/// Indexes cache filenames by secret ID in O(N) time.
pub fn index_cache_entries(names: &[String]) -> HashMap<&str, Vec<&str>> {
    let mut index: HashMap<&str, Vec<&str>> = HashMap::with_capacity(names.len());
    for name in names {
        if let Some(id) = parse_cache_entry_id(name) {
            index.entry(id).or_default().push(name.as_str());
        }
    }
    index
}

#[cfg(test)]
pub fn find_cache_entry(names: &[String], id: &str) -> Result<String> {
    let index = index_cache_entries(names);
    lookup_cache_entry(&index, id).map(str::to_owned)
}

pub fn lookup_cache_entry<'a>(index: &HashMap<&str, Vec<&'a str>>, id: &str) -> Result<&'a str> {
    match index.get(id).map(Vec::as_slice) {
        Some([only]) => Ok(only),
        None | Some([]) => bail!("no sealed entry for secret {id:?}"),
        Some(many) => {
            bail!(
                "secret {id:?} has {} sealed entries ({}); seal removes the outdated ones",
                many.len(),
                many.join(", ")
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pq_round_trip() {
        let id = pq::Identity::generate();
        let recip: Box<dyn Recipient + Send> = Box::new(id.to_public());
        let plain = b"modern-pq-secret";
        let ct = encrypt_age(plain, &[recip]).unwrap();
        let dec = decrypt_age(&ct, &[Box::new(id)]).unwrap();
        assert_eq!(&*dec, plain);
    }

    #[test]
    fn hash_secret_trims_recipient_whitespace() {
        let h1 = hash_secret(b"cipher", "age1pq1example");
        let h2 = hash_secret(b"cipher", "age1pq1example\n");
        assert_eq!(h1, h2);
        assert_eq!(h1.len(), HASH_HEX_LEN);
    }

    #[test]
    fn find_cache_entry_avoids_prefix_collision() {
        let h1 = hash_secret(b"a", "k");
        let h2 = hash_secret(b"b", "k");
        let names = vec![format!("db-{h1}"), format!("db-backup-{h2}")];
        assert_eq!(find_cache_entry(&names, "db").unwrap(), format!("db-{h1}"));
        assert_eq!(
            find_cache_entry(&names, "db-backup").unwrap(),
            format!("db-backup-{h2}")
        );
    }

    #[test]
    fn decrypt_fixture_with_pq_identity() {
        let id =
            parse_single_identity_file("tests/fixtures/id.txt", KixCallbacks::new(true)).unwrap();
        let ct = fs::read("tests/fixtures/test.age").unwrap();
        let age_id = id.to_age_identity(KixCallbacks::new(true)).unwrap();
        let plain = decrypt_age(&ct, &[age_id]).unwrap();
        assert_eq!(&*plain, b"s3cr3t-payload");
    }

    #[test]
    fn parse_host_key_accepts_pq_fixture() {
        let ids = parse_host_key_identities(Path::new("tests/fixtures/host.key")).unwrap();
        assert_eq!(ids.len(), 1);
    }

    #[test]
    fn rejects_legacy_ssh_recipient() {
        assert!(parse_recipient("ssh-ed25519 AAAAC3Nz", KixCallbacks::new(true)).is_err());
        assert!(
            parse_recipient(
                "age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq",
                KixCallbacks::new(true)
            )
            .is_err()
        );
        let err = parse_recipient(
            "age1tag1qft4tssgvt0ne7tvu3wjmwxn8w2uwggw5drwz8z3y62hcxhzgfyesxc3r77",
            KixCallbacks::new(true),
        )
        .err()
        .expect("expected age1tag1 to be rejected")
        .to_string();
        assert!(
            err.contains("age1yubikey1"),
            "unexpected error for age1tag1: {err}"
        );
    }

    #[test]
    fn parse_permissions_checks_bounds() {
        assert_eq!(
            crate::materialize::parse_permissions("0400").unwrap(),
            0o400
        );
        assert_eq!(crate::materialize::parse_permissions("640").unwrap(), 0o640);
        assert!(crate::materialize::parse_permissions("4755").is_err());
    }
}

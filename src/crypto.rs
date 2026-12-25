use std::collections::HashMap;
use std::fs;
use std::io::{self, Read, Write};
use std::path::Path;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use age::armor::ArmoredReader;
use age::cli_common::UiCallbacks;
use age::secrecy::SecretString;
use age::{
    Callbacks, Decryptor, Encryptor, Identity, NoCallbacks, Recipient, plugin, pq, scrypt, ssh,
    x25519,
};
use anyhow::{Context, Result, anyhow, bail};
use blake2::digest::consts::U32;
use blake2::{Blake2b, Digest};
use zeroize::Zeroizing;

type Blake2b256 = Blake2b<U32>;

pub const PLUGIN_STAMP_PREFIX: &str = "plugin:";
pub const LEGACY_PLUGIN_IDENTITY: &str = "<identity-based recipient>";
const ARMOR_HEADER: &str = "-----BEGIN AGE ENCRYPTED FILE-----";
const BINARY_HEADER: &str = "age-encryption.org/v1";
const HASH_HEX_LEN: usize = 64;

/// Terminal/pinentry callbacks that cache secret answers for one CLI invocation.
///
/// Plugins spawn a fresh process on every unwrap, so a token with PIN policy
/// "always" would otherwise prompt once per secret during `seal`.
#[derive(Clone, Default)]
pub struct KixCallbacks {
    cache: Arc<Mutex<HashMap<String, SecretString>>>,
}

impl KixCallbacks {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn ask_passphrase(&self, description: &str) -> Option<SecretString> {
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
        UiCallbacks.display_message(message);
    }

    fn confirm(&self, message: &str, yes_string: &str, no_string: Option<&str>) -> Option<bool> {
        UiCallbacks.confirm(message, yes_string, no_string)
    }

    fn request_public_string(&self, description: &str) -> Option<String> {
        UiCallbacks.request_public_string(description)
    }

    fn request_passphrase(&self, description: &str) -> Option<SecretString> {
        self.ask_passphrase(description)
    }
}

/// A single identity held by kix, keeping enough metadata to derive both the
/// recipient it encrypts back to and the public stamp name.
#[allow(deprecated)]
#[derive(Clone)]
pub enum LoadedIdentity {
    X25519(x25519::Identity),
    Pq(pq::Identity),
    Ssh {
        identity: ssh::Identity,
        recipient: ssh::Recipient,
    },
    Plugin {
        identity: plugin::Identity,
    },
}

#[allow(deprecated)]
impl LoadedIdentity {
    pub fn to_age_identity(
        &self,
        callbacks: KixCallbacks,
    ) -> Result<Box<dyn Identity + Send + Sync>> {
        match self {
            LoadedIdentity::X25519(id) => Ok(Box::new(id.clone())),
            LoadedIdentity::Pq(id) => Ok(Box::new(id.clone())),
            LoadedIdentity::Ssh { identity, .. } => {
                Ok(Box::new(identity.clone().with_callbacks(callbacks)))
            }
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
            LoadedIdentity::X25519(id) => Ok(Box::new(id.to_public())),
            LoadedIdentity::Pq(id) => Ok(Box::new(id.to_public())),
            LoadedIdentity::Ssh { recipient, .. } => Ok(Box::new(recipient.clone())),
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
            LoadedIdentity::X25519(id) => id.to_public().to_string(),
            LoadedIdentity::Pq(id) => id.to_public().to_string(),
            LoadedIdentity::Ssh { recipient, .. } => recipient.to_string().trim().to_owned(),
            LoadedIdentity::Plugin { identity } => {
                let fp = &blake2b_hex(identity.to_string().as_bytes())[..16];
                format!("{PLUGIN_STAMP_PREFIX}{}:{fp}", identity.plugin())
            }
        }
    }

    pub fn is_plugin(&self) -> bool {
        matches!(self, LoadedIdentity::Plugin { .. })
    }
}

fn is_age_encrypted(data: &[u8]) -> bool {
    let trimmed = data.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(data);
    trimmed.starts_with(ARMOR_HEADER.as_bytes()) || trimmed.starts_with(BINARY_HEADER.as_bytes())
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

#[allow(deprecated)]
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
        let text = std::str::from_utf8(data)
            .with_context(|| format!("SSH identity file {name:?} is not valid UTF-8"))?;
        let id =
            ssh::Identity::from_buffer(io::BufReader::new(text.as_bytes()), Some(name.to_owned()))
                .with_context(|| format!("parsing SSH identity in {name:?}"))?;
        let recipient = ssh::Recipient::try_from(id.clone())
            .map_err(|e| anyhow!("unsupported SSH identity in {name:?}: {e:?}"))?;
        return Ok(vec![LoadedIdentity::Ssh {
            identity: id,
            recipient,
        }]);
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
        } else if let Ok(id) = line.parse::<x25519::Identity>() {
            ids.push(LoadedIdentity::X25519(id));
        } else if let Ok(id) = line.parse::<plugin::Identity>() {
            ids.push(LoadedIdentity::Plugin { identity: id });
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
    let probe = Decryptor::new_buffered(ArmoredReader::new(data))
        .map_err(|e| anyhow!("reading encrypted identity file {name:?}: {e}"))?;
    if !probe.is_scrypt() {
        bail!("identity file {name:?} is age-encrypted, but not with a passphrase");
    }

    let passphrase = callbacks
        .ask_passphrase(&format!("Unlocking the identity file {name}."))
        .ok_or_else(|| anyhow!("passphrase prompt cancelled for {name:?}"))?;
    let scrypt_id = scrypt::Identity::new(passphrase);
    let decryptor = Decryptor::new_buffered(ArmoredReader::new(data))
        .map_err(|e| anyhow!("reading encrypted identity file {name:?}: {e}"))?;
    let mut stream = decryptor
        .decrypt(std::iter::once(&scrypt_id as &dyn Identity))
        .map_err(|_| anyhow!("incorrect passphrase for {name:?}"))?;
    let mut plain = Zeroizing::new(Vec::new());
    stream
        .read_to_end(&mut plain)
        .with_context(|| format!("reading decrypted identity file {name:?}"))?;
    parse_identities_bytes(&plain, name, callbacks, false)
}

/// Parses a host key file for `kix credd` (SSH Ed25519/RSA, native X25519, PQ, or plugin).
#[allow(deprecated)]
pub fn parse_host_key_identities(path: &Path) -> Result<Vec<Box<dyn Identity + Send + Sync>>> {
    let data =
        Zeroizing::new(fs::read(path).with_context(|| format!("reading host key {:?}", path))?);
    let mut out: Vec<Box<dyn Identity + Send + Sync>> = Vec::new();

    if data.starts_with(b"-----BEGIN") {
        let text = std::str::from_utf8(&data)
            .with_context(|| format!("SSH host key {:?} is not valid UTF-8", path))?;
        let id = ssh::Identity::from_buffer(
            io::BufReader::new(text.as_bytes()),
            Some(path.display().to_string()),
        )
        .with_context(|| format!("parsing SSH host key {:?}", path))?;
        if matches!(id, ssh::Identity::Encrypted(_)) {
            bail!("SSH host key {:?} is passphrase-encrypted", path);
        }
        if matches!(id, ssh::Identity::Unsupported(_)) {
            bail!("SSH host key {:?} has an unsupported key type", path);
        }
        out.push(Box::new(id));
        return Ok(out);
    }

    let text = std::str::from_utf8(&data)
        .with_context(|| format!("age host key {:?} is not valid UTF-8", path))?;
    for line in text.lines() {
        let line = line.trim_end_matches('\r');
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Ok(id) = line.parse::<pq::Identity>() {
            out.push(Box::new(id));
        } else if let Ok(id) = line.parse::<x25519::Identity>() {
            out.push(Box::new(id));
        } else if let Ok(id) = line.parse::<plugin::Identity>() {
            let p =
                plugin::IdentityPluginV1::new(id.plugin(), std::slice::from_ref(&id), NoCallbacks)
                    .map_err(|e| anyhow!("resolving host plugin {:?}: {e}", id.plugin()))?;
            out.push(Box::new(p));
        } else {
            bail!("unrecognized identity line in {:?}", path);
        }
    }
    if out.is_empty() {
        bail!("no identities found in {:?}", path);
    }
    Ok(out)
}

#[allow(deprecated)]
pub fn parse_recipient(s: &str, callbacks: KixCallbacks) -> Result<Box<dyn Recipient + Send>> {
    let s = s.trim();
    if s.starts_with("ssh-") {
        let r = ssh::Recipient::from_str(s)
            .map_err(|e| anyhow!("parsing SSH recipient {s:?}: {e:?}"))?;
        return Ok(Box::new(r));
    }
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
        let r =
            age::tag::Recipient::from_str(s).map_err(|e| anyhow!("parsing tag recipient: {e}"))?;
        return Ok(Box::new(r));
    }
    if s.starts_with("age1") && s.matches('1').count() > 1 {
        let pr = plugin::Recipient::from_str(s)
            .map_err(|e| anyhow!("parsing plugin recipient {s:?}: {e}"))?;
        let plugin_name = pr.plugin().to_owned();
        let r = plugin::RecipientPluginV1::new(&plugin_name, &[pr], &[], callbacks)
            .map_err(|e| anyhow!("resolving plugin for recipient {s:?}: {e}"))?;
        return Ok(Box::new(r));
    }
    if s.starts_with("age1") {
        let r =
            x25519::Recipient::from_str(s).map_err(|e| anyhow!("parsing x25519 recipient: {e}"))?;
        return Ok(Box::new(r));
    }
    bail!("unknown recipient type: {s:?}")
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

pub fn decrypt_age(
    ciphertext: &[u8],
    identities: &[Box<dyn Identity + Send + Sync>],
) -> Result<Zeroizing<Vec<u8>>> {
    let reader = ArmoredReader::new(ciphertext);
    let decryptor =
        Decryptor::new_buffered(reader).map_err(|e| anyhow!("reading age ciphertext: {e}"))?;
    let refs: Vec<&dyn Identity> = identities
        .iter()
        .map(|i| i.as_ref() as &dyn Identity)
        .collect();
    let mut stream = decryptor
        .decrypt(refs.into_iter())
        .map_err(|e| anyhow!("decrypting: {e}"))?;
    let mut plain = Zeroizing::new(Vec::new());
    stream
        .read_to_end(&mut plain)
        .context("reading decrypted plaintext")?;
    Ok(plain)
}

pub fn blake2b_hex(data: &[u8]) -> String {
    let mut hasher = Blake2b256::new();
    hasher.update(data);
    hex::encode(hasher.finalize())
}

/// Identifies a source ciphertext sealed to a given host recipient.
/// Matches kix v1 byte-for-byte so existing caches stay valid without resealing.
pub fn hash_secret(content: &[u8], host_recipient: &str) -> String {
    let mut hasher = Blake2b256::new();
    hasher.update(content);
    hasher.update(host_recipient.trim().as_bytes());
    hex::encode(hasher.finalize())
}

pub fn cache_entry_name(id: &str, content: &[u8], host_recipient: &str) -> String {
    format!("{id}-{}", hash_secret(content, host_recipient))
}

pub fn find_cache_entry(names: &[String], id: &str) -> Result<String> {
    let prefix = format!("{id}-");
    let found: Vec<&String> = names
        .iter()
        .filter(|name| {
            let Some(rest) = name.strip_prefix(&prefix) else {
                return false;
            };
            rest.len() == HASH_HEX_LEN && rest.bytes().all(|b| b.is_ascii_hexdigit())
        })
        .collect();

    match found.as_slice() {
        [only] => Ok((*only).clone()),
        [] => bail!("no sealed entry for secret {id:?}"),
        many => {
            let list: Vec<&str> = many.iter().map(|s| s.as_str()).collect();
            bail!(
                "secret {id:?} has {} sealed entries ({}); seal removes the outdated ones",
                many.len(),
                list.join(", ")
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
        let h1 = hash_secret(b"cipher", "ssh-ed25519 AAAAC3Nz");
        let h2 = hash_secret(b"cipher", "ssh-ed25519 AAAAC3Nz\n");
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
    fn decrypt_fixture_with_ssh_identity() {
        let id = parse_single_identity_file("tests/fixtures/id.txt", KixCallbacks::new()).unwrap();
        let ct = fs::read("tests/fixtures/test.age").unwrap();
        let age_id = id.to_age_identity(KixCallbacks::new()).unwrap();
        let plain = decrypt_age(&ct, &[age_id]).unwrap();
        assert_eq!(&*plain, b"s3cr3t-payload");
    }

    #[test]
    fn parse_host_key_accepts_ssh_fixture() {
        let ids =
            parse_host_key_identities(Path::new("tests/fixtures/ssh_host_ed25519_key")).unwrap();
        assert_eq!(ids.len(), 1);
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

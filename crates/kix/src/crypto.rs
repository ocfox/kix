use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use age::armor::ArmoredReader;
use age::cli_common::UiCallbacks;
use age::secrecy::SecretString;
use age::{Callbacks, Decryptor, Encryptor, Identity, Recipient, plugin, pq, scrypt};
use anyhow::{Context, Result, anyhow, bail};
pub use kix_format::{read_to_end_zeroized, sha256_hex};
use zeroize::Zeroizing;

pub const PLUGIN_STAMP_PREFIX: &str = "plugin:";
const ARMOR_HEADER: &str = "-----BEGIN AGE ENCRYPTED FILE-----";
const BINARY_HEADER: &str = "age-encryption.org/v1";

/// Terminal/pinentry callbacks that cache secret answers per identity scope
/// for one CLI invocation. When `non_interactive` is true, any prompt fails
/// immediately instead of blocking on a TTY or pinentry dialog.
#[derive(Clone)]
pub struct KixCallbacks {
    non_interactive: bool,
    scope: String,
    cache: Arc<Mutex<HashMap<(String, String), SecretString>>>,
}

impl KixCallbacks {
    pub fn new(non_interactive: bool) -> Self {
        Self {
            non_interactive,
            scope: String::new(),
            cache: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn with_scope(&self, scope: impl Into<String>) -> Self {
        Self {
            non_interactive: self.non_interactive,
            scope: scope.into(),
            cache: Arc::clone(&self.cache),
        }
    }

    pub fn evict_scope(&self) {
        self.cache
            .lock()
            .unwrap()
            .retain(|(scope, _), _| scope != &self.scope);
    }

    pub fn evict_all(&self) {
        self.cache.lock().unwrap().clear();
    }

    pub fn ask_passphrase(&self, description: &str) -> Option<SecretString> {
        if self.non_interactive {
            eprintln!("kix: non-interactive mode cannot prompt for: {description}");
            return None;
        }
        let key = (self.scope.clone(), description.to_owned());
        if let Some(secret) = self.cache.lock().unwrap().get(&key).cloned() {
            return Some(secret);
        }
        // Release the mutex before blocking on terminal/pinentry input.
        let secret = UiCallbacks.request_passphrase(description)?;
        self.cache.lock().unwrap().insert(key, secret.clone());
        Some(secret)
    }
}

impl Callbacks for KixCallbacks {
    fn display_message(&self, message: &str) {
        if self.non_interactive {
            eprintln!("kix: {message}");
        } else {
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
                    callbacks.with_scope(self.stamp_name()),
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
                    callbacks.with_scope(self.stamp_name()),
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

fn is_age_encrypted(data: &[u8]) -> bool {
    let trimmed = data.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(data);
    trimmed.starts_with(ARMOR_HEADER.as_bytes()) || trimmed.starts_with(BINARY_HEADER.as_bytes())
}

pub fn parse_single_identity_file(path: &str, callbacks: KixCallbacks) -> Result<LoadedIdentity> {
    let f = fs::File::open(path).with_context(|| format!("opening identities file {path:?}"))?;
    let cap = f.metadata().map(|m| m.len() as usize).unwrap_or(256);
    let contents = read_to_end_zeroized(f, cap, kix_format::MAX_HOST_KEY_BYTES)
        .with_context(|| format!("reading identities file {path:?}"))?;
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
    let data = data.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(data);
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

    let scoped = callbacks.with_scope(format!("file:{name}"));
    let passphrase = scoped
        .ask_passphrase(&format!("Unlocking the identity file {name}."))
        .ok_or_else(|| anyhow!("passphrase prompt cancelled for {name:?}"))?;
    let scrypt_id = scrypt::Identity::new(passphrase);
    let mut stream = decryptor
        .decrypt(std::iter::once(&scrypt_id as &dyn Identity))
        .map_err(|_| {
            scoped.evict_scope();
            anyhow!("incorrect passphrase for {name:?}")
        })?;
    let plain = read_to_end_zeroized(&mut stream, data.len(), kix_format::MAX_HOST_KEY_BYTES)
        .with_context(|| format!("reading decrypted identity file {name:?}"))?;
    parse_identities_bytes(&plain, name, callbacks, false)
}

/// Parsed recipient specification with zero plugin subprocess invocation.
pub enum RecipientSpec {
    Pq(pq::Recipient),
    TagPq(age::tagpq::Recipient),
    Plugin(plugin::Recipient),
}

impl RecipientSpec {
    pub fn into_age_recipient(self, callbacks: KixCallbacks) -> Result<Box<dyn Recipient + Send>> {
        match self {
            Self::Pq(r) => Ok(Box::new(r)),
            Self::TagPq(r) => Ok(Box::new(r)),
            Self::Plugin(pr) => {
                let plugin_name = pr.plugin().to_owned();
                let fp = &sha256_hex(pr.to_string().as_bytes())[..16];
                let r = plugin::RecipientPluginV1::new(
                    &plugin_name,
                    &[pr],
                    &[],
                    callbacks.with_scope(format!("{PLUGIN_STAMP_PREFIX}{plugin_name}:{fp}")),
                )
                .map_err(|e| anyhow!("resolving plugin {plugin_name:?}: {e}"))?;
                Ok(Box::new(r))
            }
        }
    }
}

/// Parses and validates a recipient string without spawning any plugin subprocess.
pub fn parse_recipient_spec(s: &str) -> Result<RecipientSpec> {
    let s = s.trim();
    let lower = s.to_ascii_lowercase();
    if lower.starts_with("age1pq1") {
        if s != lower {
            bail!("age1pq1 recipient must be lowercase Bech32: {s:?}");
        }
        let r = pq::Recipient::from_str(s).map_err(|e| anyhow!("parsing PQ recipient: {e}"))?;
        return Ok(RecipientSpec::Pq(r));
    }
    if lower.starts_with("age1tagpq1") {
        if s != lower {
            bail!("age1tagpq1 recipient must be lowercase Bech32: {s:?}");
        }
        let r = age::tagpq::Recipient::from_str(s)
            .map_err(|e| anyhow!("parsing tagpq recipient: {e}"))?;
        return Ok(RecipientSpec::TagPq(r));
    }
    if lower.starts_with("age1tag1") {
        bail!(
            "classic (non-PQ) age1tag1 recipient is disabled in kix: {s:?}\n\
             use an age1pq1/age1tagpq1 recipient; for age-plugin-yubikey use the \
             plugin recipient (age1yubikey1...) printed under \"Legacy recipient\", \
             or for age-plugin-tpm pass --tpm-recipient (age1tpm1...)"
        );
    }
    if let Ok(pr) = plugin::Recipient::from_str(s) {
        return Ok(RecipientSpec::Plugin(pr));
    }
    bail!("unsupported recipient (kix requires age1pq1, age1tagpq1, or a plugin recipient): {s:?}")
}

/// Validates recipient syntax without spawning any plugin subprocess.
pub fn validate_recipient(s: &str) -> Result<()> {
    parse_recipient_spec(s).map(|_| ())
}

pub fn parse_recipient(s: &str, callbacks: KixCallbacks) -> Result<Box<dyn Recipient + Send>> {
    parse_recipient_spec(s)?.into_age_recipient(callbacks)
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
    read_to_end_zeroized(&mut stream, initial_cap, kix_format::MAX_SECRET_BYTES)
        .context("reading decrypted plaintext")
}

pub fn decrypt_age(
    ciphertext: &[u8],
    identities: &[Box<dyn Identity + Send + Sync>],
) -> Result<Zeroizing<Vec<u8>>> {
    let data = ciphertext
        .strip_prefix(&[0xef, 0xbb, 0xbf])
        .unwrap_or(ciphertext);
    decrypt_reader(ArmoredReader::new(data), identities, data.len())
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
    fn decrypt_fixture_with_pq_identity() {
        let id = parse_single_identity_file(
            concat!(env!("CARGO_MANIFEST_DIR"), "/../../tests/fixtures/id.txt"),
            KixCallbacks::new(true),
        )
        .unwrap();
        let ct = fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/test.age"
        ))
        .unwrap();
        let age_id = id.to_age_identity(KixCallbacks::new(true)).unwrap();
        let plain = decrypt_age(&ct, &[age_id]).unwrap();
        assert_eq!(&*plain, b"s3cr3t-payload");
    }

    #[test]
    fn parse_host_key_accepts_pq_fixture() {
        let data = fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../tests/fixtures/host.key"
        ))
        .unwrap();
        let ids =
            parse_identities_bytes(&data, "host.key", KixCallbacks::new(true), false).unwrap();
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
            err.contains("age1yubikey1") && err.contains("--tpm-recipient"),
            "unexpected error for age1tag1: {err}"
        );
    }
}

//! Per-host cache format for `kix`:
//! - `<host>.age`: standard `age` ciphertext wrapping a POSIX ustar tar archive:
//!   - `.kix/host`: UTF-8 host name
//!   - `secrets/<id>`: raw secret plaintext
//! - `<host>.json`: public JSON metadata (`version`, `hostPubkeySha256`, `bundleSha256`, `secrets`)

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::Path;

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

pub const FORMAT_VERSION: u32 = 1;
pub const MAX_SECRET_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_SOURCE_CT_BYTES: usize = MAX_SECRET_BYTES + 64 * 1024;
pub const MAX_BUNDLE_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_HOST_KEY_BYTES: usize = 64 * 1024;
pub const MAX_STATE_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_SECRET_ID_LEN: usize = 92; // "secrets/" (8) + id (<= 92) fits in 100-byte ustar name
pub const TMPFS_MAGIC: i64 = 0x0102_1994;

pub const BUNDLE_HOST_PATH: &str = ".kix/host";
pub const BUNDLE_SECRETS_PREFIX: &str = "secrets/";
pub const STATE_FILE_NAME: &str = ".state";
pub const STAMP_NAME: &str = ".recipients.json";

const TAR_BLOCK_LEN: usize = 512;

pub fn bundle_age_name(host: &str) -> String {
    format!("{host}.age")
}

pub fn bundle_index_name(host: &str) -> String {
    format!("{host}.json")
}

pub fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hex_encode(&hasher.finalize())
}

pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub fn has_control_or_tab(s: &str) -> bool {
    s.bytes().any(|b| matches!(b, 0 | b'\t' | b'\n' | b'\r'))
}

/// Validates a secret ID: 1..=92 ASCII bytes from `[A-Za-z0-9._-]`, never
/// starting with `.` so it cannot collide with `.state` or `.kix-tmp-*`.
pub fn is_valid_secret_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_SECRET_ID_LEN
        && !id.starts_with('.')
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Validates a host name used in cache filenames (`<host>.age` / `<host>.json`)
/// and TSV records. Matches RFC 1123 length and forbids leading `.` so host
/// files can never collide with `.recipients.json`.
pub fn is_valid_host_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Reads a file up to `max_len` bytes, returning `InvalidData` if larger.
/// Preserves `ErrorKind::NotFound` so callers can handle missing files cleanly.
pub fn read_file_bounded(path: &Path, max_len: usize) -> std::io::Result<Vec<u8>> {
    let f = File::open(path)?;
    let cap = f
        .metadata()
        .map(|m| (m.len() as usize).min(max_len))
        .unwrap_or(0);
    let mut out = Vec::with_capacity(cap);
    f.take((max_len as u64).saturating_add(1))
        .read_to_end(&mut out)?;
    if out.len() > max_len {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("file exceeds maximum allowed size ({max_len} bytes)"),
        ));
    }
    Ok(out)
}

/// Reads up to `max_len` bytes from `reader` into a `Zeroizing<Vec<u8>>` without
/// leaving unzeroized plaintext behind in abandoned allocations when the buffer grows.
pub fn read_to_end_zeroized(
    mut reader: impl Read,
    initial_cap: usize,
    max_len: usize,
) -> std::io::Result<Zeroizing<Vec<u8>>> {
    let cap = initial_cap.min(max_len).max(256.min(max_len));
    let mut out = Zeroizing::new(Vec::with_capacity(cap));
    let mut chunk = Zeroizing::new([0u8; 8192]);
    loop {
        let remaining = max_len.saturating_sub(out.len());
        let to_read = if remaining == 0 {
            1
        } else {
            remaining.min(chunk.len())
        };
        let n = reader.read(&mut chunk[..to_read])?;
        if n == 0 {
            return Ok(out);
        }
        if out.len() + n > max_len {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("input exceeds maximum allowed size ({max_len} bytes)"),
            ));
        }
        if out.len() + n > out.capacity() {
            let new_cap = out
                .capacity()
                .saturating_mul(2)
                .max(out.len() + n)
                .min(max_len);
            let mut next = Zeroizing::new(Vec::with_capacity(new_cap));
            next.extend_from_slice(&out);
            out = next;
        }
        out.extend_from_slice(&chunk[..n]);
    }
}

/// Encodes a host bundle as a deterministic POSIX ustar tar archive readable by
/// standard `tar` (`age -d -i host.key <host>.age | tar -xO secrets/<id>`).
pub fn encode_bundle_tar(
    host: &str,
    secrets: &BTreeMap<String, &[u8]>,
) -> Result<Zeroizing<Vec<u8>>, String> {
    if !is_valid_host_name(host) {
        return Err(format!("invalid host name {host:?}"));
    }
    let mut total_blocks = 2usize; // EOF trailer (two 512-byte zero blocks)
    total_blocks = total_blocks
        .checked_add(1 + host.len().div_ceil(TAR_BLOCK_LEN))
        .ok_or("bundle size overflow")?;
    for (id, data) in secrets {
        if !is_valid_secret_id(id) {
            return Err(format!("invalid secret id {id:?}"));
        }
        if data.len() > MAX_SECRET_BYTES {
            return Err(format!(
                "secret {id:?} exceeds maximum allowed size ({MAX_SECRET_BYTES} bytes)"
            ));
        }
        total_blocks = total_blocks
            .checked_add(1 + data.len().div_ceil(TAR_BLOCK_LEN))
            .ok_or("bundle size overflow")?;
    }
    let total_bytes = total_blocks
        .checked_mul(TAR_BLOCK_LEN)
        .ok_or("bundle size overflow")?;
    if total_bytes > MAX_BUNDLE_BYTES {
        return Err(format!(
            "host bundle for {host:?} exceeds maximum allowed size ({MAX_BUNDLE_BYTES} bytes)"
        ));
    }

    let mut out = Zeroizing::new(Vec::with_capacity(total_bytes));
    push_tar_entry(&mut out, BUNDLE_HOST_PATH, host.as_bytes());
    for (id, data) in secrets {
        let path = format!("{BUNDLE_SECRETS_PREFIX}{id}");
        push_tar_entry(&mut out, &path, data);
    }
    // Two zero blocks mark end-of-archive in POSIX ustar.
    let eof_len = out.len() + TAR_BLOCK_LEN * 2;
    out.resize(eof_len, 0);
    Ok(out)
}

fn push_tar_entry(out: &mut Vec<u8>, path: &str, data: &[u8]) {
    debug_assert!(path.len() <= 100);
    let mut hdr = [0u8; TAR_BLOCK_LEN];
    hdr[..path.len()].copy_from_slice(path.as_bytes());
    hdr[100..108].copy_from_slice(b"0000400\0");
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    let size_oct = format!("{:011o}\0", data.len());
    hdr[124..136].copy_from_slice(size_oct.as_bytes());
    hdr[136..148].copy_from_slice(b"00000000000\0");
    hdr[148..156].copy_from_slice(b"        ");
    hdr[156] = b'0';
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    let cksum = format!("{sum:06o}\0 ");
    hdr[148..156].copy_from_slice(cksum.as_bytes());

    out.extend_from_slice(&hdr);
    out.extend_from_slice(data);
    let rem = data.len() % TAR_BLOCK_LEN;
    if rem != 0 {
        let padded_len = out.len() + (TAR_BLOCK_LEN - rem);
        out.resize(padded_len, 0);
    }
}

/// Reads an exact 512-byte tar block, returning `Ok(None)` only on clean EOF at
/// a block boundary and rejecting short trailing reads.
fn read_tar_block(reader: &mut impl Read, buf: &mut [u8; TAR_BLOCK_LEN]) -> Result<bool, String> {
    let mut filled = 0usize;
    while filled < TAR_BLOCK_LEN {
        let n = reader
            .read(&mut buf[filled..])
            .map_err(|e| format!("reading tar stream: {e}"))?;
        if n == 0 {
            if filled == 0 {
                return Ok(false);
            }
            return Err("truncated tar block".to_owned());
        }
        filled += n;
    }
    Ok(true)
}

fn read_exact_zeroized(reader: &mut impl Read, size: usize) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut out = Zeroizing::new(vec![0u8; size]);
    let mut filled = 0usize;
    while filled < size {
        let n = reader
            .read(&mut out[filled..])
            .map_err(|e| format!("reading tar entry body: {e}"))?;
        if n == 0 {
            return Err("truncated tar entry body".to_owned());
        }
        filled += n;
    }
    Ok(out)
}

/// Streams and strictly validates a POSIX ustar tar bundle, holding only one
/// secret plaintext in memory at a time. Requires `.kix/host` as the first entry
/// (matching `expected_host`), `ustar\0` / `00` headers, exact two-zero-block EOF
/// trailer with no non-zero trailing bytes, and total size <= `MAX_BUNDLE_BYTES`.
pub fn decode_bundle_tar_stream<R: Read>(
    mut reader: R,
    expected_host: &str,
    mut on_secret: impl FnMut(&str, Zeroizing<Vec<u8>>) -> Result<(), String>,
) -> Result<(), String> {
    let mut hdr = Zeroizing::new([0u8; TAR_BLOCK_LEN]);
    let mut pad = Zeroizing::new([0u8; TAR_BLOCK_LEN]);
    let mut total = 0usize;
    let mut host_verified = false;
    let mut seen_secrets: BTreeSet<String> = BTreeSet::new();
    let mut eof_zero_blocks = 0usize;

    while read_tar_block(&mut reader, &mut hdr)? {
        total = total
            .checked_add(TAR_BLOCK_LEN)
            .ok_or("tar bundle size overflow")?;
        if total > MAX_BUNDLE_BYTES {
            return Err(format!(
                "tar bundle exceeds maximum allowed size ({MAX_BUNDLE_BYTES} bytes)"
            ));
        }

        if hdr.iter().all(|&b| b == 0) {
            eof_zero_blocks += 1;
            continue;
        }
        if eof_zero_blocks > 0 {
            return Err("unexpected non-zero data after tar EOF marker".to_owned());
        }

        verify_tar_checksum(&*hdr)?;
        if &hdr[257..263] != b"ustar\0" || &hdr[263..265] != b"00" {
            return Err("invalid tar header magic/version (expected ustar\\0 and 00)".to_owned());
        }
        let typeflag = hdr[156];
        if typeflag != b'0' && typeflag != 0 {
            return Err(format!(
                "unsupported tar entry type {typeflag:#x} (only regular files allowed)"
            ));
        }
        let prefix = parse_tar_cstr(&hdr[345..500])?;
        if !prefix.is_empty() {
            return Err("unexpected tar entry path prefix".to_owned());
        }
        let name = parse_tar_cstr(&hdr[..100])?;
        let size = parse_tar_octal(&hdr[124..136])?;
        if size > MAX_SECRET_BYTES {
            return Err(format!(
                "tar entry {name:?} exceeds maximum allowed size ({MAX_SECRET_BYTES} bytes)"
            ));
        }
        let padded = size.div_ceil(TAR_BLOCK_LEN) * TAR_BLOCK_LEN;
        total = total
            .checked_add(padded)
            .ok_or("tar bundle size overflow")?;
        if total > MAX_BUNDLE_BYTES {
            return Err(format!(
                "tar bundle exceeds maximum allowed size ({MAX_BUNDLE_BYTES} bytes)"
            ));
        }

        let body = read_exact_zeroized(&mut reader, size)?;
        let rem = size % TAR_BLOCK_LEN;
        if rem != 0 {
            let need = TAR_BLOCK_LEN - rem;
            let mut filled = 0usize;
            while filled < need {
                let n = reader
                    .read(&mut pad[filled..need])
                    .map_err(|e| format!("reading tar entry padding: {e}"))?;
                if n == 0 {
                    return Err("truncated tar entry padding".to_owned());
                }
                filled += n;
            }
            if pad[..need].iter().any(|&b| b != 0) {
                return Err(format!("non-zero padding after tar entry {name:?}"));
            }
        }

        if !host_verified {
            if name != BUNDLE_HOST_PATH {
                return Err(format!(
                    "first tar entry must be {BUNDLE_HOST_PATH:?} (got {name:?})"
                ));
            }
            let host = std::str::from_utf8(&body)
                .map_err(|_| ".kix/host in tar bundle is not valid UTF-8".to_owned())?;
            if host != expected_host {
                return Err(format!(
                    "bundle host mismatch (bundle has {host:?}, expected {expected_host:?})"
                ));
            }
            host_verified = true;
            continue;
        }

        if name == BUNDLE_HOST_PATH {
            return Err("duplicate .kix/host entry in tar bundle".to_owned());
        }
        let Some(id) = name.strip_prefix(BUNDLE_SECRETS_PREFIX) else {
            return Err(format!("unexpected tar entry {name:?}"));
        };
        if !is_valid_secret_id(id) {
            return Err(format!("invalid secret id {id:?} in tar bundle"));
        }
        if !seen_secrets.insert(id.to_owned()) {
            return Err(format!("duplicate secret {id:?} in tar bundle"));
        }
        on_secret(id, body)?;
    }

    if !host_verified {
        return Err("tar bundle missing .kix/host entry".to_owned());
    }
    if eof_zero_blocks < 2 {
        return Err("tar bundle missing two zero-block EOF trailer".to_owned());
    }
    Ok(())
}

/// Decodes a complete tar bundle into memory (used by unit tests).
#[cfg(test)]
pub fn decode_bundle_tar(
    data: &[u8],
    expected_host: &str,
) -> Result<BTreeMap<String, Zeroizing<Vec<u8>>>, String> {
    let mut secrets = BTreeMap::new();
    decode_bundle_tar_stream(data, expected_host, |id, val| {
        secrets.insert(id.to_owned(), val);
        Ok(())
    })?;
    Ok(secrets)
}

fn verify_tar_checksum(hdr: &[u8]) -> Result<(), String> {
    // POSIX ustar encodes checksum as 6 octal digits followed by `\0 ` (or spaces/NULs).
    let ck_field = &hdr[148..156];
    let digits_len = ck_field
        .iter()
        .position(|&b| b == 0 || b == b' ')
        .unwrap_or(ck_field.len());
    if ck_field[digits_len..].iter().any(|&b| b != 0 && b != b' ') {
        return Err("invalid tar header checksum terminator".to_owned());
    }
    let expected = parse_tar_octal(&ck_field[..digits_len])?;
    let mut sum = 0usize;
    for (i, &b) in hdr.iter().enumerate() {
        if (148..156).contains(&i) {
            sum += usize::from(b' ');
        } else {
            sum += usize::from(b);
        }
    }
    if sum != expected {
        return Err(format!(
            "invalid tar header checksum (computed {sum:#o}, header {expected:#o})"
        ));
    }
    Ok(())
}

fn parse_tar_cstr(field: &[u8]) -> Result<&str, String> {
    let end = match field.iter().position(|&b| b == 0) {
        Some(pos) => {
            if field[pos..].iter().any(|&b| b != 0) {
                return Err("non-zero bytes after NUL in tar header field".to_owned());
            }
            pos
        }
        None => field.len(),
    };
    std::str::from_utf8(&field[..end]).map_err(|_| "tar header field is not valid UTF-8".to_owned())
}

fn parse_tar_octal(field: &[u8]) -> Result<usize, String> {
    let s = parse_tar_cstr(field)?.trim_matches([' ', '\0']);
    if s.is_empty() {
        return Ok(0);
    }
    if !s.bytes().all(|b| (b'0'..=b'7').contains(&b)) {
        return Err(format!("invalid octal field {s:?} in tar header"));
    }
    usize::from_str_radix(s, 8).map_err(|_| format!("octal field overflow {s:?} in tar header"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bundle_tar_round_trip_and_host_binding() {
        let mut secrets = BTreeMap::new();
        secrets.insert("empty".to_owned(), b"".as_slice());
        secrets.insert("db".to_owned(), b"s3cr3t\x00\xff".as_slice());
        let big = vec![0xab; 513];
        secrets.insert("padded".to_owned(), big.as_slice());

        let tar = encode_bundle_tar("node1", &secrets).unwrap();
        assert_eq!(tar.len() % TAR_BLOCK_LEN, 0);

        let decoded = decode_bundle_tar(&tar, "node1").unwrap();
        assert_eq!(decoded.len(), 3);
        assert_eq!(&*decoded["empty"], b"");
        assert_eq!(&*decoded["db"], b"s3cr3t\x00\xff");
        assert_eq!(&*decoded["padded"], big.as_slice());

        assert!(decode_bundle_tar(&tar, "node2").is_err());
    }

    #[test]
    fn bundle_tar_rejects_bad_checksum_eof_and_entries() {
        let mut secrets = BTreeMap::new();
        secrets.insert("a".to_owned(), b"1".as_slice());
        let mut tar = encode_bundle_tar("node1", &secrets).unwrap();

        // Bad checksum.
        let mut bad_ck = tar.clone();
        bad_ck[5] ^= 1;
        assert!(decode_bundle_tar(&bad_ck, "node1").is_err());

        // Missing EOF trailer blocks.
        assert!(decode_bundle_tar(&tar[..tar.len() - TAR_BLOCK_LEN], "node1").is_err());
        assert!(decode_bundle_tar(&tar[..tar.len() - TAR_BLOCK_LEN * 2], "node1").is_err());

        // Non-zero byte after EOF trailer.
        tar.extend_from_slice(&[0u8; TAR_BLOCK_LEN]);
        let last = tar.len() - 1;
        tar[last] = 1;
        assert!(decode_bundle_tar(&tar, "node1").is_err());

        // Unexpected path.
        let mut bad = Vec::new();
        push_tar_entry(&mut bad, ".kix/host", b"node1");
        push_tar_entry(&mut bad, "etc/passwd", b"x");
        let eof_len = bad.len() + TAR_BLOCK_LEN * 2;
        bad.resize(eof_len, 0);
        assert!(decode_bundle_tar(&bad, "node1").is_err());

        // Wrong first entry order.
        let mut wrong_order = Vec::new();
        push_tar_entry(&mut wrong_order, "secrets/a", b"1");
        push_tar_entry(&mut wrong_order, ".kix/host", b"node1");
        let eof_len = wrong_order.len() + TAR_BLOCK_LEN * 2;
        wrong_order.resize(eof_len, 0);
        assert!(decode_bundle_tar(&wrong_order, "node1").is_err());

        // Signed octal rejected.
        assert!(parse_tar_octal(b"+000010\0").is_err());
        // Trailing garbage after NUL rejected.
        assert!(parse_tar_cstr(b"abc\0x\0").is_err());
    }

    #[test]
    fn validates_ids_hosts_and_sha() {
        for ok in ["restic", "db-prod", "app_v1.env", "a"] {
            assert!(is_valid_secret_id(ok), "expected valid: {ok}");
        }
        let max_ok = "a".repeat(MAX_SECRET_ID_LEN);
        assert!(is_valid_secret_id(&max_ok));
        let too_long = "a".repeat(MAX_SECRET_ID_LEN + 1);
        assert!(!is_valid_secret_id(&too_long));
        for bad in [
            "",
            ".",
            "..",
            ".key",
            ".state",
            ".env",
            ".kix-tmp-1",
            "a/b",
            "a\tb",
        ] {
            assert!(!is_valid_secret_id(bad), "expected invalid: {bad:?}");
        }
        assert!(is_valid_host_name("web-01.lan"));
        for bad in ["", ".", "..", ".recipients.json", "a/b", "a\0b", "a\tb"] {
            assert!(!is_valid_host_name(bad), "expected invalid host: {bad:?}");
        }
        assert!(is_sha256_hex(&"0".repeat(64)));
        assert!(!is_sha256_hex(&"A".repeat(64)));
        assert!(has_control_or_tab("a\tb"));
        assert!(!has_control_or_tab("abc"));
    }

    #[test]
    fn read_to_end_zeroized_enforces_limit() {
        let data = b"hello world";
        let got = read_to_end_zeroized(&data[..], 4, 11).unwrap();
        assert_eq!(&*got, data);
        assert!(read_to_end_zeroized(&data[..], 4, 10).is_err());
    }

    #[test]
    fn hex_encode_matches_expected() {
        assert_eq!(hex_encode(&[0x00, 0x0f, 0xa5, 0xff]), "000fa5ff");
    }
}

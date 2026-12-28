mod fsutil;
mod mem;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{CStr, CString};
use std::fs::{self, DirBuilder, File};
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt};
use std::os::unix::io::{AsRawFd, FromRawFd, RawFd};
use std::path::Path;

use age::{Decryptor, Identity, pq};
use kix_format::{
    MAX_BUNDLE_BYTES, MAX_HOST_KEY_BYTES, MAX_STATE_BYTES, STATE_FILE_NAME, TMPFS_MAGIC,
    decode_bundle_tar_stream, has_control_or_tab, is_sha256_hex, is_valid_host_name,
    is_valid_secret_id, read_file_bounded, read_to_end_zeroized, sha256_hex,
};
use zeroize::Zeroizing;

// Linux >= 6.8 `statx` / `statmount` ABI constants (shared across x86_64 and aarch64).
const SYS_STATMOUNT: libc::c_long = 457;
const MNT_ID_REQ_SIZE_VER0: u32 = 24;
const STATX_MNT_ID_UNIQUE: u32 = 0x4000;
const STATMOUNT_SB_BASIC: u64 = 0x0001;
const STATMOUNT_MNT_BASIC: u64 = 0x0002;
const STATMOUNT_MNT_ROOT: u64 = 0x0008;
const STATMOUNT_MNT_POINT: u64 = 0x0010;
const STATMOUNT_FS_TYPE: u64 = 0x0020;
const STATMOUNT_MNT_OPTS: u64 = 0x0080;
const MOUNT_ATTR_NOSUID: u64 = 0x0002;
const MOUNT_ATTR_NODEV: u64 = 0x0004;
const MOUNT_ATTR_NOEXEC: u64 = 0x0008;

#[repr(C)]
struct StatMount {
    size: u32,
    mnt_opts: u32,
    mask: u64,
    sb_dev_major: u32,
    sb_dev_minor: u32,
    sb_magic: u64,
    sb_flags: u32,
    fs_type: u32,
    mnt_id: u64,
    mnt_parent_id: u64,
    mnt_id_old: u32,
    mnt_parent_id_old: u32,
    mnt_attr: u64,
    mnt_propagation: u64,
    mnt_peer_group: u64,
    mnt_master: u64,
    propagate_from: u64,
    mnt_root: u32,
    mnt_point: u32,
}

const _: () = {
    assert!(std::mem::offset_of!(StatMount, mnt_opts) == 4);
    assert!(std::mem::offset_of!(StatMount, mask) == 8);
    assert!(std::mem::offset_of!(StatMount, sb_magic) == 24);
    assert!(std::mem::offset_of!(StatMount, fs_type) == 36);
    assert!(std::mem::offset_of!(StatMount, mnt_attr) == 64);
    assert!(std::mem::offset_of!(StatMount, mnt_root) == 104);
    assert!(std::mem::offset_of!(StatMount, mnt_point) == 108);
};

#[repr(C, align(8))]
struct StatMountBuf([u8; 4096]);

#[repr(C)]
struct MntIdReq {
    size: u32,
    mnt_fd: u32,
    mnt_id: u64,
    param: u64,
}

struct Profile {
    host_name: String,
    bundle_sha256: String,
    bundle_path: String,
    host_keys: Vec<String>,
    secrets: Vec<SecretSpec>,
}

struct SecretSpec {
    id: String,
    digest: String,
}

fn main() {
    if let Err(err) = run() {
        eprintln!("Error: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    mem::harden_process();
    let (profile_path, runtime_dir) = parse_args()?;
    let profile = load_profile(&profile_path)?;

    let rt_dir = Path::new(&runtime_dir);
    let (rt_file, euid) = open_and_verify_runtime_dir(rt_dir)?;
    let dir_fd = rt_file.as_raw_fd();

    let (prev_bundle_sha, previous) = load_state_at(dir_fd, euid);
    let bundle_changed = prev_bundle_sha.as_deref() != Some(&profile.bundle_sha256);

    let mut dirty: Vec<&SecretSpec> = Vec::new();
    let mut managed: BTreeMap<String, String> = BTreeMap::new();
    let mut unchanged = 0usize;

    for secret in &profile.secrets {
        let dest_ok = fsutil::is_regular_file_at(dir_fd, &secret.id, euid, 0o400);
        let is_dirty =
            bundle_changed || previous.get(&secret.id) != Some(&secret.digest) || !dest_ok;
        if is_dirty {
            dirty.push(secret);
        } else {
            unchanged += 1;
        }
        managed.insert(secret.id.clone(), secret.digest.clone());
    }

    // Phase 1: when anything is dirty, stream-decrypt the host age bundle once,
    // verify its SHA-256 and embedded `.kix/host`, skip entries whose existing
    // file bytes already match, and stage changed secrets into `.kix-tmp-*`.
    let mut staged: Vec<(String, String)> = Vec::new();
    let dirty_ids: BTreeSet<&str> = dirty.iter().map(|s| s.id.as_str()).collect();
    if !dirty.is_empty() {
        let bundle_path = Path::new(&profile.bundle_path);
        let mut seen_dirty: BTreeSet<String> = BTreeSet::new();
        let stream_res = stream_unlock_bundle(bundle_path, &profile, |id, plaintext| {
            if !dirty_ids.contains(id) {
                return Ok(());
            }
            seen_dirty.insert(id.to_owned());
            if fsutil::file_equals_at(dir_fd, id, euid, 0o400, &plaintext) {
                unchanged += 1;
                return Ok(());
            }
            let tmp_name = fsutil::write_stage_at(dir_fd, &plaintext, 0o400)?;
            staged.push((id.to_owned(), tmp_name));
            Ok(())
        });
        if let Err(err) = stream_res {
            for (_, tmp_name) in staged {
                let _ = fsutil::unlink_at(dir_fd, &tmp_name);
            }
            return Err(err);
        }
        for secret in &dirty {
            if !seen_dirty.contains(&secret.id) {
                for (_, tmp_name) in staged {
                    let _ = fsutil::unlink_at(dir_fd, &tmp_name);
                }
                return Err(format!(
                    "secret {:?} missing from bundle {bundle_path:?}",
                    secret.id
                ));
            }
        }
    }

    // Phase 2: commit all staged files atomically via `renameat`.
    let synced = staged.len();
    for (idx, (id, tmp_name)) in staged.iter().enumerate() {
        if let Err(err) = fsutil::rename_at(dir_fd, tmp_name, id) {
            for (_, rem) in &staged[idx..] {
                let _ = fsutil::unlink_at(dir_fd, rem);
            }
            return Err(err);
        }
    }

    // Scan the exclusive 0700 runtime directory directly via `dir_fd` so stale
    // files (and stray `.kix-tmp-*` entries, including symlinks/FIFOs) are
    // removed even if `.state` was lost or corrupted.
    for name in fsutil::list_entries_at(dir_fd)? {
        if name == STATE_FILE_NAME || managed.contains_key(&name) {
            continue;
        }
        match fsutil::unlink_at(dir_fd, &name) {
            Ok(true) if !name.starts_with(".kix-tmp-") => {
                eprintln!("kix-sync: removed stale secret {name}");
            }
            Ok(_) => {}
            Err(e) => eprintln!("kix-sync: warning: failed to remove stale entry {name}: {e}"),
        }
    }

    save_state_at(dir_fd, &profile.bundle_sha256, &managed)?;
    eprintln!("kix-sync: synced {synced} secret(s) ({unchanged} unchanged)");
    Ok(())
}

fn stream_unlock_bundle(
    bundle_path: &Path,
    profile: &Profile,
    on_secret: impl FnMut(&str, Zeroizing<Vec<u8>>) -> Result<(), String>,
) -> Result<(), String> {
    let encrypted = read_file_bounded(bundle_path, MAX_BUNDLE_BYTES)
        .map_err(|e| format!("reading {bundle_path:?}: {e}"))?;
    let actual_sha = sha256_hex(&encrypted);
    if actual_sha != profile.bundle_sha256 {
        return Err(format!(
            "bundle {bundle_path:?} SHA-256 mismatch (got {actual_sha}, expected {})",
            profile.bundle_sha256
        ));
    }

    let ids = load_host_identities(&profile.host_keys)?;
    let decryptor = Decryptor::new_buffered(encrypted.as_slice())
        .map_err(|e| format!("reading {bundle_path:?}: {e}"))?;
    let refs: Vec<&dyn Identity> = ids.iter().map(|i| i.as_ref() as &dyn Identity).collect();
    let stream = decryptor
        .decrypt(refs.into_iter())
        .map_err(|e| format!("decrypting {bundle_path:?}: {e}"))?;
    decode_bundle_tar_stream(stream, &profile.host_name, on_secret)
}

fn load_host_identities(paths: &[String]) -> Result<Vec<Box<dyn Identity + Send + Sync>>, String> {
    let mut ids: Vec<Box<dyn Identity + Send + Sync>> = Vec::new();
    let mut errs = Vec::new();
    for path in paths {
        let raw = match read_host_key_file(path) {
            Ok(r) => r,
            Err(e) => {
                errs.push(e);
                continue;
            }
        };
        let stripped = raw.strip_prefix(&[0xef, 0xbb, 0xbf]).unwrap_or(&raw);
        if stripped.starts_with(b"-----BEGIN AGE ENCRYPTED FILE-----") {
            errs.push(format!(
                "{path}: host key file is age-encrypted; kix-sync requires a plaintext key"
            ));
            continue;
        }
        if stripped.starts_with(b"-----BEGIN") {
            errs.push(format!(
                "{path}: SSH host keys are not supported in kix; use age-keygen -pq"
            ));
            continue;
        }
        let Ok(text) = std::str::from_utf8(stripped) else {
            errs.push(format!("{path}: not valid UTF-8"));
            continue;
        };
        for line in text.lines() {
            let line = line.trim_end_matches('\r');
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Ok(id) = line.parse::<pq::Identity>() {
                ids.push(Box::new(id));
            } else {
                #[cfg(feature = "plugins")]
                {
                    use age::{NoCallbacks, plugin};
                    if let Ok(id) = line.parse::<plugin::Identity>() {
                        match plugin::IdentityPluginV1::new(
                            id.plugin(),
                            std::slice::from_ref(&id),
                            NoCallbacks,
                        ) {
                            Ok(p) => ids.push(Box::new(p)),
                            Err(e) => {
                                errs.push(format!("{path}: resolving plugin {}: {e}", id.plugin()))
                            }
                        }
                        continue;
                    }
                }
                errs.push(format!("{path}: unrecognized identity line"));
            }
        }
    }
    if ids.is_empty() {
        return Err(format!("no usable host key found ({})", errs.join("; ")));
    }
    Ok(ids)
}

fn read_host_key_file(path: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let f = File::open(path).map_err(|e| format!("{path}: {e}"))?;
    let cap = match f.metadata() {
        Ok(meta) => {
            if (meta.mode() & 0o077) != 0 {
                eprintln!(
                    "kix-sync: warning: host key {path:?} is group/world accessible (mode {:o}; expected 0600 or 0400)",
                    meta.mode() & 0o777
                );
            }
            meta.len() as usize
        }
        Err(_) => 4096,
    };
    read_to_end_zeroized(f, cap, MAX_HOST_KEY_BYTES).map_err(|e| format!("{path}: {e}"))
}

fn open_and_verify_runtime_dir(dir: &Path) -> Result<(File, u32), String> {
    if let Err(e) = fs::symlink_metadata(dir) {
        if e.kind() == std::io::ErrorKind::NotFound {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|err| format!("creating {dir:?}: {err}"))?;
        } else {
            return Err(format!("stat {dir:?}: {e}"));
        }
    }

    let c_path = CString::new(dir.as_os_str().as_bytes())
        .map_err(|_| format!("runtime dir {dir:?} contains NUL byte"))?;
    // SAFETY: `c_path` is a valid NUL-terminated path; `O_DIRECTORY | O_NOFOLLOW`
    // rejects symlinks and non-directories atomically at open time.
    let raw_fd = unsafe {
        libc::open(
            c_path.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if raw_fd < 0 {
        return Err(format!(
            "opening runtime dir {dir:?}: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `raw_fd` is a newly opened, owned file descriptor.
    let dir_file = unsafe { File::from_raw_fd(raw_fd) };
    let fd = dir_file.as_raw_fd();

    let meta = dir_file
        .metadata()
        .map_err(|e| format!("fstat {dir:?}: {e}"))?;
    // SAFETY: `geteuid()` has no preconditions and cannot fail on Linux.
    let euid = unsafe { libc::geteuid() };
    if meta.uid() != euid {
        return Err(format!(
            "runtime directory {dir:?} is owned by uid {}, expected {euid}",
            meta.uid()
        ));
    }

    verify_mount_via_statmount(fd, dir)?;

    // Only tighten permissions after verifying the target is our noswap,noexec,nosuid,nodev tmpfs.
    // SAFETY: `fd` is a valid open directory fd owned by `euid`.
    if unsafe { libc::fchmod(fd, 0o700) } != 0 {
        return Err(format!(
            "fchmod {dir:?}: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok((dir_file, euid))
}

/// Verifies `tmpfs` magic, `noexec`, `nosuid`, `nodev`, and `noswap` directly
/// from the kernel via `statx(STATX_MNT_ID_UNIQUE)` + `statmount(2)` (Linux >= 6.12).
fn verify_mount_via_statmount(fd: RawFd, dir: &Path) -> Result<(), String> {
    // SAFETY: `libc::statx` is a plain C struct where all-zero bytes are valid.
    let mut sx: libc::statx = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is an open directory fd, empty path is NUL-terminated, `sx` is writable.
    if unsafe {
        libc::statx(
            fd,
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            STATX_MNT_ID_UNIQUE,
            &mut sx,
        )
    } != 0
    {
        return Err(format!(
            "statx {dir:?}: {}",
            std::io::Error::last_os_error()
        ));
    }
    if sx.stx_mask & STATX_MNT_ID_UNIQUE == 0 {
        return Err(format!(
            "kernel did not return STATX_MNT_ID_UNIQUE for {dir:?} (Linux >= 6.12 required)"
        ));
    }

    let req = MntIdReq {
        size: MNT_ID_REQ_SIZE_VER0,
        mnt_fd: 0,
        mnt_id: sx.stx_mnt_id,
        param: STATMOUNT_SB_BASIC
            | STATMOUNT_MNT_BASIC
            | STATMOUNT_MNT_ROOT
            | STATMOUNT_MNT_POINT
            | STATMOUNT_FS_TYPE
            | STATMOUNT_MNT_OPTS,
    };
    let mut aligned = StatMountBuf([0u8; 4096]);
    let buf = &mut aligned.0;
    // SAFETY: `req` is initialized with `MNT_ID_REQ_SIZE_VER0` and `buf` is 8-byte aligned.
    if unsafe {
        libc::syscall(
            SYS_STATMOUNT,
            &req as *const MntIdReq,
            buf.as_mut_ptr(),
            buf.len(),
            0usize,
        )
    } != 0
    {
        return Err(format!(
            "statmount {dir:?}: {}",
            std::io::Error::last_os_error()
        ));
    }

    // SAFETY: `StatMountBuf` is 8-byte aligned and 4096 bytes (>= `size_of::<StatMount>()`),
    // and the kernel initialized the fixed prefix before returning 0.
    let sm = unsafe { &*(buf.as_ptr() as *const StatMount) };
    let fs_type = if sm.mask & STATMOUNT_FS_TYPE != 0 {
        cstr_in_statmount(buf, sm.fs_type)
    } else {
        ""
    };
    if sm.mask & STATMOUNT_SB_BASIC == 0 || sm.sb_magic as i64 != TMPFS_MAGIC || fs_type != "tmpfs"
    {
        return Err(format!(
            "refusing non-tmpfs runtime directory {dir:?} (fs: {fs_type})"
        ));
    }
    let mnt_root = if sm.mask & STATMOUNT_MNT_ROOT != 0 {
        cstr_in_statmount(buf, sm.mnt_root)
    } else {
        ""
    };
    let mnt_point = if sm.mask & STATMOUNT_MNT_POINT != 0 {
        cstr_in_statmount(buf, sm.mnt_point)
    } else {
        ""
    };
    if sm.mask & STATMOUNT_MNT_ROOT == 0
        || sm.mask & STATMOUNT_MNT_POINT == 0
        || mnt_root != "/"
        || Path::new(mnt_point) != dir
    {
        return Err(format!(
            "runtime directory {dir:?} must be a dedicated tmpfs mountpoint (got root={mnt_root:?}, point={mnt_point:?})"
        ));
    }
    let required_attrs = MOUNT_ATTR_NOEXEC | MOUNT_ATTR_NOSUID | MOUNT_ATTR_NODEV;
    if sm.mask & STATMOUNT_MNT_BASIC == 0 || (sm.mnt_attr & required_attrs) != required_attrs {
        return Err(format!(
            "runtime directory {dir:?} must be mounted with noexec,nosuid,nodev"
        ));
    }
    let mnt_opts = if sm.mask & STATMOUNT_MNT_OPTS != 0 {
        cstr_in_statmount(buf, sm.mnt_opts)
    } else {
        ""
    };
    if !has_noswap_opt(mnt_opts) {
        return Err(format!(
            "runtime directory {dir:?} must be mounted with noswap (got opts: {mnt_opts:?})"
        ));
    }
    Ok(())
}

fn cstr_in_statmount(buf: &[u8], str_off: u32) -> &str {
    const STR_BASE: usize = 512;
    let start = STR_BASE.saturating_add(str_off as usize);
    if start >= buf.len() {
        return "";
    }
    CStr::from_bytes_until_nul(&buf[start..])
        .ok()
        .and_then(|c| c.to_str().ok())
        .unwrap_or("")
}

fn has_noswap_opt(mnt_opts: &str) -> bool {
    mnt_opts.split(',').any(|o| o == "noswap")
}

fn parse_args() -> Result<(String, String), String> {
    let mut profile = None;
    let mut runtime_dir = "/run/kix".to_owned();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--profile" => profile = Some(args.next().ok_or("--profile requires a value")?),
            "--runtime-dir" => {
                runtime_dir = args.next().ok_or("--runtime-dir requires a value")?;
            }
            other => return Err(format!("unknown argument: {other}")),
        }
    }
    let profile = profile.ok_or("missing required --profile <path>")?;
    if runtime_dir.is_empty()
        || runtime_dir.contains('\0')
        || !Path::new(&runtime_dir).is_absolute()
    {
        return Err("invalid --runtime-dir (must be an absolute path)".to_owned());
    }
    Ok((profile, runtime_dir))
}

/// Parses the tab-separated host profile generated by Nix:
/// - `H\t<hostName>\t<bundleSha256>\t<bundlePath>`
/// - `K\t<hostKeyPath>`
/// - `S\t<id>\t<srcSha256>`
fn load_profile(path: &str) -> Result<Profile, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("reading profile {path:?}: {e}"))?;
    parse_profile_text(&text)
}

fn parse_profile_text(text: &str) -> Result<Profile, String> {
    let mut host_name = None;
    let mut bundle_sha256 = None;
    let mut bundle_path = None;
    let mut host_keys = Vec::new();
    let mut secrets = Vec::new();
    let mut seen_ids = BTreeSet::new();

    for (idx, line) in text.split('\n').enumerate() {
        if line.is_empty() {
            continue;
        }
        let lineno = idx + 1;
        let mut parts = line.split('\t');
        match (
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
            parts.next(),
        ) {
            (Some("H"), Some(h), Some(sha), Some(b), None) => {
                if host_name.is_some() {
                    return Err(format!("line {lineno}: duplicate H header record"));
                }
                if !is_valid_host_name(h) {
                    return Err(format!("line {lineno}: invalid host name {h:?}"));
                }
                if !is_sha256_hex(sha) {
                    return Err(format!("line {lineno}: invalid bundle SHA-256 {sha:?}"));
                }
                if b.is_empty() || has_control_or_tab(b) {
                    return Err(format!("line {lineno}: invalid bundle path {b:?}"));
                }
                host_name = Some(h.to_owned());
                bundle_sha256 = Some(sha.to_owned());
                bundle_path = Some(b.to_owned());
            }
            (Some("K"), Some(p), None, None, None) => {
                if p.is_empty() || has_control_or_tab(p) {
                    return Err(format!("line {lineno}: invalid host key path {p:?}"));
                }
                host_keys.push(p.to_owned());
            }
            (Some("S"), Some(id), Some(digest), None, None) => {
                if !is_valid_secret_id(id) {
                    return Err(format!("line {lineno}: invalid secret id {id:?}"));
                }
                if !seen_ids.insert(id) {
                    return Err(format!("line {lineno}: duplicate secret id {id:?}"));
                }
                if !is_sha256_hex(digest) {
                    return Err(format!("line {lineno}: invalid digest for secret {id:?}"));
                }
                secrets.push(SecretSpec {
                    id: id.to_owned(),
                    digest: digest.to_owned(),
                });
            }
            _ => return Err(format!("line {lineno}: malformed profile record")),
        }
    }

    if host_keys.is_empty() {
        return Err("profile missing K host key record".to_owned());
    }

    Ok(Profile {
        host_name: host_name.ok_or("profile missing H header record")?,
        bundle_sha256: bundle_sha256.ok_or("profile missing bundle SHA-256")?,
        bundle_path: bundle_path.ok_or("profile missing bundle path")?,
        host_keys,
        secrets,
    })
}

fn load_state_at(dir_fd: RawFd, euid: u32) -> (Option<String>, BTreeMap<String, String>) {
    let c_name = CString::new(STATE_FILE_NAME).expect("state filename has no NUL");
    // SAFETY: `dir_fd` is open; `O_NOFOLLOW | O_NONBLOCK` refuses symlinks and FIFO hangs.
    let fd = unsafe {
        libc::openat(
            dir_fd,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return (None, BTreeMap::new());
    }
    // SAFETY: `fd` is a newly opened, owned file descriptor.
    let file = unsafe { File::from_raw_fd(fd) };
    // SAFETY: `libc::stat` is a plain C struct where all-zero bytes are valid.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is open and `st` is writable.
    if unsafe { libc::fstat(fd, &mut st) } != 0
        || (st.st_mode & libc::S_IFMT) != libc::S_IFREG
        || st.st_nlink != 1
        || st.st_uid != euid
        || (st.st_mode & 0o7777) != 0o600
    {
        return (None, BTreeMap::new());
    }
    let mut raw = Vec::new();
    if file
        .take((MAX_STATE_BYTES as u64).saturating_add(1))
        .read_to_end(&mut raw)
        .is_err()
        || raw.len() > MAX_STATE_BYTES
    {
        return (None, BTreeMap::new());
    }
    let Ok(text) = std::str::from_utf8(&raw) else {
        return (None, BTreeMap::new());
    };
    let mut bundle_sha = None;
    let mut out = BTreeMap::new();
    for (idx, line) in text.split('\n').enumerate() {
        if line.is_empty() {
            continue;
        }
        let mut parts = line.split('\t');
        match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some("B"), Some(sha), None, None) if is_sha256_hex(sha) => {
                bundle_sha = Some(sha.to_owned());
            }
            (Some("S"), Some(id), Some(digest), None)
                if is_valid_secret_id(id) && is_sha256_hex(digest) =>
            {
                out.insert(id.to_owned(), digest.to_owned());
            }
            _ => eprintln!(
                "kix-sync: warning: ignoring malformed state line {}",
                idx + 1
            ),
        }
    }
    (bundle_sha, out)
}

fn save_state_at(
    dir_fd: RawFd,
    bundle_sha256: &str,
    managed: &BTreeMap<String, String>,
) -> Result<(), String> {
    let mut out = format!("B\t{bundle_sha256}\n");
    for (id, digest) in managed {
        out.push_str("S\t");
        out.push_str(id);
        out.push('\t');
        out.push_str(digest);
        out.push('\n');
    }
    fsutil::write_atomic_at(dir_fd, STATE_FILE_NAME, out.as_bytes(), 0o600)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn state_round_trip() {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).unwrap();
        let dir =
            std::env::temp_dir().join(format!("kix-sync-state-{}", kix_format::hex_encode(&rnd)));
        fs::create_dir_all(&dir).unwrap();
        let f = File::open(&dir).unwrap();
        let fd = f.as_raw_fd();

        let bsha = "a".repeat(64);
        let mut map = BTreeMap::new();
        map.insert("B".to_owned(), "b".repeat(64));
        map.insert("db".to_owned(), "c".repeat(64));

        save_state_at(fd, &bsha, &map).unwrap();
        // SAFETY: `geteuid()` has no preconditions and cannot fail on Linux.
        let euid = unsafe { libc::geteuid() };
        let (loaded_sha, loaded_map) = load_state_at(fd, euid);
        assert_eq!(loaded_sha.as_deref(), Some(bsha.as_str()));
        assert_eq!(loaded_map, map);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn profile_validation() {
        let bsha = "1".repeat(64);
        let dsha = "2".repeat(64);
        let ok = format!(
            "H\tnode1\t{bsha}\t/nix/store/x/node1.age\nK\t/var/lib/kix/host.key\nS\tdb\t{dsha}\n"
        );
        let p = parse_profile_text(&ok).unwrap();
        assert_eq!(p.host_name, "node1");
        assert_eq!(p.bundle_sha256, bsha);
        assert_eq!(p.secrets.len(), 1);

        assert!(parse_profile_text("H\tnode1\tshort\t/x\n").is_err());
        assert!(parse_profile_text(&format!("H\t.bad\t{bsha}\t/x\n")).is_err());
        assert!(
            parse_profile_text(&format!(
                "H\tnode1\t{bsha}\t/x\nS\tdb\t{dsha}\nS\tdb\t{dsha}\n"
            ))
            .is_err()
        );
    }

    #[test]
    fn detects_noswap_option() {
        assert!(has_noswap_opt("rw,noswap,size=32M"));
        assert!(!has_noswap_opt("rw,size=32M"));
    }

    #[test]
    fn pq_bundle_round_trip_and_hash_check() {
        use age::Encryptor;
        use std::io::Write;

        let id = pq::Identity::generate();
        let recip = id.to_public();
        let mut secrets = BTreeMap::new();
        secrets.insert("db".to_owned(), b"pw123".as_slice());
        let tar = kix_format::encode_bundle_tar("host1", &secrets).unwrap();

        let mut ct = Vec::new();
        let enc =
            Encryptor::with_recipients(std::iter::once(&recip as &dyn age::Recipient)).unwrap();
        let mut w = enc.wrap_output(&mut ct).unwrap();
        w.write_all(&tar).unwrap();
        w.finish().unwrap();

        let dir = std::env::temp_dir().join("kix-sync-pq-bundle-test");
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let bundle_path = dir.join("host1.age");
        let key_path = dir.join("host.key");
        fs::write(&bundle_path, &ct).unwrap();
        let key_str = age::secrecy::ExposeSecret::expose_secret(&id.to_string()).to_owned();
        fs::write(&key_path, key_str).unwrap();

        let profile = Profile {
            host_name: "host1".to_owned(),
            bundle_sha256: sha256_hex(&ct),
            bundle_path: bundle_path.to_str().unwrap().to_owned(),
            host_keys: vec![key_path.to_str().unwrap().to_owned()],
            secrets: vec![SecretSpec {
                id: "db".to_owned(),
                digest: "d".repeat(64),
            }],
        };
        let mut dec = BTreeMap::new();
        stream_unlock_bundle(&bundle_path, &profile, |id, pt| {
            dec.insert(id.to_owned(), pt);
            Ok(())
        })
        .unwrap();
        assert_eq!(&*dec["db"], b"pw123");

        let mut bad_host = profile;
        bad_host.host_name = "host2".to_owned();
        assert!(stream_unlock_bundle(&bundle_path, &bad_host, |_, _| Ok(())).is_err());

        bad_host.host_name = "host1".to_owned();
        bad_host.bundle_sha256 = "0".repeat(64);
        assert!(stream_unlock_bundle(&bundle_path, &bad_host, |_, _| Ok(())).is_err());
        let _ = fs::remove_dir_all(&dir);
    }
}

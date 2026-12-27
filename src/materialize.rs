use std::ffi::CString;
use std::fs::{self, Permissions};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use rustix::fs::{Gid, Uid, fchown};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

/// Pulls one secret from `kix.socket` and atomically writes it to `dest_path`.
/// The `tmpfs,noswap` mount itself is managed declaratively by `systemd.mounts`.
pub fn run_materialize(
    socket_path: &str,
    dest_path: &str,
    mode_str: &str,
    owner: &str,
    group: &str,
) -> Result<()> {
    let perm = parse_permissions(mode_str)?;
    let uid = lookup_uid(owner)?;
    let gid = lookup_gid(group)?;

    let mut stream = UnixStream::connect(socket_path)
        .with_context(|| format!("connecting to kix socket {socket_path:?}"))?;
    let mut plain = Zeroizing::new(Vec::new());
    stream
        .read_to_end(&mut plain)
        .with_context(|| format!("reading credential from {socket_path:?}"))?;

    let dest = Path::new(dest_path);
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| anyhow!("invalid destination path {dest_path:?}"))?;
    fs::create_dir_all(parent).with_context(|| format!("creating {parent:?}"))?;

    let mut tmp = NamedTempFile::new_in(parent)
        .with_context(|| format!("creating temp file in {parent:?}"))?;
    tmp.write_all(&plain)
        .with_context(|| format!("writing plaintext for {dest:?}"))?;
    tmp.as_file()
        .set_permissions(Permissions::from_mode(perm))
        .with_context(|| format!("chmod {dest:?}"))?;
    fchown(tmp.as_file(), Some(uid), Some(gid))
        .with_context(|| format!("fchown {dest:?} to {owner}:{group}"))?;
    tmp.persist(dest)
        .map_err(|e| e.error)
        .with_context(|| format!("installing {dest:?}"))?;

    eprintln!("kix: materialized {}", dest.display());
    Ok(())
}

pub fn parse_permissions(s: &str) -> Result<u32> {
    let trimmed = s.strip_prefix('0').unwrap_or(s);
    let mode =
        u32::from_str_radix(trimmed, 8).with_context(|| format!("parsing permissions {s:?}"))?;
    if mode > 0o777 {
        bail!("permissions {s:?} are above 0777: setuid, setgid and sticky are not supported");
    }
    Ok(mode)
}

fn lookup_uid(name: &str) -> Result<Uid> {
    if name.is_empty() || name == "root" {
        return Ok(Uid::ROOT);
    }
    if let Ok(n) = name.parse::<u32>() {
        return Ok(Uid::from_raw(n));
    }
    nss_lookup_uid(name)
}

fn lookup_gid(name: &str) -> Result<Gid> {
    if name.is_empty() || name == "root" {
        return Ok(Gid::ROOT);
    }
    if let Ok(n) = name.parse::<u32>() {
        return Ok(Gid::from_raw(n));
    }
    nss_lookup_gid(name)
}

macro_rules! nss_lookup {
    ($fn_name:ident, $c_type:ty, $libc_fn:ident, $field:ident, $out:ident, $label:literal) => {
        fn $fn_name(name: &str) -> Result<$out> {
            let cname = CString::new(name)?;
            let mut buf = vec![0u8; 4096];
            let mut entry = std::mem::MaybeUninit::<$c_type>::uninit();
            let mut result = std::ptr::null_mut();

            loop {
                // SAFETY: `cname` is NUL-terminated, `entry` and `buf` are valid
                // writable storage sized by `buf.len()`, and the `_r` variant is thread-safe.
                let rc = unsafe {
                    libc::$libc_fn(
                        cname.as_ptr(),
                        entry.as_mut_ptr(),
                        buf.as_mut_ptr().cast(),
                        buf.len(),
                        &raw mut result,
                    )
                };
                if rc == libc::ERANGE && buf.len() < 1 << 20 {
                    buf.resize(buf.len() * 2, 0);
                    continue;
                }
                if rc != 0 {
                    return Err(std::io::Error::from_raw_os_error(rc))
                        .with_context(|| format!("looking up {} {name:?}", $label));
                }
                if result.is_null() {
                    bail!("unknown {} {name:?}", $label);
                }
                // SAFETY: `rc == 0` and `result` is non-null, so `entry` was initialized.
                return Ok($out::from_raw(unsafe { entry.assume_init().$field }));
            }
        }
    };
}

nss_lookup!(
    nss_lookup_uid,
    libc::passwd,
    getpwnam_r,
    pw_uid,
    Uid,
    "owner"
);
nss_lookup!(
    nss_lookup_gid,
    libc::group,
    getgrnam_r,
    gr_gid,
    Gid,
    "group"
);

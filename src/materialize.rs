use std::collections::HashMap;
use std::ffi::CString;
use std::fs::{self, Permissions};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use rustix::fs::{Gid, Uid, fchown};
use tempfile::NamedTempFile;

/// Caches NSS user/group lookups across a single sync run.
#[derive(Default)]
pub struct IdCache {
    uids: HashMap<String, Uid>,
    gids: HashMap<String, Gid>,
    is_root: Option<bool>,
}

impl IdCache {
    fn running_as_root(&mut self) -> bool {
        *self.is_root.get_or_insert_with(|| {
            // SAFETY: `geteuid` has no preconditions and always succeeds.
            unsafe { libc::geteuid() == 0 }
        })
    }

    fn resolve_uid(&mut self, name: &str) -> Result<Uid> {
        if let Some(&uid) = self.uids.get(name) {
            return Ok(uid);
        }
        let uid = lookup_uid(name)?;
        self.uids.insert(name.to_owned(), uid);
        Ok(uid)
    }

    fn resolve_gid(&mut self, name: &str) -> Result<Gid> {
        if let Some(&gid) = self.gids.get(name) {
            return Ok(gid);
        }
        let gid = lookup_gid(name)?;
        self.gids.insert(name.to_owned(), gid);
        Ok(gid)
    }
}

/// Atomically installs `plaintext` at `dest_path` with exact mode and ownership.
pub fn write_secret_file(
    dest_path: &str,
    plaintext: &[u8],
    mode_str: &str,
    owner: &str,
    group: &str,
    ids: &mut IdCache,
) -> Result<()> {
    let perm = parse_permissions(mode_str)?;
    let uid = ids.resolve_uid(owner)?;
    let gid = ids.resolve_gid(group)?;

    let dest = Path::new(dest_path);
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| anyhow!("invalid destination path {dest_path:?}"))?;

    let mut tmp = match NamedTempFile::new_in(parent) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(parent).with_context(|| format!("creating {parent:?}"))?;
            NamedTempFile::new_in(parent)
                .with_context(|| format!("creating temp file in {parent:?}"))?
        }
        Err(e) => return Err(e).with_context(|| format!("creating temp file in {parent:?}")),
    };
    tmp.write_all(plaintext)
        .with_context(|| format!("writing plaintext for {dest:?}"))?;
    tmp.as_file()
        .set_permissions(Permissions::from_mode(perm))
        .with_context(|| format!("chmod {dest:?}"))?;
    // When running as root, new temp files are already owned by root:root.
    if !(ids.running_as_root() && uid == Uid::ROOT && gid == Gid::ROOT) {
        fchown(tmp.as_file(), Some(uid), Some(gid))
            .with_context(|| format!("fchown {dest:?} to {owner}:{group}"))?;
    }
    tmp.persist(dest)
        .map_err(|e| e.error)
        .with_context(|| format!("installing {dest:?}"))?;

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

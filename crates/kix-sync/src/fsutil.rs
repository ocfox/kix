//! Zero-`tempfile` atomic file writer with cached NSS lookups.

use std::collections::HashMap;
use std::ffi::CString;
use std::fs::{self, File, OpenOptions, Permissions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use rustix::fs::{Gid, Uid, fchown};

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

    fn resolve_uid(&mut self, name: &str) -> Result<Uid, String> {
        if let Some(&uid) = self.uids.get(name) {
            return Ok(uid);
        }
        let uid = lookup_uid(name)?;
        self.uids.insert(name.to_owned(), uid);
        Ok(uid)
    }

    fn resolve_gid(&mut self, name: &str) -> Result<Gid, String> {
        if let Some(&gid) = self.gids.get(name) {
            return Ok(gid);
        }
        let gid = lookup_gid(name)?;
        self.gids.insert(name.to_owned(), gid);
        Ok(gid)
    }
}

pub fn write_atomic(
    dest_path: &str,
    data: &[u8],
    mode_str: &str,
    owner: &str,
    group: &str,
    ids: &mut IdCache,
) -> Result<(), String> {
    let perm = parse_permissions(mode_str)?;
    let uid = ids.resolve_uid(owner)?;
    let gid = ids.resolve_gid(group)?;

    let dest = Path::new(dest_path);
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| format!("invalid destination path {dest_path:?}"))?;

    let (tmp_path, mut file) = create_temp_in(parent)?;
    let write_res = (|| -> Result<(), String> {
        file.write_all(data)
            .map_err(|e| format!("writing {dest:?}: {e}"))?;
        file.set_permissions(Permissions::from_mode(perm))
            .map_err(|e| format!("chmod {dest:?}: {e}"))?;
        if !(ids.running_as_root() && uid == Uid::ROOT && gid == Gid::ROOT) {
            fchown(&file, Some(uid), Some(gid))
                .map_err(|e| format!("fchown {dest:?} to {owner}:{group}: {e}"))?;
        }
        drop(file);
        fs::rename(&tmp_path, dest).map_err(|e| format!("renaming into {dest:?}: {e}"))
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    write_res
}

fn create_temp_in(parent: &Path) -> Result<(std::path::PathBuf, File), String> {
    let mut dir_created = false;
    for _ in 0..16 {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).map_err(|e| format!("generating temp filename: {e}"))?;
        let mut name = String::from(".kix-tmp-");
        for b in rnd {
            const HEX: &[u8; 16] = b"0123456789abcdef";
            name.push(HEX[(b >> 4) as usize] as char);
            name.push(HEX[(b & 0x0f) as usize] as char);
        }
        let path = parent.join(name);
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
        {
            Ok(f) => return Ok((path, f)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound && !dir_created => {
                fs::create_dir_all(parent).map_err(|e| format!("creating {parent:?}: {e}"))?;
                dir_created = true;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(format!("creating temp file in {parent:?}: {e}")),
        }
    }
    Err(format!("failed to allocate temp file in {parent:?}"))
}

pub fn parse_permissions(s: &str) -> Result<u32, String> {
    let trimmed = s.strip_prefix('0').unwrap_or(s);
    let mode =
        u32::from_str_radix(trimmed, 8).map_err(|e| format!("parsing permissions {s:?}: {e}"))?;
    if mode > 0o777 {
        return Err(format!(
            "permissions {s:?} are above 0777: setuid, setgid and sticky are not supported"
        ));
    }
    Ok(mode)
}

fn lookup_uid(name: &str) -> Result<Uid, String> {
    if name.is_empty() || name == "root" {
        return Ok(Uid::ROOT);
    }
    if let Ok(n) = name.parse::<u32>() {
        return Ok(Uid::from_raw(n));
    }
    nss_lookup_uid(name)
}

fn lookup_gid(name: &str) -> Result<Gid, String> {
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
        fn $fn_name(name: &str) -> Result<$out, String> {
            let cname =
                CString::new(name).map_err(|e| format!("invalid {} {name:?}: {e}", $label))?;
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
                    return Err(format!(
                        "looking up {} {name:?}: {}",
                        $label,
                        std::io::Error::from_raw_os_error(rc)
                    ));
                }
                if result.is_null() {
                    return Err(format!("unknown {} {name:?}", $label));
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

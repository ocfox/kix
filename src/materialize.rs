use std::ffi::CString;
use std::fs::{self, OpenOptions, Permissions};
use std::io::{Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::Path;

use anyhow::{Context, Result, anyhow, bail};
use rustix::fs::{FlockOperation, Gid, Uid, fchown, flock};
use rustix::mount::{MountFlags, mount};
use tempfile::NamedTempFile;
use zeroize::Zeroizing;

pub fn run_materialize(
    socket_path: &str,
    dest_path: &str,
    mount_point: &str,
    size: &str,
    mode_str: &str,
    owner: &str,
    group: &str,
) -> Result<()> {
    let perm = parse_permissions(mode_str)?;
    let uid = lookup_uid(owner)?;
    let gid = lookup_gid(group)?;

    // Pull plaintext from kix-credd over the 0600 root-only AF_UNIX socket.
    let mut stream = UnixStream::connect(socket_path)
        .with_context(|| format!("connecting to kix-credd socket {socket_path:?}"))?;
    let mut plain = Zeroizing::new(Vec::new());
    stream
        .read_to_end(&mut plain)
        .with_context(|| format!("reading credential from {socket_path:?}"))?;

    let mp = Path::new(mount_point);
    ensure_noswap_tmpfs(mp, size)?;

    let dest = Path::new(dest_path);
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| anyhow!("invalid destination path {dest_path:?}"))?;
    fs::create_dir_all(parent).with_context(|| format!("creating {:?}", parent))?;

    let mut tmp = NamedTempFile::new_in(parent)
        .with_context(|| format!("creating temp file in {:?}", parent))?;
    tmp.write_all(&plain)
        .with_context(|| format!("writing plaintext for {:?}", dest))?;
    tmp.as_file()
        .set_permissions(Permissions::from_mode(perm))
        .with_context(|| format!("chmod {:?}", dest))?;
    fchown(tmp.as_file(), Some(uid), Some(gid))
        .with_context(|| format!("fchown {:?} to {owner}:{group}", dest))?;
    tmp.persist(dest)
        .map_err(|e| e.error)
        .with_context(|| format!("installing {:?}", dest))?;

    eprintln!("kix: materialized {}", dest.display());
    Ok(())
}

/// Ensures `mount_point` is its own `tmpfs` mount with the `noswap` option
/// (Linux >= 6.4). Serialized with a lock file so parallel `kix-file-*` units
/// never race on mount(2).
fn ensure_noswap_tmpfs(mount_point: &Path, size: &str) -> Result<()> {
    fs::create_dir_all(mount_point)
        .with_context(|| format!("creating mount point {:?}", mount_point))?;

    let lock_path = mount_point
        .parent()
        .unwrap_or_else(|| Path::new("/run"))
        .join(".kix-materialize.lock");
    let lock_file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(false)
        .open(&lock_path)
        .with_context(|| format!("opening lock file {:?}", lock_path))?;
    flock(&lock_file, FlockOperation::LockExclusive)
        .with_context(|| format!("locking {:?}", lock_path))?;

    if is_noswap_tmpfs_mount(mount_point)? {
        return Ok(());
    }

    let opts = format!("noswap,size={size},mode=0751");
    let opts_c = CString::new(opts.as_str()).context("invalid tmpfs mount options")?;
    mount(
        "tmpfs",
        mount_point,
        "tmpfs",
        MountFlags::NOSUID | MountFlags::NODEV,
        opts_c.as_c_str(),
    )
    .with_context(|| {
        format!(
            "mounting tmpfs ({opts}) at {:?} (requires Linux >= 6.4 for noswap)",
            mount_point
        )
    })?;

    Ok(())
}

fn is_noswap_tmpfs_mount(mount_point: &Path) -> Result<bool> {
    let target = mount_point.to_string_lossy();
    let mountinfo =
        fs::read_to_string("/proc/self/mountinfo").context("reading /proc/self/mountinfo")?;
    for line in mountinfo.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let fields: Vec<&str> = left.split_whitespace().collect();
        if fields.len() < 5 || fields[4] != target {
            continue;
        }
        let right_fields: Vec<&str> = right.split_whitespace().collect();
        if right_fields.len() < 3 {
            continue;
        }
        let fstype = right_fields[0];
        let super_opts = right_fields[2];
        if fstype == "tmpfs" && super_opts.split(',').any(|o| o == "noswap") {
            return Ok(true);
        }
    }
    Ok(false)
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

fn nss_lookup_uid(name: &str) -> Result<Uid> {
    let cname = CString::new(name)?;
    let mut buf = vec![0u8; 4096];
    let mut pwd = std::mem::MaybeUninit::<libc::passwd>::uninit();
    let mut result = std::ptr::null_mut();

    loop {
        // SAFETY: `cname` is NUL-terminated, `pwd` and `buf` are valid writable
        // storage sized by `buf.len()`, and `getpwnam_r` is thread-safe.
        let rc = unsafe {
            libc::getpwnam_r(
                cname.as_ptr(),
                pwd.as_mut_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buf.len() < 1 << 20 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 {
            return Err(std::io::Error::from_raw_os_error(rc))
                .with_context(|| format!("looking up owner {name:?}"));
        }
        if result.is_null() {
            bail!("unknown owner {name:?}");
        }
        // SAFETY: `rc == 0` and `result` is non-null, so `pwd` was initialized.
        return Ok(Uid::from_raw(unsafe { pwd.assume_init().pw_uid }));
    }
}

fn nss_lookup_gid(name: &str) -> Result<Gid> {
    let cname = CString::new(name)?;
    let mut buf = vec![0u8; 4096];
    let mut grp = std::mem::MaybeUninit::<libc::group>::uninit();
    let mut result = std::ptr::null_mut();

    loop {
        // SAFETY: `cname` is NUL-terminated, `grp` and `buf` are valid writable
        // storage sized by `buf.len()`, and `getgrnam_r` is thread-safe.
        let rc = unsafe {
            libc::getgrnam_r(
                cname.as_ptr(),
                grp.as_mut_ptr(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                &mut result,
            )
        };
        if rc == libc::ERANGE && buf.len() < 1 << 20 {
            buf.resize(buf.len() * 2, 0);
            continue;
        }
        if rc != 0 {
            return Err(std::io::Error::from_raw_os_error(rc))
                .with_context(|| format!("looking up group {name:?}"));
        }
        if result.is_null() {
            bail!("unknown group {name:?}");
        }
        // SAFETY: `rc == 0` and `result` is non-null, so `grp` was initialized.
        return Ok(Gid::from_raw(unsafe { grp.assume_init().gr_gid }));
    }
}

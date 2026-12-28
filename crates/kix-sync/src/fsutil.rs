//! `dir_fd`-anchored atomic file writer for `0700 root:root` runtime storage.

use std::ffi::{CStr, CString};
use std::fs::File;
use std::io::{Read, Write};
use std::os::unix::io::{FromRawFd, RawFd};

pub fn write_atomic_at(dir_fd: RawFd, dest: &str, data: &[u8], mode: u32) -> Result<(), String> {
    let tmp = write_stage_at(dir_fd, data, mode)?;
    if let Err(err) = rename_at(dir_fd, &tmp, dest) {
        let _ = unlink_at(dir_fd, &tmp);
        return Err(err);
    }
    Ok(())
}

/// Writes `data` into a fresh `.kix-tmp-<hex>` file inside `dir_fd` with `mode`
/// and returns its filename (without renaming yet).
pub fn write_stage_at(dir_fd: RawFd, data: &[u8], mode: u32) -> Result<String, String> {
    let (name, mut file) = create_temp_at(dir_fd, mode)?;
    if let Err(e) = file.write_all(data) {
        drop(file);
        let _ = unlink_at(dir_fd, &name);
        return Err(format!("writing staged file {name:?}: {e}"));
    }
    Ok(name)
}

pub fn rename_at(dir_fd: RawFd, from: &str, to: &str) -> Result<(), String> {
    let c_from = CString::new(from).map_err(|_| format!("invalid filename {from:?}"))?;
    let c_to = CString::new(to).map_err(|_| format!("invalid filename {to:?}"))?;
    // SAFETY: `dir_fd` is an open directory fd; both paths are valid NUL-terminated strings.
    if unsafe { libc::renameat(dir_fd, c_from.as_ptr(), dir_fd, c_to.as_ptr()) } != 0 {
        return Err(format!(
            "renameat {from:?} -> {to:?}: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

pub fn unlink_at(dir_fd: RawFd, name: &str) -> Result<bool, String> {
    let c_name = CString::new(name).map_err(|_| format!("invalid filename {name:?}"))?;
    // SAFETY: `dir_fd` is an open directory fd; `c_name` is a valid NUL-terminated string.
    if unsafe { libc::unlinkat(dir_fd, c_name.as_ptr(), 0) } != 0 {
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::ENOENT) {
            return Ok(false);
        }
        return Err(format!("unlinkat {name:?}: {err}"));
    }
    Ok(true)
}

/// Returns `true` if `name` inside `dir_fd` is a regular single-link file
/// (without following symlinks), owned by `euid`, with exact permission bits `mode`.
pub fn is_regular_file_at(dir_fd: RawFd, name: &str, euid: u32, mode: u32) -> bool {
    let Ok(c_name) = CString::new(name) else {
        return false;
    };
    // SAFETY: `libc::stat` is a plain C struct where all-zero bytes are valid.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `dir_fd` is open, `c_name` is NUL-terminated, `st` is writable.
    if unsafe { libc::fstatat(dir_fd, c_name.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) } != 0 {
        return false;
    }
    (st.st_mode & libc::S_IFMT) == libc::S_IFREG
        && st.st_nlink == 1
        && st.st_uid == euid
        && (st.st_mode & 0o7777) == mode
}

/// Returns `true` if `name` inside `dir_fd` is a regular single-link file
/// (without following symlinks), owned by `euid`, with exact permission bits `mode`,
/// and its contents match `expected` byte-for-byte.
pub fn file_equals_at(dir_fd: RawFd, name: &str, euid: u32, mode: u32, expected: &[u8]) -> bool {
    let Ok(c_name) = CString::new(name) else {
        return false;
    };
    // SAFETY: `dir_fd` is open; `O_NOFOLLOW | O_NONBLOCK` avoids symlink/FIFO hangs.
    let fd = unsafe {
        libc::openat(
            dir_fd,
            c_name.as_ptr(),
            libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return false;
    }
    // SAFETY: `fd` is a newly opened, owned file descriptor.
    let mut file = unsafe { File::from_raw_fd(fd) };
    // SAFETY: `libc::stat` is a plain C struct where all-zero bytes are valid.
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    // SAFETY: `fd` is open and `st` is writable.
    if unsafe { libc::fstat(fd, &mut st) } != 0 {
        return false;
    }
    if (st.st_mode & libc::S_IFMT) != libc::S_IFREG
        || st.st_nlink != 1
        || st.st_uid != euid
        || (st.st_mode & 0o7777) != mode
        || st.st_size < 0
        || (st.st_size as u64) != (expected.len() as u64)
    {
        return false;
    }
    let mut buf = zeroize::Zeroizing::new([0u8; 8192]);
    let mut off = 0usize;
    while off < expected.len() {
        let want = (expected.len() - off).min(buf.len());
        match file.read(&mut buf[..want]) {
            Ok(0) => return false,
            Ok(n) if buf[..n] == expected[off..off + n] => off += n,
            _ => return false,
        }
    }
    // Confirm EOF.
    matches!(file.read(&mut buf[..1]), Ok(0))
}

/// Lists non-directory entry names inside `dir_fd` using `fdopendir(dup(dir_fd))`
/// so directory scanning never re-opens the directory by pathname.
pub fn list_entries_at(dir_fd: RawFd) -> Result<Vec<String>, String> {
    // SAFETY: `dup` duplicates an open directory fd.
    let dup_fd = unsafe { libc::dup(dir_fd) };
    if dup_fd < 0 {
        return Err(format!(
            "dup runtime dir: {}",
            std::io::Error::last_os_error()
        ));
    }
    // SAFETY: `dup_fd` is a newly duplicated directory fd; `fdopendir` takes ownership.
    let dirp = unsafe { libc::fdopendir(dup_fd) };
    if dirp.is_null() {
        let err = std::io::Error::last_os_error();
        // SAFETY: `fdopendir` failed, so we still own `dup_fd`.
        unsafe { libc::close(dup_fd) };
        return Err(format!("fdopendir runtime dir: {err}"));
    }
    // SAFETY: `dirp` is freshly opened and may have an inherited offset from `dir_fd`.
    unsafe { libc::rewinddir(dirp) };

    let mut out = Vec::new();
    let mut bad_entry: Option<String> = None;
    loop {
        // SAFETY: `__errno_location()` is valid on Linux; clear before `readdir`
        // to distinguish EOF from a directory read error.
        unsafe { *libc::__errno_location() = 0 };
        // SAFETY: `dirp` is valid and owned by this function.
        let dent = unsafe { libc::readdir(dirp) };
        if dent.is_null() {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error().unwrap_or(0) != 0 {
                bad_entry = Some(format!("readdir runtime dir: {err}"));
            }
            break;
        }
        // SAFETY: `dent` is non-null and `d_name` is NUL-terminated.
        let Ok(name) = (unsafe { CStr::from_ptr((*dent).d_name.as_ptr()) }).to_str() else {
            bad_entry = Some("non-UTF-8 entry found in runtime directory".to_owned());
            break;
        };
        if name == "." || name == ".." {
            continue;
        }
        // SAFETY: `libc::stat` is a plain C struct where all-zero bytes are valid.
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        // SAFETY: `dir_fd` is open, `d_name` is NUL-terminated, `st` is writable.
        if unsafe {
            libc::fstatat(
                dir_fd,
                (*dent).d_name.as_ptr(),
                &mut st,
                libc::AT_SYMLINK_NOFOLLOW,
            )
        } == 0
            && (st.st_mode & libc::S_IFMT) == libc::S_IFDIR
        {
            continue;
        }
        out.push(name.to_owned());
    }
    // SAFETY: `dirp` is non-null and closed exactly once.
    unsafe { libc::closedir(dirp) };
    if let Some(err) = bad_entry {
        return Err(err);
    }
    Ok(out)
}

fn create_temp_at(dir_fd: RawFd, mode: u32) -> Result<(String, File), String> {
    for _ in 0..16 {
        let mut rnd = [0u8; 8];
        getrandom::fill(&mut rnd).map_err(|e| format!("generating temp filename: {e}"))?;
        let name = format!(".kix-tmp-{}", kix_format::hex_encode(&rnd));
        let c_name = CString::new(name.as_str()).expect("hex temp name has no NUL");
        // SAFETY: `dir_fd` is open; `O_CREAT | O_EXCL | O_NOFOLLOW` guarantees a fresh file.
        let fd = unsafe {
            libc::openat(
                dir_fd,
                c_name.as_ptr(),
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                mode,
            )
        };
        if fd >= 0 {
            // Ensure exact permissions regardless of caller umask.
            // SAFETY: `fd` is a newly created regular file descriptor owned by this call.
            if unsafe { libc::fchmod(fd, mode) } != 0 {
                let err = std::io::Error::last_os_error();
                // SAFETY: `fd` is owned and closed on error before unlinking.
                unsafe { libc::close(fd) };
                let _ = unlink_at(dir_fd, &name);
                return Err(format!("fchmod temp file {name:?}: {err}"));
            }
            // SAFETY: `fd` is a newly opened, owned file descriptor.
            return Ok((name, unsafe { File::from_raw_fd(fd) }));
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EEXIST) {
            continue;
        }
        return Err(format!("creating temp file {name:?}: {err}"));
    }
    Err("failed to allocate temp file".to_owned())
}

//! Process and buffer memory hardening for Linux >= 6.12.

/// Prevents core dumps / ptrace attachment and locks process memory against
/// swapping on a best-effort basis.
pub fn harden_process() {
    // SAFETY: `prctl(PR_SET_DUMPABLE, 0, ...)` takes no pointers and is always safe.
    let rc = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        eprintln!("kix-sync: warning: prctl(PR_SET_DUMPABLE, 0) failed: {err}");
    }

    // SAFETY: `mlockall` takes only flag bits; failure is non-fatal (e.g. tight RLIMIT_MEMLOCK).
    let rc = unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        eprintln!("kix-sync: warning: mlockall failed ({err}); continuing without RAM lock");
    }
}

/// Marks the page-aligned memory region backing `buf` with `MADV_DONTDUMP`.
pub fn mark_dontdump(buf: &[u8]) {
    if buf.is_empty() {
        return;
    }
    // SAFETY: `sysconf(_SC_PAGESIZE)` has no preconditions on Linux.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as usize;
    if page_size == 0 {
        return;
    }
    let start = (buf.as_ptr() as usize) & !(page_size - 1);
    let end = (buf.as_ptr() as usize + buf.len()).div_ceil(page_size) * page_size;
    // SAFETY: `[start, end)` covers the live page-aligned backing pages of `buf`.
    let _ = unsafe { libc::madvise(start as *mut libc::c_void, end - start, libc::MADV_DONTDUMP) };
}

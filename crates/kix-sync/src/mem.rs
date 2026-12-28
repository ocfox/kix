//! Process memory hardening for Linux >= 6.12.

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

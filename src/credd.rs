use std::fs::{self, Permissions};
use std::io::Write;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::linux::net::SocketAddrExt;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{SocketAddr, UnixDatagram, UnixListener, UnixStream};
use std::path::{Path, PathBuf};

use age::Identity;
use anyhow::{Context, Result, anyhow, bail};
use rustix::event::{PollFd, PollFlags, poll};
use rustix::fs::Mode;
use rustix::net::sockopt;
use rustix::process::umask;

use crate::config::Profile;
use crate::crypto::{decrypt_age, find_cache_entry, parse_host_key_identities};

/// Runs the lazy per-secret `AF_UNIX` credential provider for systemd `LoadCredential=`.
///
/// Single-threaded and event-driven via `poll(2)` + `signalfd(2)` (zero polling
/// wakeups, minimal RSS). Every socket is bound under `umask(0077)` so it is
/// `0600 root:root` from creation, and every peer is verified via `SO_PEERCRED`.
pub fn run_credd(profile_path: &str) -> Result<()> {
    let profile = Profile::load(profile_path)?;
    let socket_dir = Path::new(&profile.socket_dir);

    fs::create_dir_all(socket_dir)
        .with_context(|| format!("creating socket dir {:?}", socket_dir))?;
    fs::set_permissions(socket_dir, Permissions::from_mode(0o700))
        .with_context(|| format!("chmod 0700 {:?}", socket_dir))?;

    let mut listeners: Vec<(String, PathBuf, UnixListener)> = Vec::new();
    let prev_umask = umask(Mode::from_bits_truncate(0o077));
    let bind_res = (|| -> Result<()> {
        for id in profile.secrets.keys() {
            let sock_path = socket_dir.join(id);
            if sock_path.exists() {
                fs::remove_file(&sock_path)
                    .with_context(|| format!("removing stale socket {:?}", sock_path))?;
            }
            let listener = UnixListener::bind(&sock_path)
                .with_context(|| format!("binding socket {:?}", sock_path))?;
            fs::set_permissions(&sock_path, Permissions::from_mode(0o600))
                .with_context(|| format!("chmod 0600 {:?}", sock_path))?;
            listener
                .set_nonblocking(true)
                .with_context(|| format!("setting nonblocking on {:?}", sock_path))?;
            listeners.push((id.clone(), sock_path, listener));
        }
        Ok(())
    })();
    umask(prev_umask);
    bind_res?;

    let sig_fd = create_signal_fd()?;
    let cache_names = read_cache_names(Path::new(&profile.cache_in_store))?;

    notify_systemd_ready();
    eprintln!(
        "kix-credd: listening on {} secret socket(s) in {}",
        listeners.len(),
        socket_dir.display()
    );

    loop {
        let mut poll_fds = Vec::with_capacity(1 + listeners.len());
        poll_fds.push(PollFd::new(&sig_fd, PollFlags::IN));
        for (_, _, listener) in &listeners {
            poll_fds.push(PollFd::new(listener, PollFlags::IN));
        }

        match poll(&mut poll_fds, None) {
            Ok(_) => {}
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(e).context("poll failed"),
        }

        if poll_fds[0].revents().contains(PollFlags::IN) {
            break;
        }

        for (idx, (id, sock_path, listener)) in listeners.iter().enumerate() {
            if !poll_fds[idx + 1].revents().contains(PollFlags::IN) {
                continue;
            }
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if let Err(e) = handle_connection(stream, id, &profile, &cache_names) {
                            eprintln!("kix-credd: error serving secret {id:?}: {e:#}");
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => {
                        eprintln!("kix-credd: accept error on {:?}: {e}", sock_path);
                        break;
                    }
                }
            }
        }
    }

    for (_, sock_path, _) in listeners {
        let _ = fs::remove_file(sock_path);
    }
    Ok(())
}

/// Blocks `SIGINT`/`SIGTERM` and delivers them cleanly through a `signalfd(2)`
/// so `poll(2)` wakes up immediately on shutdown without signal handler races.
fn create_signal_fd() -> Result<OwnedFd> {
    // SAFETY: sigset_t is a POD bitmask initialized by sigemptyset before use,
    // and signalfd creates a new owned fd on success.
    unsafe {
        let mut mask: libc::sigset_t = std::mem::zeroed();
        if libc::sigemptyset(&mut mask) != 0 {
            return Err(std::io::Error::last_os_error()).context("sigemptyset");
        }
        if libc::sigaddset(&mut mask, libc::SIGTERM) != 0
            || libc::sigaddset(&mut mask, libc::SIGINT) != 0
        {
            return Err(std::io::Error::last_os_error()).context("sigaddset");
        }
        if libc::sigprocmask(libc::SIG_BLOCK, &mask, std::ptr::null_mut()) != 0 {
            return Err(std::io::Error::last_os_error()).context("sigprocmask");
        }
        let raw_fd = libc::signalfd(-1, &mask, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC);
        if raw_fd < 0 {
            return Err(std::io::Error::last_os_error()).context("signalfd");
        }
        Ok(OwnedFd::from_raw_fd(raw_fd))
    }
}

fn notify_systemd_ready() {
    let Some(sock) = std::env::var_os("NOTIFY_SOCKET") else {
        return;
    };
    let bytes = sock.as_encoded_bytes();
    let addr = if let Some(rest) = bytes.strip_prefix(b"@") {
        SocketAddr::from_abstract_name(rest)
    } else {
        SocketAddr::from_pathname(Path::new(&sock))
    };
    if let (Ok(addr), Ok(dgram)) = (addr, UnixDatagram::unbound()) {
        let _ = dgram.send_to_addr(b"READY=1\n", &addr);
    }
}

fn read_cache_names(dir: &Path) -> Result<Vec<String>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut names = Vec::new();
    for entry in fs::read_dir(dir).with_context(|| format!("reading cache dir {:?}", dir))? {
        let entry = entry?;
        if let Ok(name) = entry.file_name().into_string() {
            names.push(name);
        }
    }
    Ok(names)
}

fn handle_connection(
    mut stream: UnixStream,
    secret_id: &str,
    profile: &Profile,
    cache_names: &[String],
) -> Result<()> {
    stream.set_nonblocking(false).ok();
    let peer = sockopt::socket_peercred(&stream).context("reading SO_PEERCRED")?;
    if peer.uid.as_raw() != 0 {
        bail!(
            "rejected non-root peer uid={} pid={:?} on secret {secret_id:?}",
            peer.uid.as_raw(),
            peer.pid
        );
    }

    let entry = find_cache_entry(cache_names, secret_id).with_context(|| {
        format!(
            "{secret_id:?} was not sealed for host {:?}, or the build is older than the cache",
            profile.host_name
        )
    })?;
    let enc_path = Path::new(&profile.cache_in_store).join(entry);
    let encrypted =
        fs::read(&enc_path).with_context(|| format!("reading cache entry {:?}", enc_path))?;

    let plaintext = decrypt_with_host_keys(&encrypted, profile, secret_id)?;
    stream
        .write_all(&plaintext)
        .context("streaming credential plaintext to socket")?;
    stream.flush().ok();
    Ok(())
}

fn decrypt_with_host_keys(
    encrypted: &[u8],
    profile: &Profile,
    secret_id: &str,
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let mut tried = Vec::new();
    for hk in &profile.host_keys {
        tried.push(hk.path.as_str());
        let ids: Vec<Box<dyn Identity + Send + Sync>> =
            match parse_host_key_identities(Path::new(&hk.path)) {
                Ok(ids) => ids,
                Err(e) => {
                    eprintln!("kix-credd: warning: skipping host key {:?}: {e:#}", hk.path);
                    continue;
                }
            };
        if let Ok(plain) = decrypt_age(encrypted, &ids) {
            return Ok(plain);
        }
    }
    let key_list = if tried.is_empty() {
        "none configured".to_owned()
    } else {
        tried.join(", ")
    };
    Err(anyhow!(
        "no host key can decrypt secret {secret_id:?}: it was sealed to {:?}, \
         but none of this host's keys ({key_list}) matches",
        profile.host_pubkey.trim()
    ))
}

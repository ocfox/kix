use std::fs;
use std::io::Write;
use std::os::fd::{FromRawFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::time::Duration;

use age::Identity;
use anyhow::{Context, Result, anyhow, bail};
use rustix::event::{PollFd, PollFlags, Timespec, poll};
use rustix::net::sockopt;

use crate::config::Profile;
use crate::crypto::{decrypt_age, find_cache_entry, parse_host_key_identities};

const IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// Serves per-secret `AF_UNIX` sockets passed by systemd socket activation
/// (`LISTEN_FDS` / `LISTEN_PID`).
///
/// Maps each inherited socket fd to its secret ID via `getsockname()` path
/// basename so ordering never depends on `ListenStream=` order. Exits cleanly
/// after `IDLE_TIMEOUT` of inactivity while PID 1 keeps holding the sockets.
pub fn run_serve(profile_path: &str) -> Result<()> {
    let profile = Profile::load(profile_path)?;
    let listeners = inherited_listeners(&profile)?;
    if listeners.is_empty() {
        bail!("no socket-activated listeners received (expected LISTEN_FDS from systemd)");
    }

    let sig_fd = create_signal_fd()?;
    let cache_names = read_cache_names(Path::new(&profile.cache_in_store))?;
    let idle = Timespec::try_from(IDLE_TIMEOUT).expect("valid idle timeout");

    eprintln!("kix: activated with {} secret socket(s)", listeners.len());

    loop {
        let mut poll_fds = Vec::with_capacity(1 + listeners.len());
        poll_fds.push(PollFd::new(&sig_fd, PollFlags::IN));
        for (_, listener) in &listeners {
            poll_fds.push(PollFd::new(listener, PollFlags::IN));
        }

        let ready = match poll(&mut poll_fds, Some(&idle)) {
            Ok(n) => n,
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(e).context("poll failed"),
        };

        if ready == 0 || poll_fds[0].revents().contains(PollFlags::IN) {
            // Idle timeout or shutdown signal: exit cleanly so PID 1 holds the sockets.
            break;
        }

        for (idx, (id, listener)) in listeners.iter().enumerate() {
            if !poll_fds[idx + 1].revents().contains(PollFlags::IN) {
                continue;
            }
            loop {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if let Err(e) = handle_connection(stream, id, &profile, &cache_names) {
                            eprintln!("kix: error serving secret {id:?}: {e:#}");
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(e) => {
                        eprintln!("kix: accept error on secret {id:?}: {e}");
                        break;
                    }
                }
            }
        }
    }

    Ok(())
}

fn inherited_listeners(profile: &Profile) -> Result<Vec<(String, UnixListener)>> {
    let pid_str = std::env::var("LISTEN_PID")
        .context("LISTEN_PID not set; kix serve must be launched via systemd socket activation")?;
    let pid: u32 = pid_str
        .parse()
        .with_context(|| format!("invalid LISTEN_PID {pid_str:?}"))?;
    if pid != std::process::id() {
        bail!(
            "LISTEN_PID={pid} does not match current pid={}",
            std::process::id()
        );
    }

    let fds_str = std::env::var("LISTEN_FDS")
        .context("LISTEN_FDS not set; kix serve must be launched via systemd socket activation")?;
    let count: usize = fds_str
        .parse()
        .with_context(|| format!("invalid LISTEN_FDS {fds_str:?}"))?;

    let mut listeners = Vec::with_capacity(count);
    for i in 0..count {
        let raw_fd = i32::try_from(i)
            .ok()
            .and_then(|n| n.checked_add(3))
            .ok_or_else(|| anyhow!("LISTEN_FDS count {count} exceeds fd limit"))?;
        // SAFETY: systemd guarantees fds 3..3+LISTEN_FDS are freshly inherited
        // open sockets owned exclusively by this process.
        let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
        let listener = UnixListener::from(owned);
        let addr = listener
            .local_addr()
            .with_context(|| format!("local_addr on fd {raw_fd}"))?;
        let path = addr
            .as_pathname()
            .ok_or_else(|| anyhow!("inherited fd {raw_fd} is an unnamed or abstract socket"))?;
        let id = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or_else(|| anyhow!("inherited socket {path:?} has no valid UTF-8 secret ID"))?
            .to_owned();
        if !profile.secrets.contains_key(&id) {
            bail!(
                "inherited socket {id:?} is not declared in profile for {}",
                profile.host_name
            );
        }

        listener
            .set_nonblocking(true)
            .with_context(|| format!("setting nonblocking on socket {id:?}"))?;
        listeners.push((id, listener));
    }

    Ok(listeners)
}

fn create_signal_fd() -> Result<OwnedFd> {
    // SAFETY: sigset_t is initialized by sigemptyset before use, and signalfd
    // returns a new owned file descriptor on success.
    unsafe {
        let mut mask = std::mem::MaybeUninit::<libc::sigset_t>::uninit();
        if libc::sigemptyset(mask.as_mut_ptr()) != 0 {
            return Err(std::io::Error::last_os_error()).context("sigemptyset");
        }
        let mut mask = mask.assume_init();
        if libc::sigaddset(&raw mut mask, libc::SIGTERM) != 0
            || libc::sigaddset(&raw mut mask, libc::SIGINT) != 0
        {
            return Err(std::io::Error::last_os_error()).context("sigaddset");
        }
        if libc::sigprocmask(libc::SIG_BLOCK, &raw const mask, std::ptr::null_mut()) != 0 {
            return Err(std::io::Error::last_os_error()).context("sigprocmask");
        }
        let raw_fd = libc::signalfd(-1, &raw const mask, libc::SFD_NONBLOCK | libc::SFD_CLOEXEC);
        if raw_fd < 0 {
            return Err(std::io::Error::last_os_error()).context("signalfd");
        }
        Ok(OwnedFd::from_raw_fd(raw_fd))
    }
}

fn read_cache_names(dir: &Path) -> Result<Vec<String>> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut names = Vec::new();
    for entry in fs::read_dir(dir).with_context(|| format!("reading cache dir {dir:?}"))? {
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
        fs::read(&enc_path).with_context(|| format!("reading cache entry {enc_path:?}"))?;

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
                    eprintln!("kix: warning: skipping host key {:?}: {e:#}", hk.path);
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

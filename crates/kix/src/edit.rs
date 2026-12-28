use std::ffi::CString;
use std::fs::{self, Permissions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use tempfile::{Builder, NamedTempFile};

use crate::config::Manifest;
use crate::crypto::{
    KixCallbacks, decrypt_age, encrypt_age, parse_recipient_spec, parse_single_identity_file,
    read_to_end_zeroized, sha256_hex,
};

use kix_format::{MAX_SECRET_BYTES, TMPFS_MAGIC};

/// Resolves a bare secret name (e.g. `restic`) to `<secrets_dir>/<name>.age`,
/// leaving explicit paths (`/` or `.age`) untouched.
pub fn resolve_secret_path(target: &str, secrets_dir: Option<&Path>) -> PathBuf {
    let p = Path::new(target);
    if !target.contains('/')
        && !target.ends_with(".age")
        && let Some(dir) = secrets_dir
    {
        return dir.join(format!("{target}.age"));
    }
    p.to_path_buf()
}

pub struct EditOptions<'a> {
    pub file: &'a str,
    pub manifest_path: Option<&'a str>,
    pub identity_override: Option<&'a str>,
    pub recipient_overrides: Option<Vec<String>>,
    pub secrets_dir: Option<&'a Path>,
    pub flake_root: Option<&'a Path>,
    pub seal_after: bool,
    pub from_stdin: bool,
    pub non_interactive: bool,
}

pub fn run_edit(opts: EditOptions<'_>) -> Result<()> {
    let callbacks = KixCallbacks::new(opts.non_interactive);
    let WriteContext { master, recips } = load_write_context(
        opts.manifest_path,
        opts.identity_override,
        opts.recipient_overrides,
        callbacks.clone(),
    )?;

    let target = resolve_secret_path(opts.file, opts.secrets_dir);
    if let Some(parent) = target.parent().filter(|p| !p.as_os_str().is_empty()) {
        fs::create_dir_all(parent).with_context(|| format!("creating directory for {target:?}"))?;
    }

    // Explicit --stdin bypasses the editor and temp file completely.
    if opts.from_stdin {
        let plain = read_to_end_zeroized(io::stdin().lock(), 4096, MAX_SECRET_BYTES)
            .context("reading secret plaintext from stdin")?;
        if plain.is_empty() {
            bail!("refusing to write empty secret from stdin");
        }
        let encrypted = encrypt_age(&plain, &recips).context("encrypting secret")?;
        write_file_atomic(&target, &encrypted, 0o644)?;
        eprintln!("kix: wrote encrypted file {}", target.display());
        if opts.seal_after {
            let mp = resolve_seal_manifest(opts.manifest_path, opts.flake_root)?;
            crate::seal::seal_in_memory(
                &mp,
                opts.flake_root,
                &target,
                &encrypted,
                &plain,
                &master,
                &callbacks,
            )?;
        }
        return Ok(());
    }

    let tmp_dir = plaintext_dir();
    let mut tmp = match &tmp_dir {
        Some(dir) => Builder::new().prefix("kix-edit-").tempfile_in(dir),
        None => Builder::new().prefix("kix-edit-").tempfile(),
    }
    .context("creating temporary plaintext file")?;
    let tmp_path = tmp.path().to_path_buf();

    let (existing, pre_hash) = if target.exists() {
        let ct = fs::read(&target).with_context(|| format!("reading {target:?}"))?;
        let id = master.to_age_identity(callbacks.clone())?;
        let plain = decrypt_age(&ct, &[id]).with_context(|| format!("decrypting {target:?}"))?;
        let hash = sha256_hex(&plain);
        tmp.write_all(&plain).context("writing temp plaintext")?;
        tmp.flush().context("flushing temp plaintext")?;
        (true, hash)
    } else {
        (false, String::new())
    };

    let editor_raw = ["VISUAL", "EDITOR"]
        .into_iter()
        .find_map(|k| std::env::var(k).ok().filter(|v| !v.is_empty()))
        .unwrap_or_else(|| "vim".to_owned());
    let mut editor_parts = editor_raw.split_whitespace();
    let editor_bin = editor_parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("editor command is empty"))?;
    let status = Command::new(editor_bin)
        .args(editor_parts)
        .arg(&tmp_path)
        .status()
        .with_context(|| format!("launching editor {editor_raw:?}"))?;
    if !status.success() {
        bail!("editor {editor_raw:?} exited with status {status}");
    }

    let edited = {
        let f = fs::File::open(&tmp_path).context("opening edited plaintext")?;
        let cap = f.metadata().map(|m| m.len() as usize).unwrap_or(4096);
        read_to_end_zeroized(f, cap, MAX_SECRET_BYTES).context("reading edited plaintext")?
    };
    drop(tmp);

    if !existing && edited.is_empty() {
        eprintln!("kix: no content written, nothing to do");
        return Ok(());
    }
    if existing && edited.is_empty() {
        bail!(
            "refusing to overwrite existing secret with empty content (delete the file explicitly if intended)"
        );
    }
    if existing && sha256_hex(&edited) == pre_hash {
        eprintln!("kix: file unchanged");
        return Ok(());
    }

    let encrypted = loop {
        match encrypt_age(&edited, &recips).context("encrypting secret") {
            Ok(ct) => break ct,
            Err(err) if !opts.non_interactive => {
                eprintln!("kix: {err:#}");
                eprint!("kix: retry encryption without losing edits? [Y/n] ");
                io::Write::flush(&mut io::stderr()).ok();
                let mut answer = String::new();
                if io::stdin().read_line(&mut answer).is_ok()
                    && matches!(answer.trim(), "" | "y" | "Y" | "yes" | "YES")
                {
                    callbacks.evict_all();
                    continue;
                }
                return Err(err);
            }
            Err(err) => return Err(err),
        }
    };
    write_file_atomic(&target, &encrypted, 0o644)?;

    if existing {
        eprintln!("kix: edited and re-encrypted {}", target.display());
    } else {
        eprintln!("kix: created encrypted file {}", target.display());
    }

    if opts.seal_after {
        let mp = resolve_seal_manifest(opts.manifest_path, opts.flake_root)?;
        crate::seal::seal_in_memory(
            &mp,
            opts.flake_root,
            &target,
            &encrypted,
            &edited,
            &master,
            &callbacks,
        )?;
    }
    Ok(())
}

/// Returns the manifest path as-is when it already carries host profiles, or
/// lazily builds `.#kix-seal.manifest` after the secret has actually changed.
fn resolve_seal_manifest(manifest_path: Option<&str>, flake_root: Option<&Path>) -> Result<String> {
    let mp = manifest_path.ok_or_else(|| anyhow::anyhow!("--seal requires --manifest"))?;
    let manifest = Manifest::load(mp)?;
    if !manifest.profiles.is_empty() {
        return Ok(mp.to_owned());
    }
    eprintln!("kix: evaluating host profiles...");
    let mut cmd = Command::new("nix");
    cmd.args([
        "build",
        "--no-link",
        "--print-out-paths",
        ".#kix-seal.manifest",
    ])
    .stdout(Stdio::piped())
    .stderr(Stdio::inherit());
    if let Some(root) = flake_root {
        cmd.current_dir(root);
    }
    let out = cmd
        .output()
        .context("running `nix build .#kix-seal.manifest`")?;
    if !out.status.success() {
        bail!("failed to build .#kix-seal.manifest ({})", out.status);
    }
    let path = String::from_utf8(out.stdout)
        .context("decoding manifest store path")?
        .trim()
        .to_owned();
    if path.is_empty() {
        bail!("`nix build .#kix-seal.manifest` produced no output path");
    }
    Ok(path)
}

struct WriteContext {
    master: crate::crypto::LoadedIdentity,
    recips: Vec<Box<dyn age::Recipient + Send>>,
}

fn load_write_context(
    manifest_path: Option<&str>,
    identity_override: Option<&str>,
    recipient_overrides: Option<Vec<String>>,
    callbacks: KixCallbacks,
) -> Result<WriteContext> {
    let mut identity_path = identity_override.map(str::to_owned);
    let mut extra_recipients = recipient_overrides;

    if let Some(mp) = manifest_path {
        let m = Manifest::load(mp)?;
        if identity_path.as_deref().unwrap_or("").is_empty() {
            identity_path = Some(m.identity);
        }
        if extra_recipients.is_none() {
            extra_recipients = Some(m.extra_recipients);
        }
    }

    let identity_path = identity_path
        .filter(|s| !s.is_empty())
        .ok_or_else(|| anyhow::anyhow!("no identity: pass --identity or --manifest"))?;

    let master = parse_single_identity_file(&identity_path, callbacks.clone())
        .context("parsing identity")?;
    let mut recips = vec![master.to_age_recipient(callbacks.clone())?];
    for r in extra_recipients.unwrap_or_default() {
        recips.push(parse_recipient_spec(&r)?.into_age_recipient(callbacks.clone())?);
    }
    Ok(WriteContext { master, recips })
}

pub fn write_file_atomic(path: &Path, data: &[u8], mode: u32) -> Result<()> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut tmp = NamedTempFile::new_in(dir)
        .with_context(|| format!("creating temp file next to {path:?}"))?;
    tmp.write_all(data)
        .with_context(|| format!("writing temp file for {path:?}"))?;
    tmp.as_file()
        .set_permissions(Permissions::from_mode(mode))
        .with_context(|| format!("chmod temp file for {path:?}"))?;
    tmp.as_file()
        .sync_all()
        .with_context(|| format!("syncing temp file for {path:?}"))?;
    tmp.persist(path)
        .map_err(|e| e.error)
        .with_context(|| format!("replacing {path:?}"))?;
    if let Ok(dir_file) = fs::File::open(dir) {
        let _ = dir_file.sync_all();
    }
    Ok(())
}

fn plaintext_dir() -> Option<PathBuf> {
    let runtime = std::env::var_os("XDG_RUNTIME_DIR").map(PathBuf::from);
    for candidate in [runtime, Some(PathBuf::from("/dev/shm"))]
        .into_iter()
        .flatten()
    {
        if memory_backed(&candidate) {
            return Some(candidate);
        }
    }
    eprintln!(
        "kix: warning: no memory-backed directory for plaintext ($XDG_RUNTIME_DIR, /dev/shm), falling back to disk temp dir"
    );
    None
}

fn memory_backed(path: &Path) -> bool {
    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `libc::statfs` is a plain C struct where all-zero bytes are valid.
    let mut st: libc::statfs = unsafe { std::mem::zeroed() };
    // SAFETY: `c_path` is NUL-terminated and `st` is writable.
    if unsafe { libc::statfs(c_path.as_ptr(), &mut st) } != 0 {
        return false;
    }
    st.f_type == TMPFS_MAGIC
}

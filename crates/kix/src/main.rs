mod config;
mod crypto;
mod edit;
mod index;
mod recipients;
mod seal;
mod status;

use std::path::PathBuf;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "kix", version, about = "Secret manager for NixOS")]
struct Cli {
    /// Fail immediately instead of prompting for PINs, passphrases, or confirmations
    #[arg(long, global = true)]
    non_interactive: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Re-encrypt secrets for each host
    Seal {
        /// Manifest describing identity, cache and nodes
        #[arg(short, long)]
        manifest: String,
        /// Identity the source secrets are currently encrypted to, when rotating flake.kix.identity
        #[arg(long)]
        old_identity: Option<String>,
        /// Seal only the specified host(s) (repeatable)
        #[arg(long)]
        host: Vec<String>,
        /// Re-encrypt host bundle(s) even when source ciphertexts are unchanged
        #[arg(long)]
        rekey: bool,
    },
    /// Inspect seal state without touching private keys or plaintext
    Status {
        /// Manifest describing cache and nodes
        #[arg(short, long)]
        manifest: String,
        /// Inspect only the specified host(s) (repeatable)
        #[arg(long)]
        host: Vec<String>,
        /// Emit machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Create or edit an encrypted secret file (use --stdin to read from stdin)
    Edit {
        /// Secret path or bare name (resolved against --secrets-dir)
        file: String,
        /// Manifest to take identity and recipients from
        #[arg(short, long)]
        manifest: Option<String>,
        /// Directory for resolving bare secret names
        #[arg(long)]
        secrets_dir: Option<PathBuf>,
        /// Flake root used when building the seal manifest for --seal
        #[arg(long, hide = true)]
        flake_root: Option<PathBuf>,
        /// Identity for decryption (overrides --manifest)
        #[arg(short, long)]
        identity: Option<String>,
        /// Extra recipients for re-encryption (overrides --manifest, repeatable)
        #[arg(short, long)]
        recipient: Vec<String>,
        /// Re-seal immediately after saving
        #[arg(long, conflicts_with_all = ["identity", "recipient"])]
        seal: bool,
        /// Read secret plaintext directly from stdin (no editor or temp file)
        #[arg(long)]
        stdin: bool,
    },
}

fn main() {
    // SAFETY: `prctl(PR_SET_DUMPABLE, 0, ...)` takes no pointers and is always safe.
    let _ = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
    let cli = Cli::parse();
    let ni = cli.non_interactive;
    let res = match cli.command {
        Commands::Seal {
            manifest,
            old_identity,
            host,
            rekey,
        } => seal::run_seal(&manifest, old_identity.as_deref(), &host, rekey, ni),
        Commands::Status {
            manifest,
            host,
            json,
        } => status::run_status(&manifest, &host, json),
        Commands::Edit {
            file,
            manifest,
            secrets_dir,
            flake_root,
            identity,
            recipient,
            seal,
            stdin,
        } => edit::run_edit(edit::EditOptions {
            file: &file,
            manifest_path: manifest.as_deref(),
            identity_override: identity.as_deref(),
            recipient_overrides: if recipient.is_empty() {
                None
            } else {
                Some(recipient)
            },
            secrets_dir: secrets_dir.as_deref(),
            flake_root: flake_root.as_deref(),
            seal_after: seal,
            from_stdin: stdin,
            non_interactive: ni,
        }),
    };

    if let Err(err) = res {
        eprintln!("Error: {err:#}");
        std::process::exit(1);
    }
}

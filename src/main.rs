mod check;
mod config;
mod crypto;
mod edit;
mod materialize;
mod recipients;
mod seal;
mod serve;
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
    /// Create or edit an encrypted secret file (reads from stdin when piped)
    Edit {
        /// Secret path or bare name (resolved against --secrets-dir)
        file: String,
        /// Manifest to take identity and recipients from
        #[arg(short, long)]
        manifest: Option<String>,
        /// Directory for resolving bare secret names
        #[arg(long)]
        secrets_dir: Option<PathBuf>,
        /// Identity for decryption (overrides --manifest)
        #[arg(short, long)]
        identity: Option<String>,
        /// Extra recipients for re-encryption (overrides --manifest, repeatable)
        #[arg(short, long)]
        recipient: Vec<String>,
        /// Re-seal immediately after saving
        #[arg(long)]
        seal: bool,
        /// Read secret plaintext directly from stdin (no editor or temp file)
        #[arg(long)]
        stdin: bool,
    },
    /// Verify all declared secrets are sealed
    Check {
        /// Profile of the host to check
        #[arg(short, long)]
        profile: String,
    },
    /// Serve per-secret AF_UNIX credential sockets inherited from systemd socket activation
    Serve {
        /// Profile of the host to serve
        #[arg(short, long)]
        profile: String,
    },
    /// Pull a secret from kix.socket and materialize it onto the declaratively mounted noswap tmpfs
    Materialize {
        /// Path to the kix AF_UNIX socket for this secret
        #[arg(long)]
        socket: String,
        /// Destination file path on the noswap tmpfs
        #[arg(long)]
        dest: String,
        /// Octal file mode (e.g. 0400)
        #[arg(long, default_value = "0400")]
        mode: String,
        /// Owner username or numeric UID
        #[arg(long, default_value = "root")]
        owner: String,
        /// Group name or numeric GID
        #[arg(long, default_value = "root")]
        group: String,
    },
}

fn main() {
    let cli = Cli::parse();
    let ni = cli.non_interactive;
    let res = match cli.command {
        Commands::Seal {
            manifest,
            old_identity,
            host,
        } => seal::run_seal(&manifest, old_identity.as_deref(), &host, ni),
        Commands::Status {
            manifest,
            host,
            json,
        } => status::run_status(&manifest, &host, json),
        Commands::Edit {
            file,
            manifest,
            secrets_dir,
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
            seal_after: seal,
            from_stdin: stdin,
            non_interactive: ni,
        }),
        Commands::Check { profile } => check::run_check(&profile),
        Commands::Serve { profile } => serve::run_serve(&profile),
        Commands::Materialize {
            socket,
            dest,
            mode,
            owner,
            group,
        } => materialize::run_materialize(&socket, &dest, &mode, &owner, &group),
    };

    if let Err(err) = res {
        eprintln!("Error: {err:#}");
        std::process::exit(1);
    }
}

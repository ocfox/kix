mod check;
mod config;
mod credd;
mod crypto;
mod edit;
mod materialize;
mod recipients;
mod seal;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "kix", version, about = "Secret manager for NixOS")]
struct Cli {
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
    },
    /// Create or edit an encrypted secret file
    Edit {
        /// Path to the encrypted .age file
        file: String,
        /// Manifest to take identity and recipients from
        #[arg(short, long)]
        manifest: Option<String>,
        /// Identity for decryption (overrides --manifest)
        #[arg(short, long)]
        identity: Option<String>,
        /// Extra recipients for re-encryption (overrides --manifest, repeatable)
        #[arg(short, long)]
        recipient: Vec<String>,
    },
    /// Verify all declared secrets are sealed
    Check {
        /// Profile of the host to check
        #[arg(short, long)]
        profile: String,
    },
    /// Run the per-secret AF_UNIX credential provider daemon for systemd LoadCredential=
    Credd {
        /// Profile of the host to serve
        #[arg(short, long)]
        profile: String,
    },
    /// Pull a secret from kix-credd and materialize it onto a noswap tmpfs (for legacy file consumers)
    Materialize {
        /// Path to the kix-credd AF_UNIX socket for this secret
        #[arg(long)]
        socket: String,
        /// Destination file path on the noswap tmpfs
        #[arg(long)]
        dest: String,
        /// tmpfs mount point (mounted with noswap)
        #[arg(long, default_value = "/run/kix/files")]
        mount_point: String,
        /// tmpfs size limit
        #[arg(long, default_value = "16M")]
        size: String,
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
    let res = match cli.command {
        Commands::Seal {
            manifest,
            old_identity,
        } => seal::run_seal(&manifest, old_identity.as_deref()),
        Commands::Edit {
            file,
            manifest,
            identity,
            recipient,
        } => {
            let recips = if recipient.is_empty() {
                None
            } else {
                Some(recipient)
            };
            edit::run_edit(&file, manifest.as_deref(), identity.as_deref(), recips)
        }
        Commands::Check { profile } => check::run_check(&profile),
        Commands::Credd { profile } => credd::run_credd(&profile),
        Commands::Materialize {
            socket,
            dest,
            mount_point,
            size,
            mode,
            owner,
            group,
        } => {
            materialize::run_materialize(&socket, &dest, &mount_point, &size, &mode, &owner, &group)
        }
    };

    if let Err(err) = res {
        eprintln!("Error: {err:#}");
        std::process::exit(1);
    }
}

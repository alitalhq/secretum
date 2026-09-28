//! secretum: an encrypted terminal diary. Write without a password, read only with it.

mod cmd;
mod config;
mod prompt;
mod render;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use secretum_core::Error;

#[derive(Parser)]
#[command(name = "secretum", version, about, long_about = None)]
struct Cli {
    /// Vault directory (default: platform data dir, or $SECRETUM_VAULT)
    #[arg(long, global = true, value_name = "DIR")]
    vault: Option<PathBuf>,

    /// Local config directory holding config.toml and pins.toml (or $SECRETUM_CONFIG)
    #[arg(long, global = true, value_name = "DIR")]
    config: Option<PathBuf>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Create a new vault
    Init {
        /// Hide dates too: the calendar needs the password
        #[arg(long)]
        hidden: bool,
        /// Require the password for writing as well (entries are attested)
        #[arg(long)]
        strict: bool,
    },
    /// Seal an entry read from stdin (no password needed in easy mode)
    Write {
        /// Mood from 1 (bad) to 5 (great)
        #[arg(long, value_parser = clap::value_parser!(u8).range(1..=5))]
        mood: Option<u8>,
        /// Tag (repeatable)
        #[arg(long = "tag", value_name = "TAG")]
        tags: Vec<String>,
        /// Write for a past day (YYYY-MM-DD, at most 7 days back)
        #[arg(long, value_name = "DATE")]
        date: Option<String>,
    },
    /// Read a day (asks for the password): DATE, today, yesterday, or FROM..TO (≤ 31 days)
    Read {
        #[arg(default_value = "today")]
        when: String,
        /// Allow printing plaintext to a pipe or file
        #[arg(long)]
        yes: bool,
    },
    /// List days that have entries
    List {
        /// Only this month (YYYY-MM)
        #[arg(long, value_name = "YYYY-MM")]
        month: Option<String>,
    },
    /// Change the password (entries are not re-encrypted)
    Passwd,
    /// Set a new password using the 24 recovery words
    Recover,
    /// Check the structure of every file without the password
    Verify,
    /// Show the vault's public key fingerprint
    Fingerprint,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let paths = match config::Paths::resolve(cli.vault, cli.config) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    let (cfg, warnings) = config::Config::load(&paths);
    for w in warnings {
        eprintln!("warning: {w}");
    }
    let ctx = cmd::Ctx { paths, cfg };

    let result = match cli.command {
        None => cmd::default_action(&ctx),
        Some(Command::Init { hidden, strict }) => cmd::init(&ctx, hidden, strict),
        Some(Command::Write { mood, tags, date }) => cmd::write(&ctx, mood, tags, date),
        Some(Command::Read { when, yes }) => cmd::read(&ctx, &when, yes),
        Some(Command::List { month }) => cmd::list(&ctx, month),
        Some(Command::Passwd) => cmd::passwd(&ctx),
        Some(Command::Recover) => cmd::recover(&ctx),
        Some(Command::Verify) => cmd::verify(&ctx),
        Some(Command::Fingerprint) => cmd::fingerprint(&ctx),
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            eprintln!("error: {e}");
            exit_code(&e)
        }
    }
}

/// Process exit codes, stable for scripts.
fn exit_code(e: &cmd::CliError) -> ExitCode {
    let code = match e {
        cmd::CliError::Core(e) => match e {
            Error::VaultNotFound(_) => 10,
            Error::VaultBusy => 11,
            Error::UnsupportedVersion(_) => 12,
            Error::BadPasswordOrTampered | Error::BadRecoveryPhrase | Error::HeaderMacMismatch => {
                20
            }
            Error::PinMismatch { .. } => 21,
            Error::Tampered(_) | Error::ForeignRecipient(_) | Error::ForeignVault(_) => 22,
            Error::WeakPassword(_) => 23,
            Error::Io(_) => 30,
            _ => 1,
        },
        cmd::CliError::Usage(_) => 2,
        cmd::CliError::Cancelled => 130,
        cmd::CliError::Io(_) => 30,
    };
    ExitCode::from(code)
}

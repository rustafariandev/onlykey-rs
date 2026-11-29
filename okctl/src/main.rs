//! `okctl`: set up and manage an OnlyKey from the command line, in the
//! spirit of the Python `onlykey-cli`, with commands grouped by what they
//! act on.

mod backup;

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::process::ExitCode;
use tracing_subscriber::EnvFilter;

/// Set up and manage an OnlyKey hardware token.
#[derive(Debug, Parser)]
#[command(name = "okctl", version, about)]
pub struct Cli {
    /// More log output (repeat for more).
    #[arg(short, long, action = clap::ArgAction::Count, global = true, help_heading = "Global options")]
    pub verbose: u8,

    #[command(subcommand)]
    pub command: Cmd,
}

#[derive(Debug, Subcommand)]
pub enum Cmd {
    /// Backups the OnlyKey made.
    #[command(subcommand)]
    Backup(backup::BackupCmd),
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    init_logging(cli.verbose);
    let result = match cli.command {
        Cmd::Backup(cmd) => backup::run(cmd),
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            eprintln!("okctl: {e:#}");
            ExitCode::FAILURE
        }
    }
}

/// Log to stderr; `OKCTL_LOG` overrides the level chosen by `verbose`.
fn init_logging(verbose: u8) {
    let level = match verbose {
        0 => "warn",
        1 => "info",
        2 => "debug",
        _ => "trace",
    };
    let filter = EnvFilter::try_from_env("OKCTL_LOG").unwrap_or_else(|_| EnvFilter::new(level));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .with_writer(std::io::stderr)
        .init();
}

/// Ask a yes/no question on the terminal; `yes` answers it in advance.
/// Fails, saying `refused`, unless the answer is yes.
fn confirm(question: &str, yes: bool, refused: &str) -> Result<()> {
    if yes {
        return Ok(());
    }
    let Some(answer) = onlykey_agent::challenge::ask_terminal(&format!("{question} [y/N]"), false)
    else {
        anyhow::bail!("no terminal to confirm on; pass --yes to go ahead without asking");
    };
    if !matches!(answer.trim(), "y" | "Y" | "yes" | "Yes" | "YES") {
        anyhow::bail!("{refused}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn the_command_line_is_well_formed() {
        Cli::command().debug_assert();
    }
}

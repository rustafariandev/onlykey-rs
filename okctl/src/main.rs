//! `okctl`: set up and manage an OnlyKey from the command line, in the
//! spirit of the Python `onlykey-cli`, with commands grouped by what they
//! act on.

mod backup;
mod config;
mod key;
mod pin;
mod slot;

use anyhow::Result;
use clap::{CommandFactory, Parser, Subcommand};
use onlykey_agent::{DeviceStatus, OnlyKey, Timeouts};
use std::io::Write;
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
    /// Show the attached OnlyKey's lock state and firmware version.
    Status,
    /// Backups the OnlyKey made.
    #[command(subcommand)]
    Backup(backup::BackupCmd),
    /// The token's device-wide settings.
    #[command(subcommand)]
    Config(config::ConfigCmd),
    /// The keys in the OnlyKey's RSA and ECC slots.
    #[command(subcommand)]
    Key(key::KeyCmd),
    /// The button slots, which type logins and one-time codes.
    #[command(subcommand)]
    Slot(slot::SlotCmd),
    /// The PINs that unlock the token, typed on its buttons.
    #[command(subcommand)]
    Pin(pin::PinCmd),
    /// Print a shell completion script for the given shell.
    Completions {
        /// Shell to generate a completion script for.
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    init_logging(cli.verbose);
    let result = match cli.command {
        Cmd::Status => status(),
        Cmd::Backup(cmd) => backup::run(cmd),
        Cmd::Config(cmd) => config::run(cmd),
        Cmd::Key(cmd) => key::run(cmd),
        Cmd::Slot(cmd) => slot::run(cmd),
        Cmd::Pin(cmd) => pin::run(cmd),
        Cmd::Completions { shell } => completions(shell),
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            eprintln!("okctl: {e:#}");
            ExitCode::FAILURE
        }
    }
}

fn status() -> Result<ExitCode> {
    let device = OnlyKey::open_with_timeouts(Timeouts::default())?;
    match device.status() {
        DeviceStatus::Unlocked { version } => println!("OnlyKey unlocked, firmware {version}"),
        DeviceStatus::Locked => println!("OnlyKey locked: enter your PIN on the device"),
        DeviceStatus::Uninitialized => println!("OnlyKey has no PIN set"),
    }
    Ok(ExitCode::SUCCESS)
}

/// Print `lines` to stdout; a closed stdout (`okctl key list | head`) is not
/// an error.
fn print_lines(lines: &[String]) -> Result<ExitCode> {
    let text: String = lines.iter().map(|line| format!("{line}\n")).collect();
    match std::io::stdout().write_all(text.as_bytes()) {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(ExitCode::SUCCESS),
        Err(e) => Err(e.into()),
    }
}

fn completions(shell: clap_complete::Shell) -> Result<ExitCode> {
    // Buffered, so a closed stdout (`okctl completions bash | head`) is an
    // I/O error rather than a panic inside clap_complete.
    let mut buf = Vec::new();
    clap_complete::generate(shell, &mut Cli::command(), "okctl", &mut buf);
    match std::io::stdout().write_all(&buf) {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(ExitCode::SUCCESS),
        Err(e) => Err(e.into()),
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

/// The contents of `path`, or of standard input for `-`, for a secret
/// such as a password or key; `what` names it in errors.
fn read_secret(path: &std::path::Path, what: &str) -> Result<zeroize::Zeroizing<String>> {
    use std::io::Read;
    let mut text = zeroize::Zeroizing::new(String::new());
    if path == std::path::Path::new("-") {
        std::io::stdin().read_to_string(&mut text).map_err(|e| {
            anyhow::anyhow!(e).context(format!("cannot read the {what} from standard input"))
        })?;
    } else {
        std::fs::File::open(path)
            .and_then(|mut f| f.read_to_string(&mut text))
            .map_err(|e| {
                anyhow::anyhow!(e)
                    .context(format!("cannot read the {what} from {}", path.display()))
            })?;
    }
    Ok(text)
}

/// Drop one trailing newline (`\n` or `\r\n`), as `echo` or an editor
/// leaves after a secret in a file.
fn drop_trailing_newline(text: &mut String) {
    if text.ends_with('\n') {
        text.pop();
        if text.ends_with('\r') {
            text.pop();
        }
    }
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

    #[test]
    fn the_command_line_is_well_formed() {
        Cli::command().debug_assert();
    }
}

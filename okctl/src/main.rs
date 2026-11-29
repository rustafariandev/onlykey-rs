//! `okctl`: set up and manage an OnlyKey from the command line, in the
//! spirit of the Python `onlykey-cli`, with commands grouped by what they
//! act on.

mod backup;
mod config;
mod fido;
mod firmware;
mod key;
mod pin;
mod pqc;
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
    /// ML-KEM-768 and X-Wing keys: public keys and decapsulation.
    #[command(subcommand)]
    Kem(pqc::KemCmd),
    /// Composite post-quantum OpenPGP keys: signing with either half.
    #[command(subcommand)]
    Pqc(pqc::PqcCmd),
    /// The button slots, which type logins and one-time codes.
    #[command(subcommand)]
    Slot(slot::SlotCmd),
    /// The PINs that unlock the token, typed on its buttons.
    #[command(subcommand)]
    Pin(pin::PinCmd),
    /// The OnlyKey's firmware: checking a signed firmware file and loading
    /// it.
    #[command(subcommand)]
    Firmware(firmware::FirmwareCmd),
    /// The token's FIDO2 authenticator (or another one): wink, ping,
    /// resident credentials, the FIDO PIN and reset.
    Fido(fido::FidoArgs),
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
        Cmd::Kem(cmd) => pqc::run_kem(cmd),
        Cmd::Pqc(cmd) => pqc::run_pqc(cmd),
        Cmd::Slot(cmd) => slot::run(cmd),
        Cmd::Pin(cmd) => pin::run(cmd),
        Cmd::Firmware(cmd) => firmware::run(cmd),
        Cmd::Fido(args) => fido::run(args),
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
    let read = |reader: &mut dyn std::io::Read| read_capped(reader, what);
    if path == std::path::Path::new("-") {
        read(&mut std::io::stdin().lock())
            .map_err(|e| e.context(format!("cannot read the {what} from standard input")))
    } else {
        std::fs::File::open(path)
            .map_err(anyhow::Error::from)
            .and_then(|mut f| read(&mut f))
            .map_err(|e| e.context(format!("cannot read the {what} from {}", path.display())))
    }
}

/// The most a secret file may hold; far more than any key or password.
const MAX_SECRET_FILE: usize = 16 * 1024;

/// Read all of `reader` into one buffer allocated up front and never grown,
/// so no unwiped copy of the secret is left behind by a reallocation.
fn read_capped(reader: &mut dyn std::io::Read, what: &str) -> Result<zeroize::Zeroizing<String>> {
    let mut buf = zeroize::Zeroizing::new(vec![0u8; MAX_SECRET_FILE]);
    let mut len = 0;
    loop {
        if len == buf.len() {
            anyhow::bail!("the {what} is longer than {MAX_SECRET_FILE} bytes");
        }
        match reader.read(&mut buf[len..]) {
            Ok(0) => break,
            Ok(n) => len += n,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
    buf.truncate(len);
    String::from_utf8(std::mem::take(&mut *buf))
        .map(zeroize::Zeroizing::new)
        .map_err(|e| {
            // The bytes are the secret: wipe them before dropping the error.
            zeroize::Zeroize::zeroize(&mut e.into_bytes());
            anyhow::anyhow!("the {what} is not UTF-8 text")
        })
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
    fn secrets_are_read_whole_and_capped() {
        let read = |bytes: &[u8]| read_capped(&mut &bytes[..], "key");
        assert_eq!(&*read(b"abc\n").unwrap(), "abc\n");
        assert_eq!(&*read(b"").unwrap(), "");
        assert!(
            read(&vec![b'a'; MAX_SECRET_FILE])
                .unwrap_err()
                .to_string()
                .contains("longer than")
        );
        assert_eq!(
            read(&vec![b'a'; MAX_SECRET_FILE - 1]).unwrap().len(),
            MAX_SECRET_FILE - 1
        );
        assert!(read(b"\xff").unwrap_err().to_string().contains("not UTF-8"));
    }

    #[test]
    fn the_command_line_is_well_formed() {
        Cli::command().debug_assert();
    }
}

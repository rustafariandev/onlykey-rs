//! `okctl backup`: backups the OnlyKey made.

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Subcommand};
use onlykey_agent::backup::{Backup, BackupError, BackupKey};
use onlykey_agent::challenge::ask_terminal;
use onlykey_agent::{DeviceError, HidTransport, OnlyKey, Timeouts};
use std::io::{IsTerminal, Read};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroizing;

#[derive(Debug, Subcommand)]
pub enum BackupCmd {
    /// Restore a backup the OnlyKey typed out onto the OnlyKey. Put the token
    /// in config mode first. It must hold the backup passphrase (set when it
    /// was set up) or backup key the backup was made with.
    Restore(RestoreArgs),
    /// Set the backup passphrase, the key that encrypts the OnlyKey's backups
    /// and decrypts them on restore. Put the token in config mode first, or
    /// run this right after its first PIN is set. Asked for on the terminal
    /// (twice) unless --file is given.
    Passphrase(PassphraseArgs),
    /// Check a backup file offline, without the token: its size, the key it
    /// was encrypted to, and whether its hash matches. Exits 0 only for a
    /// verified backup.
    Verify(VerifyArgs),
}

#[derive(Debug, Args)]
pub struct RestoreArgs {
    /// Backup file, as the OnlyKey typed it: the lines from
    /// -----BEGIN ONLYKEY BACKUP----- to -----END ONLYKEY BACKUP-----. Other
    /// text around them is ignored.
    #[arg(value_name = "FILE")]
    pub file: PathBuf,

    /// Restore without asking for confirmation.
    #[arg(short, long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct PassphraseArgs {
    /// Read the passphrase from FILE, or `-` for standard input; one trailing
    /// newline is dropped.
    #[arg(long, value_name = "FILE")]
    pub file: Option<PathBuf>,

    /// Set it without asking for confirmation.
    #[arg(short, long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// Backup file, as the OnlyKey typed it.
    #[arg(value_name = "FILE")]
    pub file: PathBuf,
}

pub fn run(cmd: BackupCmd) -> Result<ExitCode> {
    match cmd {
        BackupCmd::Restore(args) => restore(&args),
        BackupCmd::Passphrase(args) => passphrase(&args),
        BackupCmd::Verify(args) => verify(&args),
    }
}

fn restore(args: &RestoreArgs) -> Result<ExitCode> {
    let shown = args.file.display();
    let text = Zeroizing::new(
        std::fs::read_to_string(&args.file).with_context(|| format!("cannot read {shown}"))?,
    );
    let backup = Backup::parse(&text).with_context(|| format!("cannot restore {shown}"))?;
    eprintln!(
        "okctl: {shown}: a backup of {} bytes, encrypted to {}",
        backup.as_bytes().len(),
        describe_backup_key(backup.key())
    );
    if !backup.is_verified() {
        eprintln!(
            "okctl: warning: the backup carries no hash (older firmware makes none), so \
             okctl cannot check that it is whole"
        );
    }
    eprintln!(
        "okctl: warning: restoring writes everything the backup holds (keys, slots, \
         settings) over what the OnlyKey has now; what the backup does not hold is left. \
         The OnlyKey must be in config mode, and hold the backup passphrase or key it was set \
         up with."
    );
    crate::confirm(
        "Restore the backup onto the OnlyKey?",
        args.yes,
        "left the OnlyKey as it was",
    )?;
    let mut device = OnlyKey::open_with_timeouts(Timeouts::default())?;
    let show_progress = std::io::stderr().is_terminal();
    let outcome = device
        .restore_backup(&backup, &mut |sent, total| {
            if show_progress {
                eprint!("\rokctl: sent {}% of the backup", sent * 100 / total);
                if sent == total {
                    eprintln!("; the OnlyKey is restoring it");
                }
            }
        })
        .map_err(|e| {
            let hint = if matches!(e, DeviceError::Backup(BackupError::Partial { .. })) {
                "; the OnlyKey restarts: remove and reinsert it"
            } else {
                ""
            };
            anyhow!(e).context(format!("cannot restore {shown}{hint}"))
        })?;
    println!(
        "Restored {shown}: the OnlyKey wrote {} items",
        outcome.applied.len()
    );
    eprintln!("okctl: the OnlyKey restarts to finish: remove and reinsert it, then enter your PIN");
    Ok(ExitCode::SUCCESS)
}

/// The shortest backup passphrase, as the Python client requires.
const MIN_PASSPHRASE_CHARS: usize = 25;

fn passphrase(args: &PassphraseArgs) -> Result<ExitCode> {
    let passphrase = match &args.file {
        Some(path) => read_passphrase_file(path)?,
        None => ask_passphrase()?,
    };
    check_passphrase(&passphrase)?;
    eprintln!(
        "okctl: warning: this replaces the OnlyKey's backup key with the passphrase. Backups \
         made with the old backup key or passphrase can then no longer be restored to this \
         OnlyKey, unless it is set back. The OnlyKey must be in config mode, or have just had \
         its first PIN set."
    );
    crate::confirm(
        "Set the backup passphrase?",
        args.yes,
        "left the backup key as it was",
    )?;
    let mut device = OnlyKey::open_with_timeouts(Timeouts::default())?;
    println!("{}", set_passphrase_into(&mut device, &passphrase)?);
    Ok(ExitCode::SUCCESS)
}

fn ask_passphrase() -> Result<Zeroizing<String>> {
    let ask = |prompt: &str| {
        ask_terminal(prompt, true)
            .ok_or_else(|| anyhow!("no terminal to ask for the passphrase on; use --file"))
    };
    let first = ask("Backup passphrase:")?;
    // Too short is said before asking again.
    check_passphrase(&first)?;
    let again = ask("Again:")?;
    same_twice(first, &again)
}

fn same_twice(first: Zeroizing<String>, again: &str) -> Result<Zeroizing<String>> {
    if *first != *again {
        bail!("the two passphrases differ; left the backup key as it was");
    }
    Ok(first)
}

fn read_passphrase_file(path: &Path) -> Result<Zeroizing<String>> {
    let mut text = Zeroizing::new(String::new());
    if path == Path::new("-") {
        std::io::stdin()
            .read_to_string(&mut text)
            .context("cannot read the passphrase from standard input")?;
    } else {
        std::fs::File::open(path)
            .and_then(|mut f| f.read_to_string(&mut text))
            .with_context(|| format!("cannot read the passphrase from {}", path.display()))?;
    }
    // One trailing newline, as `echo` or an editor leaves.
    if text.ends_with('\n') {
        text.pop();
        if text.ends_with('\r') {
            text.pop();
        }
    }
    Ok(text)
}

fn check_passphrase(passphrase: &str) -> Result<()> {
    let chars = passphrase.chars().count();
    if chars < MIN_PASSPHRASE_CHARS {
        bail!(
            "the passphrase is {chars} characters; a backup passphrase needs at least \
             {MIN_PASSPHRASE_CHARS}, since it is the key that decrypts the OnlyKey's backups"
        );
    }
    Ok(())
}

/// Check `passphrase` and load it as the token's backup key, returning the
/// token's reply.
fn set_passphrase_into<T: HidTransport>(
    device: &mut OnlyKey<T>,
    passphrase: &str,
) -> Result<String> {
    check_passphrase(passphrase)?;
    Ok(device.set_backup_passphrase(passphrase)?)
}

fn verify(args: &VerifyArgs) -> Result<ExitCode> {
    let shown = args.file.display().to_string();
    let text = Zeroizing::new(
        std::fs::read_to_string(&args.file).with_context(|| format!("cannot read {shown}"))?,
    );
    let (lines, verified) = verify_text(&shown, &text)?;
    let printed = crate::print_lines(&lines)?;
    if !verified {
        eprintln!("okctl: {shown}: {UNVERIFIABLE}");
        return Ok(ExitCode::FAILURE);
    }
    Ok(printed)
}

const UNVERIFIABLE: &str = "this backup does not support verification: it carries no hash \
                            (older firmware makes none), so okctl cannot check that it is whole";

/// What `backup verify` prints for the backup `text`, and whether its hash
/// was checked. A hash that does not match is an error.
fn verify_text(shown: &str, text: &str) -> Result<(Vec<String>, bool)> {
    let backup = Backup::parse(text).with_context(|| shown.to_owned())?;
    let mut lines = vec![format!(
        "{shown}: a backup of {} bytes, encrypted to {}",
        backup.as_bytes().len(),
        describe_backup_key(backup.key())
    )];
    if backup.is_verified() {
        lines.push(format!("{shown}: verified: its SHA-256 hash matches"));
    }
    Ok((lines, backup.is_verified()))
}

fn describe_backup_key(key: BackupKey) -> String {
    match key {
        BackupKey::Rsa { bits } => format!("an RSA-{bits} backup key"),
        BackupKey::Ecc { key_type: 1 } => "a backup passphrase (or an X25519 backup key)".into(),
        BackupKey::Ecc { key_type: 2 } => "a NIST P-256 backup key".into(),
        BackupKey::Ecc { key_type: 3 } => "a secp256k1 backup key".into(),
        BackupKey::Ecc { key_type } => format!("an ECC backup key of type {key_type}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cli, Cmd};
    use clap::Parser;

    #[test]
    fn backup_keys_are_described() {
        assert_eq!(
            describe_backup_key(BackupKey::Rsa { bits: 4096 }),
            "an RSA-4096 backup key"
        );
        let mut data: Vec<u8> = (0..30).collect();
        data[29] = 101;
        assert_eq!(
            describe_backup_key(Backup::from_bytes(data).unwrap().key()),
            "a backup passphrase (or an X25519 backup key)"
        );
    }

    #[test]
    fn restore_arguments_are_parsed() {
        let cli = Cli::try_parse_from(["okctl", "backup", "restore", "-y", "backup.txt"]).unwrap();
        let Cmd::Backup(BackupCmd::Restore(args)) = cli.command else {
            panic!("expected backup restore");
        };
        assert_eq!(args.file, PathBuf::from("backup.txt"));
        assert!(args.yes);
        assert!(Cli::try_parse_from(["okctl", "backup", "restore"]).is_err());
        assert!(Cli::try_parse_from(["okctl", "restore", "backup.txt"]).is_err());
    }

    use base64ct::{Base64, Encoding};
    use onlykey_agent::DeviceStatus;
    use onlykey_agent::protocol::Report;
    use onlykey_agent::transport::fake::{ScriptedTransport, Step};
    use sha2::{Digest, Sha256};
    use std::time::Duration;

    fn text(s: &str) -> Report {
        let mut r = [0u8; 64];
        r[..s.len()].copy_from_slice(s.as_bytes());
        r
    }

    fn device(steps: Vec<Step>) -> OnlyKey<ScriptedTransport> {
        let timeouts = Timeouts {
            connect: Duration::from_millis(10),
            connect_retry: Duration::from_millis(1),
            poll: Duration::from_millis(1),
            status: Duration::from_millis(50),
            pubkey: Duration::from_millis(50),
            sign: Duration::from_millis(50),
            gap: Duration::from_millis(20),
        };
        let status = DeviceStatus::Unlocked {
            version: "v3.1.0-prodc".into(),
        };
        OnlyKey::from_parts(ScriptedTransport::new(steps), status, timeouts)
    }

    /// The request onlykey 1.3.1 sends for this passphrase, from
    /// `restore.passphrase_writes` in tests/goldens.json.
    const GOLDEN_PASSPHRASE: &str = "correct horse battery staple, twice";
    const GOLDEN_WRITE: &str = "ffffffffef83a15a2ea506cea42aa5f2575aa4e39701145c7e0acff346a14578\
                                a8c3cd04972af700000000000000000000000000000000000000000000000000";

    #[test]
    fn the_passphrase_is_sent_as_the_python_client_sends_it() {
        let report: Report = hex::decode(GOLDEN_WRITE).unwrap().try_into().unwrap();
        let mut ok = device(vec![
            Step::ExpectWrite(report),
            Step::Reply(text("Successfully set Backup Passphrase")),
        ]);
        assert_eq!(
            set_passphrase_into(&mut ok, GOLDEN_PASSPHRASE).unwrap(),
            "Successfully set Backup Passphrase"
        );
        ok.into_transport().assert_done();
    }

    #[test]
    fn a_short_passphrase_is_refused_before_sending() {
        let mut ok = device(vec![]);
        // 24 characters, though more bytes.
        let short = "é".repeat(24);
        let err = set_passphrase_into(&mut ok, &short)
            .unwrap_err()
            .to_string();
        assert!(err.contains("is 24 characters"), "{err}");
        assert!(err.contains("at least 25"), "{err}");
        assert!(err.contains("decrypts the OnlyKey's backups"), "{err}");
        assert!(set_passphrase_into(&mut ok, "").is_err());
        ok.into_transport().assert_done();
        check_passphrase(&"x".repeat(25)).unwrap();
    }

    #[test]
    fn the_passphrase_must_be_typed_the_same_twice() {
        let first = || Zeroizing::new(GOLDEN_PASSPHRASE.to_owned());
        assert_eq!(
            same_twice(first(), GOLDEN_PASSPHRASE).unwrap().as_str(),
            GOLDEN_PASSPHRASE
        );
        let err = same_twice(first(), "correct horse battery staple, thrice")
            .unwrap_err()
            .to_string();
        assert!(err.contains("differ"), "{err}");
    }

    #[test]
    fn a_passphrase_file_loses_one_trailing_newline() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pass");
        std::fs::write(&path, format!("{GOLDEN_PASSPHRASE} \r\n")).unwrap();
        assert_eq!(
            read_passphrase_file(&path).unwrap().as_str(),
            format!("{GOLDEN_PASSPHRASE} ")
        );
        std::fs::write(&path, format!("{GOLDEN_PASSPHRASE}\n\n")).unwrap();
        assert_eq!(
            read_passphrase_file(&path).unwrap().as_str(),
            format!("{GOLDEN_PASSPHRASE}\n")
        );
        let err = read_passphrase_file(&dir.path().join("missing")).unwrap_err();
        assert!(err.to_string().contains("cannot read the passphrase"));
    }

    #[test]
    fn passphrase_arguments_are_parsed() {
        let cli = Cli::try_parse_from(["okctl", "backup", "passphrase"]).unwrap();
        let Cmd::Backup(BackupCmd::Passphrase(args)) = cli.command else {
            panic!("expected backup passphrase");
        };
        assert_eq!(args.file, None);
        assert!(!args.yes);
        let cli =
            Cli::try_parse_from(["okctl", "backup", "passphrase", "--file", "-", "-y"]).unwrap();
        let Cmd::Backup(BackupCmd::Passphrase(args)) = cli.command else {
            panic!("expected backup passphrase");
        };
        assert_eq!(args.file, Some(PathBuf::from("-")));
        assert!(args.yes);
        // Never on the command line.
        assert!(Cli::try_parse_from(["okctl", "backup", "passphrase", "secret"]).is_err());
    }

    /// `data` as the token types it: base64 lines of 57 bytes and the hash
    /// chain, as in the library's backup tests.
    fn backup_text(data: &[u8]) -> String {
        let mut chain = [0u8; 32];
        let mut out = String::from("-----BEGIN ONLYKEY BACKUP-----\n");
        for line in data.chunks(57) {
            chain = Sha256::new()
                .chain_update(chain)
                .chain_update(line)
                .finalize()
                .into();
            out.push_str(&Base64::encode_string(line));
            out.push('\n');
        }
        if data.len().is_multiple_of(57) {
            chain = Sha256::digest(chain).into();
        }
        out.push_str(&format!("--{}\n", Base64::encode_string(&chain)));
        out.push_str("-----END ONLYKEY BACKUP-----\n");
        out
    }

    fn ecc_backup(len: usize) -> Vec<u8> {
        let mut data: Vec<u8> = (0..len).map(|i| i as u8).collect();
        *data.last_mut().unwrap() = 101;
        data
    }

    #[test]
    fn a_hashed_backup_is_verified() {
        let (lines, verified) = verify_text("b.txt", &backup_text(&ecc_backup(100))).unwrap();
        assert!(verified);
        assert_eq!(
            lines,
            [
                "b.txt: a backup of 100 bytes, encrypted to a backup passphrase (or an X25519 \
                 backup key)",
                "b.txt: verified: its SHA-256 hash matches",
            ]
        );
    }

    #[test]
    fn a_backup_without_a_hash_cannot_be_verified() {
        let unhashed: String = backup_text(&ecc_backup(100))
            .lines()
            .filter(|line| !line.starts_with("--") || line.starts_with("-----"))
            .map(|line| format!("{line}\n"))
            .collect();
        let (lines, verified) = verify_text("b.txt", &unhashed).unwrap();
        assert!(!verified);
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("100 bytes"));
        assert!(UNVERIFIABLE.contains("does not support verification"));
    }

    #[test]
    fn a_corrupt_backup_is_an_error() {
        let text = backup_text(&ecc_backup(100));
        let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
        let mut first = Base64::decode_vec(&lines[1]).unwrap();
        first[0] ^= 1;
        lines[1] = Base64::encode_string(&first);
        let err = verify_text("b.txt", &lines.join("\n")).unwrap_err();
        let err = format!("{err:#}");
        assert!(err.starts_with("b.txt: "), "{err}");
        assert!(err.contains("corrupt"), "{err}");
    }

    #[test]
    fn verify_arguments_are_parsed() {
        let cli = Cli::try_parse_from(["okctl", "backup", "verify", "backup.txt"]).unwrap();
        let Cmd::Backup(BackupCmd::Verify(args)) = cli.command else {
            panic!("expected backup verify");
        };
        assert_eq!(args.file, PathBuf::from("backup.txt"));
        assert!(Cli::try_parse_from(["okctl", "backup", "verify"]).is_err());
        assert!(Cli::try_parse_from(["okctl", "backup", "verify", "-y", "b.txt"]).is_err());
    }
}

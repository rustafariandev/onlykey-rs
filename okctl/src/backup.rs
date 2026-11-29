//! `okctl backup`: backups the OnlyKey made.

use anyhow::{Context, Result, anyhow};
use clap::{Args, Subcommand};
use onlykey_agent::backup::{Backup, BackupError, BackupKey};
use onlykey_agent::{DeviceError, OnlyKey, Timeouts};
use std::io::IsTerminal;
use std::path::PathBuf;
use std::process::ExitCode;
use zeroize::Zeroizing;

#[derive(Debug, Subcommand)]
pub enum BackupCmd {
    /// Restore a backup the OnlyKey typed out onto the OnlyKey. Put the token
    /// in config mode first. It must hold the backup passphrase (set when it
    /// was set up) or backup key the backup was made with.
    Restore(RestoreArgs),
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

pub fn run(cmd: BackupCmd) -> Result<ExitCode> {
    match cmd {
        BackupCmd::Restore(args) => restore(&args),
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
}

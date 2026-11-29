//! Restoring a backup made by the token: the `OKRESTORE` request.
//!
//! The token writes a backup by typing it out, as text between
//! `-----BEGIN ONLYKEY BACKUP-----` and `-----END ONLYKEY BACKUP-----`. It
//! holds everything: slot labels and fields, settings, stored keys and FIDO
//! credentials, encrypted to the token's backup key. [`Backup::parse`] reads
//! that text, and [`OnlyKey::restore_backup`] sends it back.
//!
//! The host never decrypts the backup; the token does, with the backup key
//! it holds. So the key the backup was made with must be on the token
//! before the restore: the same RSA or ECC backup key, or the same backup
//! passphrase, loaded with [`OnlyKey::set_backup_passphrase`]. A restore
//! needs config mode, or a token whose first PIN was set since it was last
//! plugged in.
//!
//! A restore writes over what the backup holds and leaves the rest. When it
//! is done, or fails on the token, the token restarts, so the [`OnlyKey`]
//! handle is of no more use: replug the token and enter the PIN.
//!
//! ```no_run
//! use onlykey_agent::OnlyKey;
//! use onlykey_agent::backup::Backup;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let backup = Backup::parse(&std::fs::read_to_string("onlykey-backup.txt")?)?;
//! let mut device = OnlyKey::open()?; // in config mode
//! device.set_backup_passphrase("correct horse battery staple")?;
//! let outcome = device.restore_backup(&backup, &mut |sent, total| {
//!     eprint!("\rsent {sent} of {total} bytes");
//! })?;
//! println!("restored; {} items written", outcome.applied.len());
//! # Ok(()) }
//! ```

use crate::device::{DeviceError, OnlyKey};
use crate::protocol::{self, CHUNK_SIZE, Opcode, Response};
use crate::transport::HidTransport;
use base64ct::{Base64, Encoding};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};
use thiserror::Error;
use zeroize::Zeroizing;

/// The token's restore buffer holds 18000 bytes and takes a report while
/// 57 more bytes fit, so this is the largest backup it can load.
pub const MAX_BACKUP_LEN: usize = 315 * CHUNK_SIZE;
/// The slot of the backup passphrase.
const BACKUP_PASSPHRASE_SLOT: u8 = 131;
/// Its key type: an X25519 key (`0x01`, as for Ed25519 slots) used to
/// decrypt (`0x20`) backups (`0x80`).
const BACKUP_PASSPHRASE_TYPE: u8 = 0xA1;
/// Bytes of a backup made with an ECC key, besides the encrypted data: the
/// 12-byte IV and the key type.
const ECC_TRAILER_LEN: usize = 13;
/// Pause between reports; the app finds the token cannot keep up without.
const REPORT_GAP: Duration = Duration::from_millis(30);
/// How long the token may take to apply a backup.
const APPLY_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Error, PartialEq, Eq)]
pub enum BackupError {
    #[error("no backup data found")]
    Empty,
    #[error("backup line {0} is not base64")]
    NotBase64(usize),
    #[error("backup is corrupt: its hash does not match its contents")]
    HashMismatch,
    #[error("backup is {0} bytes; the OnlyKey takes at most {MAX_BACKUP_LEN}")]
    TooLong(usize),
    #[error(
        "backup does not end in a known backup key type, so it is not a complete OnlyKey backup"
    )]
    UnknownKeyType,
    #[error("backup passphrase is empty")]
    EmptyPassphrase,
    #[error("the OnlyKey loaded the backup but reported errors, so some of it was not restored: {}", errors.join("; "))]
    Partial { errors: Vec<String> },
}

/// The kind of key a backup was encrypted to, from its last byte. The
/// token must hold the same kind of backup key to restore it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BackupKey {
    /// An RSA key of this many bits.
    Rsa { bits: u16 },
    /// An ECC key of this firmware key type (1 for X25519, which a backup
    /// passphrase is).
    Ecc { key_type: u8 },
}

/// A backup, decoded and checked, ready for [`OnlyKey::restore_backup`].
#[derive(Clone, PartialEq, Eq)]
pub struct Backup {
    data: Vec<u8>,
    key: BackupKey,
    verified: bool,
}

impl std::fmt::Debug for Backup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Backup")
            .field("len", &self.data.len())
            .field("key", &self.key)
            .field("verified", &self.verified)
            .finish()
    }
}

impl Backup {
    /// Read a backup as the token typed it. Lines of base64 hold the data;
    /// blank lines and the lines that start with `--` (the BEGIN and END
    /// lines and the hash) are skipped, as the OnlyKey app does. Only the
    /// first block from `-----BEGIN ONLYKEY BACKUP-----` to the END line
    /// after it is read, so text typed around it, or a repeated END line,
    /// does not count. A hash line, if there is one, must match the data;
    /// [`Backup::is_verified`] says whether there was one.
    pub fn parse(text: &str) -> Result<Self, BackupError> {
        let mut data = Vec::new();
        let mut lines = Vec::new();
        let mut hash = None;
        let (offset, block) = backup_block(text);
        let first_line = text[..offset].lines().count();
        for (number, line) in block.lines().enumerate() {
            let number = first_line + number + 1;
            let line = line.trim();
            if line.is_empty() || line.starts_with("-----") {
                continue;
            }
            if let Some(encoded) = line.strip_prefix("--") {
                hash =
                    Some(Base64::decode_vec(encoded).map_err(|_| BackupError::NotBase64(number))?);
                continue;
            }
            let bytes = Base64::decode_vec(line).map_err(|_| BackupError::NotBase64(number))?;
            data.extend_from_slice(&bytes);
            lines.push(bytes);
        }
        let verified = match hash {
            Some(hash) if hash_matches(&lines, &hash) => true,
            Some(_) => return Err(BackupError::HashMismatch),
            None => false,
        };
        Ok(Backup {
            verified,
            ..Self::from_bytes(data)?
        })
    }

    /// A backup from its decoded bytes.
    pub fn from_bytes(data: Vec<u8>) -> Result<Self, BackupError> {
        let Some(&last) = data.last() else {
            return Err(BackupError::Empty);
        };
        if data.len() > MAX_BACKUP_LEN {
            return Err(BackupError::TooLong(data.len()));
        }
        // The last byte names the backup key: its RSA type (1 to 4, in
        // units of 1024 bits) after the wrapped AES key, or 100 plus its
        // ECC type after the IV.
        let (key, trailer) = match last {
            1..=4 => (
                BackupKey::Rsa {
                    bits: u16::from(last) * 1024,
                },
                usize::from(last) * 128 + 1,
            ),
            101..=110 => (
                BackupKey::Ecc {
                    key_type: last - 100,
                },
                ECC_TRAILER_LEN,
            ),
            _ => return Err(BackupError::UnknownKeyType),
        };
        if data.len() <= trailer {
            return Err(BackupError::UnknownKeyType);
        }
        Ok(Backup {
            data,
            key,
            verified: false,
        })
    }

    /// Whether the backup text ended in the token's hash of its data, and
    /// it matched. Backups from older firmware carry no hash, so nothing
    /// shows whether they arrived whole.
    pub fn is_verified(&self) -> bool {
        self.verified
    }

    /// The kind of key the backup was encrypted to.
    pub fn key(&self) -> BackupKey {
        self.key
    }

    /// The bytes sent to the token.
    pub fn as_bytes(&self) -> &[u8] {
        &self.data
    }
}

const BACKUP_BEGIN: &str = "-----BEGIN ONLYKEY BACKUP-----";
const BACKUP_END: &str = "-----END ONLYKEY BACKUP-----";

/// The first backup block in `text` and where it starts: from the BEGIN
/// line through the END line after it, to the end if there is none, or all
/// of `text` if it has no BEGIN line.
fn backup_block(text: &str) -> (usize, &str) {
    let Some(start) = text.find(BACKUP_BEGIN) else {
        return (0, text);
    };
    let block = &text[start..];
    match block.find(BACKUP_END) {
        Some(end) => (start, &block[..end + BACKUP_END.len()]),
        None => (start, block),
    }
}

/// The token hashes each line's bytes into a chain that starts from 32
/// zero bytes. When the data fills its last line exactly, it hashes one
/// more, empty line, which the text does not show.
fn hash_matches(lines: &[Vec<u8>], expected: &[u8]) -> bool {
    let mut chain = [0u8; 32];
    for line in lines {
        chain = Sha256::new()
            .chain_update(chain)
            .chain_update(line)
            .finalize()
            .into();
    }
    if chain[..] == *expected {
        return true;
    }
    let extra: [u8; 32] = Sha256::digest(chain).into();
    extra[..] == *expected
}

/// What a successful restore wrote.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestoreOutcome {
    /// The token's reply for each item it wrote, such as "Successfully set
    /// ECC Key".
    pub applied: Vec<String>,
}

impl<T: HidTransport> OnlyKey<T> {
    /// Load the backup passphrase, which decrypts backups made with it.
    /// Needs config mode.
    pub fn set_backup_passphrase(&mut self, passphrase: &str) -> Result<String, DeviceError> {
        if passphrase.is_empty() {
            return Err(BackupError::EmptyPassphrase.into());
        }
        let key = Zeroizing::new(<[u8; 32]>::from(Sha256::digest(passphrase.as_bytes())));
        let report = Zeroizing::new(protocol::encode_report(
            Opcode::SetPriv,
            Some(BACKUP_PASSPHRASE_SLOT),
            Some(BACKUP_PASSPHRASE_TYPE),
            &key[..],
        )?);
        self.write_reports(&[*report])?;
        let timeout = self.timeouts().sign;
        self.await_confirmation(timeout)
    }

    /// Restore `backup` onto the token, calling `progress` with the bytes
    /// sent so far and the total. See the [module docs](self) for what the
    /// token needs first.
    ///
    /// The token reports each item it writes. Errors among them mean part
    /// of the backup was not restored, though the token says it loaded it;
    /// that is [`BackupError::Partial`].
    pub fn restore_backup(
        &mut self,
        backup: &Backup,
        progress: &mut dyn FnMut(usize, usize),
    ) -> Result<RestoreOutcome, DeviceError> {
        self.require_unlocked()?;
        let data = backup.as_bytes();
        let chunks: Vec<&[u8]> = data.chunks(CHUNK_SIZE).collect();
        let last = chunks.len() - 1;
        let mut sent = 0;
        for (i, chunk) in chunks.iter().enumerate() {
            // The slot byte is the flag: 0xFF for more to come, else the
            // final chunk's length.
            let flag = if i == last { chunk.len() as u8 } else { 0xFF };
            self.write_reports(&[protocol::encode_report(
                Opcode::Restore,
                Some(flag),
                None,
                chunk,
            )?])?;
            sent += chunk.len();
            progress(sent, data.len());
            if i == 0 && i != last {
                // A token that will not restore refuses every report;
                // stop at the first refusal.
                let wait = self.timeouts().gap;
                match self.next_response(wait) {
                    Err(DeviceError::NoResponse(_)) => {}
                    Ok(Response::DeviceError(text)) => {
                        self.drain();
                        return Err(crate::device::firmware_error(text));
                    }
                    Ok(other) => tracing::debug!(?other, "reply to the first restore report"),
                    Err(e) => return Err(e),
                }
            } else if i != last {
                std::thread::sleep(REPORT_GAP);
            }
        }
        self.await_restore()
    }

    /// Read the token's replies to the last report until it says the backup
    /// is loaded, or reports an error and restarts.
    fn await_restore(&mut self) -> Result<RestoreOutcome, DeviceError> {
        let deadline = Instant::now() + APPLY_TIMEOUT;
        let mut applied = Vec::new();
        let mut errors = Vec::new();
        let mut loaded = false;
        // After the token says it loaded the backup, or reports an error, it
        // restarts; quiet for this long means it has.
        let restart_wait = self.timeouts().status * 3;
        loop {
            let wait = if loaded || !errors.is_empty() {
                restart_wait
            } else {
                deadline.saturating_duration_since(Instant::now())
            };
            let response = match self.next_response(wait) {
                Ok(response) => response,
                // After the last reply the token restarts and is gone.
                Err(DeviceError::NoResponse(_) | DeviceError::Transport(_))
                    if loaded || !errors.is_empty() =>
                {
                    break;
                }
                Err(DeviceError::NoResponse(_)) => {
                    return Err(DeviceError::NoResponse(APPLY_TIMEOUT));
                }
                Err(e) => return Err(e),
            };
            match response {
                Response::Data(report) => {
                    let text = protocol::report_text(&report);
                    tracing::debug!(%text, "restore reply");
                    if text.starts_with("Successfully loaded backup") {
                        loaded = true;
                    } else if text.starts_with("Remove and Reinsert") {
                        break;
                    } else if text.starts_with("Successfully") {
                        applied.push(text);
                    } else {
                        tracing::debug!(%text, "unexpected restore reply");
                    }
                }
                Response::DeviceError(text) => {
                    tracing::debug!(%text, "restore error");
                    errors.push(text);
                }
                Response::Status(_) | Response::Filler => {}
            }
        }
        if errors.is_empty() {
            // "Remove and Reinsert" only follows a loaded backup.
            Ok(RestoreOutcome { applied })
        } else if loaded {
            Err(BackupError::Partial { errors }.into())
        } else {
            // Refused as a whole: the token restored nothing.
            Err(crate::device::firmware_error(errors.swap_remove(0)))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::Timeouts;
    use crate::protocol::{DeviceStatus, Report};
    use crate::transport::fake::{ScriptedTransport, Step};

    fn device(steps: Vec<Step>) -> OnlyKey<ScriptedTransport> {
        let timeouts = Timeouts {
            connect: Duration::from_millis(10),
            connect_retry: Duration::from_millis(1),
            poll: Duration::from_millis(1),
            status: Duration::from_millis(20),
            pubkey: Duration::from_millis(50),
            sign: Duration::from_millis(50),
            gap: Duration::from_millis(20),
        };
        let status = DeviceStatus::Unlocked {
            version: "v3.1.0-prodc".into(),
        };
        OnlyKey::from_parts(ScriptedTransport::new(steps), status, timeouts)
    }

    fn text(s: &str) -> Report {
        let mut r = [0u8; 64];
        r[..s.len()].copy_from_slice(s.as_bytes());
        r
    }

    /// `data` as the token types it: base64 lines of 57 bytes and the hash.
    fn backup_text(data: &[u8]) -> String {
        let mut chain = [0u8; 32];
        let mut out = String::from("-----BEGIN ONLYKEY BACKUP-----\n");
        for line in data.chunks(CHUNK_SIZE) {
            chain = Sha256::new()
                .chain_update(chain)
                .chain_update(line)
                .finalize()
                .into();
            out.push_str(&Base64::encode_string(line));
            out.push('\n');
        }
        if data.len().is_multiple_of(CHUNK_SIZE) {
            // The token hashes one more, empty line.
            chain = Sha256::digest(chain).into();
        }
        out.push_str(&format!("--{}\n", Base64::encode_string(&chain)));
        out.push_str("-----END ONLYKEY BACKUP-----\n");
        out
    }

    /// Backup bytes made with an ECC key of type 1 (a passphrase).
    fn ecc_backup(len: usize) -> Vec<u8> {
        let mut data: Vec<u8> = (0..len).map(|i| i as u8).collect();
        *data.last_mut().unwrap() = 101;
        data
    }

    #[test]
    fn backups_are_parsed_and_their_hash_checked() {
        for len in [100, 2 * CHUNK_SIZE] {
            let data = ecc_backup(len);
            let backup = Backup::parse(&backup_text(&data)).unwrap();
            assert_eq!(backup.as_bytes(), &data[..], "length {len}");
            assert_eq!(backup.key(), BackupKey::Ecc { key_type: 1 });
        }
        let text = backup_text(&ecc_backup(100));
        let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
        // Change one byte of the first data line.
        let mut first = Base64::decode_vec(&lines[1]).unwrap();
        first[0] ^= 1;
        lines[1] = Base64::encode_string(&first);
        assert_eq!(
            Backup::parse(&lines.join("\n")),
            Err(BackupError::HashMismatch)
        );
        assert_eq!(
            Backup::parse("-----BEGIN ONLYKEY BACKUP-----\nnot base64!\n"),
            Err(BackupError::NotBase64(2))
        );
        assert_eq!(Backup::parse(""), Err(BackupError::Empty));
    }

    /// Like the OnlyKey app's extractBackupBlock: text around the block,
    /// and END lines repeated after it, are not backup data.
    #[test]
    fn only_the_first_backup_block_is_read() {
        let data = ecc_backup(100);
        let block = backup_text(&data);
        let junk = "U=\n-----END ONLYKEY BACKUP-----\nU=\n-----END ONLYKEY BACKUP-----\n";
        let typed = format!("my OnlyKey, 2026-11-29\n\n{block}{junk}");
        let backup = Backup::parse(&typed).unwrap();
        assert_eq!(backup.as_bytes(), &data[..]);
        assert!(backup.is_verified());
        // Line numbers still count from the start of the text.
        let bad = format!("notes\n{}", block.replacen('\n', "\nnot base64!\n", 1));
        assert_eq!(Backup::parse(&bad), Err(BackupError::NotBase64(3)));
    }

    #[test]
    fn a_backup_without_a_hash_is_read_but_not_verified() {
        let text = backup_text(&ecc_backup(100));
        let unhashed: String = text
            .lines()
            .filter(|line| !line.starts_with("--") || line.starts_with("-----"))
            .map(|line| format!("{line}\n"))
            .collect();
        let backup = Backup::parse(&unhashed).unwrap();
        assert_eq!(backup.as_bytes(), Backup::parse(&text).unwrap().as_bytes());
        assert!(!backup.is_verified());
        assert!(!Backup::from_bytes(ecc_backup(100)).unwrap().is_verified());
    }

    #[test]
    fn the_last_byte_must_name_a_backup_key() {
        let mut rsa = vec![0u8; 256 + 1 + 10];
        *rsa.last_mut().unwrap() = 2;
        assert_eq!(
            Backup::from_bytes(rsa).unwrap().key(),
            BackupKey::Rsa { bits: 2048 }
        );
        // Too short to hold the wrapped key.
        let mut short = vec![0u8; 200];
        *short.last_mut().unwrap() = 2;
        assert_eq!(Backup::from_bytes(short), Err(BackupError::UnknownKeyType));
        assert_eq!(
            Backup::from_bytes(vec![0; 100]),
            Err(BackupError::UnknownKeyType)
        );
        assert_eq!(
            Backup::from_bytes(ecc_backup(MAX_BACKUP_LEN + 1)),
            Err(BackupError::TooLong(MAX_BACKUP_LEN + 1))
        );
    }

    fn restore_writes(data: &[u8]) -> Vec<Step> {
        let chunks: Vec<&[u8]> = data.chunks(CHUNK_SIZE).collect();
        chunks
            .iter()
            .enumerate()
            .map(|(i, chunk)| {
                let flag = if i + 1 == chunks.len() {
                    chunk.len() as u8
                } else {
                    0xFF
                };
                Step::ExpectWrite(
                    protocol::encode_report(Opcode::Restore, Some(flag), None, chunk).unwrap(),
                )
            })
            .collect()
    }

    #[test]
    fn a_backup_is_streamed_and_its_items_collected() {
        let data = ecc_backup(2 * CHUNK_SIZE + 5);
        let mut steps = restore_writes(&data);
        steps.extend([
            Step::Reply(text("Successfully set Label")),
            Step::Reply(text("Successfully set ECC Key")),
            Step::Reply(text("Successfully loaded backup")),
            Step::Reply(text("Remove and Reinsert OnlyKey to complete restore")),
        ]);
        let mut ok = device(steps);
        let mut progress = Vec::new();
        let outcome = ok
            .restore_backup(&Backup::from_bytes(data).unwrap(), &mut |sent, total| {
                progress.push((sent, total))
            })
            .unwrap();
        ok.into_transport().assert_done();
        assert_eq!(
            outcome.applied,
            ["Successfully set Label", "Successfully set ECC Key"]
        );
        assert_eq!(progress, [(57, 119), (114, 119), (119, 119)]);
    }

    #[test]
    fn errors_while_applying_make_a_partial_restore() {
        let data = ecc_backup(30);
        let mut steps = restore_writes(&data);
        steps.extend([
            Step::Reply(text("Successfully set Label")),
            Step::Reply(text("Error backup key mode set to locked")),
            Step::Reply(text("Successfully loaded backup")),
        ]);
        let mut ok = device(steps);
        let err = ok
            .restore_backup(&Backup::from_bytes(data).unwrap(), &mut |_, _| {})
            .unwrap_err();
        assert!(
            matches!(&err, DeviceError::Backup(BackupError::Partial { errors }) if errors == &["Error backup key mode set to locked"]),
            "{err}"
        );
    }

    #[test]
    fn a_refused_restore_stops_at_the_first_report() {
        let data = ecc_backup(3 * CHUNK_SIZE);
        let mut steps = restore_writes(&data);
        steps.truncate(1);
        steps.push(Step::Reply(text("Error not in config mode")));
        let mut ok = device(steps);
        let err = ok
            .restore_backup(&Backup::from_bytes(data).unwrap(), &mut |_, _| {})
            .unwrap_err();
        ok.into_transport().assert_done();
        assert!(matches!(err, DeviceError::ConfigModeRequired), "{err}");

        // A one-report backup is refused once loading starts.
        let data = ecc_backup(20);
        let mut steps = restore_writes(&data);
        steps.push(Step::Reply(text("Error no backup key set")));
        let mut ok = device(steps);
        let err = ok
            .restore_backup(&Backup::from_bytes(data).unwrap(), &mut |_, _| {})
            .unwrap_err();
        assert!(err.to_string().contains("no backup key set"), "{err}");
    }

    #[test]
    fn the_passphrase_becomes_the_backup_key() {
        let key: [u8; 32] = Sha256::digest(b"correct horse").into();
        let mut ok = device(vec![
            Step::ExpectWrite(
                protocol::encode_report(Opcode::SetPriv, Some(131), Some(0xA1), &key).unwrap(),
            ),
            Step::Reply(text("Successfully set Backup Passphrase")),
        ]);
        assert_eq!(
            ok.set_backup_passphrase("correct horse").unwrap(),
            "Successfully set Backup Passphrase"
        );
        assert!(matches!(
            ok.set_backup_passphrase(""),
            Err(DeviceError::Backup(BackupError::EmptyPassphrase))
        ));
        ok.into_transport().assert_done();
    }

    /// A backup parsed and restored as onlykey 1.3.1 does it.
    #[test]
    fn restore_matches_the_python_client() {
        let g = crate::goldens::load();
        let recorded = &g["restore"];
        let backup = Backup::parse(recorded["text"].as_str().unwrap()).unwrap();
        assert_eq!(
            backup.as_bytes(),
            &crate::goldens::bytes(&recorded["parsed_hex"])[..]
        );
        let mut steps = crate::goldens::writes(&recorded["restore_writes"]);
        steps.extend([
            Step::Reply(text("Successfully loaded backup")),
            Step::Reply(text("Remove and Reinsert OnlyKey to complete restore")),
        ]);
        let mut ok = device(steps);
        ok.restore_backup(&backup, &mut |_, _| {}).unwrap();
        ok.into_transport().assert_done();

        let mut steps = crate::goldens::writes(&recorded["passphrase_writes"]);
        steps.push(Step::Reply(text("Successfully set Backup Passphrase")));
        let mut ok = device(steps);
        ok.set_backup_passphrase(recorded["passphrase"].as_str().unwrap())
            .unwrap();
        ok.into_transport().assert_done();
    }
}

//! Loading signed firmware through the token's bootloader: the `OKFWUPDATE`
//! request.
//!
//! A firmware release is a text file, `Signed_OnlyKey_3_1_0_STD.txt` for
//! example, of hex lines between `-----BEGIN SIGNED FIRMWARE-----` and
//! `-----END SIGNED FIRMWARE-----`. Each line is one block. The host does
//! not look inside the blocks: the bootloader checks their signatures, and
//! no source this crate follows documents their layout. [`Firmware::parse`]
//! checks everything else before the token is touched.
//!
//! A load has three steps, as in the OnlyKey app and the Python client:
//!
//! 1. [`OnlyKey::request_bootloader`]: the running firmware, in config mode,
//!    answers `OKFWUPDATE` with "SUCCESSFULL FW LOAD REQUEST, REBOOTING..."
//!    and restarts into its bootloader (okcore.cpp, case `OKFWUPDATE`).
//!    Refused, it says "Error not in config mode" or "Error device locked"
//!    and stays as it was.
//! 2. [`wait_for_bootloader`]: the bootloader enumerates under its own USB
//!    ids, [`BOOTLOADER_USB_ID`](crate::transport::BOOTLOADER_USB_ID), so
//!    the token must be found again.
//! 3. [`Bootloader::load`]: each block goes in reports of up to 57 bytes,
//!    `FF FF FF FF F4 | flag | chunk`, the flag `0xFF` while more of the
//!    block follows, else the length of its last chunk. The bootloader
//!    answers every report with "RECEIVED OKFWUPDATE", each block but the
//!    last with "NEXT BLOCK", and the last with "SUCCESSFULLY LOADED FW",
//!    after which the token restarts into the new firmware. The next report
//!    goes only after the answer to the last one. As in the app, a reply
//!    with "error" in it stops the load, and any other reply but the one
//!    awaited is skipped, the wrong one of "NEXT BLOCK" and "SUCCESSFULLY
//!    LOADED FW" too (the app's mock bootloader sends both after every
//!    block): the time limit decides.
//!
//! [`update`] runs all three. Once the token is in its bootloader it stays
//! there until a load completes, so a failure from then on is
//! [`FirmwareError::Interrupted`], which says how to retry ([`Retry`]):
//! load the file again, from the first block, straight into the
//! bootloader, or a fresh copy of the release if the bootloader refused it.
//!
//! ```no_run
//! use onlykey_agent::firmware::{self, Firmware, FirmwareTimeouts, Start};
//! use onlykey_agent::transport::HidapiTransport;
//! use onlykey_agent::OnlyKey;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let text = std::fs::read_to_string("Signed_OnlyKey_3_1_0_STD.txt")?;
//! let firmware = Firmware::parse(&text)?;
//! let device = OnlyKey::open()?; // in config mode
//! firmware::update(
//!     Start::<_, HidapiTransport>::Running(device),
//!     HidapiTransport::open_bootloader,
//!     &firmware,
//!     &FirmwareTimeouts::default(),
//!     &mut |event| eprintln!("{event:?}"),
//! )?;
//! # Ok(()) }
//! ```

use crate::device::{DeviceError, OnlyKey, firmware_error};
use crate::protocol::{self, CHUNK_SIZE, DeviceStatus, Opcode, Report, Response};
use crate::transport::{HidTransport, TransportError};
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};
use thiserror::Error;

/// The line that opens a signed firmware file.
pub const BEGIN: &str = "-----BEGIN SIGNED FIRMWARE-----";
/// The line that closes it.
pub const END: &str = "-----END SIGNED FIRMWARE-----";

/// The payload of the request that sends the running firmware to its
/// bootloader, after the flag byte `0xFF`, as the Python client sends it
/// (`_send_firmware_chunk('1234', 'FF')`). The firmware does not read it.
const RESTART_PAYLOAD: [u8; 2] = [0x12, 0x34];

/// The udev rule line that lets the user at the machine open the OnlyKey's
/// bootloader on Linux, as packaging/common/49-onlykey.rules has it.
pub const BOOTLOADER_UDEV_RULE: &str =
    r#"SUBSYSTEMS=="usb", ATTRS{idVendor}=="0000", ATTRS{idProduct}=="b001", TAG+="uaccess""#;

/// The start of every piece of advice once the token is in its bootloader.
const IN_BOOTLOADER: &str =
    "The OnlyKey is in its bootloader and stays there until a firmware load completes";

/// What to do after a load stopped part way, which depends on how it
/// stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retry {
    /// The token went away: replug it and load the same file again.
    Replug,
    /// The bootloader did not answer in time. It may still be writing to
    /// its flash, so the token is not to be unplugged yet.
    WaitForLight,
    /// The bootloader refused the file, so the same file would fail again.
    FreshFile,
}

impl std::fmt::Display for Retry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Retry::Replug => write!(
                f,
                "{IN_BOOTLOADER}: unplug it, plug it back in, and run the update again with the \
                 same file, which loads it from the first block"
            ),
            Retry::WaitForLight => write!(
                f,
                "{IN_BOOTLOADER}. It may still be writing its flash: leave it plugged in until its \
                 light stops flashing white, then unplug it, plug it back in, and run the update \
                 again with the same file, which loads it from the first block. If the load stops \
                 at the same block again, download the release file again and check its SHA-256"
            ),
            Retry::FreshFile => write!(
                f,
                "{IN_BOOTLOADER}. It refused this file, so loading the same file again fails the \
                 same way: download the firmware release file again, check its SHA-256 against \
                 the one published with the release, unplug the OnlyKey, plug it back in, and \
                 load the new file"
            ),
        }
    }
}

/// How to let the user open the bootloader, once permission was denied.
fn bootloader_access_hint() -> String {
    if cfg!(target_os = "linux") {
        format!(
            "The udev rule for the OnlyKey does not cover its bootloader (USB id 0000:b001), \
             often because an older copy of 49-onlykey.rules in /etc/udev/rules.d overrides the \
             one installed with okagent. Add this line to the rule file in use:\n    \
             {BOOTLOADER_UDEV_RULE}\nthen run `sudo udevadm control --reload-rules && sudo \
             udevadm trigger`, and run the update again with the same file, which loads straight into the attached bootloader. \
             {IN_BOOTLOADER}; unplugging it does not fix this"
        )
    } else {
        format!(
            "Close any other program that has it open, such as the OnlyKey app, and run the \
             update again with the same file, which loads straight into the attached bootloader. \
             {IN_BOOTLOADER}"
        )
    }
}

fn not_found_message(
    timeout: &Duration,
    last_error: &Option<String>,
    restart_error: &Option<String>,
) -> String {
    let start = match restart_error {
        None => "the OnlyKey accepted the request to restart into its bootloader".to_owned(),
        Some(e) => format!(
            "the OnlyKey stopped answering after the request to restart into its bootloader ({e})"
        ),
    };
    let last = last_error
        .as_ref()
        .map(|e| format!(" (last error: {e})"))
        .unwrap_or_default();
    format!(
        "{start}, but no bootloader could be opened within {timeout:?}{last}. Unplug the OnlyKey, \
         plug it back in, and run the update again with the same file: it loads straight into an \
         attached bootloader"
    )
}

#[derive(Debug, Error, PartialEq, Eq)]
pub enum FirmwareError {
    #[error("not a signed OnlyKey firmware file: it does not start with {BEGIN}")]
    NotSignedFirmware,
    #[error("line {0} starts a second firmware; the file must hold exactly one")]
    SecondBegin(usize),
    #[error("line {0} follows {END}; the file must end there")]
    AfterEnd(usize),
    #[error("line {0} is not hex")]
    NotHex(usize),
    #[error("line {0} has an odd number of hex digits, so it is cut short")]
    OddLength(usize),
    #[error("the file holds no firmware blocks")]
    Empty,
    #[error(
        "the file does not end with {END}, so it is cut short; download the firmware release \
         file again"
    )]
    NoEnd,
    #[error("{0:?} is not a SHA-256 digest of 64 hex digits")]
    BadDigest(String),
    #[error("the file's SHA-256 is {actual}, not the expected {expected}")]
    DigestMismatch { expected: String, actual: String },
    #[error(
        "the OnlyKey runs {version}, which is not production firmware; signed firmware turns a \
         developer OnlyKey into a production one, so it is not loaded"
    )]
    NotProduction { version: String },
    #[error(
        "the OnlyKey did not answer the request to restart into its bootloader within {0:?}. \
         If it restarted anyway, run the update again: it loads straight into an attached bootloader"
    )]
    NoRestartReply(Duration),
    #[error("{}", not_found_message(.timeout, .last_error, .restart_error))]
    BootloaderNotFound {
        timeout: Duration,
        /// The last error opening the bootloader, if any.
        last_error: Option<String>,
        /// Why the running firmware stopped answering after the restart
        /// request, when it went without saying it would restart.
        restart_error: Option<String>,
    },
    #[error(
        "the OnlyKey bootloader is attached at {path}, but it cannot be opened: permission denied. {}",
        bootloader_access_hint()
    )]
    BootloaderPermissionDenied { path: String },
    #[error("firmware load stopped at block {block} of {total}: {reason}. {retry}")]
    Interrupted {
        block: usize,
        total: usize,
        reason: String,
        retry: Retry,
    },
}

/// A signed firmware file, parsed and checked.
#[derive(Clone, PartialEq, Eq)]
pub struct Firmware {
    blocks: Vec<Vec<u8>>,
    sha256: [u8; 32],
}

impl std::fmt::Debug for Firmware {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Firmware")
            .field("blocks", &self.blocks.len())
            .field("bytes", &self.byte_len())
            .field("sha256", &hex::encode(self.sha256))
            .finish()
    }
}

impl Firmware {
    /// Read a signed firmware file. Blocks are its hex lines: blank lines
    /// are skipped, and so are lines that start with `--`, as the OnlyKey
    /// app does. Stricter than the app and the Python client, which read
    /// any line, the text must open with [`BEGIN`], may hold only one
    /// firmware, and must end at [`END`], so a file cut short between
    /// blocks is refused; and every block
    /// must be whole hex before anything is sent, where the Python client
    /// would stop part way through the load.
    pub fn parse(text: &str) -> Result<Self, FirmwareError> {
        let sha256 = Sha256::digest(text.as_bytes()).into();
        let text = text.strip_prefix('\u{feff}').unwrap_or(text);
        let mut begun = false;
        let mut ended = false;
        let mut blocks = Vec::new();
        for (i, line) in text.split('\n').enumerate() {
            let number = i + 1;
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            if !begun {
                if line != BEGIN {
                    return Err(FirmwareError::NotSignedFirmware);
                }
                begun = true;
                continue;
            }
            if ended {
                return Err(FirmwareError::AfterEnd(number));
            }
            if line == BEGIN {
                return Err(FirmwareError::SecondBegin(number));
            }
            if line == END {
                ended = true;
                continue;
            }
            if line.starts_with("--") {
                continue;
            }
            if !line.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(FirmwareError::NotHex(number));
            }
            if line.len() % 2 != 0 {
                return Err(FirmwareError::OddLength(number));
            }
            blocks.push(hex::decode(line).map_err(|_| FirmwareError::NotHex(number))?);
        }
        if !begun {
            return Err(FirmwareError::NotSignedFirmware);
        }
        if blocks.is_empty() {
            return Err(FirmwareError::Empty);
        }
        if !ended {
            return Err(FirmwareError::NoEnd);
        }
        Ok(Firmware { blocks, sha256 })
    }

    /// The blocks, in the order they are sent.
    pub fn blocks(&self) -> &[Vec<u8>] {
        &self.blocks
    }

    /// The bytes of all blocks together.
    pub fn byte_len(&self) -> usize {
        self.blocks.iter().map(Vec::len).sum()
    }

    /// The SHA-256 of the file as given to [`Firmware::parse`], which a
    /// firmware release publishes and the OnlyKey app checks before a load.
    pub fn sha256(&self) -> [u8; 32] {
        self.sha256
    }

    /// Fail unless the file's SHA-256 is `expected` (64 hex digits, either
    /// case, optionally after `sha256:` as GitHub shows release digests).
    pub fn check_sha256(&self, expected: &str) -> Result<(), FirmwareError> {
        let trimmed = expected.trim();
        let digits = trimmed.strip_prefix("sha256:").unwrap_or(trimmed);
        let want = hex::decode(digits)
            .ok()
            .filter(|d| d.len() == 32)
            .ok_or_else(|| FirmwareError::BadDigest(expected.to_owned()))?;
        if want != self.sha256 {
            return Err(FirmwareError::DigestMismatch {
                expected: digits.to_ascii_lowercase(),
                actual: hex::encode(self.sha256),
            });
        }
        Ok(())
    }
}

/// The version and edition a release's file name gives, such as 3.1.0 and
/// `STD` from `Signed_OnlyKey_3_1_0_STD.txt` (the name the OnlyKey app
/// downloads). The file itself carries no version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedVersion {
    pub version: (u32, u32, u32),
    pub edition: String,
}

impl NamedVersion {
    /// Read `file_name` (without its directory), or `None` if it is not
    /// named like a release.
    pub fn from_file_name(file_name: &str) -> Option<Self> {
        let stem = file_name.strip_suffix(".txt")?;
        let rest = stem.strip_prefix("Signed_OnlyKey_")?;
        let mut parts = rest.splitn(4, '_');
        let mut number = || parts.next()?.parse::<u32>().ok();
        let version = (number()?, number()?, number()?);
        let edition = parts.next()?;
        if edition.is_empty() || !edition.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return None;
        }
        Some(NamedVersion {
            version,
            edition: edition.to_owned(),
        })
    }
}

/// How long each step of a firmware load may take. The defaults follow
/// the OnlyKey app; tests shorten them.
#[derive(Debug, Clone, Copy)]
pub struct FirmwareTimeouts {
    /// For the running firmware to accept the restart request (the app
    /// waits 10 s).
    pub restart_reply: Duration,
    /// For the bootloader to appear and open after the restart.
    pub bootloader: Duration,
    /// Between attempts to find the bootloader.
    pub bootloader_poll: Duration,
    /// For "RECEIVED OKFWUPDATE" after a report within a block (10 s in
    /// the app, 5 s in the Python client).
    pub chunk_ack: Duration,
    /// For "NEXT BLOCK" or "SUCCESSFULLY LOADED FW" after a block's last
    /// report, while the bootloader checks and writes it (20 s in the app,
    /// 10 s and 15 s in the Python client).
    pub block_ack: Duration,
    /// A single HID read.
    pub poll: Duration,
}

impl Default for FirmwareTimeouts {
    fn default() -> Self {
        FirmwareTimeouts {
            restart_reply: Duration::from_secs(10),
            bootloader: Duration::from_secs(30),
            bootloader_poll: Duration::from_millis(500),
            chunk_ack: Duration::from_secs(10),
            block_ack: Duration::from_secs(20),
            poll: Duration::from_millis(100),
        }
    }
}

/// Whether `version` is production firmware (`v3.1.0-prodc`): the firmware
/// names its builds `-prod`, and debug builds `-test`.
pub fn is_production(version: &str) -> bool {
    version.contains("-prod")
}

/// How the running firmware took the request to restart into its
/// bootloader.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Restart {
    /// It said it is restarting.
    Confirmed,
    /// Reading its answer failed, with this error: it may have restarted
    /// before it answered, or the connection failed.
    Vanished(String),
}

impl<T: HidTransport> OnlyKey<T> {
    /// Ask the running firmware to restart into its bootloader, which
    /// needs config mode. On success the token is gone, so this takes the
    /// handle; find the bootloader with [`wait_for_bootloader`].
    ///
    /// Refused before anything is sent: a locked token, one with no PIN
    /// (which the firmware would take, but whose firmware version cannot be
    /// read to check it), and one not running production firmware. A
    /// refusal from the firmware leaves the token as it was.
    pub fn request_bootloader(
        mut self,
        timeouts: &FirmwareTimeouts,
    ) -> Result<Restart, DeviceError> {
        let version = self.require_unlocked()?;
        if !is_production(version) {
            return Err(FirmwareError::NotProduction {
                version: version.to_owned(),
            }
            .into());
        }
        let report = protocol::encode_report(Opcode::FwUpdate, Some(0xFF), None, &RESTART_PAYLOAD)?;
        self.write_reports(&[report])?;
        let deadline = Instant::now() + timeouts.restart_reply;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match self.next_response(left) {
                Err(DeviceError::NoResponse(_)) => {
                    return Err(FirmwareError::NoRestartReply(timeouts.restart_reply).into());
                }
                // Gone before it answered: it is likely restarting, but
                // this cannot tell that from a failing connection.
                Err(DeviceError::Transport(e)) => {
                    tracing::debug!(error = %e, "OnlyKey went away after the restart request");
                    return Ok(Restart::Vanished(e.to_string()));
                }
                Err(e) => return Err(e),
                Ok(Response::DeviceError(text)) => {
                    tracing::debug!(%text, "restart request refused");
                    self.drain();
                    return Err(firmware_error(text));
                }
                Ok(Response::Data(report)) => {
                    let text = protocol::report_text(&report);
                    if text.contains("REBOOTING") || text.contains("SUCCESSFULL") {
                        tracing::debug!(%text, "OnlyKey restarting into its bootloader");
                        return Ok(Restart::Confirmed);
                    }
                    tracing::debug!(%text, "skipping reply before the restart");
                }
                Ok(Response::Status(DeviceStatus::Locked)) => return Err(DeviceError::Locked),
                Ok(Response::Status(DeviceStatus::Uninitialized)) => {
                    return Err(DeviceError::Uninitialized);
                }
                Ok(other) => tracing::debug!(?other, "skipping reply before the restart"),
            }
        }
    }
}

/// Call `open` until it finds the bootloader (`Ok(Some)`), for up to
/// [`FirmwareTimeouts::bootloader`]. Errors are retried too: on Linux the
/// new device node may not be accessible for a moment after it appears.
/// If it is still refused at the end, the error is
/// [`FirmwareError::BootloaderPermissionDenied`], which says how to grant
/// access (replugging does not). For hardware, `open` is
/// [`HidapiTransport::open_bootloader`](crate::transport::HidapiTransport::open_bootloader).
pub fn wait_for_bootloader<U: HidTransport>(
    mut open: impl FnMut() -> Result<Option<U>, TransportError>,
    timeouts: &FirmwareTimeouts,
) -> Result<Bootloader<U>, DeviceError> {
    let deadline = Instant::now() + timeouts.bootloader;
    let mut last_error = None;
    let mut denied = None;
    loop {
        match open() {
            Ok(Some(transport)) => return Ok(Bootloader::new(transport, *timeouts)),
            Ok(None) => {}
            Err(e) => {
                tracing::debug!(error = %e, "cannot open the bootloader yet");
                denied = match &e {
                    TransportError::PermissionDenied { path } => Some(path.clone()),
                    _ => None,
                };
                last_error = Some(e.to_string());
            }
        }
        if Instant::now() >= deadline {
            if let Some(path) = denied {
                return Err(FirmwareError::BootloaderPermissionDenied { path }.into());
            }
            return Err(FirmwareError::BootloaderNotFound {
                timeout: timeouts.bootloader,
                last_error,
                restart_error: None,
            }
            .into());
        }
        std::thread::sleep(timeouts.bootloader_poll);
    }
}

/// The reply a firmware report waits for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Ack {
    /// "RECEIVED OKFWUPDATE", after a report with more of its block to come.
    Chunk,
    /// "NEXT BLOCK", after the last report of a block but the last.
    NextBlock,
    /// "SUCCESSFULLY LOADED FW", after the last report of the last block.
    Loaded,
}

/// An open OnlyKey bootloader.
pub struct Bootloader<U: HidTransport> {
    transport: U,
    timeouts: FirmwareTimeouts,
}

impl<U: HidTransport> Bootloader<U> {
    /// Wrap an open bootloader interface.
    pub fn new(transport: U, timeouts: FirmwareTimeouts) -> Self {
        Bootloader {
            transport,
            timeouts,
        }
    }

    /// Load `firmware`, calling `progress` with the blocks the bootloader
    /// has taken so far and the total. When this returns `Ok` the token
    /// restarts into the new firmware.
    pub fn load(
        &mut self,
        firmware: &Firmware,
        progress: &mut dyn FnMut(usize, usize),
    ) -> Result<(), DeviceError> {
        self.settle();
        let total = firmware.blocks.len();
        progress(0, total);
        for (i, block) in firmware.blocks.iter().enumerate() {
            let number = i + 1;
            if number > 1 {
                self.drop_stale(number - 1, total)?;
            }
            let chunks: Vec<&[u8]> = block.chunks(CHUNK_SIZE).collect();
            for (j, chunk) in chunks.iter().enumerate() {
                let more = j + 1 < chunks.len();
                let flag = if more { 0xFF } else { chunk.len() as u8 };
                let report = protocol::encode_report(Opcode::FwUpdate, Some(flag), None, chunk)?;
                self.transport
                    .write_report(&report)
                    .map_err(|e| interrupted(number, total, disconnected(&e), Retry::Replug))?;
                if more {
                    self.await_ack(Ack::Chunk, number, total)?;
                }
            }
            let ack = if number == total {
                Ack::Loaded
            } else {
                Ack::NextBlock
            };
            self.await_ack(ack, number, total)?;
            progress(number, total);
        }
        Ok(())
    }

    /// Read and log whatever the bootloader says before the first report,
    /// such as "BOOTLOADER", so it is not taken for an answer.
    fn settle(&mut self) {
        for _ in 0..16 {
            match self.transport.read_report(self.timeouts.poll) {
                Ok(Some(report)) => {
                    tracing::debug!(text = %protocol::report_text(&report), "bootloader said");
                }
                Ok(None) | Err(_) => return,
            }
        }
    }

    /// Read, without waiting, the replies already in after block `block`
    /// was taken, such as the "SUCCESSFULLY LOADED FW" the app's mock
    /// sends after "NEXT BLOCK", so they are not read as answers to the
    /// next block; the app drops replies that come when it awaits none.
    /// One with "error" in it still stops the load.
    fn drop_stale(&mut self, block: usize, total: usize) -> Result<(), DeviceError> {
        for _ in 0..16 {
            let report = match self.transport.read_report(Duration::ZERO) {
                Ok(Some(report)) => report,
                // A device gone shows on the next write.
                Ok(None) | Err(_) => return Ok(()),
            };
            if is_filler(&report) {
                continue;
            }
            let text = protocol::report_text(&report);
            if text.to_ascii_lowercase().contains("error") {
                let reason = format!("the bootloader refused it: {text}");
                return Err(interrupted(block, total, reason, Retry::FreshFile));
            }
            tracing::debug!(%text, "dropping a bootloader reply that came after its block");
        }
        Ok(())
    }

    /// Wait for `ack` to the report just sent for block `block`. Any reply
    /// with "error" in it, as the app reads them, is a refusal. Every other
    /// reply is skipped, as the app and the Python client do, the wrong one
    /// of "NEXT BLOCK" and "SUCCESSFULLY LOADED FW" too: the app's mock
    /// bootloader sends both after every block, and the app waits on for
    /// the one it expects until its time limit.
    fn await_ack(&mut self, ack: Ack, block: usize, total: usize) -> Result<(), DeviceError> {
        let timeout = match ack {
            Ack::Chunk => self.timeouts.chunk_ack,
            Ack::NextBlock | Ack::Loaded => self.timeouts.block_ack,
        };
        let deadline = Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                let reason = format!("no answer from the bootloader within {timeout:?}");
                return Err(interrupted(block, total, reason, Retry::WaitForLight));
            }
            let report = match self.transport.read_report(left.min(self.timeouts.poll)) {
                Ok(Some(report)) => report,
                Ok(None) => continue,
                Err(e) => return Err(interrupted(block, total, disconnected(&e), Retry::Replug)),
            };
            if is_filler(&report) {
                continue;
            }
            let text = protocol::report_text(&report);
            let lower = text.to_ascii_lowercase();
            if lower.contains("error") {
                let reason = format!("the bootloader refused it: {text}");
                return Err(interrupted(block, total, reason, Retry::FreshFile));
            }
            let wanted = match ack {
                Ack::Chunk => "received okfwupdate",
                Ack::NextBlock => "next block",
                Ack::Loaded => "successfully loaded fw",
            };
            if lower.contains(wanted) {
                return Ok(());
            }
            tracing::debug!(%text, ?ack, "skipping bootloader reply");
        }
    }

    /// Give the transport back, e.g. to close it.
    pub fn into_transport(self) -> U {
        self.transport
    }
}

fn is_filler(report: &Report) -> bool {
    matches!(protocol::classify_response(report), Response::Filler)
}

fn disconnected(e: &TransportError) -> String {
    format!("the OnlyKey stopped answering ({e})")
}

fn interrupted(block: usize, total: usize, reason: String, retry: Retry) -> DeviceError {
    FirmwareError::Interrupted {
        block,
        total,
        reason,
        retry,
    }
    .into()
}

/// Where [`update`] starts: a token running its firmware, or one already
/// in its bootloader.
pub enum Start<T: HidTransport, U: HidTransport> {
    Running(OnlyKey<T>),
    InBootloader(U),
}

/// How far [`update`] has got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateEvent {
    /// The running firmware accepted the restart; the bootloader is awaited
    /// for up to this long.
    Restarting(Duration),
    /// The bootloader is open and the load begins.
    InBootloader,
    /// The bootloader has taken this many of the blocks.
    Loaded { blocks: usize, total: usize },
}

/// Load `firmware`: send a running token to its bootloader, find the
/// bootloader with `open_bootloader` (see [`wait_for_bootloader`]), and
/// load the blocks, reporting each step to `events`.
pub fn update<T: HidTransport, U: HidTransport>(
    start: Start<T, U>,
    open_bootloader: impl FnMut() -> Result<Option<U>, TransportError>,
    firmware: &Firmware,
    timeouts: &FirmwareTimeouts,
    events: &mut dyn FnMut(UpdateEvent),
) -> Result<(), DeviceError> {
    let mut bootloader = match start {
        Start::InBootloader(transport) => Bootloader::new(transport, *timeouts),
        Start::Running(device) => {
            let restart = device.request_bootloader(timeouts)?;
            events(UpdateEvent::Restarting(timeouts.bootloader));
            wait_for_bootloader(open_bootloader, timeouts).map_err(|e| match (e, restart) {
                (
                    DeviceError::FirmwareUpdate(FirmwareError::BootloaderNotFound {
                        timeout,
                        last_error,
                        ..
                    }),
                    Restart::Vanished(error),
                ) => FirmwareError::BootloaderNotFound {
                    timeout,
                    last_error,
                    restart_error: Some(error),
                }
                .into(),
                (e, _) => e,
            })?
        }
    };
    events(UpdateEvent::InBootloader);
    bootloader.load(firmware, &mut |blocks, total| {
        events(UpdateEvent::Loaded { blocks, total })
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::Timeouts;
    use crate::transport::fake::{ScriptedTransport, Step};
    use serde_json::Value;
    use std::sync::{Arc, Mutex};

    /// A scripted transport the test keeps a hold of, to check after it
    /// was handed over that its whole script was used.
    struct Shared(Arc<Mutex<ScriptedTransport>>);

    impl HidTransport for Shared {
        fn write_report(&mut self, report: &Report) -> Result<(), TransportError> {
            self.0.lock().unwrap().write_report(report)
        }

        fn read_report(&mut self, timeout: Duration) -> Result<Option<Report>, TransportError> {
            self.0.lock().unwrap().read_report(timeout)
        }
    }

    fn goldens() -> Value {
        serde_json::from_str(include_str!("../tests/goldens_firmware.json")).unwrap()
    }

    fn report(value: &Value) -> Report {
        hex::decode(value.as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    }

    fn text(s: &str) -> Report {
        let mut r = [0u8; 64];
        r[..s.len()].copy_from_slice(s.as_bytes());
        r
    }

    fn fast() -> FirmwareTimeouts {
        FirmwareTimeouts {
            restart_reply: Duration::from_millis(50),
            bootloader: Duration::from_millis(30),
            bootloader_poll: Duration::from_millis(1),
            chunk_ack: Duration::from_millis(50),
            block_ack: Duration::from_millis(50),
            poll: Duration::from_millis(1),
        }
    }

    fn device(steps: Vec<Step>, version: &str) -> OnlyKey<ScriptedTransport> {
        device_on(ScriptedTransport::new(steps), version)
    }

    fn device_on<T: HidTransport>(transport: T, version: &str) -> OnlyKey<T> {
        let timeouts = Timeouts {
            connect: Duration::from_millis(10),
            connect_retry: Duration::from_millis(1),
            poll: Duration::from_millis(1),
            status: Duration::from_millis(20),
            pubkey: Duration::from_millis(50),
            sign: Duration::from_millis(50),
            gap: Duration::from_millis(10),
        };
        let status = DeviceStatus::Unlocked {
            version: version.into(),
        };
        OnlyKey::from_parts(transport, status, timeouts)
    }

    fn golden_firmware() -> Firmware {
        Firmware::parse(goldens()["text"].as_str().unwrap()).unwrap()
    }

    /// The bootloader's side of loading the golden file: the reports
    /// onlykey 1.3.1 wrote, answered as the fake device answered it.
    fn golden_load_steps() -> Vec<Step> {
        let g = goldens();
        let blocks = g["block_writes"].as_array().unwrap();
        let mut steps = Vec::new();
        for (i, writes) in blocks.iter().enumerate() {
            for w in writes.as_array().unwrap() {
                steps.push(Step::ExpectWrite(report(w)));
                steps.push(Step::Reply(text("RECEIVED OKFWUPDATE")));
            }
            steps.push(Step::Reply(text(if i + 1 == blocks.len() {
                "SUCCESSFULLY LOADED FW"
            } else {
                "NEXT BLOCK"
            })));
        }
        steps
    }

    /// The text of the reports a fake device answered, in order.
    fn replies(steps: &[Step]) -> Vec<String> {
        steps
            .iter()
            .filter_map(|s| match s {
                Step::Reply(r) => Some(protocol::report_text(r)),
                _ => None,
            })
            .collect()
    }

    #[test]
    fn the_golden_file_parses_as_the_python_client_parses_it() {
        let g = goldens();
        let firmware = golden_firmware();
        let want: Vec<Vec<u8>> = g["blocks_hex"]
            .as_array()
            .unwrap()
            .iter()
            .map(|b| hex::decode(b.as_str().unwrap()).unwrap())
            .collect();
        assert_eq!(firmware.blocks(), &want[..]);
        assert_eq!(firmware.byte_len(), 130 + 57 + 114 + 1);
        let digest: [u8; 32] = Sha256::digest(g["text"].as_str().unwrap().as_bytes()).into();
        assert_eq!(firmware.sha256(), digest);
    }

    /// Every report the Python client wrote, byte for byte, in the order it
    /// wrote them, waiting for the same answers.
    #[test]
    fn a_load_writes_what_the_python_client_writes() {
        let g = goldens();
        let firmware = golden_firmware();
        let restart = device(
            vec![
                Step::ExpectWrite(report(&g["kick_write"])),
                Step::Reply(text("SUCCESSFULL FW LOAD REQUEST, REBOOTING...")),
            ],
            "v3.1.0-prodc",
        );
        let mut boot_steps = vec![Step::Reply(text("BOOTLOADER"))];
        boot_steps.extend(golden_load_steps());
        let mut said = vec!["SUCCESSFULL FW LOAD REQUEST, REBOOTING...".to_owned()];
        said.extend(replies(&boot_steps));
        let recorded: Vec<String> = g["replies"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r.as_str().unwrap().to_owned())
            .collect();
        assert_eq!(
            said, recorded,
            "the fake answers as the recorded device did"
        );

        let script = Arc::new(Mutex::new(ScriptedTransport::new(boot_steps)));
        let mut boot = Some(Shared(script.clone()));
        let mut events = Vec::new();
        let opener = || Ok(boot.take());
        update(
            Start::Running(restart),
            opener,
            &firmware,
            &fast(),
            &mut |e| events.push(e),
        )
        .unwrap();
        script.lock().unwrap().assert_done();
        assert_eq!(events[0], UpdateEvent::Restarting(fast().bootloader));
        assert_eq!(events[1], UpdateEvent::InBootloader);
        assert_eq!(
            &events[2..],
            (0..=4)
                .map(|blocks| UpdateEvent::Loaded { blocks, total: 4 })
                .collect::<Vec<_>>()
        );
    }

    #[test]
    fn the_restart_request_matches_the_python_client() {
        let g = goldens();
        let ok = device(
            vec![
                Step::ExpectWrite(report(&g["kick_write"])),
                Step::Reply(text("SUCCESSFULL FW LOAD REQUEST, REBOOTING...")),
            ],
            "v3.1.0-prodc",
        );
        assert_eq!(ok.request_bootloader(&fast()).unwrap(), Restart::Confirmed);
    }

    #[test]
    fn a_bootloader_loads_the_golden_file() {
        let mut steps = vec![Step::Reply(text("BOOTLOADER"))];
        steps.extend(golden_load_steps());
        let mut boot = Bootloader::new(ScriptedTransport::new(steps), fast());
        let mut progress = Vec::new();
        boot.load(&golden_firmware(), &mut |done, total| {
            progress.push((done, total))
        })
        .unwrap();
        boot.into_transport().assert_done();
        assert_eq!(progress, [(0, 4), (1, 4), (2, 4), (3, 4), (4, 4)]);
    }

    /// The OnlyKey app's parseFirmwareData cases (utils.test.ts), with the
    /// signed header and footer this parser requires.
    #[test]
    fn files_parse_like_the_app_parses_them() {
        let text = "-----BEGIN SIGNED FIRMWARE-----\naabbcc\n\n-- skip\nddee\n-----END SIGNED FIRMWARE-----\n";
        let firmware = Firmware::parse(text).unwrap();
        assert_eq!(
            firmware.blocks(),
            [vec![0xaa, 0xbb, 0xcc], vec![0xdd, 0xee]]
        );
        // The app takes the same text without the END line; this does not,
        // as a file cut short between blocks looks just like it.
        let cut = "-----BEGIN SIGNED FIRMWARE-----\naabbcc\n\n-- skip\nddee\n";
        assert_eq!(Firmware::parse(cut), Err(FirmwareError::NoEnd));
        assert_eq!(
            Firmware::parse("-----BEGIN SIGNED FIRMWARE-----\nnot-hex\n"),
            Err(FirmwareError::NotHex(2))
        );
        // hexStringToByteArray: odd length and non-hex are refused.
        assert_eq!(
            Firmware::parse("-----BEGIN SIGNED FIRMWARE-----\nabc\n"),
            Err(FirmwareError::OddLength(2))
        );
        assert_eq!(
            Firmware::parse("-----BEGIN SIGNED FIRMWARE-----\ngg\n"),
            Err(FirmwareError::NotHex(2))
        );
        // Upper and lower case, CRLF, a byte-order mark and an END line.
        let text = "\u{feff}-----BEGIN SIGNED FIRMWARE-----\r\nAaBb\r\n-----END SIGNED FIRMWARE-----\r\n\r\n";
        assert_eq!(Firmware::parse(text).unwrap().blocks(), [vec![0xaa, 0xbb]]);
    }

    #[test]
    fn files_that_are_not_one_signed_firmware_are_refused() {
        use FirmwareError::*;
        let cases: [(&str, FirmwareError); 10] = [
            // Cut short: blocks, or the END line, missing; a part of END
            // reads as a skipped "--" line.
            ("-----BEGIN SIGNED FIRMWARE-----\naabb\n", NoEnd),
            (
                "-----BEGIN SIGNED FIRMWARE-----\r\naabb\r\nccdd\r\n-----END SIGNED",
                NoEnd,
            ),
            ("", NotSignedFirmware),
            ("aabb\n", NotSignedFirmware),
            // The app takes a file without the header; this does not.
            (
                "aabb\n-----BEGIN SIGNED FIRMWARE-----\naabb\n",
                NotSignedFirmware,
            ),
            (
                "-----BEGIN ONLYKEY BACKUP-----\nAAAA\n-----END ONLYKEY BACKUP-----\n",
                NotSignedFirmware,
            ),
            ("-----BEGIN SIGNED FIRMWARE-----\n", Empty),
            (
                "-----BEGIN SIGNED FIRMWARE-----\n-----END SIGNED FIRMWARE-----\n",
                Empty,
            ),
            (
                "-----BEGIN SIGNED FIRMWARE-----\naa\n-----END SIGNED FIRMWARE-----\nbb\n",
                AfterEnd(4),
            ),
            (
                "-----BEGIN SIGNED FIRMWARE-----\naa\n-----BEGIN SIGNED FIRMWARE-----\nbb\n",
                SecondBegin(3),
            ),
        ];
        for (text, want) in cases {
            assert_eq!(Firmware::parse(text), Err(want), "{text:?}");
        }
        // Spaces inside a line, which Python's bytes.fromhex would take.
        assert_eq!(
            Firmware::parse("-----BEGIN SIGNED FIRMWARE-----\naa bb\n"),
            Err(FirmwareError::NotHex(2))
        );
    }

    #[test]
    fn the_digest_is_checked() {
        let firmware = golden_firmware();
        let digest = hex::encode(firmware.sha256());
        firmware.check_sha256(&digest).unwrap();
        firmware
            .check_sha256(&format!("sha256:{}", digest.to_uppercase()))
            .unwrap();
        let other = "00".repeat(32);
        assert_eq!(
            firmware.check_sha256(&other),
            Err(FirmwareError::DigestMismatch {
                expected: other.clone(),
                actual: digest
            })
        );
        assert_eq!(
            firmware.check_sha256("abc"),
            Err(FirmwareError::BadDigest("abc".into()))
        );
    }

    #[test]
    fn release_file_names_give_a_version() {
        assert_eq!(
            NamedVersion::from_file_name("Signed_OnlyKey_3_1_0_STD.txt"),
            Some(NamedVersion {
                version: (3, 1, 0),
                edition: "STD".into()
            })
        );
        for name in [
            "firmware.txt",
            "Signed_OnlyKey_3_1_STD.txt",
            "Signed_OnlyKey_3_1_0_.txt",
            "Signed_OnlyKey_3_1_0_STD.hex",
            "Signed_OnlyKey_3_x_0_STD.txt",
        ] {
            assert_eq!(NamedVersion::from_file_name(name), None, "{name}");
        }
    }

    #[test]
    fn a_token_that_cannot_restart_is_refused_before_sending() {
        let locked = OnlyKey::from_parts(
            ScriptedTransport::new(vec![]),
            DeviceStatus::Locked,
            Timeouts::default(),
        );
        assert!(matches!(
            locked.request_bootloader(&fast()),
            Err(DeviceError::Locked)
        ));
        let new = OnlyKey::from_parts(
            ScriptedTransport::new(vec![]),
            DeviceStatus::Uninitialized,
            Timeouts::default(),
        );
        assert!(matches!(
            new.request_bootloader(&fast()),
            Err(DeviceError::Uninitialized)
        ));
        let test_build = device(vec![], "v3.1.0-testc");
        let err = test_build.request_bootloader(&fast()).unwrap_err();
        assert!(
            matches!(&err, DeviceError::FirmwareUpdate(FirmwareError::NotProduction { version }) if version == "v3.1.0-testc"),
            "{err}"
        );
    }

    fn restart_steps(reply: &str) -> Vec<Step> {
        vec![
            Step::ExpectWrite(
                protocol::encode_report(Opcode::FwUpdate, Some(0xFF), None, &[0x12, 0x34]).unwrap(),
            ),
            Step::Reply(text(reply)),
        ]
    }

    #[test]
    fn the_firmware_refusing_the_restart_changes_nothing() {
        let ok = device(restart_steps("Error not in config mode"), "v3.1.0-prodc");
        let err = ok.request_bootloader(&fast()).unwrap_err();
        assert!(matches!(err, DeviceError::ConfigModeRequired), "{err}");
        let ok = device(restart_steps("Error device locked"), "v3.1.0-prodc");
        let err = ok.request_bootloader(&fast()).unwrap_err();
        assert!(matches!(err, DeviceError::Locked), "{err}");

        // Refused through `update`: the bootloader is never looked for.
        let mut looked = false;
        let err = update(
            Start::<_, ScriptedTransport>::Running(device(
                restart_steps("Error not in config mode"),
                "v3.1.0-prodc",
            )),
            || {
                looked = true;
                Ok(None)
            },
            &golden_firmware(),
            &fast(),
            &mut |_| {},
        )
        .unwrap_err();
        assert!(matches!(err, DeviceError::ConfigModeRequired), "{err}");
        assert!(!looked);
    }

    #[test]
    fn silence_after_the_restart_request_is_an_error() {
        let mut steps = restart_steps("");
        steps.pop();
        let ok = device(steps, "v3.1.0-prodc");
        let err = ok.request_bootloader(&fast()).unwrap_err();
        assert!(
            matches!(
                err,
                DeviceError::FirmwareUpdate(FirmwareError::NoRestartReply(_))
            ),
            "{err}"
        );
        assert!(err.to_string().contains("run the update again"), "{err}");
    }

    fn update_without_bootloader(
        restart: Vec<Step>,
        open: impl FnMut() -> Result<Option<ScriptedTransport>, TransportError>,
    ) -> DeviceError {
        update(
            Start::Running(device(restart, "v3.1.0-prodc")),
            open,
            &golden_firmware(),
            &fast(),
            &mut |_| {},
        )
        .unwrap_err()
    }

    #[test]
    fn a_bootloader_that_never_appears_times_out() {
        let mut attempts = 0;
        let err = update_without_bootloader(
            restart_steps("SUCCESSFULL FW LOAD REQUEST, REBOOTING..."),
            || {
                attempts += 1;
                Err(TransportError::Hid(hidapi::HidError::HidApiError {
                    message: "gone".into(),
                }))
            },
        );
        assert!(attempts > 1, "retried");
        let DeviceError::FirmwareUpdate(FirmwareError::BootloaderNotFound {
            last_error,
            restart_error,
            ..
        }) = &err
        else {
            panic!("{err}");
        };
        assert!(last_error.as_deref().unwrap().contains("gone"));
        assert_eq!(*restart_error, None);
        let message = err.to_string();
        assert!(message.starts_with("the OnlyKey accepted"), "{message}");
        assert!(message.contains("plug it back in"), "{message}");
    }

    #[test]
    fn a_read_error_after_the_restart_request_is_not_taken_for_a_restart() {
        let mut steps = restart_steps("");
        steps.pop();
        // The request goes out, then reading fails.
        let restart = Unplugged {
            script: ScriptedTransport::new(steps),
            writes_left: 1,
            then_reads_fail: true,
        };
        let ok = device_on(restart, "v3.1.0-prodc");
        let err = update(
            Start::<_, ScriptedTransport>::Running(ok),
            || Ok(None),
            &golden_firmware(),
            &fast(),
            &mut |_| {},
        )
        .unwrap_err();
        let DeviceError::FirmwareUpdate(FirmwareError::BootloaderNotFound {
            restart_error, ..
        }) = &err
        else {
            panic!("{err}");
        };
        assert!(restart_error.is_some());
        let message = err.to_string();
        assert!(
            message.starts_with("the OnlyKey stopped answering"),
            "{message}"
        );
    }

    #[test]
    fn a_bootloader_that_cannot_be_opened_says_to_fix_access() {
        let err = update_without_bootloader(
            restart_steps("SUCCESSFULL FW LOAD REQUEST, REBOOTING..."),
            || {
                Err(TransportError::PermissionDenied {
                    path: "/dev/hidraw9".into(),
                })
            },
        );
        assert_eq!(
            err.to_string(),
            FirmwareError::BootloaderPermissionDenied {
                path: "/dev/hidraw9".into()
            }
            .to_string()
        );
        let message = err.to_string();
        assert!(message.contains("/dev/hidraw9"), "{message}");
        assert!(message.contains("permission denied"), "{message}");
        assert!(!message.contains("plug it back in"), "{message}");
        if cfg!(target_os = "linux") {
            assert!(message.contains(BOOTLOADER_UDEV_RULE), "{message}");
            assert!(
                message.contains("udevadm control --reload-rules"),
                "{message}"
            );
        }

        // Refused once, as udev may not have granted access yet, then open.
        let mut attempts = 0;
        wait_for_bootloader(
            || {
                attempts += 1;
                if attempts == 1 {
                    Err(TransportError::PermissionDenied {
                        path: "/dev/hidraw9".into(),
                    })
                } else {
                    Ok(Some(ScriptedTransport::new(vec![])))
                }
            },
            &fast(),
        )
        .unwrap();
    }

    #[test]
    fn the_bootloader_is_found_once_it_appears() {
        let mut attempts = 0;
        let boot = wait_for_bootloader(
            || {
                attempts += 1;
                Ok((attempts == 3).then(|| ScriptedTransport::new(vec![])))
            },
            &FirmwareTimeouts {
                bootloader: Duration::from_secs(5),
                ..fast()
            },
        )
        .unwrap();
        boot.into_transport().assert_done();
        assert_eq!(attempts, 3);
    }

    /// The first `chunks` reports of the golden load, each answered.
    fn first_reports(chunks: usize) -> Vec<Step> {
        golden_load_steps()
            .into_iter()
            .filter(|s| matches!(s, Step::ExpectWrite(_)))
            .take(chunks)
            .flat_map(|w| [w, Step::Reply(text("RECEIVED OKFWUPDATE"))])
            .collect()
    }

    fn load_error(steps: Vec<Step>) -> (FirmwareError, ScriptedTransport) {
        let mut boot = Bootloader::new(ScriptedTransport::new(steps), fast());
        let err = boot.load(&golden_firmware(), &mut |_, _| {}).unwrap_err();
        let DeviceError::FirmwareUpdate(err) = err else {
            panic!("{err}");
        };
        (err, boot.into_transport())
    }

    #[test]
    fn a_refusal_mid_load_says_the_token_is_in_its_bootloader() {
        // Block 1 is three reports; the second is refused.
        let mut steps = first_reports(1);
        let Step::ExpectWrite(second) = golden_load_steps()[2].clone() else {
            unreachable!()
        };
        steps.push(Step::ExpectWrite(second));
        steps.push(Step::Reply(text("ERROR INVALID SIGNATURE")));
        let (err, transport) = load_error(steps);
        transport.assert_done();
        assert_eq!(
            err,
            FirmwareError::Interrupted {
                block: 1,
                total: 4,
                reason: "the bootloader refused it: ERROR INVALID SIGNATURE".into(),
                retry: Retry::FreshFile,
            }
        );
        let message = err.to_string();
        assert!(message.contains("in its bootloader"), "{message}");
        // Loading the same file again would fail the same way.
        assert!(
            message.contains("download the firmware release file again"),
            "{message}"
        );
        assert!(!message.contains("with the same file"), "{message}");
    }

    #[test]
    fn a_refused_block_stops_the_load() {
        // All of block 1 is taken, then the bootloader rejects it whole.
        let mut steps = first_reports(3);
        steps.push(Step::Reply(text("Error block signature")));
        let (err, transport) = load_error(steps);
        transport.assert_done();
        assert!(
            matches!(&err, FirmwareError::Interrupted { block: 1, reason, .. } if reason.contains("Error block signature")),
            "{err}"
        );
    }

    #[test]
    fn silence_mid_load_times_out() {
        let mut steps = first_reports(1);
        steps.pop(); // no answer to the first report
        let (err, _) = load_error(steps);
        assert!(
            matches!(&err, FirmwareError::Interrupted { block: 1, reason, retry: Retry::WaitForLight, .. } if reason.contains("no answer")),
            "{err}"
        );
        // It may be writing its flash: not to be unplugged at once.
        let message = err.to_string();
        assert!(
            message.contains(
                "leave it plugged in until its light stops flashing white, then unplug it"
            ),
            "{message}"
        );
    }

    /// A transport that follows a script until it has written
    /// `writes_left` reports; then writes fail, and reads too if
    /// `then_reads_fail`, as on an unplugged device.
    struct Unplugged {
        script: ScriptedTransport,
        writes_left: usize,
        then_reads_fail: bool,
    }

    impl HidTransport for Unplugged {
        fn write_report(&mut self, report: &Report) -> Result<(), TransportError> {
            if self.writes_left == 0 {
                return Err(TransportError::ShortWrite(0));
            }
            self.writes_left -= 1;
            self.script.write_report(report)
        }

        fn read_report(&mut self, timeout: Duration) -> Result<Option<Report>, TransportError> {
            if self.writes_left == 0 && self.then_reads_fail {
                return Err(TransportError::NotFound);
            }
            self.script.read_report(timeout)
        }
    }

    /// Load the golden file over the first `steps` steps of its load, with
    /// the device gone after `writes` reports.
    fn unplugged_load(
        steps: usize,
        writes: usize,
        then_reads_fail: bool,
    ) -> (DeviceError, Vec<(usize, usize)>) {
        let script = ScriptedTransport::new(golden_load_steps().into_iter().take(steps).collect());
        let mut boot = Bootloader::new(
            Unplugged {
                script,
                writes_left: writes,
                then_reads_fail,
            },
            fast(),
        );
        let mut progress = Vec::new();
        let err = boot
            .load(&golden_firmware(), &mut |done, total| {
                progress.push((done, total))
            })
            .unwrap_err();
        (err, progress)
    }

    #[test]
    fn a_disconnect_mid_load_says_the_token_is_in_its_bootloader() {
        // Block 1 is loaded; unplugged right after block 2's one report.
        let (err, progress) = unplugged_load(8, 4, true);
        let DeviceError::FirmwareUpdate(FirmwareError::Interrupted {
            block,
            reason,
            retry,
            ..
        }) = &err
        else {
            panic!("{err}");
        };
        assert_eq!(*block, 2);
        assert_eq!(*retry, Retry::Replug);
        assert!(reason.contains("stopped answering"), "{reason}");
        assert_eq!(progress, [(0, 4), (1, 4)]);
        let message = err.to_string();
        assert!(message.contains("in its bootloader"), "{message}");
        assert!(message.contains("plug it back in"), "{message}");
    }

    #[test]
    fn a_write_failing_mid_load_is_a_disconnect() {
        // Block 1 is loaded; block 2's report cannot be written.
        let (err, progress) = unplugged_load(7, 3, false);
        assert!(
            matches!(&err, DeviceError::FirmwareUpdate(FirmwareError::Interrupted { block: 2, reason, .. }) if reason.contains("stopped answering")),
            "{err}"
        );
        assert_eq!(progress, [(0, 4), (1, 4)]);
    }

    #[test]
    fn the_wrong_end_of_block_answer_is_skipped() {
        // "SUCCESSFULLY LOADED FW" after block 1 of 4, and nothing more:
        // skipped, as the app skips it, so the time limit decides.
        let mut steps = first_reports(3);
        steps.push(Step::Reply(text("SUCCESSFULLY LOADED FW")));
        let (err, transport) = load_error(steps);
        transport.assert_done();
        assert!(
            matches!(&err, FirmwareError::Interrupted { block: 1, reason, retry: Retry::WaitForLight, .. } if reason.contains("no answer")),
            "{err}"
        );

        // "NEXT BLOCK" after the last block, then the answer awaited.
        let mut steps = golden_load_steps();
        let last = steps.pop().unwrap();
        steps.push(Step::Reply(text("NEXT BLOCK")));
        steps.push(last);
        let mut boot = Bootloader::new(ScriptedTransport::new(steps), fast());
        boot.load(&golden_firmware(), &mut |_, _| {}).unwrap();
        boot.into_transport().assert_done();
    }

    /// The OnlyKey app's mock bootloader (MockTransport.handleFirmware)
    /// answers a block's last report with "RECEIVED OKFWUPDATE", "NEXT
    /// BLOCK" and "SUCCESSFULLY LOADED FW", whichever block it is.
    #[test]
    fn a_load_completes_against_the_apps_mock_bootloader() {
        let mut steps = vec![];
        let g = goldens();
        for writes in g["block_writes"].as_array().unwrap() {
            let writes = writes.as_array().unwrap();
            for (j, w) in writes.iter().enumerate() {
                steps.push(Step::ExpectWrite(report(w)));
                steps.push(Step::Reply(text("RECEIVED OKFWUPDATE")));
                if j + 1 == writes.len() {
                    steps.push(Step::Reply(text("NEXT BLOCK")));
                    steps.push(Step::Reply(text("SUCCESSFULLY LOADED FW")));
                }
            }
        }
        let mut boot = Bootloader::new(ScriptedTransport::new(steps), fast());
        let mut progress = Vec::new();
        boot.load(&golden_firmware(), &mut |done, total| {
            progress.push((done, total))
        })
        .unwrap();
        boot.into_transport().assert_done();
        assert_eq!(progress, [(0, 4), (1, 4), (2, 4), (3, 4), (4, 4)]);
    }

    #[test]
    fn other_replies_are_skipped() {
        let mut steps = vec![];
        for step in golden_load_steps() {
            if let Step::ExpectWrite(_) = step {
                steps.push(step);
                steps.push(Step::Reply([0u8; 64]));
                steps.push(Step::Reply(text("UNLOCKED BOOTLOADERv1")));
            } else {
                steps.push(step);
            }
        }
        let mut boot = Bootloader::new(ScriptedTransport::new(steps), fast());
        boot.load(&golden_firmware(), &mut |_, _| {}).unwrap();
        boot.into_transport().assert_done();
    }

    #[test]
    fn a_token_already_in_its_bootloader_is_loaded_directly() {
        let mut events = Vec::new();
        update(
            Start::<ScriptedTransport, _>::InBootloader(
                ScriptedTransport::new(golden_load_steps()),
            ),
            || panic!("not looked for"),
            &golden_firmware(),
            &fast(),
            &mut |e| events.push(e),
        )
        .unwrap();
        assert_eq!(events[0], UpdateEvent::InBootloader);
        assert_eq!(events.len(), 6);
    }

    #[test]
    fn production_builds_are_told_apart() {
        assert!(is_production("v3.1.0-prodc"));
        assert!(is_production("v3.0.4-prodo"));
        assert!(!is_production("v3.1.0-testc"));
        assert!(!is_production("v0.2-beta.8c"));
    }
}

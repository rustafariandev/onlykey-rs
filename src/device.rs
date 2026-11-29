//! [`OnlyKey`], an open token: the connect handshake and the two operations
//! the agent needs, fetching a public key and signing. The token's other
//! requests are methods too, documented in [`crate::manage`],
//! [`crate::decrypt`], [`crate::setup`] and [`crate::backup`].

use crate::challenge::{Challenge, ChallengeSink};
use crate::identity::{Curve, EccSlot, KeyKind, KeySpec};
use crate::protocol::{self, DeviceStatus, Opcode, RSA_LENGTHS, RawPublicKey, Report, Response};
use crate::transport::{HidTransport, HidapiTransport, TransportError};
use sha2::{Digest, Sha256};
use ssh_key::HashAlg;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;

/// Firmware version whose challenge digits use five buttons instead of six.
const FIVE_BUTTON_FIRMWARE: &str = "v0.2-beta.8c";

#[derive(Debug, Error)]
pub enum DeviceError {
    #[error(transparent)]
    Transport(#[from] TransportError),
    #[error(transparent)]
    Protocol(#[from] protocol::ProtocolError),
    #[error(transparent)]
    Key(#[from] crate::keys::KeyError),
    #[error(transparent)]
    Spec(#[from] crate::identity::IdentityError),
    #[error("OnlyKey is locked; enter your PIN on the device first")]
    Locked,
    #[error("OnlyKey has no PIN set; initialise it with the OnlyKey app first")]
    Uninitialized,
    #[error("no response from OnlyKey within {0:?}")]
    NoResponse(Duration),
    #[error("OnlyKey reported: {0}")]
    Firmware(String),
    #[error("wrong challenge code entered on OnlyKey")]
    WrongChallenge,
    #[error("timed out waiting for confirmation on OnlyKey")]
    ConfirmationTimeout,
    #[error("data to sign is {len} bytes; the device accepts at most {max} bytes")]
    BlobTooLong { len: usize, max: usize },
    #[error("slot {slot} holds a {found} key, not the requested {requested}")]
    CurveMismatch {
        slot: EccSlot,
        requested: Curve,
        found: Curve,
    },
    #[error("RSA reply of {0} bytes is neither a 2048- nor a 4096-bit value")]
    RsaLength(usize),
    #[error(transparent)]
    Manage(#[from] crate::manage::ManageError),
    #[error("OnlyKey must be in config mode for this; put it in config mode and try again")]
    ConfigModeRequired,
    #[error(
        "{derivation} key derivation needs OnlyKey firmware v{}.{}.{} or later; this OnlyKey has {version}",
        .min.0, .min.1, .min.2
    )]
    DerivationUnsupported {
        derivation: crate::identity::Derivation,
        min: (u32, u32, u32),
        version: String,
    },
    #[error(
        "{feature} needs OnlyKey firmware v{}.{}.{} or later; this OnlyKey has {version}",
        .min.0, .min.1, .min.2
    )]
    FirmwareTooOld {
        feature: &'static str,
        min: (u32, u32, u32),
        version: String,
    },
    #[error(transparent)]
    Decrypt(#[from] crate::decrypt::DecryptError),
    #[error(transparent)]
    Pqc(#[from] crate::pqc::PqcError),
    #[error(transparent)]
    Setup(#[from] crate::setup::SetupError),
    #[error(transparent)]
    Backup(#[from] crate::backup::BackupError),
    #[error(transparent)]
    FirmwareUpdate(#[from] crate::firmware::FirmwareError),
}

/// How long to wait at each stage. Defaults follow the Python agent; tests
/// shorten them.
#[derive(Debug, Clone, Copy)]
pub struct Timeouts {
    /// Keep retrying to open the device for this long.
    pub connect: Duration,
    /// Pause between open attempts.
    pub connect_retry: Duration,
    /// Single HID read poll.
    pub poll: Duration,
    /// Wait for the status reply after `OKSETTIME`.
    pub status: Duration,
    /// Wait for a public key.
    pub pubkey: Duration,
    /// Wait for the user to confirm and the device to sign.
    pub sign: Duration,
    /// Silence that ends a multi-report reply (RSA modulus or signature).
    pub gap: Duration,
}

impl Default for Timeouts {
    fn default() -> Self {
        Timeouts {
            connect: Duration::from_millis(2500),
            connect_retry: Duration::from_millis(250),
            poll: Duration::from_millis(100),
            status: Duration::from_millis(1000),
            pubkey: Duration::from_millis(1500),
            sign: Duration::from_secs(22),
            gap: Duration::from_millis(500),
        }
    }
}

/// The three button presses the device expects for `message`.
///
/// The device hashes the whole assembled message and picks bytes 0, 15 and
/// 31, each modulo the number of buttons: 6, but 3 on an OnlyKey DUO. The
/// firmware version ends in the hardware model: `p` or `n` on a DUO (with or
/// without a PIN), `c` on the colour OnlyKey, `o` on the first original.
pub fn challenge_digits(message: &[u8], firmware_version: &str) -> [u8; 3] {
    let digest = Sha256::digest(message);
    let buttons = if firmware_version == FIVE_BUTTON_FIRMWARE {
        5
    } else if is_duo(firmware_version) {
        3
    } else {
        6
    };
    [digest[0], digest[15], digest[31]].map(|b| b % buttons + 1)
}

/// Whether `firmware_version` comes from an OnlyKey DUO (see
/// [`challenge_digits`]).
pub(crate) fn is_duo(firmware_version: &str) -> bool {
    firmware_version.ends_with(['p', 'n'])
}

/// An open, time-synchronised OnlyKey.
pub struct OnlyKey<T: HidTransport> {
    transport: T,
    status: DeviceStatus,
    timeouts: Timeouts,
}

impl OnlyKey<HidapiTransport> {
    /// Open the attached OnlyKey, retrying for [`Timeouts::connect`].
    pub fn open() -> Result<Self, DeviceError> {
        Self::open_with_timeouts(Timeouts::default())
    }

    pub fn open_with_timeouts(timeouts: Timeouts) -> Result<Self, DeviceError> {
        let deadline = Instant::now() + timeouts.connect;
        loop {
            match HidapiTransport::open() {
                Ok(transport) => return Self::handshake(transport, timeouts, epoch_now()),
                Err(e) if Instant::now() < deadline && e.is_retryable() => {
                    tracing::debug!(error = %e, "open failed, retrying");
                    std::thread::sleep(timeouts.connect_retry);
                }
                Err(e) => return Err(e.into()),
            }
        }
    }
}

fn epoch_now() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as u32)
        .unwrap_or(0)
}

impl<T: HidTransport> OnlyKey<T> {
    /// Send `OKSETTIME` (which also reports lock state and firmware version)
    /// over an already-open transport.
    pub fn handshake(
        mut transport: T,
        timeouts: Timeouts,
        epoch: u32,
    ) -> Result<Self, DeviceError> {
        let status = settime(&mut transport, &timeouts, epoch)?;
        tracing::debug!(?status, "connected");
        Ok(OnlyKey {
            transport,
            status,
            timeouts,
        })
    }

    pub fn status(&self) -> &DeviceStatus {
        &self.status
    }

    /// Firmware version string, if the device is unlocked.
    pub fn firmware_version(&self) -> Option<&str> {
        match &self.status {
            DeviceStatus::Unlocked { version } => Some(version),
            _ => None,
        }
    }

    pub(crate) fn require_unlocked(&self) -> Result<&str, DeviceError> {
        match &self.status {
            DeviceStatus::Unlocked { version } => Ok(version),
            DeviceStatus::Locked => Err(DeviceError::Locked),
            DeviceStatus::Uninitialized => Err(DeviceError::Uninitialized),
        }
    }

    /// Refuse a key whose derivation scheme the firmware lacks: it would not
    /// answer the request at all. A version string that cannot be read is
    /// let through, so an unexpected format never locks a key out.
    fn require_derivation(&self, key: &KeySpec) -> Result<(), DeviceError> {
        let Some(derivation) = key.kind.derivation() else {
            return Ok(());
        };
        let (Some(min), Some(version)) = (derivation.min_firmware(), self.firmware_version())
        else {
            return Ok(());
        };
        match protocol::firmware_version_numbers(version) {
            Some(have) if have < min => Err(DeviceError::DerivationUnsupported {
                derivation,
                min,
                version: version.to_owned(),
            }),
            _ => Ok(()),
        }
    }

    /// Refuse `feature` on firmware older than `min`. A version string that
    /// cannot be read is let through, as in [`Self::require_derivation`].
    pub(crate) fn require_firmware(
        &self,
        feature: &'static str,
        min: (u32, u32, u32),
    ) -> Result<(), DeviceError> {
        let Some(version) = self.firmware_version() else {
            return Ok(());
        };
        match protocol::firmware_version_numbers(version) {
            Some(have) if have < min => Err(DeviceError::FirmwareTooOld {
                feature,
                min,
                version: version.to_owned(),
            }),
            _ => Ok(()),
        }
    }

    /// The longest chunked request this token's firmware accepts.
    pub(crate) fn max_large_payload(&self) -> usize {
        protocol::max_large_payload(self.firmware_version())
    }

    /// Ask the device for the public key of `key`: derived from the identity
    /// hash, or read from the stored slot.
    ///
    /// A stored ECC slot's key type is fixed when it is written, so the reply
    /// is checked against the requested curve and
    /// [`DeviceError::CurveMismatch`] names the curve the slot actually
    /// holds. An RSA modulus arrives as several reports; its length (256 or
    /// 512 bytes) is whatever the slot holds.
    pub fn public_key(&mut self, key: &KeySpec) -> Result<RawPublicKey, DeviceError> {
        self.require_unlocked()?;
        self.require_derivation(key)?;
        let hash = key.identity.derivation_hash();
        tracing::debug!(identity = %key.identity, key = %key.kind, hash = %hex::encode(hash), "requesting public key");
        self.transport.write_report(&protocol::getpubkey_report(
            key.pubkey_slot(),
            key.pubkey_tag(),
            &hash,
        ))?;
        match key.kind {
            KeyKind::StoredRsa(_) => {
                let modulus = self.await_data_all(self.timeouts.pubkey)?;
                if !RSA_LENGTHS.contains(&modulus.len()) {
                    return Err(DeviceError::RsaLength(modulus.len()));
                }
                Ok(RawPublicKey::Rsa(modulus))
            }
            KeyKind::StoredEcc { slot, curve } => {
                let report = self.await_data(self.timeouts.pubkey)?;
                let found = protocol::pubkey_report_curve(&report);
                if found != curve {
                    return Err(DeviceError::CurveMismatch {
                        slot,
                        requested: curve,
                        found,
                    });
                }
                Ok(protocol::parse_pubkey_report(curve, &report))
            }
            KeyKind::Derived(curve, _) => {
                let report = self.await_data(self.timeouts.pubkey)?;
                if curve == Curve::Ed25519 && report[32..].iter().any(|&b| b != 0) {
                    tracing::debug!("public key report carries non-zero tail bytes");
                }
                Ok(protocol::parse_pubkey_report(curve, &report))
            }
        }
    }

    /// Sign `blob` with `key`.
    ///
    /// Shows the challenge through `sink`, sends the request and waits for the
    /// user to confirm. Returns the raw signature: 64 bytes for an ECC key,
    /// the 256- or 512-byte PKCS#1 v1.5 block for RSA. `hash` only matters
    /// for RSA, where the token signs `hash(blob)`.
    pub fn sign(
        &mut self,
        key: &KeySpec,
        blob: &[u8],
        hash: HashAlg,
        subject: Option<String>,
        sink: &dyn ChallengeSink,
    ) -> Result<Vec<u8>, DeviceError> {
        let version = self.require_unlocked()?.to_owned();
        self.require_derivation(key)?;
        if let Some(max) = key.max_blob_len()
            && blob.len() > max
        {
            return Err(DeviceError::BlobTooLong {
                len: blob.len(),
                max,
            });
        }
        let message = key.sign_message(blob, hash)?;
        let reports = protocol::chunk_large_message(Opcode::Sign, key.sign_slot(), &message)?;

        let digits = challenge_digits(&message, &version);
        sink.present(&Challenge {
            digits,
            operation: crate::challenge::Operation::Sign,
            identity: key.identity.to_string(),
            source: key.source(),
            subject,
        });
        tracing::debug!(identity = %key.identity, key = %key.kind, blob_len = blob.len(), ?digits, "sending sign request");
        for report in &reports {
            self.transport.write_report(report)?;
        }
        if key.kind.is_rsa() {
            let sig = self.await_data_all(self.timeouts.sign)?;
            if !RSA_LENGTHS.contains(&sig.len()) {
                return Err(DeviceError::RsaLength(sig.len()));
            }
            Ok(sig)
        } else {
            Ok(self.await_data(self.timeouts.sign)?.to_vec())
        }
    }

    /// [`Self::public_key`] wrapped as an SSH public key whose comment is
    /// [`KeySpec::label`]: `<ssh://user@host|curve>` for a derived key, the
    /// same label the Python agent writes.
    pub fn ssh_public_key(&mut self, key: &KeySpec) -> Result<ssh_key::PublicKey, DeviceError> {
        let raw = self.public_key(key)?;
        Ok(crate::keys::public_key(&raw, &key.label())?)
    }

    /// [`Self::sign`] wrapped as an SSH signature, verified against
    /// `public_key` before it is returned. For RSA, `hash` selects
    /// `rsa-sha2-256` or `rsa-sha2-512`.
    pub fn ssh_sign(
        &mut self,
        key: &KeySpec,
        public_key: &ssh_key::PublicKey,
        data: &[u8],
        hash: HashAlg,
        subject: Option<String>,
        sink: &dyn ChallengeSink,
    ) -> Result<ssh_key::Signature, DeviceError> {
        let raw = self.sign(key, data, hash, subject, sink)?;
        let sig = crate::keys::signature(&key.kind.signature_algorithm(hash), &raw)?;
        crate::keys::verify(public_key, data, &sig)?;
        Ok(sig)
    }

    /// Wait for a multi-report reply: the first report within `timeout`, then
    /// more until the token has been quiet for [`Timeouts::gap`]. The only
    /// such replies are RSA values, so one longer than the longest of those
    /// is refused rather than read for as long as the device keeps sending.
    pub(crate) fn await_data_all(&mut self, timeout: Duration) -> Result<Vec<u8>, DeviceError> {
        let max = RSA_LENGTHS.iter().copied().max().unwrap_or_default();
        let mut out = self.await_data(timeout)?.to_vec();
        loop {
            if out.len() > max {
                return Err(DeviceError::RsaLength(out.len()));
            }
            match await_response(&mut self.transport, &self.timeouts, self.timeouts.gap) {
                Ok(Response::Data(report)) => out.extend_from_slice(&report),
                Ok(Response::DeviceError(text)) => return Err(firmware_error(text)),
                Ok(Response::Status(_) | Response::Filler) | Err(DeviceError::NoResponse(_)) => {
                    return Ok(out);
                }
                Err(e) => return Err(e),
            }
        }
    }

    /// Wait for a binary report, translating firmware errors.
    pub(crate) fn await_data(&mut self, timeout: Duration) -> Result<Report, DeviceError> {
        match await_response(&mut self.transport, &self.timeouts, timeout)? {
            Response::Data(report) => Ok(report),
            Response::DeviceError(text) => Err(firmware_error(text)),
            Response::Status(DeviceStatus::Locked) => Err(DeviceError::Locked),
            Response::Status(DeviceStatus::Uninitialized) => Err(DeviceError::Uninitialized),
            Response::Status(DeviceStatus::Unlocked { .. }) | Response::Filler => {
                Err(DeviceError::NoResponse(timeout))
            }
        }
    }

    /// Read a binary reply of `len` bytes: the first report within
    /// `timeout`, the rest each within [`Timeouts::gap`]. The firmware sends
    /// no length, so the tail of the last report (zeros, or bytes left over
    /// from the report before) is cut off. A firmware error drains whatever
    /// else is on its way, since some requests are refused once per report.
    pub(crate) fn await_bytes(
        &mut self,
        timeout: Duration,
        len: usize,
    ) -> Result<Vec<u8>, DeviceError> {
        let mut out = Vec::with_capacity(len.next_multiple_of(protocol::REPORT_SIZE));
        while out.len() < len {
            let wait = if out.is_empty() {
                timeout
            } else {
                self.timeouts.gap
            };
            match self.await_data(wait) {
                Ok(report) => out.extend_from_slice(&report),
                Err(e) => {
                    if !matches!(e, DeviceError::NoResponse(_) | DeviceError::Transport(_)) {
                        self.drain();
                    }
                    return Err(e);
                }
            }
        }
        out.truncate(len);
        Ok(out)
    }

    /// The next reply, whatever it is, within `timeout`.
    pub(crate) fn next_response(&mut self, timeout: Duration) -> Result<Response, DeviceError> {
        await_response(&mut self.transport, &self.timeouts, timeout)
    }

    /// Send `reports` in order.
    pub(crate) fn write_reports(&mut self, reports: &[Report]) -> Result<(), DeviceError> {
        for report in reports {
            self.transport.write_report(report)?;
        }
        Ok(())
    }

    /// The transport, for the keyboard interface's feature reports.
    pub(crate) fn transport_mut(&mut self) -> &mut T {
        &mut self.transport
    }

    pub(crate) fn timeouts(&self) -> &Timeouts {
        &self.timeouts
    }

    /// Wait for the firmware's text answer to a management request. A
    /// "Successfully ..." reply is returned; anything else becomes an error,
    /// after any further replies already on their way are drained so they
    /// cannot be taken for the answer to the next request.
    pub(crate) fn await_confirmation(&mut self, timeout: Duration) -> Result<String, DeviceError> {
        let reply = self.await_text(timeout)?;
        if reply.starts_with("Successfully") {
            Ok(reply)
        } else {
            self.drain();
            Err(firmware_error(reply))
        }
    }

    /// Wait for a text reply and return it, whatever it says, unless it is
    /// a firmware error: that is returned as an error, after any further
    /// replies already on their way are drained.
    ///
    /// A stray "unlocked" status report before the reply is skipped: the
    /// firmware answers status requests queued while it was locked (as
    /// while entering config mode) once the PIN is entered, ahead of
    /// anything sent later.
    pub(crate) fn await_text(&mut self, timeout: Duration) -> Result<String, DeviceError> {
        let deadline = Instant::now() + timeout;
        let reply = loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let response = match await_response(&mut self.transport, &self.timeouts, left) {
                Err(DeviceError::NoResponse(_)) => return Err(DeviceError::NoResponse(timeout)),
                other => other?,
            };
            match response {
                Response::Data(report) => break protocol::report_text(&report),
                Response::DeviceError(text) => {
                    tracing::debug!(%text, "firmware error");
                    self.drain();
                    return Err(firmware_error(text));
                }
                Response::Status(DeviceStatus::Locked) => return Err(DeviceError::Locked),
                Response::Status(DeviceStatus::Uninitialized) => {
                    return Err(DeviceError::Uninitialized);
                }
                response @ (Response::Status(DeviceStatus::Unlocked { .. }) | Response::Filler) => {
                    tracing::debug!(?response, "skipping report before the reply");
                }
            }
        };
        tracing::debug!(%reply, "text reply");
        Ok(reply)
    }

    /// [`Self::await_confirmation`] for a request answered by several
    /// replies: the first within `timeout`, then more until the token has
    /// been quiet for [`Timeouts::gap`].
    pub(crate) fn await_confirmations(
        &mut self,
        timeout: Duration,
    ) -> Result<Vec<String>, DeviceError> {
        let mut replies = vec![self.await_confirmation(timeout)?];
        loop {
            match self.await_confirmation(self.timeouts.gap) {
                Ok(reply) => replies.push(reply),
                Err(DeviceError::NoResponse(_)) => return Ok(replies),
                Err(e) => return Err(e),
            }
        }
    }

    /// Up to `max` data reports: the first within `timeout`, then more until
    /// the token has been quiet for [`Timeouts::gap`].
    pub(crate) fn await_reports(
        &mut self,
        timeout: Duration,
        max: usize,
    ) -> Result<Vec<Report>, DeviceError> {
        let mut reports = vec![self.await_data(timeout)?];
        while reports.len() < max {
            match await_response(&mut self.transport, &self.timeouts, self.timeouts.gap) {
                Ok(Response::Data(report)) => reports.push(report),
                Ok(Response::DeviceError(text)) => return Err(firmware_error(text)),
                Ok(Response::Status(_) | Response::Filler) | Err(DeviceError::NoResponse(_)) => {
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(reports)
    }

    /// Read and discard replies until the token has been quiet for
    /// [`Timeouts::gap`]. A rejected multi-report request is answered once
    /// per report.
    pub(crate) fn drain(&mut self) {
        for _ in 0..32 {
            match await_response(&mut self.transport, &self.timeouts, self.timeouts.gap) {
                Ok(response) => tracing::debug!(?response, "discarding queued reply"),
                Err(_) => return,
            }
        }
    }

    /// Give the transport back, e.g. to close it.
    pub fn into_transport(self) -> T {
        self.transport
    }

    /// Erase the transport type, e.g. to build okagent's `agent::Opener`.
    pub fn boxed(self) -> OnlyKey<Box<dyn HidTransport>>
    where
        T: 'static,
    {
        let (transport, status, timeouts) = self.into_parts();
        OnlyKey::from_parts(Box::new(transport), status, timeouts)
    }

    /// Split into parts, e.g. to box the transport.
    pub fn into_parts(self) -> (T, DeviceStatus, Timeouts) {
        (self.transport, self.status, self.timeouts)
    }

    /// Reassemble from parts produced by [`Self::into_parts`].
    pub fn from_parts(transport: T, status: DeviceStatus, timeouts: Timeouts) -> Self {
        OnlyKey {
            transport,
            status,
            timeouts,
        }
    }
}

pub(crate) fn firmware_error(text: String) -> DeviceError {
    if text.contains("incorrect challenge") {
        DeviceError::WrongChallenge
    } else if text.starts_with("Timeout") {
        DeviceError::ConfirmationTimeout
    } else if text.contains("device locked") {
        DeviceError::Locked
    } else if text.contains("not in config mode") {
        DeviceError::ConfigModeRequired
    } else if text.starts_with("No PIN set") || text.contains("must be initialized first") {
        DeviceError::Uninitialized
    } else {
        DeviceError::Firmware(text)
    }
}

/// Send `OKSETTIME` and read the lock state from the reply.
fn settime<T: HidTransport>(
    transport: &mut T,
    timeouts: &Timeouts,
    epoch: u32,
) -> Result<DeviceStatus, DeviceError> {
    transport.write_report(&protocol::settime_report(epoch))?;
    Ok(
        match await_response(transport, timeouts, timeouts.status)? {
            Response::Status(status) => status,
            Response::DeviceError(text) => return Err(DeviceError::Firmware(text)),
            other => {
                tracing::warn!(?other, "unexpected reply to settime");
                DeviceStatus::Locked
            }
        },
    )
}

/// Read until a non-filler report arrives or `timeout` elapses.
fn await_response<T: HidTransport>(
    transport: &mut T,
    timeouts: &Timeouts,
    timeout: Duration,
) -> Result<Response, DeviceError> {
    let deadline = Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(DeviceError::NoResponse(timeout));
        }
        let Some(report) = transport.read_report(remaining.min(timeouts.poll))? else {
            continue;
        };
        match protocol::classify_response(&report) {
            Response::Filler => continue,
            // A data reply can be a decrypted secret, so only text replies
            // are logged in full.
            response @ Response::Data(_) => {
                tracing::trace!(len = report.len(), "data report received");
                return Ok(response);
            }
            response => {
                tracing::trace!(report = %hex::encode(report), "report received");
                return Ok(response);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::challenge::RecordingSink;
    use crate::identity::{Identity, KeySource, RsaSlot, Slot};
    use crate::transport::fake::{ScriptedTransport, Step};

    fn rsa(slot: u8) -> KeySpec {
        KeySpec::rsa(
            "ferris@example.com".parse().unwrap(),
            RsaSlot::new(slot).unwrap(),
        )
    }

    fn derived(curve: Curve) -> KeySpec {
        KeySpec::derived("ferris@example.com".parse().unwrap(), curve)
    }

    fn stored(curve: Curve, slot: u8) -> KeySpec {
        KeySpec::stored(
            "ferris@example.com".parse().unwrap(),
            curve,
            EccSlot::new(slot).unwrap(),
        )
    }

    fn fast() -> Timeouts {
        Timeouts {
            connect: Duration::from_millis(10),
            connect_retry: Duration::from_millis(1),
            poll: Duration::from_millis(1),
            status: Duration::from_millis(50),
            pubkey: Duration::from_millis(50),
            sign: Duration::from_millis(50),
            gap: Duration::from_millis(20),
        }
    }

    fn text(s: &str) -> Report {
        let mut r = [0u8; 64];
        r[..s.len()].copy_from_slice(s.as_bytes());
        r
    }

    fn goldens() -> serde_json::Value {
        serde_json::from_str(include_str!("../tests/goldens.json")).unwrap()
    }

    #[test]
    fn challenge_digits_match_python() {
        for case in goldens()["challenges"].as_array().unwrap() {
            let payload = hex::decode(case["payload_hex"].as_str().unwrap()).unwrap();
            let want: Vec<u8> = case["digits"]
                .as_array()
                .unwrap()
                .iter()
                .map(|d| d.as_u64().unwrap() as u8)
                .collect();
            assert_eq!(challenge_digits(&payload, "v3.0.4-prodc").to_vec(), want);
            let want_8c: Vec<u8> = case["digits_8c"]
                .as_array()
                .unwrap()
                .iter()
                .map(|d| d.as_u64().unwrap() as u8)
                .collect();
            assert_eq!(challenge_digits(&payload, "v0.2-beta.8c").to_vec(), want_8c);
        }
    }

    /// onlykey 1.3.1's shared rule, for the original OnlyKey and the DUO.
    #[test]
    fn challenge_digits_match_the_python_protocol_module() {
        for case in crate::goldens::load()["challenge_codes"]
            .as_array()
            .unwrap()
        {
            let payload = crate::goldens::bytes(&case["payload_hex"]);
            assert_eq!(
                challenge_digits(&payload, "v3.1.0-prodc"),
                crate::goldens::digits(&case["digits"]),
                "{} bytes",
                payload.len()
            );
            for duo in ["v3.1.0-prodp", "v3.1.0-prodn"] {
                assert_eq!(
                    challenge_digits(&payload, duo),
                    crate::goldens::digits(&case["digits_duo"]),
                    "{} bytes on a DUO ({duo})",
                    payload.len()
                );
            }
            assert_eq!(
                challenge_digits(&payload, "v3.0.4-prodo"),
                crate::goldens::digits(&case["digits"]),
                "{} bytes on the first original",
                payload.len()
            );
        }
    }

    #[test]
    fn handshake_reads_status_after_settime() {
        let t = ScriptedTransport::new(vec![
            Step::ExpectWrite(protocol::settime_report(1_700_000_000)),
            Step::Reply([0u8; 64]),
            Step::Reply(text("UNLOCKEDv3.0.4-prodc")),
        ]);
        let ok = OnlyKey::handshake(t, fast(), 1_700_000_000).unwrap();
        assert_eq!(ok.firmware_version(), Some("v3.0.4-prodc"));
        ok.into_transport().assert_done();
    }

    #[test]
    fn locked_device_refuses_operations() {
        let t = ScriptedTransport::new(vec![
            Step::ExpectWrite(protocol::settime_report(1)),
            Step::Reply(text("INITIALIZED")),
        ]);
        let mut ok = OnlyKey::handshake(t, fast(), 1).unwrap();
        assert!(matches!(
            ok.public_key(&derived(Curve::Ed25519)),
            Err(DeviceError::Locked)
        ));
        assert!(matches!(
            ok.sign(
                &derived(Curve::Ed25519),
                b"x",
                HashAlg::Sha512,
                None,
                &RecordingSink::default()
            ),
            Err(DeviceError::Locked)
        ));
    }

    #[test]
    fn derive_public_key_round_trip() {
        let id: Identity = "ferris@example.com".parse().unwrap();
        let mut key_report = [0u8; 64];
        key_report[..32].copy_from_slice(&[0x42; 32]);
        let t = ScriptedTransport::new(vec![
            Step::ExpectWrite(protocol::settime_report(1)),
            Step::Reply(text("UNLOCKEDv3.0.4-prodc")),
            Step::ExpectWrite(protocol::getpubkey_report(132, 0x01, &id.derivation_hash())),
            Step::Timeout,
            Step::Reply(key_report),
        ]);
        let mut ok = OnlyKey::handshake(t, fast(), 1).unwrap();
        assert_eq!(
            ok.public_key(&derived(Curve::Ed25519)).unwrap(),
            RawPublicKey::Ed25519([0x42; 32])
        );
        ok.into_transport().assert_done();
    }

    #[test]
    fn stored_public_key_uses_slot_and_checks_curve() {
        let id: Identity = "ferris@example.com".parse().unwrap();
        let mut ed_report = [0u8; 64];
        ed_report[..32].copy_from_slice(&[0x42; 32]);
        let p256_report: Report = std::array::from_fn(|i| 0x37 ^ i as u8);
        let t = ScriptedTransport::new(vec![
            Step::ExpectWrite(protocol::settime_report(1)),
            Step::Reply(text("UNLOCKEDv3.0.4-prodc")),
            Step::ExpectWrite(protocol::getpubkey_report(103, 0x01, &id.derivation_hash())),
            Step::Reply(ed_report),
            Step::ExpectWrite(protocol::getpubkey_report(104, 0x02, &id.derivation_hash())),
            Step::Reply(p256_report),
            // Asking for a P-256 key from the ed25519 slot is refused.
            Step::ExpectWrite(protocol::getpubkey_report(103, 0x02, &id.derivation_hash())),
            Step::Reply(ed_report),
            Step::ExpectWrite(protocol::getpubkey_report(104, 0x01, &id.derivation_hash())),
            Step::Reply(p256_report),
        ]);
        let mut ok = OnlyKey::handshake(t, fast(), 1).unwrap();
        assert_eq!(
            ok.public_key(&stored(Curve::Ed25519, 3)).unwrap(),
            RawPublicKey::Ed25519([0x42; 32])
        );
        assert_eq!(
            ok.public_key(&stored(Curve::NistP256, 4)).unwrap(),
            RawPublicKey::NistP256(p256_report)
        );
        let err = ok.public_key(&stored(Curve::NistP256, 3)).unwrap_err();
        assert!(
            matches!(
                err,
                DeviceError::CurveMismatch {
                    requested: Curve::NistP256,
                    found: Curve::Ed25519,
                    ..
                }
            ),
            "{err}"
        );
        assert_eq!(
            err.to_string(),
            "slot ECC3 holds a ed25519 key, not the requested nistp256"
        );
        assert!(matches!(
            ok.public_key(&stored(Curve::Ed25519, 4)),
            Err(DeviceError::CurveMismatch {
                requested: Curve::Ed25519,
                found: Curve::NistP256,
                ..
            })
        ));
        ok.into_transport().assert_done();
    }

    #[test]
    fn sign_sends_chunks_and_presents_challenge() {
        let id: Identity = "ferris@example.com".parse().unwrap();
        let blob = vec![7u8; 100];
        let mut message = blob.clone();
        message.extend_from_slice(&id.derivation_hash());
        let chunks = protocol::chunk_large_message(Opcode::Sign, 201, &message).unwrap();
        let mut steps = vec![
            Step::ExpectWrite(protocol::settime_report(1)),
            Step::Reply(text("UNLOCKEDv3.0.4-prodc")),
        ];
        steps.extend(chunks.iter().map(|c| Step::ExpectWrite(*c)));
        let mut sig = [0u8; 64];
        sig[..3].copy_from_slice(&[1, 2, 3]);
        steps.push(Step::Reply(sig));
        let mut ok = OnlyKey::handshake(ScriptedTransport::new(steps), fast(), 1).unwrap();
        let sink = RecordingSink::default();
        let got = ok
            .sign(
                &derived(Curve::Ed25519),
                &blob,
                HashAlg::Sha512,
                Some("test".into()),
                &sink,
            )
            .unwrap();
        assert_eq!(got, sig);
        let shown = sink.0.lock().unwrap();
        assert_eq!(shown.len(), 1);
        assert_eq!(shown[0].digits, challenge_digits(&message, "v3.0.4-prodc"));
        assert_eq!(shown[0].identity, "ferris@example.com");
        assert_eq!(shown[0].source, KeySource::Derived);
        ok.into_transport().assert_done();
    }

    fn derived_v2(curve: Curve) -> KeySpec {
        KeySpec::derived_with(
            "ferris@example.com".parse().unwrap(),
            curve,
            crate::identity::Derivation::V2,
        )
    }

    /// A v2 key is asked for with slot 232 and signed with 220 plus the
    /// key type: 221 for ed25519, 222 for P-256.
    #[test]
    fn derived_v2_uses_its_own_slots() {
        let id: Identity = "ferris@example.com".parse().unwrap();
        let p256_report: Report = std::array::from_fn(|i| 0x37 ^ i as u8);
        let blob = vec![7u8; 100];
        let mut ed_message = blob.clone();
        ed_message.extend_from_slice(&id.derivation_hash());
        let mut p256_message = sha2::Sha256::digest(&blob).to_vec();
        p256_message.extend_from_slice(&id.derivation_hash());
        let mut steps = vec![
            Step::ExpectWrite(protocol::settime_report(1)),
            Step::Reply(text("UNLOCKEDv3.1.0-prodc")),
            Step::ExpectWrite(protocol::getpubkey_report(232, 0x02, &id.derivation_hash())),
            Step::Reply(p256_report),
        ];
        for (slot, message) in [(221, &ed_message), (222, &p256_message)] {
            let chunks = protocol::chunk_large_message(Opcode::Sign, slot, message).unwrap();
            steps.extend(chunks.iter().map(|c| Step::ExpectWrite(*c)));
            let mut sig = [slot; 64];
            sig[0] = 1;
            steps.push(Step::Reply(sig));
        }
        let mut ok = OnlyKey::handshake(ScriptedTransport::new(steps), fast(), 1).unwrap();
        assert_eq!(
            ok.public_key(&derived_v2(Curve::NistP256)).unwrap(),
            RawPublicKey::NistP256(p256_report)
        );
        let sink = RecordingSink::default();
        for (curve, slot) in [(Curve::Ed25519, 221), (Curve::NistP256, 222)] {
            let got = ok
                .sign(&derived_v2(curve), &blob, HashAlg::Sha512, None, &sink)
                .unwrap();
            assert_eq!((got[0], got[1]), (1, slot));
        }
        ok.into_transport().assert_done();
    }

    /// lib-agent 1.0.9's reports and digits for a derived-v2 Ed25519
    /// signature.
    #[test]
    fn derived_v2_signing_matches_the_python_agent() {
        let g = crate::goldens::load();
        for (len, recorded) in g["sign_frames_v2"].as_object().unwrap() {
            let blob = crate::goldens::bytes(&recorded["blob_hex"]);
            let mut steps = vec![
                Step::ExpectWrite(protocol::settime_report(1)),
                Step::Reply(text("UNLOCKEDv3.1.0-prodc")),
            ];
            steps.extend(crate::goldens::writes(&recorded["writes"]));
            let sig: Report = std::array::from_fn(|i| 0x5A ^ i as u8);
            steps.push(Step::Reply(sig));
            let mut ok = OnlyKey::handshake(ScriptedTransport::new(steps), fast(), 1).unwrap();
            let sink = RecordingSink::default();
            let got = ok
                .sign(
                    &derived_v2(Curve::Ed25519),
                    &blob,
                    HashAlg::Sha512,
                    None,
                    &sink,
                )
                .unwrap();
            ok.into_transport().assert_done();
            assert_eq!(got, sig, "{len}-byte blob");
            assert_eq!(
                sink.0.lock().unwrap()[0].digits,
                crate::goldens::digits(&recorded["digits"]),
                "{len}-byte blob"
            );
        }
    }

    /// Firmware older than v3.1.0 does not answer slot 232 at all, so a v2
    /// key is refused before anything is sent.
    #[test]
    fn derived_v2_is_refused_on_older_firmware() {
        let t = ScriptedTransport::new(vec![
            Step::ExpectWrite(protocol::settime_report(1)),
            Step::Reply(text("UNLOCKEDv3.0.4-prodc")),
        ]);
        let mut ok = OnlyKey::handshake(t, fast(), 1).unwrap();
        let err = ok.public_key(&derived_v2(Curve::Ed25519)).unwrap_err();
        assert!(
            matches!(err, DeviceError::DerivationUnsupported { .. }),
            "{err}"
        );
        assert_eq!(
            err.to_string(),
            "v2 key derivation needs OnlyKey firmware v3.1.0 or later; this OnlyKey has v3.0.4-prodc"
        );
        assert!(matches!(
            ok.sign(
                &derived_v2(Curve::Ed25519),
                b"x",
                HashAlg::Sha512,
                None,
                &RecordingSink::default()
            ),
            Err(DeviceError::DerivationUnsupported { .. })
        ));
        ok.into_transport().assert_done();
    }

    #[test]
    fn stored_sign_sends_blob_alone_with_slot() {
        let g = goldens();
        let blob: Vec<u8> = (0..100).map(|i| i as u8).collect();
        let chunks = protocol::chunk_large_message(Opcode::Sign, 103, &blob).unwrap();
        assert_eq!(chunks.len(), 2);
        let mut steps = vec![
            Step::ExpectWrite(protocol::settime_report(1)),
            Step::Reply(text("UNLOCKEDv3.0.4-prodc")),
        ];
        steps.extend(chunks.iter().map(|c| Step::ExpectWrite(*c)));
        let sig: Report = std::array::from_fn(|i| 0x5A ^ i as u8);
        steps.push(Step::Reply(sig));
        let mut ok = OnlyKey::handshake(ScriptedTransport::new(steps), fast(), 1).unwrap();
        let sink = RecordingSink::default();
        let got = ok
            .sign(
                &stored(Curve::Ed25519, 3),
                &blob,
                HashAlg::Sha512,
                None,
                &sink,
            )
            .unwrap();
        assert_eq!(got, sig);
        let shown = sink.0.lock().unwrap();
        assert_eq!(shown.len(), 1);
        // The challenge is over the blob alone, as recorded from the Python agent.
        let want: Vec<u8> = g["challenges_ecc3"][0]["digits"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d.as_u64().unwrap() as u8)
            .collect();
        assert_eq!(shown[0].digits.to_vec(), want);
        assert_eq!(
            shown[0].source,
            KeySource::Stored(Slot::Ecc(EccSlot::new(3).unwrap()))
        );
        ok.into_transport().assert_done();
    }

    fn numbered_reports(n: usize, seed: u8) -> Vec<Report> {
        (0..n)
            .map(|i| std::array::from_fn(|j| seed ^ (i as u8) ^ (j as u8)))
            .collect()
    }

    /// A device that keeps sending data stops being read once the reply is
    /// longer than any RSA value.
    #[test]
    fn rsa_reply_longer_than_any_rsa_value_is_cut_short() {
        let id: Identity = "ferris@example.com".parse().unwrap();
        let hash = id.derivation_hash();
        let mut steps = vec![
            Step::ExpectWrite(protocol::settime_report(1)),
            Step::Reply(text("UNLOCKEDv3.0.4-prodc")),
            Step::ExpectWrite(protocol::getpubkey_report(1, 0x00, &hash)),
        ];
        // Nine reports are read; the tenth onwards are never asked for.
        steps.extend(numbered_reports(9, 0x30).iter().map(|r| Step::Reply(*r)));
        let mut ok = OnlyKey::handshake(ScriptedTransport::new(steps), fast(), 1).unwrap();
        assert!(matches!(
            ok.public_key(&rsa(1)),
            Err(DeviceError::RsaLength(576))
        ));
        ok.into_transport().assert_done();
    }

    #[test]
    fn rsa_public_key_collects_reports_until_silence() {
        let id: Identity = "ferris@example.com".parse().unwrap();
        let hash = id.derivation_hash();
        let four = numbered_reports(4, 0x30);
        let eight = numbered_reports(8, 0x90);
        let mut steps = vec![
            Step::ExpectWrite(protocol::settime_report(1)),
            Step::Reply(text("UNLOCKEDv3.0.4-prodc")),
            Step::ExpectWrite(protocol::getpubkey_report(1, 0x00, &hash)),
        ];
        steps.extend(four.iter().map(|r| Step::Reply(*r)));
        steps.push(Step::Timeout);
        steps.push(Step::ExpectWrite(protocol::getpubkey_report(
            2, 0x00, &hash,
        )));
        steps.extend(eight.iter().map(|r| Step::Reply(*r)));
        // A reply that is neither 256 nor 512 bytes is rejected.
        steps.push(Step::ExpectWrite(protocol::getpubkey_report(
            3, 0x00, &hash,
        )));
        steps.extend(four[..3].iter().map(|r| Step::Reply(*r)));
        steps.push(Step::ExpectWrite(protocol::getpubkey_report(
            4, 0x00, &hash,
        )));
        steps.push(Step::Reply(text(
            "Error no RSA Private Key set in this slot",
        )));
        let mut ok = OnlyKey::handshake(ScriptedTransport::new(steps), fast(), 1).unwrap();
        assert_eq!(
            ok.public_key(&rsa(1)).unwrap(),
            RawPublicKey::Rsa(four.concat())
        );
        assert_eq!(
            ok.public_key(&rsa(2)).unwrap(),
            RawPublicKey::Rsa(eight.concat())
        );
        assert!(matches!(
            ok.public_key(&rsa(3)),
            Err(DeviceError::RsaLength(192))
        ));
        assert!(matches!(
            ok.public_key(&rsa(4)),
            Err(DeviceError::Firmware(_))
        ));
        ok.into_transport().assert_done();
    }

    #[test]
    fn rsa_sign_sends_hash_and_collects_signature() {
        let g = goldens();
        let blob: Vec<u8> = (0..100).map(|i| i as u8).collect();
        let digest = sha2::Sha512::digest(&blob);
        let chunks = protocol::chunk_large_message(Opcode::Sign, 1, &digest).unwrap();
        assert_eq!(chunks.len(), 2);
        let sig = numbered_reports(4, 0x77);
        let mut steps = vec![
            Step::ExpectWrite(protocol::settime_report(1)),
            Step::Reply(text("UNLOCKEDv3.0.4-prodc")),
        ];
        steps.extend(chunks.iter().map(|c| Step::ExpectWrite(*c)));
        steps.push(Step::Timeout);
        steps.extend(sig.iter().map(|r| Step::Reply(*r)));
        let mut ok = OnlyKey::handshake(ScriptedTransport::new(steps), fast(), 1).unwrap();
        let sink = RecordingSink::default();
        let got = ok
            .sign(&rsa(1), &blob, HashAlg::Sha512, None, &sink)
            .unwrap();
        assert_eq!(got, sig.concat());
        let shown = sink.0.lock().unwrap();
        let want: Vec<u8> = g["challenges_rsa1"][1]["digits"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| d.as_u64().unwrap() as u8)
            .collect();
        assert_eq!(shown[0].digits.to_vec(), want);
        assert_eq!(
            shown[0].source,
            KeySource::Stored(Slot::Rsa(RsaSlot::new(1).unwrap()))
        );
        ok.into_transport().assert_done();
    }

    #[test]
    fn firmware_errors_are_translated() {
        let id: Identity = "ferris@example.com".parse().unwrap();
        type Check = fn(&DeviceError) -> bool;
        let cases: [(&str, Check); 3] = [
            ("Error incorrect challenge was entered", |e| {
                matches!(e, DeviceError::WrongChallenge)
            }),
            (
                "Timeout occured while waiting for confirmation on OnlyKey",
                |e| matches!(e, DeviceError::ConfirmationTimeout),
            ),
            ("Error no key set in this slot", |e| {
                matches!(e, DeviceError::Firmware(_))
            }),
        ];
        for (reply, check) in cases {
            let t = ScriptedTransport::new(vec![
                Step::ExpectWrite(protocol::settime_report(1)),
                Step::Reply(text("UNLOCKEDv3.0.4-prodc")),
                Step::ExpectWrite(protocol::getpubkey_report(132, 0x02, &id.derivation_hash())),
                Step::Reply(text(reply)),
            ]);
            let mut ok = OnlyKey::handshake(t, fast(), 1).unwrap();
            let err = ok.public_key(&derived(Curve::NistP256)).unwrap_err();
            assert!(check(&err), "{reply}: {err}");
        }
    }

    #[test]
    fn silence_times_out() {
        let id: Identity = "ferris@example.com".parse().unwrap();
        let t = ScriptedTransport::new(vec![
            Step::ExpectWrite(protocol::settime_report(1)),
            Step::Reply(text("UNLOCKEDv3.0.4-prodc")),
            Step::ExpectWrite(protocol::getpubkey_report(132, 0x01, &id.derivation_hash())),
        ]);
        let mut ok = OnlyKey::handshake(t, fast(), 1).unwrap();
        assert!(matches!(
            ok.public_key(&derived(Curve::Ed25519)),
            Err(DeviceError::NoResponse(_))
        ));
    }

    #[test]
    fn sign_rejects_bad_blob_lengths() {
        let t = ScriptedTransport::new(vec![
            Step::ExpectWrite(protocol::settime_report(1)),
            Step::Reply(text("UNLOCKEDv3.0.4-prodc")),
        ]);
        let mut ok = OnlyKey::handshake(t, fast(), 1).unwrap();
        let sink = RecordingSink::default();
        assert!(matches!(
            ok.sign(
                &derived(Curve::Ed25519),
                &[0; 710],
                HashAlg::Sha256,
                None,
                &sink
            ),
            Err(DeviceError::BlobTooLong { len: 710, max: 709 })
        ));
        assert!(matches!(
            ok.sign(
                &stored(Curve::Ed25519, 3),
                &[0; 742],
                HashAlg::Sha256,
                None,
                &sink
            ),
            Err(DeviceError::BlobTooLong { len: 742, max: 741 })
        ));
        assert!(sink.0.lock().unwrap().is_empty());
    }
}

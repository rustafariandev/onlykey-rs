//! Composite post-quantum OpenPGP keys: an RSA slot holding four seeds
//! instead of an RSA key, for the ML-KEM-768 + X25519 and ML-DSA-65 +
//! Ed25519 composites of draft-ietf-openpgp-pqc.
//!
//! - [`OnlyKey::set_composite_key`] stores the 160-byte seed blob
//!   ([`COMPOSITE_KEY_LEN`]) in RSA1 to RSA4. The token cannot generate
//!   one, and gives no public key back for it: the host derives the public
//!   keys from the seeds.
//! - [`OnlyKey::composite_sign`] signs a digest with one half
//!   ([`CompositeHalf`]): a 64-byte Ed25519 or a 3309-byte ML-DSA-65
//!   signature. A composite OpenPGP signature is both, which the caller
//!   puts together.
//! - [`OnlyKey::composite_decrypt`] gives the shared secret of one half:
//!   the token picks it by the input's length, a 32-byte X25519 ephemeral
//!   key or a 1088-byte ML-KEM-768 ciphertext. The OpenPGP key combiner
//!   and key unwrap are the caller's.
//!
//! The blob is, in order: the Ed25519 secret key, the ML-DSA-65 seed
//! (FIPS 204), the X25519 secret key and the ML-KEM-768 seed `d || z`
//! (FIPS 203), 32, 32, 32 and 64 bytes. The requests are the ones the
//! Python `onlykey-cli` sends for `setkey PQCn p`, `signpqc` and
//! `decryptpqc` (`tests/goldens_pqc.json`). Signing and decrypting are
//! confirmed on the token, with the digits over the whole request, like
//! every other signature. Composite keys need firmware v3.1.0.
//!
//! ```no_run
//! use onlykey_agent::OnlyKey;
//! use onlykey_agent::challenge::TtyPrompt;
//! use onlykey_agent::pqc::CompositeHalf;
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let digest = [0u8; 32];
//! let mut device = OnlyKey::open()?;
//! let slot = "RSA2".parse()?;
//! let ed25519 = device.composite_sign(slot, CompositeHalf::Ecc, &digest, None, &TtyPrompt)?;
//! let ml_dsa = device.composite_sign(slot, CompositeHalf::Pqc, &digest, None, &TtyPrompt)?;
//! assert_eq!((ed25519.len(), ml_dsa.len()), (64, 3309));
//! # Ok(()) }
//! ```

use crate::challenge::{Challenge, ChallengeSink, Operation};
use crate::decrypt::{KEM_SHARED_SECRET_LEN, MLKEM768_CIPHERTEXT_LEN};
use crate::device::{DeviceError, OnlyKey, challenge_digits};
use crate::identity::{KeySource, RsaSlot, Slot};
use crate::protocol::{self, CHUNK_SIZE, Opcode};
use crate::transport::HidTransport;
use std::fmt;
use thiserror::Error;
use zeroize::Zeroizing;

/// Length of a composite key's seed blob.
pub const COMPOSITE_KEY_LEN: usize = 160;
/// Length of an Ed25519 signature.
pub const ED25519_SIGNATURE_LEN: usize = 64;
/// Length of an ML-DSA-65 signature.
pub const MLDSA65_SIGNATURE_LEN: usize = 3309;
/// Length of the X25519 ephemeral key [`OnlyKey::composite_decrypt`] takes.
pub const X25519_EPHEMERAL_LEN: usize = 32;

/// The firmware's composite key type with both usage bits, which it
/// requires: decrypt (0x20) and sign (0x40).
const COMPOSITE_KEY_TYPE: u8 = 7 | 0x20 | 0x40;
/// The firmware version that brought composite keys.
const COMPOSITE_FIRMWARE: (u32, u32, u32) = (3, 1, 0);
const FEATURE: &str = "Composite PQC OpenPGP keys";

/// What the host got wrong before anything was sent.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum PqcError {
    #[error("the digest to sign is empty")]
    EmptyDigest,
    #[error(
        "composite decryption input is {0} bytes; it must be 32 (an X25519 ephemeral key) or 1088 (an ML-KEM-768 ciphertext)"
    )]
    DecryptInputLength(usize),
}

/// One half of a composite key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CompositeHalf {
    /// Ed25519 for signing, X25519 for decryption.
    Ecc,
    /// ML-DSA-65 for signing, ML-KEM-768 for decryption.
    Pqc,
}

impl CompositeHalf {
    /// The selector byte that starts a sign request.
    fn selector(self) -> u8 {
        match self {
            CompositeHalf::Ecc => 0,
            CompositeHalf::Pqc => 1,
        }
    }

    /// Length of this half's signature.
    pub fn signature_len(self) -> usize {
        match self {
            CompositeHalf::Ecc => ED25519_SIGNATURE_LEN,
            CompositeHalf::Pqc => MLDSA65_SIGNATURE_LEN,
        }
    }
}

impl fmt::Display for CompositeHalf {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            CompositeHalf::Ecc => "Ed25519",
            CompositeHalf::Pqc => "ML-DSA-65",
        })
    }
}

impl<T: HidTransport> OnlyKey<T> {
    /// Store a composite key, given as its seed blob, in `slot`, replacing
    /// what it holds. It can then both sign and decrypt. Needs config mode.
    ///
    /// The token cannot read the key back, so its "Successfully set RSA
    /// Key" reply is the only sign that the key went in.
    pub fn set_composite_key(
        &mut self,
        slot: RsaSlot,
        blob: &[u8; COMPOSITE_KEY_LEN],
    ) -> Result<String, DeviceError> {
        self.require_unlocked()?;
        self.require_firmware(FEATURE, COMPOSITE_FIRMWARE)?;
        tracing::debug!(%slot, "writing composite PQC key");
        // Like an RSA key: each report repeats slot and type, then the
        // next 57 bytes.
        let reports = blob
            .chunks(CHUNK_SIZE)
            .map(|chunk| {
                protocol::encode_report(
                    Opcode::SetPriv,
                    Some(slot.device_slot()),
                    Some(COMPOSITE_KEY_TYPE),
                    chunk,
                )
                .map(Zeroizing::new)
            })
            .collect::<Result<Vec<_>, _>>()?;
        for report in &reports {
            self.write_reports(&[**report])?;
        }
        let timeout = self.timeouts().sign;
        self.await_confirmation(timeout)
    }

    /// Sign `digest` with `half` of the composite key in `slot`, after the
    /// user confirms it. ML-DSA-65 signs it with an empty context string.
    pub fn composite_sign(
        &mut self,
        slot: RsaSlot,
        half: CompositeHalf,
        digest: &[u8],
        subject: Option<String>,
        sink: &dyn ChallengeSink,
    ) -> Result<Vec<u8>, DeviceError> {
        if digest.is_empty() {
            return Err(PqcError::EmptyDigest.into());
        }
        let mut message = Vec::with_capacity(1 + digest.len());
        message.push(half.selector());
        message.extend_from_slice(digest);
        self.send_composite(Opcode::Sign, slot, &message, subject, sink)?;
        let timeout = self.timeouts().sign;
        self.await_bytes(timeout, half.signature_len())
    }

    /// The 32-byte shared secret for `input`, an X25519 ephemeral key (32
    /// bytes) or an ML-KEM-768 ciphertext (1088 bytes), with the composite
    /// key in `slot`, after the user confirms it.
    pub fn composite_decrypt(
        &mut self,
        slot: RsaSlot,
        input: &[u8],
        subject: Option<String>,
        sink: &dyn ChallengeSink,
    ) -> Result<Zeroizing<[u8; KEM_SHARED_SECRET_LEN]>, DeviceError> {
        if ![X25519_EPHEMERAL_LEN, MLKEM768_CIPHERTEXT_LEN].contains(&input.len()) {
            return Err(PqcError::DecryptInputLength(input.len()).into());
        }
        self.send_composite(Opcode::Decrypt, slot, input, subject, sink)?;
        let timeout = self.timeouts().sign;
        let bytes = Zeroizing::new(self.await_bytes(timeout, KEM_SHARED_SECRET_LEN)?);
        let mut secret = Zeroizing::new([0; KEM_SHARED_SECRET_LEN]);
        secret.copy_from_slice(&bytes);
        Ok(secret)
    }

    /// Show the challenge for `message` and send it to `slot` as a chunked
    /// `op` request.
    fn send_composite(
        &mut self,
        op: Opcode,
        slot: RsaSlot,
        message: &[u8],
        subject: Option<String>,
        sink: &dyn ChallengeSink,
    ) -> Result<(), DeviceError> {
        let version = self.require_unlocked()?.to_owned();
        self.require_firmware(FEATURE, COMPOSITE_FIRMWARE)?;
        let max = self.max_large_payload();
        let reports = protocol::chunk_large_message_up_to(op, slot.device_slot(), message, max)?;
        sink.present(&Challenge {
            digits: challenge_digits(message, &version),
            operation: if op == Opcode::Sign {
                Operation::Sign
            } else {
                Operation::Decrypt
            },
            identity: String::new(),
            source: KeySource::Stored(Slot::Rsa(slot)),
            subject,
        });
        tracing::debug!(%slot, ?op, len = message.len(), "sending composite key request");
        self.write_reports(&reports)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::challenge::RecordingSink;
    use crate::device::Timeouts;
    use crate::goldens;
    use crate::protocol::{DeviceStatus, Report};
    use crate::transport::fake::{ScriptedTransport, Step};
    use serde_json::Value;
    use std::time::Duration;

    /// Recorded from onlykey-cli 1.3.1 by tests/record_pqc_goldens.py.
    fn pqc_goldens() -> Value {
        serde_json::from_str(include_str!("../tests/goldens_pqc.json")).unwrap()
    }

    fn device(version: &str, steps: Vec<Step>) -> OnlyKey<ScriptedTransport> {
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
            version: version.into(),
        };
        OnlyKey::from_parts(ScriptedTransport::new(steps), status, timeouts)
    }

    fn text(s: &str) -> Report {
        let mut r = [0u8; 64];
        r[..s.len()].copy_from_slice(s.as_bytes());
        r
    }

    fn rsa(value: &Value) -> RsaSlot {
        RsaSlot::new(value.as_u64().unwrap() as u8).unwrap()
    }

    fn replies(value: &Value) -> Vec<Step> {
        goldens::reports(value)
            .into_iter()
            .map(Step::Reply)
            .collect()
    }

    #[test]
    fn loading_matches_the_python_client() {
        let g = &pqc_goldens()["load"];
        let blob: [u8; COMPOSITE_KEY_LEN] = goldens::bytes(&g["blob_hex"]).try_into().unwrap();
        let mut steps = goldens::writes(&g["writes"]);
        assert_eq!(steps.len(), 3);
        steps.push(Step::Reply(text("Successfully set RSA Key")));
        let mut ok = device("v3.1.0-prodc", steps);
        assert_eq!(
            ok.set_composite_key(rsa(&g["slot"]), &blob).unwrap(),
            "Successfully set RSA Key"
        );
        ok.into_transport().assert_done();
    }

    #[test]
    fn a_refused_load_is_an_error_and_the_other_refusals_are_drained() {
        let g = &pqc_goldens()["load"];
        let blob: [u8; COMPOSITE_KEY_LEN] = goldens::bytes(&g["blob_hex"]).try_into().unwrap();
        let mut steps = goldens::writes(&g["writes"]);
        // Outside config mode the token refuses each report.
        steps.extend((0..3).map(|_| Step::Reply(text("Error not in config mode"))));
        let mut ok = device("v3.1.0-prodc", steps);
        let err = ok.set_composite_key(rsa(&g["slot"]), &blob).unwrap_err();
        assert!(matches!(err, DeviceError::ConfigModeRequired), "{err}");
        ok.into_transport().assert_done();
    }

    #[test]
    fn signing_matches_the_python_client() {
        let g = pqc_goldens();
        for (case, half) in [
            ("ecc_rsa1", CompositeHalf::Ecc),
            ("pqc_rsa3", CompositeHalf::Pqc),
        ] {
            let recorded = &g["sign"][case];
            assert_eq!(recorded["half"].as_u64(), Some(half.selector().into()));
            let digest = goldens::bytes(&recorded["digest_hex"]);
            let mut steps = goldens::writes(&recorded["writes"]);
            steps.extend(replies(&recorded["replies"]));
            let mut ok = device("v3.1.0-prodc", steps);
            let sink = RecordingSink::default();
            let sig = ok
                .composite_sign(rsa(&recorded["slot"]), half, &digest, None, &sink)
                .unwrap();
            ok.into_transport().assert_done();
            assert_eq!(sig, goldens::bytes(&recorded["signature_hex"]), "{case}");
            assert_eq!(sig.len(), half.signature_len());
            let shown = sink.0.lock().unwrap();
            assert_eq!(
                shown[0].digits,
                goldens::digits(&recorded["digits"]),
                "{case}"
            );
            assert_eq!(shown[0].operation, Operation::Sign);
            assert!(shown[0].message().contains("to sign with stored key RSA"));
        }
    }

    #[test]
    fn decryption_matches_the_python_client() {
        let g = pqc_goldens();
        for case in ["x25519_rsa1", "mlkem_rsa4"] {
            let recorded = &g["decrypt"][case];
            let input = goldens::bytes(&recorded["input_hex"]);
            let mut steps = goldens::writes(&recorded["writes"]);
            steps.extend(replies(&recorded["replies"]));
            let mut ok = device("v3.1.0-prodc", steps);
            let sink = RecordingSink::default();
            let secret = ok
                .composite_decrypt(rsa(&recorded["slot"]), &input, None, &sink)
                .unwrap();
            ok.into_transport().assert_done();
            assert_eq!(
                secret[..],
                goldens::bytes(&recorded["secret_hex"])[..],
                "{case}"
            );
            let shown = sink.0.lock().unwrap();
            assert_eq!(
                shown[0].digits,
                goldens::digits(&recorded["digits"]),
                "{case}"
            );
            assert_eq!(shown[0].operation, Operation::Decrypt);
        }
    }

    #[test]
    fn bad_inputs_and_old_firmware_are_refused_before_sending() {
        let slot = RsaSlot::new(1).unwrap();
        let sink = RecordingSink::default();
        let mut ok = device("v3.1.0-prodc", vec![]);
        for len in [0, 31, 64, 1087, 1120] {
            let err = ok
                .composite_decrypt(slot, &vec![1; len], None, &sink)
                .unwrap_err();
            assert!(
                matches!(err, DeviceError::Pqc(PqcError::DecryptInputLength(l)) if l == len),
                "{err}"
            );
        }
        let err = ok
            .composite_sign(slot, CompositeHalf::Pqc, &[], None, &sink)
            .unwrap_err();
        assert!(
            matches!(err, DeviceError::Pqc(PqcError::EmptyDigest)),
            "{err}"
        );
        // [selector] + digest must fit the token's buffer.
        let err = ok
            .composite_sign(slot, CompositeHalf::Ecc, &[1; 1120], None, &sink)
            .unwrap_err();
        assert!(matches!(err, DeviceError::Protocol(_)), "{err}");
        ok.into_transport().assert_done();

        let mut old = device("v3.0.4-prodc", vec![]);
        let err = old
            .set_composite_key(slot, &[1; COMPOSITE_KEY_LEN])
            .unwrap_err();
        assert!(matches!(err, DeviceError::FirmwareTooOld { .. }), "{err}");
        let err = old
            .composite_sign(slot, CompositeHalf::Ecc, &[1; 32], None, &sink)
            .unwrap_err();
        assert!(matches!(err, DeviceError::FirmwareTooOld { .. }), "{err}");
        old.into_transport().assert_done();
        assert!(sink.0.lock().unwrap().is_empty());
    }

    #[test]
    fn a_firmware_error_ends_the_signature() {
        let slot = RsaSlot::new(2).unwrap();
        let mut message = vec![1];
        message.extend_from_slice(&[9; 32]);
        let mut steps: Vec<Step> =
            protocol::chunk_large_message_up_to(Opcode::Sign, 2, &message, 1120)
                .unwrap()
                .into_iter()
                .map(Step::ExpectWrite)
                .collect();
        steps.push(Step::Reply(text("Error ML-DSA sign")));
        let mut ok = device("v3.1.0-prodc", steps);
        let err = ok
            .composite_sign(
                slot,
                CompositeHalf::Pqc,
                &[9; 32],
                None,
                &RecordingSink::default(),
            )
            .unwrap_err();
        assert!(err.to_string().contains("ML-DSA sign"), "{err}");
        ok.into_transport().assert_done();
    }
}

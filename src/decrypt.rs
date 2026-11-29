//! Decryption and key agreement with the token's keys: the `OKDECRYPT`
//! request, and the public keys that go with it.
//!
//! - [`OnlyKey::rsa_decrypt`]: PKCS#1 v1.5 decryption with an RSA slot.
//! - [`OnlyKey::ecdh`]: ECDH on P-256, secp256k1 or X25519, with a stored
//!   ECC slot or a key derived from an identity ([`EcdhKey`]). Its public
//!   key comes from [`OnlyKey::ecdh_public_key`].
//! - [`OnlyKey::kem_decapsulate`]: ML-KEM-768 or X-Wing decapsulation with a
//!   stored ECC slot, public key from [`OnlyKey::kem_public_key`]. The key
//!   gets there with [`OnlyKey::generate_kem_key`] or
//!   [`OnlyKey::set_kem_key`].
//! - [`OnlyKey::derived_xwing_decapsulate`]: X-Wing with the key the token
//!   derives from a 32-byte label, public key from
//!   [`OnlyKey::derived_xwing_public_key`].
//!
//! Like signing, each request waits for the user to confirm it on the
//! token, and the challenge reaches the user through a [`ChallengeSink`].
//! The digits are computed over the whole request payload, exactly as for
//! signing. A stored key needs [`KeyUsage::DECRYPT`] to decrypt or agree on
//! a key, except an ML-KEM or X-Wing key, whose type alone allows it.
//!
//! The KEM keys, the derived X-Wing key and the larger ciphertexts need
//! firmware v3.1.0; [`DeviceError::FirmwareTooOld`] says so on older
//! firmware. Not covered here: the token's web-derived keys, and the
//! composite post-quantum OpenPGP keys an RSA slot can hold, which are in
//! [`crate::pqc`].
//!
//! [`KeyUsage::DECRYPT`]: crate::manage::KeyUsage::DECRYPT
//!
//! ```no_run
//! use onlykey_agent::OnlyKey;
//! use onlykey_agent::challenge::TtyPrompt;
//! use onlykey_agent::decrypt::{EcdhCurve, EcdhKey};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! # let peer_public = [0u8; 32];
//! let mut device = OnlyKey::open()?;
//! let key = EcdhKey::derived("ferris@example.com".parse()?, EcdhCurve::X25519);
//! let ours = device.ecdh_public_key(&key)?; // give this to the peer
//! let secret = device.ecdh(&key, &peer_public, None, &TtyPrompt)?;
//! # Ok(()) }
//! ```

use crate::challenge::{Challenge, ChallengeSink, Operation};
use crate::device::{DeviceError, OnlyKey, challenge_digits};
use crate::identity::{Derivation, EccSlot, Identity, KeySource, RsaSlot, Slot};
use crate::protocol::{self, Opcode, REPORT_SIZE};
use crate::transport::HidTransport;
use sha2::{Digest, Sha256};
use std::fmt;
use thiserror::Error;
use zeroize::Zeroizing;

/// Length of an ML-KEM-768 ciphertext.
pub const MLKEM768_CIPHERTEXT_LEN: usize = 1088;
/// Length of an ML-KEM-768 public key.
pub const MLKEM768_PUBLIC_KEY_LEN: usize = 1184;
/// Length of an X-Wing ciphertext: the ML-KEM-768 ciphertext, then the
/// X25519 ephemeral key.
pub const XWING_CIPHERTEXT_LEN: usize = MLKEM768_CIPHERTEXT_LEN + 32;
/// Length of an X-Wing public key: the ML-KEM-768 key, then the X25519 key.
pub const XWING_PUBLIC_KEY_LEN: usize = MLKEM768_PUBLIC_KEY_LEN + 32;
/// Length of the secret an ML-KEM or X-Wing decapsulation gives.
pub const KEM_SHARED_SECRET_LEN: usize = 32;

/// The firmware version that brought the KEM keys and the 1120-byte buffer.
const KEM_FIRMWARE: (u32, u32, u32) = (3, 1, 0);
/// The slot of the token's web derivation key, whose X-Wing key
/// [`OnlyKey::derived_xwing_decapsulate`] uses.
const DERIVED_XWING_SLOT: u8 = 128;
/// The firmware's X-Wing key type, which the derived X-Wing public key
/// request carries as its tag.
const XWING_KEY_TYPE: u8 = 6;
/// The payload of a derived X-Wing decapsulation: label, then ciphertext.
const DERIVED_XWING_PAYLOAD_LEN: usize = 32 + XWING_CIPHERTEXT_LEN;
/// RSA ciphertext lengths: the firmware's RSA key types are 1024 to 4096
/// bits in steps of 1024, and it wants exactly the modulus length.
const RSA_CIPHERTEXT_LENS: [usize; 4] = [128, 256, 384, 512];

/// What the host got wrong before anything was sent.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum DecryptError {
    #[error("RSA ciphertext is {0} bytes; it must be 128, 256, 384 or 512, the length of the key")]
    RsaCiphertextLength(usize),
    #[error("{curve} public key is {len} bytes; it must be {expected}")]
    PeerKeyLength {
        curve: EcdhCurve,
        len: usize,
        expected: &'static str,
    },
    #[error("{kind} ciphertext is {len} bytes; it must be {expected}")]
    KemCiphertextLength {
        kind: KemKind,
        len: usize,
        expected: usize,
    },
    #[error("{slot} holds an {holds} key, not {requested}")]
    WrongKemKind {
        slot: EccSlot,
        holds: KemKind,
        requested: KemKind,
    },
}

/// A curve for ECDH.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EcdhCurve {
    NistP256,
    Secp256k1,
    /// X25519. A stored Ed25519 key works as one, converted on the token.
    X25519,
}

impl EcdhCurve {
    /// The firmware's key type, which tags the request.
    pub fn tag(self) -> u8 {
        match self {
            EcdhCurve::NistP256 => 2,
            EcdhCurve::Secp256k1 => 3,
            EcdhCurve::X25519 => 4,
        }
    }

    /// Length of a public key as the token takes and gives it: `X || Y`
    /// (64 bytes) for P-256 and secp256k1, 32 bytes for X25519.
    pub fn public_key_len(self) -> usize {
        match self {
            EcdhCurve::NistP256 | EcdhCurve::Secp256k1 => 64,
            EcdhCurve::X25519 => 32,
        }
    }

    /// Length of the secret [`OnlyKey::ecdh`] returns. For P-256 and
    /// secp256k1 the token returns the whole shared point, `X || Y` (64
    /// bytes); the usual ECDH secret is `X`, its first half. For X25519 it
    /// is the 32-byte shared secret.
    pub fn secret_len(self) -> usize {
        self.public_key_len()
    }

    /// `peer` as the token takes it: `X || Y`, from either that or the SEC1
    /// uncompressed form `04 || X || Y`, for P-256 and secp256k1.
    fn peer_key(self, peer: &[u8]) -> Result<&[u8], DecryptError> {
        let error = |expected| DecryptError::PeerKeyLength {
            curve: self,
            len: peer.len(),
            expected,
        };
        match self {
            EcdhCurve::X25519 if peer.len() == 32 => Ok(peer),
            EcdhCurve::X25519 => Err(error("32")),
            _ if peer.len() == 64 => Ok(peer),
            _ if peer.len() == 65 && peer[0] == 0x04 => Ok(&peer[1..]),
            _ => Err(error("64 (X || Y) or 65 (04 || X || Y, uncompressed)")),
        }
    }
}

impl fmt::Display for EcdhCurve {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            EcdhCurve::NistP256 => "nistp256",
            EcdhCurve::Secp256k1 => "secp256k1",
            EcdhCurve::X25519 => "x25519",
        })
    }
}

/// A key for [`OnlyKey::ecdh`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EcdhKey {
    /// The key in a stored ECC slot, which must be of `curve` (or Ed25519,
    /// for X25519).
    Stored { slot: EccSlot, curve: EcdhCurve },
    /// A key derived from `identity`, like the agent's derived signing keys.
    Derived {
        identity: Identity,
        curve: EcdhCurve,
        derivation: Derivation,
    },
}

impl EcdhKey {
    /// A key derived from `identity` with [`Derivation::V1`].
    pub fn derived(identity: Identity, curve: EcdhCurve) -> Self {
        Self::derived_with(identity, curve, Derivation::V1)
    }

    /// A key derived from `identity` with `derivation`.
    pub fn derived_with(identity: Identity, curve: EcdhCurve, derivation: Derivation) -> Self {
        EcdhKey::Derived {
            identity,
            curve,
            derivation,
        }
    }

    pub fn curve(&self) -> EcdhCurve {
        match self {
            EcdhKey::Stored { curve, .. } | EcdhKey::Derived { curve, .. } => *curve,
        }
    }

    /// The `OKDECRYPT` slot: the ECC slot, or 200 (v1) or 220 (v2) plus
    /// the curve's tag for a derived key.
    fn decrypt_slot(&self) -> u8 {
        match self {
            EcdhKey::Stored { slot, .. } => slot.device_slot(),
            EcdhKey::Derived {
                curve, derivation, ..
            } => {
                let base = match derivation {
                    Derivation::V1 => 200,
                    Derivation::V2 => 220,
                };
                base + curve.tag()
            }
        }
    }

    fn challenge_parts(&self) -> (String, KeySource) {
        match self {
            EcdhKey::Stored { slot, .. } => (String::new(), KeySource::Stored(Slot::Ecc(*slot))),
            EcdhKey::Derived { identity, .. } => (identity.to_string(), KeySource::Derived),
        }
    }
}

/// The post-quantum key types a stored ECC slot can hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KemKind {
    MlKem768,
    /// X-Wing: ML-KEM-768 combined with X25519.
    XWing,
}

impl KemKind {
    /// The firmware's key type.
    fn key_type(self) -> u8 {
        match self {
            KemKind::MlKem768 => 5,
            KemKind::XWing => XWING_KEY_TYPE,
        }
    }

    pub fn ciphertext_len(self) -> usize {
        match self {
            KemKind::MlKem768 => MLKEM768_CIPHERTEXT_LEN,
            KemKind::XWing => XWING_CIPHERTEXT_LEN,
        }
    }

    pub fn public_key_len(self) -> usize {
        match self {
            KemKind::MlKem768 => MLKEM768_PUBLIC_KEY_LEN,
            KemKind::XWing => XWING_PUBLIC_KEY_LEN,
        }
    }
}

/// Tell an ML-KEM-768 public key from an X-Wing one in the token's reply,
/// all 19 reports of it. The reply has no length: an ML-KEM key ends
/// halfway through the last report, whose second half then still holds the
/// bytes of the report before; an X-Wing key fills it with its X25519 key.
pub(crate) fn kem_kind_of_reply(reply: &[u8]) -> KemKind {
    assert_eq!(reply.len(), XWING_PUBLIC_KEY_LEN);
    let (rest, last) = reply.split_at(XWING_PUBLIC_KEY_LEN - REPORT_SIZE);
    let before = &rest[rest.len() - REPORT_SIZE..];
    if last[32..] == before[32..] {
        KemKind::MlKem768
    } else {
        KemKind::XWing
    }
}

impl fmt::Display for KemKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            KemKind::MlKem768 => "ML-KEM-768",
            KemKind::XWing => "X-Wing",
        })
    }
}

impl<T: HidTransport> OnlyKey<T> {
    /// Decrypt a PKCS#1 v1.5 `ciphertext` with the RSA key in `slot`,
    /// after the user confirms it.
    ///
    /// The token sends the plaintext in 64-byte reports without its
    /// length, so what comes back is the plaintext followed by filler up to
    /// a multiple of 64 bytes: zeros if it fits one report, otherwise bytes
    /// left over from the report before. The plaintext's own format (an
    /// OpenPGP session key, say) must say where it ends.
    pub fn rsa_decrypt(
        &mut self,
        slot: RsaSlot,
        ciphertext: &[u8],
        subject: Option<String>,
        sink: &dyn ChallengeSink,
    ) -> Result<Zeroizing<Vec<u8>>, DeviceError> {
        if !RSA_CIPHERTEXT_LENS.contains(&ciphertext.len()) {
            return Err(DecryptError::RsaCiphertextLength(ciphertext.len()).into());
        }
        let source = KeySource::Stored(Slot::Rsa(slot));
        self.send_confirmed(
            slot.device_slot(),
            ciphertext,
            String::new(),
            source,
            subject,
            sink,
        )?;
        // The plaintext is shorter than the key, so it fills at most this
        // many reports.
        let max_reports = ciphertext.len() / REPORT_SIZE;
        let timeout = self.timeouts().sign;
        match self.await_reports(timeout, max_reports) {
            Ok(reports) => Ok(Zeroizing::new(reports.concat())),
            Err(e) => {
                self.drain();
                Err(e)
            }
        }
    }

    /// The public key of `key`, as the peer needs it for ECDH: `X || Y` (64
    /// bytes) for P-256 and secp256k1, 32 bytes for X25519. No confirmation
    /// is needed.
    pub fn ecdh_public_key(&mut self, key: &EcdhKey) -> Result<Vec<u8>, DeviceError> {
        self.require_unlocked()?;
        let curve = key.curve();
        let report = match key {
            EcdhKey::Stored { slot, .. } => {
                protocol::getpubkey_report(slot.device_slot(), curve.tag(), &[0; 32])
            }
            EcdhKey::Derived {
                identity,
                derivation,
                ..
            } => {
                self.require_derivation_scheme(*derivation)?;
                protocol::getpubkey_report(
                    derivation.pubkey_slot(),
                    curve.tag(),
                    &identity.derivation_hash(),
                )
            }
        };
        self.write_reports(&[report])?;
        let timeout = self.timeouts().pubkey;
        self.await_bytes(timeout, curve.public_key_len())
    }

    /// Agree on a secret with the holder of `peer`, a public key on `key`'s
    /// curve (P-256 and secp256k1 keys as `X || Y` or `04 || X || Y`),
    /// after the user confirms it. See [`EcdhCurve::secret_len`] for what
    /// comes back.
    pub fn ecdh(
        &mut self,
        key: &EcdhKey,
        peer: &[u8],
        subject: Option<String>,
        sink: &dyn ChallengeSink,
    ) -> Result<Zeroizing<Vec<u8>>, DeviceError> {
        let curve = key.curve();
        let peer = curve.peer_key(peer)?;
        let mut message = Zeroizing::new(peer.to_vec());
        if let EcdhKey::Derived {
            identity,
            derivation,
            ..
        } = key
        {
            self.require_derivation_scheme(*derivation)?;
            // The token takes the last 32 bytes as the derivation data.
            message.extend_from_slice(&identity.derivation_hash());
        }
        let (identity, source) = key.challenge_parts();
        self.send_confirmed(
            key.decrypt_slot(),
            &message,
            identity,
            source,
            subject,
            sink,
        )?;
        let timeout = self.timeouts().sign;
        self.await_bytes(timeout, curve.secret_len())
            .map(Zeroizing::new)
    }

    /// The public key of the ML-KEM-768 or X-Wing key in `slot`, which must
    /// hold a key of that `kind` ([`DecryptError::WrongKemKind`] if not).
    pub fn kem_public_key(&mut self, slot: EccSlot, kind: KemKind) -> Result<Vec<u8>, DeviceError> {
        self.require_unlocked()?;
        self.require_firmware("ML-KEM and X-Wing keys", KEM_FIRMWARE)?;
        self.write_reports(&[protocol::getpubkey_report(slot.device_slot(), 0, &[0; 32])])?;
        let timeout = self.timeouts().pubkey;
        self.await_kem_public_key(timeout, slot, kind)
    }

    /// Read a KEM public key reply, which is 19 reports for either kind,
    /// and check that it is a key of `kind`.
    fn await_kem_public_key(
        &mut self,
        timeout: std::time::Duration,
        slot: EccSlot,
        kind: KemKind,
    ) -> Result<Vec<u8>, DeviceError> {
        let mut key = self.await_bytes(timeout, XWING_PUBLIC_KEY_LEN)?;
        let holds = kem_kind_of_reply(&key);
        if holds != kind {
            return Err(DecryptError::WrongKemKind {
                slot,
                holds,
                requested: kind,
            }
            .into());
        }
        key.truncate(kind.public_key_len());
        Ok(key)
    }

    /// Have the token generate an ML-KEM-768 or X-Wing key in `slot`,
    /// replacing what it holds, and return its public key. The private key
    /// never leaves the token. Needs config mode.
    pub fn generate_kem_key(
        &mut self,
        slot: EccSlot,
        kind: KemKind,
    ) -> Result<Vec<u8>, DeviceError> {
        self.require_firmware("ML-KEM and X-Wing keys", KEM_FIRMWARE)?;
        // An all-0xFF key asks the token to generate one.
        self.write_kem_slot(slot, kind, &[0xFF; 32])?;
        let timeout = self.timeouts().sign;
        self.await_kem_public_key(timeout, slot, kind)
    }

    /// Store an ML-KEM-768 or X-Wing key, given as its 32-byte seed, in
    /// `slot`, replacing what it holds. The token expands the seed when it
    /// uses the key: for ML-KEM-768, SHAKE-256 of it gives the 64-byte
    /// `d || z` seed of FIPS 203. Needs config mode.
    pub fn set_kem_key(
        &mut self,
        slot: EccSlot,
        kind: KemKind,
        seed: &[u8; 32],
    ) -> Result<String, DeviceError> {
        self.require_firmware("ML-KEM and X-Wing keys", KEM_FIRMWARE)?;
        if seed.starts_with(&[0xFF; 8]) {
            return Err(crate::manage::ManageError::GenerateMarker.into());
        }
        self.write_kem_slot(slot, kind, seed)?;
        let timeout = self.timeouts().sign;
        self.await_confirmation(timeout)
    }

    fn write_kem_slot(
        &mut self,
        slot: EccSlot,
        kind: KemKind,
        key: &[u8; 32],
    ) -> Result<(), DeviceError> {
        self.require_unlocked()?;
        let key_type = kind.key_type() | crate::manage::KeyUsage::DECRYPT.bits();
        tracing::debug!(%slot, key_type, "writing KEM key");
        let report = Zeroizing::new(protocol::encode_report(
            Opcode::SetPriv,
            Some(slot.device_slot()),
            Some(key_type),
            key,
        )?);
        self.write_reports(&[*report])
    }

    /// Decapsulate `ciphertext` with the ML-KEM-768 or X-Wing key in
    /// `slot`, after the user confirms it. Returns the 32-byte shared
    /// secret.
    pub fn kem_decapsulate(
        &mut self,
        slot: EccSlot,
        kind: KemKind,
        ciphertext: &[u8],
        subject: Option<String>,
        sink: &dyn ChallengeSink,
    ) -> Result<Zeroizing<[u8; KEM_SHARED_SECRET_LEN]>, DeviceError> {
        check_kem_ciphertext(kind, ciphertext)?;
        self.require_firmware("ML-KEM and X-Wing keys", KEM_FIRMWARE)?;
        let source = KeySource::Stored(Slot::Ecc(slot));
        self.send_confirmed(
            slot.device_slot(),
            ciphertext,
            String::new(),
            source,
            subject,
            sink,
        )?;
        self.await_kem_secret()
    }

    /// The public key of the X-Wing key the token derives from `label`
    /// (1216 bytes).
    pub fn derived_xwing_public_key(&mut self, label: &[u8; 32]) -> Result<Vec<u8>, DeviceError> {
        self.require_unlocked()?;
        self.require_firmware("Derived X-Wing keys", KEM_FIRMWARE)?;
        self.write_reports(&[protocol::getpubkey_report(
            DERIVED_XWING_SLOT,
            XWING_KEY_TYPE,
            label,
        )])?;
        let timeout = self.timeouts().pubkey;
        self.await_bytes(timeout, XWING_PUBLIC_KEY_LEN)
    }

    /// Decapsulate `ciphertext` with the X-Wing key the token derives from
    /// `label`, after the user confirms it. Returns the 32-byte shared
    /// secret.
    ///
    /// The firmware asks only for a button press here, not the three
    /// digits, unless
    /// [`Setting::WebDeriveInput`](crate::manage::Setting::WebDeriveInput)
    /// says otherwise; `sink` still gets the digits.
    pub fn derived_xwing_decapsulate(
        &mut self,
        label: &[u8; 32],
        ciphertext: &[u8],
        subject: Option<String>,
        sink: &dyn ChallengeSink,
    ) -> Result<Zeroizing<[u8; KEM_SHARED_SECRET_LEN]>, DeviceError> {
        check_kem_ciphertext(KemKind::XWing, ciphertext)?;
        self.require_firmware("Derived X-Wing keys", KEM_FIRMWARE)?;
        let mut message = Zeroizing::new(Vec::with_capacity(DERIVED_XWING_PAYLOAD_LEN));
        message.extend_from_slice(label);
        message.extend_from_slice(ciphertext);
        let version = self.require_unlocked()?.to_owned();
        // This request has its own buffer, sized for exactly this payload.
        let reports = protocol::chunk_large_message_up_to(
            Opcode::Decrypt,
            DERIVED_XWING_SLOT,
            &message,
            DERIVED_XWING_PAYLOAD_LEN,
        )?;
        self.present(
            derived_xwing_digits(&message, &version),
            String::new(),
            KeySource::Derived,
            subject,
            sink,
        );
        self.write_reports(&reports)?;
        self.await_kem_secret()
    }

    fn await_kem_secret(&mut self) -> Result<Zeroizing<[u8; KEM_SHARED_SECRET_LEN]>, DeviceError> {
        let timeout = self.timeouts().sign;
        let bytes = Zeroizing::new(self.await_bytes(timeout, KEM_SHARED_SECRET_LEN)?);
        let mut secret = Zeroizing::new([0; KEM_SHARED_SECRET_LEN]);
        secret.copy_from_slice(&bytes);
        Ok(secret)
    }

    /// Refuse a derivation scheme the firmware lacks.
    fn require_derivation_scheme(&self, derivation: Derivation) -> Result<(), DeviceError> {
        match derivation.min_firmware() {
            Some(min) => self.require_firmware("v2 key derivation", min),
            None => Ok(()),
        }
    }

    /// Show the challenge for `message` and send it to `slot` as a chunked
    /// `OKDECRYPT`.
    fn send_confirmed(
        &mut self,
        slot: u8,
        message: &[u8],
        identity: String,
        source: KeySource,
        subject: Option<String>,
        sink: &dyn ChallengeSink,
    ) -> Result<(), DeviceError> {
        let version = self.require_unlocked()?.to_owned();
        let max = self.max_large_payload();
        let reports = protocol::chunk_large_message_up_to(Opcode::Decrypt, slot, message, max)?;
        self.present(
            challenge_digits(message, &version),
            identity,
            source,
            subject,
            sink,
        );
        tracing::debug!(slot, len = message.len(), "sending decrypt request");
        self.write_reports(&reports)
    }

    fn present(
        &self,
        digits: [u8; 3],
        identity: String,
        source: KeySource,
        subject: Option<String>,
        sink: &dyn ChallengeSink,
    ) {
        sink.present(&Challenge {
            digits,
            operation: Operation::Decrypt,
            identity,
            source,
            subject,
        });
    }
}

/// The 32-byte label of a derived X-Wing key named `name`, as the age
/// plugin (`age-plugin-onlykey`) makes it: SHA-256 of the UTF-8 name.
pub fn derived_xwing_label(name: &str) -> [u8; 32] {
    Sha256::digest(name.as_bytes()).into()
}

/// The digits for a derived X-Wing decryption of `request` (label, then
/// ciphertext). The token hashes the request itself before it raises the
/// confirmation, and the confirmation hashes that hash, so the digits come
/// from SHA-256 of SHA-256(`request`), unlike every other request.
fn derived_xwing_digits(request: &[u8], version: &str) -> [u8; 3] {
    challenge_digits(&Sha256::digest(request), version)
}

fn check_kem_ciphertext(kind: KemKind, ciphertext: &[u8]) -> Result<(), DecryptError> {
    if ciphertext.len() == kind.ciphertext_len() {
        Ok(())
    } else {
        Err(DecryptError::KemCiphertextLength {
            kind,
            len: ciphertext.len(),
            expected: kind.ciphertext_len(),
        })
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
    use std::time::Duration;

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

    fn data(seed: u8) -> Report {
        std::array::from_fn(|i| seed.wrapping_add(i as u8))
    }

    fn writes(op: Opcode, slot: u8, message: &[u8]) -> Vec<Step> {
        protocol::chunk_large_message_up_to(op, slot, message, 2000)
            .unwrap()
            .into_iter()
            .map(Step::ExpectWrite)
            .collect()
    }

    fn ferris() -> Identity {
        "ferris@example.com".parse().unwrap()
    }

    #[test]
    fn derived_ecdh_sends_the_peer_key_then_the_identity_hash() {
        let peer = [7u8; 32];
        let mut message = peer.to_vec();
        message.extend_from_slice(&ferris().derivation_hash());
        // X25519 is tag 4: slot 204 for v1.
        let mut steps = writes(Opcode::Decrypt, 204, &message);
        let mut reply = data(1);
        reply[32..].fill(0);
        steps.push(Step::Reply(reply));
        let mut ok = device("v3.0.4-prodc", steps);
        let sink = RecordingSink::default();
        let key = EcdhKey::derived(ferris(), EcdhCurve::X25519);
        let secret = ok.ecdh(&key, &peer, Some("age".into()), &sink).unwrap();
        ok.into_transport().assert_done();
        assert_eq!(&secret[..], &reply[..32]);
        let shown = sink.0.lock().unwrap();
        assert_eq!(shown[0].digits, challenge_digits(&message, "v3.0.4-prodc"));
        assert_eq!(shown[0].operation, Operation::Decrypt);
        assert_eq!(shown[0].identity, "ferris@example.com");
        assert_eq!(shown[0].subject.as_deref(), Some("age"));
    }

    #[test]
    fn v2_derived_ecdh_uses_slot_220_plus_tag_and_needs_firmware_310() {
        let peer = [9u8; 64];
        let mut message = peer.to_vec();
        message.extend_from_slice(&ferris().derivation_hash());
        let mut steps = writes(Opcode::Decrypt, 222, &message);
        steps.push(Step::Reply(data(5)));
        let key = EcdhKey::derived_with(ferris(), EcdhCurve::NistP256, Derivation::V2);
        let mut ok = device("v3.1.0-prodc", steps);
        let secret = ok
            .ecdh(&key, &peer, None, &RecordingSink::default())
            .unwrap();
        ok.into_transport().assert_done();
        assert_eq!(&secret[..], &data(5)[..]);

        let mut old = device("v3.0.4-prodc", vec![]);
        let err = old
            .ecdh(&key, &peer, None, &RecordingSink::default())
            .unwrap_err();
        assert!(
            matches!(err, DeviceError::FirmwareTooOld { min: (3, 1, 0), .. }),
            "{err}"
        );
        old.into_transport().assert_done();
    }

    #[test]
    fn peer_keys_are_checked_and_sec1_points_unwrapped() {
        let mut sec1 = vec![0x04];
        sec1.extend_from_slice(&[3; 64]);
        let mut steps = writes(Opcode::Decrypt, 106, &[3; 64]);
        steps.push(Step::Reply(data(2)));
        let mut ok = device("v3.0.4-prodc", steps);
        let key = EcdhKey::Stored {
            slot: "ECC6".parse().unwrap(),
            curve: EcdhCurve::Secp256k1,
        };
        ok.ecdh(&key, &sec1, None, &RecordingSink::default())
            .unwrap();
        ok.into_transport().assert_done();

        let mut ok = device("v3.0.4-prodc", vec![]);
        for bad in [&[3u8; 33][..], &[3; 65], &[]] {
            let err = ok
                .ecdh(&key, bad, None, &RecordingSink::default())
                .unwrap_err();
            assert!(
                matches!(
                    err,
                    DeviceError::Decrypt(DecryptError::PeerKeyLength { .. })
                ),
                "{err}"
            );
        }
        let x25519 = EcdhKey::Stored {
            slot: "ECC6".parse().unwrap(),
            curve: EcdhCurve::X25519,
        };
        assert!(
            ok.ecdh(&x25519, &[1; 64], None, &RecordingSink::default())
                .is_err()
        );
        ok.into_transport().assert_done();
    }

    #[test]
    fn ecdh_public_keys_use_the_curve_tag() {
        let key = EcdhKey::derived_with(ferris(), EcdhCurve::Secp256k1, Derivation::V2);
        let mut ok = device(
            "v3.1.0-prodc",
            vec![
                Step::ExpectWrite(protocol::getpubkey_report(
                    232,
                    3,
                    &ferris().derivation_hash(),
                )),
                Step::Reply(data(4)),
                Step::ExpectWrite(protocol::getpubkey_report(105, 4, &[0; 32])),
                Step::Reply(data(8)),
            ],
        );
        assert_eq!(ok.ecdh_public_key(&key).unwrap(), data(4).to_vec());
        let stored = EcdhKey::Stored {
            slot: "ECC5".parse().unwrap(),
            curve: EcdhCurve::X25519,
        };
        assert_eq!(ok.ecdh_public_key(&stored).unwrap(), data(8)[..32].to_vec());
        ok.into_transport().assert_done();
    }

    #[test]
    fn rsa_decryption_returns_the_reports_and_checks_the_length() {
        let ciphertext = [0x5A; 256];
        let mut steps = writes(Opcode::Decrypt, 3, &ciphertext);
        steps.push(Step::Reply(data(1)));
        steps.push(Step::Reply(data(2)));
        let mut ok = device("v3.0.4-prodc", steps);
        let sink = RecordingSink::default();
        let plain = ok
            .rsa_decrypt("RSA3".parse().unwrap(), &ciphertext, None, &sink)
            .unwrap();
        ok.into_transport().assert_done();
        assert_eq!(plain.len(), 128);
        assert_eq!(&plain[64..], &data(2)[..]);
        let shown = sink.0.lock().unwrap();
        assert_eq!(shown[0].identity, "");
        assert!(
            shown[0]
                .message()
                .contains("to decrypt with stored key RSA3")
        );

        let mut ok = device("v3.0.4-prodc", vec![]);
        let err = ok
            .rsa_decrypt(
                "RSA3".parse().unwrap(),
                &[0; 255],
                None,
                &RecordingSink::default(),
            )
            .unwrap_err();
        assert!(matches!(
            err,
            DeviceError::Decrypt(DecryptError::RsaCiphertextLength(255))
        ));
    }

    #[test]
    fn rsa_errors_are_reported_and_the_rest_drained() {
        let ciphertext = [1u8; 128];
        let mut steps = writes(Opcode::Decrypt, 1, &ciphertext);
        steps.push(Step::Reply(text(
            "Error invalid data, or data does not match key",
        )));
        steps.push(Step::Reply(text("Error with RSA decryption")));
        let mut ok = device("v3.0.4-prodc", steps);
        let err = ok
            .rsa_decrypt(
                "RSA1".parse().unwrap(),
                &ciphertext,
                None,
                &RecordingSink::default(),
            )
            .unwrap_err();
        ok.into_transport().assert_done();
        assert!(err.to_string().contains("does not match key"), "{err}");
    }

    #[test]
    fn kem_decapsulation_sends_the_whole_ciphertext_on_firmware_310() {
        let ciphertext: Vec<u8> = (0..XWING_CIPHERTEXT_LEN).map(|i| i as u8).collect();
        let mut steps = writes(Opcode::Decrypt, 109, &ciphertext);
        assert_eq!(steps.len(), 20);
        steps.push(Step::Reply(data(6)));
        let mut ok = device("v3.1.0-prodc", steps);
        let secret = ok
            .kem_decapsulate(
                "ECC9".parse().unwrap(),
                KemKind::XWing,
                &ciphertext,
                None,
                &RecordingSink::default(),
            )
            .unwrap();
        ok.into_transport().assert_done();
        assert_eq!(&secret[..], &data(6)[..32]);

        let mut old = device("v3.0.4-prodc", vec![]);
        let err = old
            .kem_decapsulate(
                "ECC9".parse().unwrap(),
                KemKind::XWing,
                &ciphertext,
                None,
                &RecordingSink::default(),
            )
            .unwrap_err();
        assert!(matches!(err, DeviceError::FirmwareTooOld { .. }), "{err}");
        let err = old
            .kem_decapsulate(
                "ECC9".parse().unwrap(),
                KemKind::MlKem768,
                &ciphertext,
                None,
                &RecordingSink::default(),
            )
            .unwrap_err();
        assert!(
            matches!(
                err,
                DeviceError::Decrypt(DecryptError::KemCiphertextLength {
                    len: 1120,
                    expected: 1088,
                    ..
                })
            ),
            "{err}"
        );
    }

    #[test]
    fn derived_xwing_sends_the_label_then_the_ciphertext() {
        let label = [0xAB; 32];
        let ciphertext = [0xCD; XWING_CIPHERTEXT_LEN];
        let mut message = label.to_vec();
        message.extend_from_slice(&ciphertext);
        let mut steps = writes(Opcode::Decrypt, 128, &message);
        // 20 full chunks, then the last 12 bytes.
        assert_eq!(steps.len(), 21);
        steps.push(Step::Reply(data(3)));
        let mut ok = device("v3.1.0-prodc", steps);
        let sink = RecordingSink::default();
        let secret = ok
            .derived_xwing_decapsulate(&label, &ciphertext, None, &sink)
            .unwrap();
        ok.into_transport().assert_done();
        assert_eq!(&secret[..], &data(3)[..32]);
        assert_eq!(
            sink.0.lock().unwrap()[0].digits,
            derived_xwing_digits(&message, "v3.1.0-prodc")
        );
    }

    #[test]
    fn kem_keys_are_generated_and_read_back() {
        let key_type = 6 | 0x20;
        let mut steps = vec![Step::ExpectWrite(
            protocol::encode_report(Opcode::SetPriv, Some(109), Some(key_type), &[0xFF; 32])
                .unwrap(),
        )];
        steps.extend((0..19).map(|i| Step::Reply(data(i))));
        steps.push(Step::ExpectWrite(protocol::getpubkey_report(
            109, 0, &[0; 32],
        )));
        steps.extend((0..19).map(|i| Step::Reply(data(i))));
        let mut ok = device("v3.1.0-prodc", steps);
        let generated = ok
            .generate_kem_key("ECC9".parse().unwrap(), KemKind::XWing)
            .unwrap();
        assert_eq!(generated.len(), XWING_PUBLIC_KEY_LEN);
        assert_eq!(&generated[64..128], &data(1)[..]);
        let read = ok
            .kem_public_key("ECC9".parse().unwrap(), KemKind::XWing)
            .unwrap();
        assert_eq!(read, generated);
        ok.into_transport().assert_done();
    }

    /// An ML-KEM-768 key's reply: 19 reports, the last half-filled, its
    /// second half still holding the report before's.
    fn mlkem_reply() -> Vec<Step> {
        let mut reports: Vec<Report> = (0..19).map(data).collect();
        let before = reports[17];
        reports[18][32..].copy_from_slice(&before[32..]);
        reports.into_iter().map(Step::Reply).collect()
    }

    #[test]
    fn a_kem_key_of_the_other_kind_is_refused() {
        let read = |kind, reply: Vec<Step>| {
            let mut steps = vec![Step::ExpectWrite(protocol::getpubkey_report(
                103, 0, &[0; 32],
            ))];
            steps.extend(reply);
            let mut ok = device("v3.1.0-prodc", steps);
            ok.kem_public_key("ECC3".parse().unwrap(), kind)
        };
        let xwing = || (0..19).map(|i| Step::Reply(data(i))).collect();
        for (requested, holds, reply) in [
            (KemKind::MlKem768, KemKind::XWing, xwing()),
            (KemKind::XWing, KemKind::MlKem768, mlkem_reply()),
        ] {
            match read(requested, reply) {
                Err(DeviceError::Decrypt(DecryptError::WrongKemKind {
                    holds: got,
                    requested: r,
                    ..
                })) => assert_eq!((got, r), (holds, requested)),
                other => panic!("{requested} from an {holds} slot: {other:?}"),
            }
        }
        let key = read(KemKind::MlKem768, mlkem_reply()).unwrap();
        assert_eq!(key.len(), MLKEM768_PUBLIC_KEY_LEN);
        assert_eq!(&key[1152..], &data(18)[..32]);
        assert_eq!(
            read(KemKind::XWing, xwing()).unwrap().len(),
            XWING_PUBLIC_KEY_LEN
        );
    }

    #[test]
    fn kem_seeds_are_written_with_the_decrypt_bit() {
        let seed = [0x11; 32];
        let mut ok = device(
            "v3.1.0-prodc",
            vec![
                Step::ExpectWrite(
                    protocol::encode_report(Opcode::SetPriv, Some(110), Some(5 | 0x20), &seed)
                        .unwrap(),
                ),
                Step::Reply(text("Successfully set ECC Key")),
            ],
        );
        assert_eq!(
            ok.set_kem_key("ECC10".parse().unwrap(), KemKind::MlKem768, &seed)
                .unwrap(),
            "Successfully set ECC Key"
        );
        ok.into_transport().assert_done();
        // The all-0xFF marker would generate a key instead.
        let mut ok = device("v3.1.0-prodc", vec![]);
        let err = ok
            .set_kem_key("ECC10".parse().unwrap(), KemKind::MlKem768, &[0xFF; 32])
            .unwrap_err();
        assert!(matches!(err, DeviceError::Manage(_)), "{err}");
    }

    // Requests recorded from the Python agent (lib-agent) and age plugin
    // (onlykey 1.3.1) by tests/record_python_goldens.py.

    fn golden_curve(name: &str) -> (EcdhCurve, &'static str) {
        match name {
            "nist256p1" => (EcdhCurve::NistP256, "p256_peer_hex"),
            "curve25519" => (EcdhCurve::X25519, "x25519_peer_hex"),
            other => panic!("no curve {other}"),
        }
    }

    #[test]
    fn ecdh_requests_match_the_python_agent() {
        let g = goldens::load();
        let inputs = &g["decrypt_inputs"];
        let identity: Identity = inputs["identity"].as_str().unwrap().parse().unwrap();
        for case in ["ecdh_derived_v1", "ecdh_derived_v2", "ecdh_stored_ecc5"] {
            for (curve_name, recorded) in g["decrypt_frames"][case].as_object().unwrap() {
                let (curve, peer_input) = golden_curve(curve_name);
                let key = match case {
                    "ecdh_derived_v1" => {
                        EcdhKey::derived_with(identity.clone(), curve, Derivation::V1)
                    }
                    "ecdh_derived_v2" => {
                        EcdhKey::derived_with(identity.clone(), curve, Derivation::V2)
                    }
                    _ => EcdhKey::Stored {
                        slot: EccSlot::new(5).unwrap(),
                        curve,
                    },
                };
                let peer = goldens::bytes(&inputs[peer_input]);
                let mut steps = goldens::writes(&recorded["writes"]);
                let mut reply = data(1);
                reply[curve.secret_len()..].fill(0);
                steps.push(Step::Reply(reply));
                let mut ok = device("v3.1.0-prodc", steps);
                let sink = RecordingSink::default();
                let secret = ok.ecdh(&key, &peer, None, &sink).unwrap();
                ok.into_transport().assert_done();
                assert_eq!(
                    &secret[..],
                    &reply[..curve.secret_len()],
                    "{case} {curve_name}"
                );
                assert_eq!(
                    sink.0.lock().unwrap()[0].digits,
                    goldens::digits(&recorded["digits"]),
                    "{case} {curve_name}"
                );
            }
        }
    }

    #[test]
    fn rsa_decryption_matches_the_python_client() {
        let g = goldens::load();
        let recorded = &g["decrypt_frames"]["rsa_decrypt_rsa1"];
        let ciphertext = goldens::bytes(&g["decrypt_inputs"]["rsa_ciphertext_hex"]);
        let mut steps = goldens::writes(&recorded["writes"]);
        steps.extend((0..4).map(|i| Step::Reply(data(i))));
        let mut ok = device("v3.0.4-prodc", steps);
        let sink = RecordingSink::default();
        let plain = ok
            .rsa_decrypt(RsaSlot::new(1).unwrap(), &ciphertext, None, &sink)
            .unwrap();
        ok.into_transport().assert_done();
        assert_eq!(plain.len(), 256);
        assert_eq!(
            sink.0.lock().unwrap()[0].digits,
            goldens::digits(&recorded["digits"])
        );
    }

    #[test]
    fn stored_kem_decapsulation_matches_the_age_plugin() {
        let g = goldens::load();
        let inputs = &g["decrypt_inputs"];
        let cases = [
            (
                "xwing_decapsulate_ecc3",
                3,
                KemKind::XWing,
                "xwing_ciphertext_hex",
            ),
            (
                "mlkem_decapsulate_ecc4",
                4,
                KemKind::MlKem768,
                "mlkem_ciphertext_hex",
            ),
        ];
        for (case, slot, kind, ciphertext) in cases {
            let recorded = &g["decrypt_frames"][case];
            let ciphertext = goldens::bytes(&inputs[ciphertext]);
            let mut steps = goldens::writes(&recorded["writes"]);
            let mut reply = data(9);
            reply[KEM_SHARED_SECRET_LEN..].fill(0);
            steps.push(Step::Reply(reply));
            let mut ok = device("v3.1.0-prodc", steps);
            let sink = RecordingSink::default();
            let secret = ok
                .kem_decapsulate(EccSlot::new(slot).unwrap(), kind, &ciphertext, None, &sink)
                .unwrap();
            ok.into_transport().assert_done();
            assert_eq!(&secret[..], &reply[..KEM_SHARED_SECRET_LEN], "{case}");
            assert_eq!(
                sink.0.lock().unwrap()[0].digits,
                goldens::digits(&recorded["digits"]),
                "{case}"
            );
        }
    }

    #[test]
    fn derived_xwing_requests_match_the_age_plugin() {
        let g = goldens::load();
        let inputs = &g["decrypt_inputs"];
        let label: [u8; 32] = goldens::bytes(&inputs["label_tag_hex"]).try_into().unwrap();
        // The age plugin's label is SHA-256 of its UTF-8 name.
        let name = inputs["label"].as_str().unwrap();
        assert_eq!(label, derived_xwing_label(name));

        let recorded = &g["decrypt_frames"]["derived_xwing_public_key"];
        let mut steps = goldens::writes(&recorded["writes"]);
        steps.extend((0..19).map(|i| Step::Reply(data(i))));
        let mut ok = device("v3.1.0-prodc", steps);
        let key = ok.derived_xwing_public_key(&label).unwrap();
        ok.into_transport().assert_done();
        assert_eq!(key.len(), XWING_PUBLIC_KEY_LEN);

        let recorded = &g["decrypt_frames"]["derived_xwing_decapsulate"];
        let ciphertext = goldens::bytes(&inputs["xwing_ciphertext_hex"]);
        let mut steps = goldens::writes(&recorded["writes"]);
        let mut reply = data(5);
        reply[KEM_SHARED_SECRET_LEN..].fill(0);
        steps.push(Step::Reply(reply));
        let mut ok = device("v3.1.0-prodc", steps);
        let sink = RecordingSink::default();
        ok.derived_xwing_decapsulate(&label, &ciphertext, None, &sink)
            .unwrap();
        ok.into_transport().assert_done();
        assert_eq!(
            sink.0.lock().unwrap()[0].digits,
            goldens::digits(&recorded["digits"])
        );
    }

    /// The token confirms a derived X-Wing decryption over
    /// SHA-256(label || ciphertext), not the request itself.
    #[test]
    fn derived_xwing_digits_match_the_age_plugin() {
        for case in goldens::load()["derived_xwing_challenges"]
            .as_array()
            .unwrap()
        {
            let request = goldens::bytes(&case["request_hex"]);
            assert_eq!(
                derived_xwing_digits(&request, "v3.1.0-prodc"),
                goldens::digits(&case["digits"])
            );
            assert_eq!(
                derived_xwing_digits(&request, "v3.1.0-prodp"),
                goldens::digits(&case["digits_duo"])
            );
        }
    }
}

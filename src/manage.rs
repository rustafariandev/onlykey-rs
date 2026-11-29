//! Managing the token over its command interface, the non-FIDO USB API:
//! slot labels, the fields of the twelve button slots, device settings, and
//! the private keys in the ECC, RSA and HMAC slots.
//!
//! These are the requests the Python `onlykey-cli` sends, and
//! `tests/goldens.json` holds the reports it writes for them. The formats
//! and limits were checked against the firmware source (`okcore.cpp`,
//! v3.0.2 and 3.1.0). The Python client gets a few of them wrong; where it
//! does, the firmware wins: it cannot send slot 0 for most requests, its
//! `setkey` fails for a key type with no usage flag, and its `genkey` never
//! reaches the device.
//!
//! The firmware answers every write with a line of text. A "Successfully
//! ..." line is returned to the caller; anything else becomes a
//! [`DeviceError`]. Writing or wiping a key needs the token in config mode
//! ([`DeviceError::ConfigModeRequired`] otherwise), and so do some settings.
//!
//! ```no_run
//! use onlykey_agent::OnlyKey;
//! use onlykey_agent::manage::{EccKeyType, KeyUsage, Setting, SlotField};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mut device = OnlyKey::open()?;
//! for label in device.key_labels()? {
//!     println!("{}: {}", label.slot, label.label.as_deref().unwrap_or("<empty>"));
//! }
//! device.set_slot_field("2a".parse()?, &SlotField::Label("GitHub"))?;
//! device.apply_setting(Setting::IdleTimeout(15))?;
//! // A fresh P-256 key in ECC3 that okagent can sign with (needs config mode).
//! device.generate_ecc_key("ECC3".parse()?, EccKeyType::NistP256, KeyUsage::SIGN)?;
//! # Ok(()) }
//! ```

use crate::decrypt::KemKind;
use crate::device::{DeviceError, OnlyKey};
use crate::hmac_frame;
use crate::identity::{Curve, EccSlot, IdentityError, RsaSlot, Slot};
use crate::protocol::{self, CHUNK_SIZE, Opcode, REPORT_SIZE, RSA_LENGTHS, RawPublicKey, Report};
use crate::transport::HidTransport;
use std::fmt;
use std::ops::BitOr;
use std::str::FromStr;
use std::time::{Duration, Instant};
use thiserror::Error;
use zeroize::Zeroizing;

/// Longest label the firmware stores.
pub const MAX_LABEL_LEN: usize = 16;
/// Longest URL, username, password or TOTP secret that is safe to send.
/// The slots hold 56 bytes, but firmware before 3.1 finds the end of a
/// value by scanning for four zero bytes and reads past the 64-byte report
/// unless the value leaves four of them inside it: 64 - 7 - 4 = 53.
pub const MAX_FIELD_LEN: usize = REPORT_SIZE - 7 - 4;
/// Longest HMAC-SHA1 key an HMAC slot holds. HMAC pads a shorter key with
/// zeros, so the usual 20-byte key gives the same answers padded to 32.
pub const MAX_HMAC_KEY_LEN: usize = 32;
/// Longest HMAC-SHA1 key firmware 3.1.0 and later take: they store keys
/// only as YubiKey-style configuration, which holds 20 bytes. A shorter key
/// is padded with zeros, which gives the same answers.
pub const HMAC_FRAME_KEY_LEN: usize = hmac_frame::KEY_LEN;
/// First firmware that takes HMAC keys only as YubiKey-style configuration.
const HMAC_FRAME_FIRMWARE: (u32, u32, u32) = (3, 1, 0);
/// `OKGETLABELS` slot byte that asks for key labels instead of slot labels.
const KEY_LABELS: u8 = b'k';
/// Key type byte of an HMAC slot.
const HMAC_KEY_TYPE: u8 = 9;
/// A key whose first eight bytes are all `0xFF` asks the firmware to
/// generate a key instead of storing the one sent.
const GENERATE_MARKER: [u8; 8] = [0xFF; 8];

#[derive(Debug, Error, PartialEq, Eq)]
pub enum ManageError {
    #[error("{0:?} is not a button slot; use 1a to 6a or 1b to 6b")]
    BadButtonSlot(String),
    #[error("{0:?} is not an HMAC slot; use HMAC1 or HMAC2")]
    BadHmacSlot(String),
    #[error("{what} is {len} bytes; the OnlyKey takes at most {max}")]
    TooLong {
        what: &'static str,
        len: usize,
        max: usize,
    },
    #[error("{what} must be from {min} to {max}, not {value}")]
    OutOfRange {
        what: &'static str,
        value: u8,
        min: u8,
        max: u8,
    },
    #[error("{0} cannot hold a zero byte here; the firmware would cut the value short")]
    ZeroByte(&'static str),
    #[error("a key starting with eight 0xFF bytes would make the OnlyKey generate a new key")]
    GenerateMarker,
    #[error("an empty key cannot be stored")]
    EmptyKey,
    #[error(
        "an HMAC key whose first five bytes are zero would wipe the slot on this firmware, \
         which takes HMAC keys as YubiKey-style configuration"
    )]
    HmacKeyLooksLikeWipe,
    #[error("the OnlyKey did not take the HMAC key; try again once it is idle")]
    HmacFrameRefused,
    #[error("RSA key material (p || q) is {0} bytes; expected 256 (RSA-2048) or 512 (RSA-4096)")]
    RsaKeyLength(usize),
    /// Only the position is kept: the text is a secret.
    #[error("not valid base32: character {position} is not A to Z or 2 to 7")]
    Base32 { position: usize },
}

/// One of the twelve button slots of the original OnlyKey: `1a` to `6a`
/// are a short press of buttons 1 to 6, `1b` to `6b` a long press. On the
/// wire they are 1 to 12.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ButtonSlot(u8);

impl ButtonSlot {
    pub const MIN: u8 = 1;
    pub const MAX: u8 = 12;

    /// Slot by its wire number, 1 to 12.
    pub fn new(number: u8) -> Result<Self, ManageError> {
        if (Self::MIN..=Self::MAX).contains(&number) {
            Ok(ButtonSlot(number))
        } else {
            Err(ManageError::BadButtonSlot(number.to_string()))
        }
    }

    /// Wire number, 1 to 12.
    pub fn number(self) -> u8 {
        self.0
    }

    /// The button, 1 to 6.
    pub fn button(self) -> u8 {
        (self.0 - 1) % 6 + 1
    }

    /// Whether this is the long-press (`b`) slot of its button.
    pub fn is_long_press(self) -> bool {
        self.0 > 6
    }
}

impl fmt::Display for ButtonSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let press = if self.is_long_press() { 'b' } else { 'a' };
        write!(f, "{}{press}", self.button())
    }
}

impl FromStr for ButtonSlot {
    type Err = ManageError;

    /// Accepts `2a`, `6B` or a bare wire number such as `8`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let bad = || ManageError::BadButtonSlot(s.to_owned());
        let trimmed = s.trim();
        if let Ok(number) = trimmed.parse::<u8>() {
            return Self::new(number).map_err(|_| bad());
        }
        let (button, press) = trimmed.split_at_checked(1).ok_or_else(bad)?;
        let button: u8 = button.parse().map_err(|_| bad())?;
        if !(1..=6).contains(&button) {
            return Err(bad());
        }
        match press {
            "a" | "A" => Ok(ButtonSlot(button)),
            "b" | "B" => Ok(ButtonSlot(button + 6)),
            _ => Err(bad()),
        }
    }
}

/// One of the two HMAC-SHA1 challenge-response slots, `HMAC1` (wire slot
/// 130) and `HMAC2` (129).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HmacSlot(u8);

impl HmacSlot {
    /// Slot by its number, 1 or 2.
    pub fn new(number: u8) -> Result<Self, ManageError> {
        match number {
            1 | 2 => Ok(HmacSlot(number)),
            _ => Err(ManageError::BadHmacSlot(number.to_string())),
        }
    }

    pub fn number(self) -> u8 {
        self.0
    }

    /// Slot byte on the wire.
    pub fn device_slot(self) -> u8 {
        131 - self.0
    }

    /// YubiKey command that configures the slot in a keyboard-interface
    /// frame: 1 (`SLOT_CONFIG`) stores into 130, HMAC1, and 3
    /// (`SLOT_CONFIG2`) into 129, HMAC2 (`process_setreport` in `okcore.cpp`).
    fn config_command(self) -> u8 {
        2 * self.0 - 1
    }
}

impl fmt::Display for HmacSlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "HMAC{}", self.0)
    }
}

impl FromStr for HmacSlot {
    type Err = ManageError;

    /// Accepts `HMAC1` or `hmac2`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let trimmed = s.trim();
        trimmed
            .get(..4)
            .filter(|p| p.eq_ignore_ascii_case("hmac"))
            .and_then(|_| trimmed[4..].parse::<u8>().ok())
            .and_then(|n| Self::new(n).ok())
            .ok_or_else(|| ManageError::BadHmacSlot(s.to_owned()))
    }
}

/// Any slot that holds a private key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum KeySlot {
    Ecc(EccSlot),
    Rsa(RsaSlot),
    Hmac(HmacSlot),
}

impl KeySlot {
    /// Slot byte on the wire.
    pub fn device_slot(self) -> u8 {
        match self {
            KeySlot::Ecc(slot) => slot.device_slot(),
            KeySlot::Rsa(slot) => slot.device_slot(),
            KeySlot::Hmac(slot) => slot.device_slot(),
        }
    }
}

impl From<Slot> for KeySlot {
    fn from(slot: Slot) -> Self {
        match slot {
            Slot::Ecc(slot) => KeySlot::Ecc(slot),
            Slot::Rsa(slot) => KeySlot::Rsa(slot),
        }
    }
}

impl From<EccSlot> for KeySlot {
    fn from(slot: EccSlot) -> Self {
        KeySlot::Ecc(slot)
    }
}

impl From<RsaSlot> for KeySlot {
    fn from(slot: RsaSlot) -> Self {
        KeySlot::Rsa(slot)
    }
}

impl From<HmacSlot> for KeySlot {
    fn from(slot: HmacSlot) -> Self {
        KeySlot::Hmac(slot)
    }
}

impl fmt::Display for KeySlot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            KeySlot::Ecc(slot) => slot.fmt(f),
            KeySlot::Rsa(slot) => slot.fmt(f),
            KeySlot::Hmac(slot) => slot.fmt(f),
        }
    }
}

impl FromStr for KeySlot {
    type Err = IdentityError;

    /// Accepts `ECC3`, a bare `3` (an ECC slot), `RSA1` or `HMAC1`.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        if let Ok(slot) = s.parse::<HmacSlot>() {
            return Ok(KeySlot::Hmac(slot));
        }
        s.parse::<Slot>().map(KeySlot::from)
    }
}

/// The label of a button slot; `None` when it has none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SlotLabel {
    pub slot: ButtonSlot,
    pub label: Option<String>,
}

/// The label of an RSA or ECC key slot; `None` when it has none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyLabel {
    pub slot: Slot,
    pub label: Option<String>,
}

/// What to type after a field: nothing, Tab or Return.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum KeyAfter {
    Nothing = 0,
    Tab = 1,
    Return = 2,
}

/// Second factor typed by a button slot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum TwoFactor {
    /// TOTP, as Google Authenticator; set the secret with
    /// [`SlotField::TotpSecret`].
    Totp = b'g',
    YubicoOtp = b'y',
    U2f = b'u',
}

/// One field of a button slot. The firmware types URL, username, password
/// and second factor in that order when the button is pressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlotField<'a> {
    /// Up to [`MAX_LABEL_LEN`] bytes; empty clears it.
    Label(&'a str),
    /// Up to [`MAX_FIELD_LEN`] bytes, as are username and password.
    Url(&'a str),
    Username(&'a str),
    Password(&'a str),
    /// Seconds (0 to 9) of delay 1, 2 or 3 as numbered in the OnlyKey app.
    Delay1(u8),
    Delay2(u8),
    Delay3(u8),
    TabBeforeUsername(bool),
    AfterUsername(KeyAfter),
    AfterPassword(KeyAfter),
    TabBeforeOtp(bool),
    AfterOtp(KeyAfter),
    TwoFactor(TwoFactor),
    /// The raw TOTP secret, up to [`MAX_FIELD_LEN`] bytes; see
    /// [`totp_secret_from_base32`]. Also sets the second factor to TOTP.
    TotpSecret(&'a [u8]),
    /// Typing speed for this slot, 1 (slowest) to 10.
    TypeSpeed(u8),
}

impl SlotField<'_> {
    /// The `MessageField` code of the Python client.
    fn code(&self) -> u8 {
        match self {
            SlotField::Label(_) => 1,
            SlotField::Username(_) => 2,
            SlotField::AfterUsername(_) => 16,
            SlotField::Delay2(_) => 4,
            SlotField::Password(_) => 5,
            SlotField::AfterPassword(_) => 3,
            SlotField::Delay3(_) => 7,
            SlotField::TwoFactor(_) => 8,
            SlotField::TotpSecret(_) => 9,
            SlotField::TypeSpeed(_) => 13,
            SlotField::Url(_) => 15,
            SlotField::Delay1(_) => 17,
            SlotField::TabBeforeUsername(_) => 18,
            SlotField::TabBeforeOtp(_) => 19,
            SlotField::AfterOtp(_) => 6,
        }
    }

    fn value(&self) -> Result<Zeroizing<Vec<u8>>, ManageError> {
        let value = match *self {
            SlotField::Label(s) => text_value("label", s, MAX_LABEL_LEN)?,
            SlotField::Url(s) => text_value("URL", s, MAX_FIELD_LEN)?,
            SlotField::Username(s) => text_value("username", s, MAX_FIELD_LEN)?,
            SlotField::Password(s) => text_value("password", s, MAX_FIELD_LEN)?,
            SlotField::TotpSecret(secret) => {
                check_len("TOTP secret", secret.len(), MAX_FIELD_LEN)?;
                // The firmware ends the value at the first four zero bytes,
                // and the report's padding supplies them after a trailing zero.
                if secret.last() == Some(&0) || secret.windows(4).any(|w| w == [0; 4]) {
                    return Err(ManageError::ZeroByte("TOTP secret"));
                }
                secret.to_vec()
            }
            SlotField::Delay1(s) | SlotField::Delay2(s) | SlotField::Delay3(s) => {
                vec![in_range("delay", s, 0, 9)?]
            }
            SlotField::TabBeforeUsername(on) | SlotField::TabBeforeOtp(on) => vec![u8::from(on)],
            SlotField::AfterUsername(k) | SlotField::AfterPassword(k) | SlotField::AfterOtp(k) => {
                vec![k as u8]
            }
            SlotField::TwoFactor(kind) => vec![kind as u8],
            SlotField::TypeSpeed(speed) => vec![in_range("typing speed", speed, 1, 10)?],
        };
        Ok(Zeroizing::new(value))
    }
}

/// `secret` padded to the 20 bytes of a YubiKey-style frame, refused if it
/// is longer or if the firmware would read it as a wipe: it wipes the slot
/// when the first five key bytes are zero (`process_setreport`).
fn hmac_frame_key(secret: &[u8]) -> Result<Zeroizing<[u8; HMAC_FRAME_KEY_LEN]>, ManageError> {
    check_len(
        "HMAC key (firmware 3.1.0 and later)",
        secret.len(),
        HMAC_FRAME_KEY_LEN,
    )?;
    let mut key = Zeroizing::new([0u8; HMAC_FRAME_KEY_LEN]);
    key[..secret.len()].copy_from_slice(secret);
    if key[..5].iter().all(|&b| b == 0) {
        return Err(ManageError::HmacKeyLooksLikeWipe);
    }
    Ok(key)
}

fn check_len(what: &'static str, len: usize, max: usize) -> Result<(), ManageError> {
    if len > max {
        Err(ManageError::TooLong { what, len, max })
    } else {
        Ok(())
    }
}

fn text_value(what: &'static str, s: &str, max: usize) -> Result<Vec<u8>, ManageError> {
    check_len(what, s.len(), max)?;
    if s.contains('\0') {
        return Err(ManageError::ZeroByte(what));
    }
    Ok(s.as_bytes().to_vec())
}

fn in_range(what: &'static str, value: u8, min: u8, max: u8) -> Result<u8, ManageError> {
    if (min..=max).contains(&value) {
        Ok(value)
    } else {
        Err(ManageError::OutOfRange {
            what,
            value,
            min,
            max,
        })
    }
}

/// How a stored or derived key confirms a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum UserInput {
    /// The three-digit challenge must be entered (the default).
    ChallengeCode = 0,
    /// Any button press confirms.
    ButtonPress = 1,
    /// Nothing to confirm. Always accepted for
    /// [`Setting::WebDeriveInput`]; for the other two only by firmware built
    /// with `OK_ALLOW_NO_PRESS`, and refused with "Error unsupported user
    /// input mode" otherwise.
    None = 2,
}

/// What a factory wipe erases; see [`Setting::WipeMode`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WipeMode {
    /// Slots and keys only (the default).
    SensitiveDataOnly = 1,
    /// The whole device, firmware included; it must be reloaded afterwards.
    FullWipe = 2,
}

/// What the second profile is; see [`Setting::SecondProfile`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum SecondProfile {
    Standard = 1,
    PlausibleDeniability = 2,
}

/// Which web apps may use the token's keys over FIDO2; see
/// [`Setting::WebCryptPolicy`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum WebCryptPolicy {
    /// Only keys the token derives for the web app.
    DerivedOnly = 0,
    /// Also the stored keys, for PGP (the firmware's behaviour until the
    /// policy is first written, as in v3.0.4).
    AllowStoredPgp = 1,
    /// None: the FIDO2 extension that serves them is off.
    Disabled = 2,
}

/// A device-wide setting. Several can only be changed in config mode, and
/// [`Setting::WipeMode`], [`Setting::SecondProfile`] and locking the backup
/// key only during first-use setup or not at all afterwards.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Setting {
    /// Minutes of inactivity before the token locks; 0 disables it.
    IdleTimeout(u8),
    WipeMode(WipeMode),
    /// Default typing speed, 1 (slowest) to 10.
    TypeSpeed(u8),
    /// Keyboard layout, 1 (US English) to 28, as numbered in the OnlyKey
    /// documentation.
    KeyboardLayout(u8),
    /// Lock the backup key so it cannot be replaced. This cannot be undone
    /// short of a factory reset.
    LockBackupKey,
    /// Let the backup key be replaced later (the default). Only accepted
    /// before the first PIN is set.
    PermitBackupKeyChanges,
    DerivedKeyInput(UserInput),
    StoredKeyInput(UserInput),
    /// How the user confirms a request for a key the token derives from its
    /// web derivation key: the derived X-Wing key here, and the keys web
    /// apps derive over FIDO2. Unlike the other two, button press is the
    /// default.
    WebDeriveInput(UserInput),
    SecondProfile(SecondProfile),
    /// LED brightness, 1 to 10.
    LedBrightness(u8),
    /// The button slot that locks the token, or `None` for none.
    LockButton(Option<ButtonSlot>),
    /// Whether HMAC challenge-response needs a button press.
    HmacNeedsPress(bool),
    /// Let slots type modifier keys; while it is on, slot fields can only
    /// be changed in config mode.
    SysadminMode(bool),
    /// Touch sensitivity, 2 (most sensitive) to 100. The OnlyKey
    /// documentation advises against values below 5.
    TouchSense(u8),
    /// Which web apps may use the token's keys over FIDO2. Firmware 3.1.0
    /// or later.
    WebCryptPolicy(WebCryptPolicy),
}

impl Setting {
    /// Slot byte, field code and value byte.
    fn encode(self) -> Result<(u8, u8, u8), ManageError> {
        Ok(match self {
            Setting::IdleTimeout(minutes) => (1, 11, minutes),
            Setting::WipeMode(mode) => (1, 12, mode as u8),
            // The firmware keeps a speed per slot; slot 0 is the default.
            Setting::TypeSpeed(speed) => (0, 13, in_range("typing speed", speed, 1, 10)?),
            Setting::KeyboardLayout(layout) => (1, 14, in_range("keyboard layout", layout, 1, 28)?),
            Setting::LockBackupKey => (1, 20, 1),
            Setting::PermitBackupKeyChanges => (1, 20, 0),
            Setting::DerivedKeyInput(input) => (1, 21, input as u8),
            Setting::StoredKeyInput(input) => (1, 22, input as u8),
            Setting::SecondProfile(mode) => (1, 23, mode as u8),
            Setting::LedBrightness(level) => (1, 24, in_range("LED brightness", level, 1, 10)?),
            Setting::LockButton(slot) => (1, 25, slot.map_or(0, ButtonSlot::number)),
            Setting::HmacNeedsPress(press) => (1, 26, u8::from(!press)),
            Setting::SysadminMode(on) => (1, 27, u8::from(on)),
            Setting::TouchSense(level) => (1, 28, in_range("touch sensitivity", level, 2, 100)?),
            Setting::WebDeriveInput(input) => (1, 30, input as u8),
            Setting::WebCryptPolicy(policy) => (1, 31, policy as u8),
        })
    }
}

/// The kind of key an ECC slot holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum EccKeyType {
    /// Ed25519 for signing, X25519 for decryption; the same 32-byte seed.
    Ed25519 = 1,
    NistP256 = 2,
    Secp256k1 = 3,
    /// X25519, for decryption only: the firmware cannot sign with it. The
    /// firmware keeps the scalar big-endian, the byte order of an OpenPGP
    /// Curve25519 key, and so reversed from RFC 7748 (see
    /// [`curve25519_from_rfc7748`]).
    Curve25519 = 4,
}

/// The 32 bytes the firmware stores for the X25519 private key `key`, given
/// as RFC 7748, WireGuard, age and libsodium write it (little-endian):
/// clamped, as X25519 uses it, and reversed. The firmware does not clamp
/// a Curve25519 key itself, so an unclamped one would decrypt as some other
/// key.
pub fn curve25519_from_rfc7748(key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut stored = Zeroizing::new(*key);
    stored.reverse();
    clamp_curve25519(&mut stored);
    stored
}

/// Clamp a big-endian X25519 scalar as RFC 7748 does: the three low bits
/// cleared, the top bit cleared and the next one set. This is what the
/// firmware does to a Curve25519 key it generates.
fn clamp_curve25519(stored: &mut [u8; 32]) {
    stored[31] &= 0xF8;
    stored[0] = (stored[0] & 0x7F) | 0x40;
}

impl From<Curve> for EccKeyType {
    fn from(curve: Curve) -> Self {
        match curve {
            Curve::Ed25519 => EccKeyType::Ed25519,
            Curve::NistP256 => EccKeyType::NistP256,
        }
    }
}

/// What a stored key may be used for, combined with `|`. The firmware
/// refuses to sign with a key that lacks [`KeyUsage::SIGN`], so a key for
/// okagent needs it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KeyUsage(u8);

impl KeyUsage {
    pub const NONE: KeyUsage = KeyUsage(0);
    pub const DECRYPT: KeyUsage = KeyUsage(0x20);
    pub const SIGN: KeyUsage = KeyUsage(0x40);
    /// The key that encrypts backups; it decrypts them too. Only one key
    /// can be the backup key.
    pub const BACKUP: KeyUsage = KeyUsage(0x80 | 0x20);

    pub fn bits(self) -> u8 {
        self.0
    }
}

impl BitOr for KeyUsage {
    type Output = KeyUsage;

    fn bitor(self, rhs: KeyUsage) -> KeyUsage {
        KeyUsage(self.0 | rhs.0)
    }
}

/// A request report whose payload starts at byte 7, after a slot and a
/// field (or key type) byte. Wiped on drop, since it may carry a secret.
fn field_report(
    op: Opcode,
    slot: u8,
    field: u8,
    value: &[u8],
) -> Result<Zeroizing<Report>, DeviceError> {
    Ok(Zeroizing::new(protocol::encode_report(
        op,
        Some(slot),
        Some(field),
        value,
    )?))
}

/// The wire number of a key slot's label: RSA1 to RSA4 are 25 to 28 and
/// ECC1 to ECC16 are 29 to 44.
fn key_label_number(slot: Slot) -> u8 {
    match slot {
        Slot::Rsa(slot) => 24 + slot.number(),
        Slot::Ecc(slot) => 28 + slot.number(),
    }
}

fn key_label_slot(number: u8) -> Option<Slot> {
    match number {
        25..=28 => RsaSlot::new(number - 24).ok().map(Slot::Rsa),
        29..=44 => EccSlot::new(number - 28).ok().map(Slot::Ecc),
        _ => None,
    }
}

/// The label in a label report: `number | '|' | 16 bytes`. Short labels
/// end in zeros; a slot never written reads as `0xFF`. Only the first 18
/// bytes are the firmware's; the rest is left over from earlier replies.
fn parse_label(report: &Report) -> Option<(u8, Option<String>)> {
    if report[1] != b'|' {
        return None;
    }
    let field = &report[2..2 + MAX_LABEL_LEN];
    let end = field
        .iter()
        .position(|&b| b == 0 || b == 0xFF)
        .unwrap_or(field.len());
    let label = String::from_utf8_lossy(&field[..end]).trim().to_owned();
    Some((report[0], (!label.is_empty()).then_some(label)))
}

/// The public half of the key in an ECC or RSA slot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoredPublicKey {
    /// A key SSH can use: ed25519, nistp256 or RSA.
    Ssh(RawPublicKey),
    /// A secp256k1 key, which SSH has no algorithm for: `X || Y`.
    Secp256k1([u8; 64]),
    /// A Curve25519 key, for decryption: its X25519 public key (RFC 7748
    /// byte order).
    Curve25519([u8; 32]),
    /// An ML-KEM-768 key (1184 bytes), for [`crate::decrypt`].
    MlKem768(Vec<u8>),
    /// An X-Wing key (1216 bytes), for [`crate::decrypt`].
    XWing(Vec<u8>),
    /// A composite post-quantum OpenPGP key in an RSA slot (see
    /// [`crate::pqc`]). The token gives no public key for it: its public
    /// keys come from the seeds it was loaded with.
    CompositePqc,
}

/// The firmware's answer to a public key request on a slot holding a
/// composite post-quantum key (okcrypto.cpp `okcrypto_getpubkey`).
const COMPOSITE_PUBKEY_ERROR: &str = "Error use OKGETPUBKEY PQC for composite keys";

/// Reports in the reply for an ML-KEM-768 or X-Wing public key.
const KEM_KEY_REPORTS: usize = crate::decrypt::XWING_PUBLIC_KEY_LEN / REPORT_SIZE;

/// An ML-KEM-768 or X-Wing key from all 19 reports of its reply.
fn kem_public_key(reports: &[Report]) -> StoredPublicKey {
    let mut bytes = reports.concat();
    match crate::decrypt::kem_kind_of_reply(&bytes) {
        KemKind::MlKem768 => {
            bytes.truncate(crate::decrypt::MLKEM768_PUBLIC_KEY_LEN);
            StoredPublicKey::MlKem768(bytes)
        }
        KemKind::XWing => StoredPublicKey::XWing(bytes),
    }
}

/// Whether a firmware error means the slot holds no key: "Error no ECC
/// Private Key set in this slot", its RSA twin, or the older "Error no key
/// set in this slot".
fn is_empty_slot_error(error: &DeviceError) -> bool {
    matches!(error, DeviceError::Firmware(text)
        if text.starts_with("Error no ") && text.ends_with("set in this slot"))
}

/// Decode a TOTP secret as shown by websites: RFC 4648 base32, case and
/// spaces ignored, padding optional.
pub fn totp_secret_from_base32(s: &str) -> Result<Zeroizing<Vec<u8>>, ManageError> {
    let mut out = Zeroizing::new(Vec::with_capacity(s.len() * 5 / 8));
    let (mut buffer, mut bits) = (0u32, 0u32);
    for (position, c) in s.chars().filter(|c| !c.is_whitespace()).enumerate() {
        let value = match c.to_ascii_uppercase() {
            c @ 'A'..='Z' => c as u32 - 'A' as u32,
            c @ '2'..='7' => c as u32 - '2' as u32 + 26,
            '=' => break,
            _ => {
                return Err(ManageError::Base32 {
                    position: position + 1,
                });
            }
        };
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    Ok(out)
}

impl<T: HidTransport> OnlyKey<T> {
    /// The public key in a stored slot, whatever kind it is, or `None` when
    /// the slot is empty. Unlike [`OnlyKey::public_key`] this needs no
    /// identity and no curve: the reply's shape says which key it is. The
    /// token blinks for each empty slot it is asked about.
    pub fn stored_public_key(
        &mut self,
        slot: Slot,
    ) -> Result<Option<StoredPublicKey>, DeviceError> {
        self.require_unlocked()?;
        // The firmware reads an RSA slot only when the tag byte is 0, and
        // ignores the tag and the hash for an ECC slot.
        self.write_reports(&[protocol::getpubkey_report(slot.device_slot(), 0, &[0; 32])])?;
        let timeout = self.timeouts().pubkey;
        let reply = match slot {
            Slot::Rsa(_) => self.await_data_all(timeout).and_then(|modulus| {
                if RSA_LENGTHS.contains(&modulus.len()) {
                    Ok(StoredPublicKey::Ssh(RawPublicKey::Rsa(modulus)))
                } else {
                    Err(DeviceError::RsaLength(modulus.len()))
                }
            }),
            Slot::Ecc(_) => self.await_data(timeout).and_then(|report| {
                match protocol::pubkey_report_curve(&report) {
                    Curve::Ed25519 => self.ed25519_or_curve25519(slot, &report),
                    // P-256 and secp256k1 replies look alike; only a point
                    // on P-256 is a P-256 key.
                    Curve::NistP256 => {
                        let mut sec1 = [0x04; 65];
                        sec1[1..].copy_from_slice(&report);
                        if p256::PublicKey::from_sec1_bytes(&sec1).is_ok() {
                            return Ok(StoredPublicKey::Ssh(RawPublicKey::NistP256(report)));
                        }
                        // A KEM key's reply goes on for more reports;
                        // waiting for them costs only this rarer case.
                        let gap = self.timeouts().gap;
                        let mut reports = vec![report];
                        while reports.len() < KEM_KEY_REPORTS {
                            match self.await_data(gap) {
                                Ok(next) => reports.push(next),
                                Err(DeviceError::NoResponse(_)) => break,
                                Err(e) => return Err(e),
                            }
                        }
                        match reports.len() {
                            1 => Ok(StoredPublicKey::Secp256k1(report)),
                            KEM_KEY_REPORTS => Ok(kem_public_key(&reports)),
                            n => Err(DeviceError::Firmware(format!(
                                "public key reply of {n} reports is no key the OnlyKey holds"
                            ))),
                        }
                    }
                }
            }),
        };
        match reply {
            Ok(key) => Ok(Some(key)),
            Err(e) if is_empty_slot_error(&e) => Ok(None),
            Err(DeviceError::Firmware(text)) if text.starts_with(COMPOSITE_PUBKEY_ERROR) => {
                Ok(Some(StoredPublicKey::CompositePqc))
            }
            Err(e) => Err(e),
        }
    }

    /// Tell an Ed25519 slot from a Curve25519 one, whose 32-byte public keys
    /// look alike. Asked with key type 4 in the tag byte, the firmware gives
    /// an Ed25519 slot's seed as an X25519 key instead, a different public
    /// key; a Curve25519 slot answers as before.
    fn ed25519_or_curve25519(
        &mut self,
        slot: Slot,
        report: &Report,
    ) -> Result<StoredPublicKey, DeviceError> {
        let RawPublicKey::Ed25519(first) = protocol::parse_pubkey_report(Curve::Ed25519, report)
        else {
            unreachable!("an Ed25519 reply is an Ed25519 key");
        };
        self.write_reports(&[protocol::getpubkey_report(
            slot.device_slot(),
            EccKeyType::Curve25519 as u8,
            &[0; 32],
        )])?;
        let timeout = self.timeouts().pubkey;
        let again = self.await_data(timeout)?;
        Ok(if again[..32] == first {
            StoredPublicKey::Curve25519(first)
        } else {
            StoredPublicKey::Ssh(RawPublicKey::Ed25519(first))
        })
    }

    /// The labels of the twelve button slots, in wire order (1a to 6a, then
    /// 1b to 6b). With the second profile active the firmware answers for
    /// that profile's slots.
    pub fn slot_labels(&mut self) -> Result<Vec<SlotLabel>, DeviceError> {
        self.write_reports(&[protocol::encode_report(Opcode::GetLabels, None, None, &[])?])?;
        let timeout = self.timeouts().pubkey;
        let reports = self.await_reports(timeout, usize::from(ButtonSlot::MAX))?;
        Ok(reports
            .iter()
            .filter_map(parse_label)
            .filter_map(|(number, label)| {
                // Slots 10 to 12 are sent as 16 to 18, sparing the bytes of
                // newline and carriage return.
                let number = if number >= 16 { number - 6 } else { number };
                let slot = ButtonSlot::new(number).ok()?;
                Some(SlotLabel { slot, label })
            })
            .collect())
    }

    /// The labels of RSA1 to RSA4 and ECC1 to ECC16.
    pub fn key_labels(&mut self) -> Result<Vec<KeyLabel>, DeviceError> {
        self.write_reports(&[protocol::encode_report(
            Opcode::GetLabels,
            Some(KEY_LABELS),
            None,
            &[],
        )?])?;
        let timeout = self.timeouts().pubkey;
        let count = usize::from(RsaSlot::MAX + EccSlot::MAX);
        let reports = self.await_reports(timeout, count)?;
        Ok(reports
            .iter()
            .filter_map(parse_label)
            .filter_map(|(number, label)| {
                Some(KeyLabel {
                    slot: key_label_slot(number)?,
                    label,
                })
            })
            .collect())
    }

    /// Set one field of a button slot. Returns the firmware's confirmation.
    pub fn set_slot_field(
        &mut self,
        slot: ButtonSlot,
        field: &SlotField,
    ) -> Result<String, DeviceError> {
        let report = field_report(
            Opcode::SetSlot,
            slot.number(),
            field.code(),
            &field.value()?,
        )?;
        tracing::debug!(%slot, field = field.code(), "setting slot field");
        self.write_reports(&[*report])?;
        let timeout = self.timeouts().pubkey;
        self.await_confirmation(timeout)
    }

    /// Erase every field of a button slot.
    pub fn wipe_slot(&mut self, slot: ButtonSlot) -> Result<(), DeviceError> {
        self.write_reports(&[protocol::encode_report(
            Opcode::WipeSlot,
            Some(slot.number()),
            None,
            &[],
        )?])?;
        let timeout = self.timeouts().pubkey;
        self.await_confirmations(timeout).map(drop)
    }

    /// Set the label of an RSA or ECC key slot; an empty label clears it.
    pub fn set_key_label(&mut self, slot: Slot, label: &str) -> Result<String, DeviceError> {
        let value = text_value("label", label, MAX_LABEL_LEN)?;
        let report = field_report(Opcode::SetSlot, key_label_number(slot), 1, &value)?;
        self.write_reports(&[*report])?;
        let timeout = self.timeouts().pubkey;
        self.await_confirmation(timeout)
    }

    /// Change a device-wide setting. Returns the firmware's confirmation;
    /// [`Setting::SecondProfile`], which the firmware accepts silently,
    /// returns an empty string.
    pub fn apply_setting(&mut self, setting: Setting) -> Result<String, DeviceError> {
        let (slot, field, value) = setting.encode()?;
        tracing::debug!(?setting, "applying setting");
        self.write_reports(&[*field_report(Opcode::SetSlot, slot, field, &[value])?])?;
        let timeout = self.timeouts().pubkey;
        match self.await_confirmation(timeout) {
            Err(DeviceError::NoResponse(_)) if matches!(setting, Setting::SecondProfile(_)) => {
                Ok(String::new())
            }
            other => other,
        }
    }

    /// Store a 32-byte ECC private key (an Ed25519 seed, a P-256 or
    /// secp256k1 scalar, or a big-endian Curve25519 scalar, which is clamped
    /// first) in `slot`, replacing what it holds. Needs config mode.
    pub fn set_ecc_key(
        &mut self,
        slot: EccSlot,
        kind: EccKeyType,
        usage: KeyUsage,
        secret: &[u8; 32],
    ) -> Result<String, DeviceError> {
        let mut secret = Zeroizing::new(*secret);
        if kind == EccKeyType::Curve25519 {
            clamp_curve25519(&mut secret);
        }
        if secret.starts_with(&GENERATE_MARKER) {
            return Err(ManageError::GenerateMarker.into());
        }
        self.write_ecc_slot(slot, kind, usage, &secret)
    }

    /// Have the token generate a fresh key in `slot`, replacing what it
    /// holds. The private key never leaves the device. Needs config mode.
    pub fn generate_ecc_key(
        &mut self,
        slot: EccSlot,
        kind: EccKeyType,
        usage: KeyUsage,
    ) -> Result<String, DeviceError> {
        self.write_ecc_slot(slot, kind, usage, &[0xFF; 32])
    }

    fn write_ecc_slot(
        &mut self,
        slot: EccSlot,
        kind: EccKeyType,
        usage: KeyUsage,
        payload: &[u8; 32],
    ) -> Result<String, DeviceError> {
        let key_type = kind as u8 | usage.bits();
        tracing::debug!(%slot, key_type, "writing ECC key");
        let report = field_report(Opcode::SetPriv, slot.device_slot(), key_type, payload)?;
        self.write_reports(&[*report])?;
        let timeout = self.timeouts().sign;
        self.await_confirmation(timeout)
    }

    /// Store an RSA private key, given as its primes `p || q` (256 bytes for
    /// RSA-2048, 512 for RSA-4096), in `slot`. Needs config mode.
    pub fn set_rsa_key(
        &mut self,
        slot: RsaSlot,
        usage: KeyUsage,
        p_and_q: &[u8],
    ) -> Result<String, DeviceError> {
        // The type's low bits are the key size in units of 1024 bits.
        let size = match p_and_q.len() {
            256 => 2,
            512 => 4,
            len => return Err(ManageError::RsaKeyLength(len).into()),
        };
        let key_type = size | usage.bits();
        tracing::debug!(%slot, key_type, "writing RSA key");
        // Every report repeats slot and type, then the next 57 bytes.
        let reports = p_and_q
            .chunks(CHUNK_SIZE)
            .map(|chunk| field_report(Opcode::SetPriv, slot.device_slot(), key_type, chunk))
            .collect::<Result<Vec<_>, _>>()?;
        for report in &reports {
            self.write_reports(&[**report])?;
        }
        let timeout = self.timeouts().sign;
        self.await_confirmation(timeout)
    }

    /// Store an HMAC-SHA1 challenge-response key (usually 20 bytes) in
    /// `slot`. Needs config mode.
    ///
    /// The key goes first as `OKSETPRIV`, which firmware before 3.1.0
    /// stores. Firmware 3.1.0 refuses that with "Error cannot set key in
    /// reserved slot (117-132)", and only once it is in config mode, so the
    /// refusal also shows the token is ready for the second try: the key as
    /// a YubiKey-style configuration frame (as `ykpersonalize` writes one)
    /// in feature reports on the keyboard interface, which the transport
    /// must reach (see [`HidTransport::write_feature`]). That way holds at
    /// most [`HMAC_FRAME_KEY_LEN`] bytes and cannot store a key whose first
    /// five bytes are zero (the firmware reads that as a wipe), and the
    /// firmware also turns off the button press for challenges to the slot
    /// ([`Setting::HmacNeedsPress`] turns it back on, for both slots).
    pub fn set_hmac_key(&mut self, slot: HmacSlot, secret: &[u8]) -> Result<String, DeviceError> {
        if secret.is_empty() {
            return Err(ManageError::EmptyKey.into());
        }
        check_len("HMAC key", secret.len(), MAX_HMAC_KEY_LEN)?;
        if secret.starts_with(&GENERATE_MARKER) {
            return Err(ManageError::GenerateMarker.into());
        }
        // Firmware known to need a frame gets a key the frame cannot hold
        // refused before anything is sent.
        let newer = self
            .firmware_version()
            .and_then(protocol::firmware_version_numbers)
            .is_some_and(|v| v >= HMAC_FRAME_FIRMWARE);
        if newer {
            hmac_frame_key(secret)?;
        }
        let report = field_report(Opcode::SetPriv, slot.device_slot(), HMAC_KEY_TYPE, secret)?;
        self.write_reports(&[*report])?;
        let timeout = self.timeouts().sign;
        match self.await_confirmation(timeout) {
            Err(DeviceError::Firmware(text)) if text.contains("reserved slot") => {
                tracing::debug!(%slot, "OKSETPRIV refused; writing the key as a YubiKey frame");
                self.write_hmac_frame(slot, secret)
            }
            other => other,
        }
    }

    /// Write `secret` into `slot` as a YubiKey configuration frame on the
    /// keyboard interface, the way ykpers does: reset the exchange, then
    /// send each of the ten parts once the write flag is clear, and wait
    /// for the flag to clear again while the firmware stores the key. The
    /// firmware then confirms on the command interface, as for
    /// `OKSETPRIV`.
    fn write_hmac_frame(&mut self, slot: HmacSlot, secret: &[u8]) -> Result<String, DeviceError> {
        let key = hmac_frame_key(secret)?;
        let reports = hmac_frame::hmac_key_reports(slot.config_command(), &key);
        // Clears a frame half sent earlier, which the firmware would
        // otherwise complete with this one.
        self.transport_mut().write_feature(&hmac_frame::RESET)?;
        self.transport_mut().read_feature()?;
        let ready = self.timeouts().pubkey;
        for report in reports.iter() {
            self.await_write_flag_clear(ready)?;
            self.transport_mut().write_feature(report)?;
        }
        // The first read hands the last part over and sets the flag until
        // the key is stored; a frame the firmware refuses leaves it set.
        let stored = self.timeouts().sign;
        self.await_write_flag_clear(stored)?;
        let timeout = self.timeouts().pubkey;
        self.await_confirmation(timeout)
    }

    /// Read the keyboard interface's status until its write flag is clear.
    fn await_write_flag_clear(&mut self, timeout: Duration) -> Result<(), DeviceError> {
        let deadline = Instant::now() + timeout;
        let pause = self.timeouts().poll.min(Duration::from_millis(10));
        loop {
            let status = self.transport_mut().read_feature()?;
            if status[hmac_frame::STATUS_FLAGS] & hmac_frame::WRITE_PENDING == 0 {
                return Ok(());
            }
            if Instant::now() >= deadline {
                tracing::debug!(status = %hex::encode(status), "write flag stayed set");
                return Err(ManageError::HmacFrameRefused.into());
            }
            std::thread::sleep(pause);
        }
    }

    /// Erase the key in `slot`. Needs config mode.
    pub fn wipe_key(&mut self, slot: KeySlot) -> Result<String, DeviceError> {
        tracing::debug!(%slot, "wiping key");
        self.write_reports(&[*field_report(Opcode::WipePriv, slot.device_slot(), 0, &[])?])?;
        let timeout = self.timeouts().sign;
        self.await_confirmation(timeout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::Timeouts;
    use crate::protocol::DeviceStatus;
    use crate::transport::FeatureReport;
    use crate::transport::fake::{ScriptedTransport, Step};

    fn goldens() -> serde_json::Value {
        serde_json::from_str(include_str!("../tests/goldens.json")).unwrap()
    }

    fn frames(name: &str) -> Vec<Report> {
        goldens()["manage_frames"][name]
            .as_array()
            .unwrap_or_else(|| panic!("no golden {name}"))
            .iter()
            .map(|f| {
                hex::decode(f.as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap()
            })
            .collect()
    }

    fn input(name: &str) -> Vec<u8> {
        hex::decode(goldens()["manage_inputs"][name].as_str().unwrap()).unwrap()
    }

    fn text(s: &str) -> Report {
        let mut r = [0u8; 64];
        r[..s.len()].copy_from_slice(s.as_bytes());
        r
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

    fn device(steps: Vec<Step>) -> OnlyKey<ScriptedTransport> {
        let status = DeviceStatus::Unlocked {
            version: "v3.0.4-prodc".into(),
        };
        OnlyKey::from_parts(ScriptedTransport::new(steps), status, fast())
    }

    /// Each request must be written exactly as the Python client writes it,
    /// and is answered with `reply`.
    fn expect(golden: &str, reply: &str) -> Vec<Step> {
        let mut steps: Vec<Step> = frames(golden).into_iter().map(Step::ExpectWrite).collect();
        steps.push(Step::Reply(text(reply)));
        steps
    }

    fn label_report(number: u8, label: &[u8]) -> Report {
        // Stale bytes after the 18 the firmware writes must be ignored.
        let mut r = [0x55u8; 64];
        r[0] = number;
        r[1] = b'|';
        r[2..18].fill(0);
        r[2..2 + label.len()].copy_from_slice(label);
        r
    }

    #[test]
    fn button_slots_parse_and_display() {
        for (s, n) in [("1a", 1), ("6a", 6), ("1b", 7), ("6B", 12), ("8", 8)] {
            let slot: ButtonSlot = s.parse().unwrap();
            assert_eq!(slot.number(), n, "{s}");
        }
        assert_eq!(ButtonSlot::new(11).unwrap().to_string(), "5b");
        assert_eq!(ButtonSlot::new(11).unwrap().button(), 5);
        for bad in ["0", "13", "7a", "1c", "", "a"] {
            assert!(bad.parse::<ButtonSlot>().is_err(), "{bad}");
        }
        assert_eq!("hmac1".parse::<HmacSlot>().unwrap().device_slot(), 130);
        assert_eq!("HMAC2".parse::<HmacSlot>().unwrap().device_slot(), 129);
        assert_eq!(
            "HMAC1".parse::<KeySlot>().unwrap(),
            KeySlot::Hmac(HmacSlot::new(1).unwrap())
        );
        assert_eq!("rsa2".parse::<KeySlot>().unwrap().device_slot(), 2);
        assert_eq!("ECC16".parse::<KeySlot>().unwrap().device_slot(), 116);
    }

    #[test]
    fn slot_fields_match_python() {
        let slot = |s: &str| s.parse::<ButtonSlot>().unwrap();
        let totp = totp_secret_from_base32("jbsw y3dp ehpk 3pxp").unwrap();
        let cases: [(&str, ButtonSlot, SlotField); 7] = [
            ("setslot_2a_label", slot("2a"), SlotField::Label("GitHub")),
            (
                "setslot_1b_url",
                slot("1b"),
                SlotField::Url("https://example.com/login"),
            ),
            (
                "setslot_6b_username",
                slot("6b"),
                SlotField::Username("ferris"),
            ),
            (
                "setslot_3a_password",
                slot("3a"),
                SlotField::Password("hunter2!"),
            ),
            (
                "setslot_1a_2fa_google",
                slot("1a"),
                SlotField::TwoFactor(TwoFactor::Totp),
            ),
            ("setslot_1a_totp", slot("1a"), SlotField::TotpSecret(&totp)),
            ("setslot_4a_typespeed", slot("4a"), SlotField::TypeSpeed(7)),
        ];
        let mut steps = Vec::new();
        for (golden, _, _) in &cases {
            steps.extend(expect(golden, "Successfully set it"));
        }
        steps.extend(frames("wipeslot_5b").into_iter().map(Step::ExpectWrite));
        steps.push(Step::Reply(text("Successfully wiped Label")));
        steps.push(Step::Reply(text("Successfully wiped URL")));
        steps.push(Step::Timeout);
        let mut ok = device(steps);
        for (_, slot, field) in &cases {
            assert_eq!(
                ok.set_slot_field(*slot, field).unwrap(),
                "Successfully set it"
            );
        }
        ok.wipe_slot(slot("5b")).unwrap();
        ok.into_transport().assert_done();
    }

    /// Field 30, recorded from onlykey 1.3.1, with the firmware's replies.
    #[test]
    fn web_derive_input_matches_python() {
        let g = crate::goldens::load();
        let mut steps = Vec::new();
        for name in ["webderivemode_0", "webderivemode_1"] {
            steps.extend(crate::goldens::writes(&g["settings_frames"][name]));
            steps.push(Step::Reply(text(
                "Successfully set web and agent derived key mode",
            )));
        }
        steps.extend(crate::goldens::writes(
            &g["settings_frames"]["webderivemode_0"],
        ));
        steps.push(Step::Reply(text("Error not in config mode")));
        let mut ok = device(steps);
        for input in [UserInput::ChallengeCode, UserInput::ButtonPress] {
            assert_eq!(
                ok.apply_setting(Setting::WebDeriveInput(input)).unwrap(),
                "Successfully set web and agent derived key mode"
            );
        }
        assert!(matches!(
            ok.apply_setting(Setting::WebDeriveInput(UserInput::ChallengeCode)),
            Err(DeviceError::ConfigModeRequired)
        ));
        ok.into_transport().assert_done();
    }

    /// The values onlykey 1.3.1 sends that the first settings goldens lacked.
    #[test]
    fn newer_setting_values_match_python() {
        let g = crate::goldens::load();
        let cases = [
            ("webderivemode_2", Setting::WebDeriveInput(UserInput::None)),
            (
                "sshchallengemode_2",
                Setting::DerivedKeyInput(UserInput::None),
            ),
            (
                "pgpchallengemode_2",
                Setting::StoredKeyInput(UserInput::None),
            ),
            (
                "webcryptpolicy_0",
                Setting::WebCryptPolicy(WebCryptPolicy::DerivedOnly),
            ),
            (
                "webcryptpolicy_1",
                Setting::WebCryptPolicy(WebCryptPolicy::AllowStoredPgp),
            ),
            (
                "webcryptpolicy_2",
                Setting::WebCryptPolicy(WebCryptPolicy::Disabled),
            ),
            ("backupkeymode_0", Setting::PermitBackupKeyChanges),
        ];
        let mut steps = Vec::new();
        for (name, _) in cases {
            steps.extend(crate::goldens::writes(&g["settings_frames"][name]));
            steps.push(Step::Reply(text("Successfully set it")));
        }
        let mut ok = device(steps);
        for (name, setting) in cases {
            assert_eq!(
                ok.apply_setting(setting).unwrap(),
                "Successfully set it",
                "{name}"
            );
        }
        ok.into_transport().assert_done();
    }

    #[test]
    fn key_labels_and_settings_match_python() {
        let mut steps = expect("ecckeylabel_ecc3", "Successfully set Label");
        steps.extend(expect("rsakeylabel_rsa1", "Successfully set Label"));
        let settings = [
            ("idletimeout_30", Setting::IdleTimeout(30)),
            ("wipemode_2", Setting::WipeMode(WipeMode::FullWipe)),
            ("ledbrightness_5", Setting::LedBrightness(5)),
            ("touchsense_12", Setting::TouchSense(12)),
            (
                "storedkeymode_1",
                Setting::StoredKeyInput(UserInput::ButtonPress),
            ),
            (
                "derivedkeymode_1",
                Setting::DerivedKeyInput(UserInput::ButtonPress),
            ),
            ("backupkeymode_1", Setting::LockBackupKey),
            ("keylayout_3", Setting::KeyboardLayout(3)),
            ("sysadminmode_1", Setting::SysadminMode(true)),
            (
                "lockbutton_3",
                Setting::LockButton(Some(ButtonSlot::new(3).unwrap())),
            ),
            ("hmackeymode_1", Setting::HmacNeedsPress(false)),
            ("keytypespeed_global_4", Setting::TypeSpeed(4)),
        ];
        for (golden, _) in &settings {
            steps.extend(expect(golden, "Successfully set it"));
        }
        // The firmware does not answer a second-profile change.
        steps.extend(
            frames("2ndprofilemode_1")
                .into_iter()
                .map(Step::ExpectWrite),
        );
        let mut ok = device(steps);
        ok.set_key_label(Slot::Ecc(EccSlot::new(3).unwrap()), "deploy key")
            .unwrap();
        ok.set_key_label(Slot::Rsa(RsaSlot::new(1).unwrap()), "backup")
            .unwrap();
        for (_, setting) in settings {
            ok.apply_setting(setting).unwrap();
        }
        assert_eq!(
            ok.apply_setting(Setting::SecondProfile(SecondProfile::Standard))
                .unwrap(),
            ""
        );
        ok.into_transport().assert_done();
    }

    #[test]
    fn key_writes_match_python() {
        let ecc: [u8; 32] = input("ecc_hex").try_into().unwrap();
        let mut steps = Vec::new();
        for golden in [
            "setkey_ecc3_ed25519_sign",
            "setkey_ecc16_p256_decrypt",
            "setkey_ecc1_secp256k1_backup",
            "genkey_ecc2_p256_sign",
            "setkey_rsa1_2048_sign",
            "setkey_rsa4_4096_decrypt",
            "wipekey_ecc3",
            "wipekey_rsa2",
            "wipekey_hmac2",
        ] {
            steps.extend(expect(golden, "Successfully set it"));
        }
        let mut ok = device(steps);
        let ecc_slot = |n| EccSlot::new(n).unwrap();
        ok.set_ecc_key(ecc_slot(3), EccKeyType::Ed25519, KeyUsage::SIGN, &ecc)
            .unwrap();
        ok.set_ecc_key(ecc_slot(16), EccKeyType::NistP256, KeyUsage::DECRYPT, &ecc)
            .unwrap();
        ok.set_ecc_key(ecc_slot(1), EccKeyType::Secp256k1, KeyUsage::BACKUP, &ecc)
            .unwrap();
        ok.generate_ecc_key(ecc_slot(2), EccKeyType::NistP256, KeyUsage::SIGN)
            .unwrap();
        ok.set_rsa_key(
            RsaSlot::new(1).unwrap(),
            KeyUsage::SIGN,
            &input("rsa2048_hex"),
        )
        .unwrap();
        ok.set_rsa_key(
            RsaSlot::new(4).unwrap(),
            KeyUsage::DECRYPT,
            &input("rsa4096_hex"),
        )
        .unwrap();
        ok.wipe_key("ECC3".parse().unwrap()).unwrap();
        ok.wipe_key("RSA2".parse().unwrap()).unwrap();
        ok.wipe_key("HMAC2".parse().unwrap()).unwrap();
        ok.into_transport().assert_done();
    }

    #[test]
    fn hmac_key_has_type_nine_and_no_usage() {
        let secret: Vec<u8> = (0x40..0x54).collect();
        let mut want = [0u8; 64];
        want[..7].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0xEF, 130, 9]);
        want[7..27].copy_from_slice(&secret);
        let mut ok = device(vec![
            Step::ExpectWrite(want),
            Step::Reply(text("Successfully set ECC Key")),
        ]);
        ok.set_hmac_key(HmacSlot::new(1).unwrap(), &secret).unwrap();
        ok.into_transport().assert_done();
    }

    fn hmac_goldens() -> serde_json::Value {
        serde_json::from_str(include_str!("../tests/hmac_frames.json")).unwrap()
    }

    /// Feature reports built by tests/record_hmac_frames.py.
    fn hmac_frame_golden(name: &str) -> Vec<FeatureReport> {
        hmac_goldens()["frames"][name]
            .as_array()
            .unwrap_or_else(|| panic!("no golden {name}"))
            .iter()
            .map(|f| {
                hex::decode(f.as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap()
            })
            .collect()
    }

    fn hmac_golden_key(name: &str) -> Vec<u8> {
        hex::decode(hmac_goldens()["keys"][name].as_str().unwrap()).unwrap()
    }

    fn device_on(version: &str, steps: Vec<Step>) -> OnlyKey<ScriptedTransport> {
        let status = DeviceStatus::Unlocked {
            version: version.into(),
        };
        OnlyKey::from_parts(ScriptedTransport::new(steps), status, fast())
    }

    /// YubiKey-style status reports: writes completed so far, and the flags.
    fn yk_status(sequence: u8, flags: u8) -> FeatureReport {
        [0, 2, 2, 3, sequence, 3, 5, flags]
    }

    fn setpriv_hmac(slot: u8, secret: &[u8]) -> Report {
        let mut want = [0u8; 64];
        want[..7].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0xEF, slot, 9]);
        want[7..7 + secret.len()].copy_from_slice(secret);
        want
    }

    /// The exchange firmware 3.1.0 has for an HMAC key: OKSETPRIV refused
    /// for the reserved slot, then the frame on the keyboard interface,
    /// each part sent once the write flag reads clear, and the
    /// confirmation on the command interface.
    fn frame_exchange(device_slot: u8, secret: &[u8], golden: &str) -> Vec<Step> {
        let mut steps = vec![
            Step::ExpectWrite(setpriv_hmac(device_slot, secret)),
            Step::Reply(text("Error cannot set key in reserved slot (117-132)")),
            Step::ExpectFeature(hmac_frame::RESET),
            Step::FeatureReply(yk_status(3, 0)),
        ];
        for (n, part) in hmac_frame_golden(golden).into_iter().enumerate() {
            // A part due while the flag is set waits for it to clear.
            if n == 4 {
                steps.push(Step::FeatureReply(yk_status(3, 0x80)));
            }
            steps.push(Step::FeatureReply(yk_status(3, 0)));
            steps.push(Step::ExpectFeature(part));
        }
        steps.extend([
            Step::FeatureReply(yk_status(3, 0x89)),
            Step::FeatureReply(yk_status(3, 0x89)),
            Step::FeatureReply(yk_status(4, 0)),
            Step::Reply(text("Successfully set ECC Key")),
        ]);
        steps
    }

    #[test]
    fn hmac_key_goes_as_a_yubikey_frame_on_firmware_310() {
        for (slot, device_slot, key, golden) in [
            (1, 130, "key20", "hmac1_key20"),
            (2, 129, "key20", "hmac2_key20"),
            (2, 129, "key10", "hmac2_key10"),
        ] {
            let secret = hmac_golden_key(key);
            let mut ok = device_on("v3.1.0-prodc", frame_exchange(device_slot, &secret, golden));
            let reply = ok.set_hmac_key(HmacSlot::new(slot).unwrap(), &secret);
            assert_eq!(reply.unwrap(), "Successfully set ECC Key", "{golden}");
            ok.into_transport().assert_done();
        }
    }

    #[test]
    fn hmac_slots_map_to_yubikey_commands() {
        // SLOT_CONFIG (1) stores into 130 and SLOT_CONFIG2 (3) into 129.
        for (slot, command) in [(1, 1), (2, 3)] {
            let slot = HmacSlot::new(slot).unwrap();
            assert_eq!(slot.config_command(), command);
            let golden = hmac_frame_golden(&format!("hmac{}_key20", slot.number()));
            assert_eq!(golden[9][1], command);
        }
    }

    #[test]
    fn hmac_key_waits_for_config_mode_before_any_frame() {
        // 3.1.0 checks config mode before the reserved slot, so outside it
        // no frame is sent: the firmware would take one for a challenge.
        let secret = hmac_golden_key("key20");
        let mut ok = device_on(
            "v3.1.0-prodc",
            vec![
                Step::ExpectWrite(setpriv_hmac(130, &secret)),
                Step::Reply(text("Error not in config mode")),
            ],
        );
        let err = ok.set_hmac_key(HmacSlot::new(1).unwrap(), &secret);
        assert!(matches!(err, Err(DeviceError::ConfigModeRequired)));
        ok.into_transport().assert_done();
    }

    #[test]
    fn refused_hmac_frame_is_reported() {
        // A frame failing check_crc leaves the write flag set.
        let secret = hmac_golden_key("key20");
        let mut steps = frame_exchange(130, &secret, "hmac1_key20");
        steps.truncate(steps.len() - 4);
        steps.extend(std::iter::repeat_n(
            Step::FeatureReply(yk_status(3, 0x89)),
            500,
        ));
        let mut ok = device_on("v3.1.0-prodc", steps);
        let err = ok.set_hmac_key(HmacSlot::new(1).unwrap(), &secret);
        assert!(matches!(
            err,
            Err(DeviceError::Manage(ManageError::HmacFrameRefused))
        ));
    }

    #[test]
    fn hmac_keys_a_frame_cannot_hold_are_refused_before_sending() {
        let mut ok = device_on("v3.1.0-prodc", vec![]);
        let slot = HmacSlot::new(2).unwrap();
        assert!(matches!(
            ok.set_hmac_key(slot, &[1; 21]),
            Err(DeviceError::Manage(ManageError::TooLong { max: 20, .. }))
        ));
        let mut wipe = [7u8; 20];
        wipe[..5].fill(0);
        assert!(matches!(
            ok.set_hmac_key(slot, &wipe),
            Err(DeviceError::Manage(ManageError::HmacKeyLooksLikeWipe))
        ));
        assert!(matches!(
            ok.set_hmac_key(slot, &[0, 0, 0]),
            Err(DeviceError::Manage(ManageError::HmacKeyLooksLikeWipe))
        ));
        ok.into_transport().assert_done();
    }

    #[test]
    fn older_firmware_takes_hmac_keys_over_setpriv() {
        // Up to 32 bytes, and no frame.
        let secret = [0x11u8; 32];
        let mut ok = device_on(
            "v3.0.4-prodc",
            vec![
                Step::ExpectWrite(setpriv_hmac(129, &secret)),
                Step::Reply(text("Successfully set ECC Key")),
            ],
        );
        ok.set_hmac_key(HmacSlot::new(2).unwrap(), &secret).unwrap();
        ok.into_transport().assert_done();
    }

    #[test]
    fn hmac_wipe_is_okwipepriv_on_firmware_310_too() {
        // OKWIPEPRIV has no reserved-slot check in 3.1.0.
        let mut ok = device_on(
            "v3.1.0-prodc",
            expect("wipekey_hmac2", "Successfully wiped ECC Key"),
        );
        ok.wipe_key("HMAC2".parse().unwrap()).unwrap();
        ok.into_transport().assert_done();
    }

    #[test]
    fn labels_are_read_and_decoded() {
        let mut steps = frames("getlabels")
            .into_iter()
            .map(Step::ExpectWrite)
            .collect::<Vec<_>>();
        steps.push(Step::Reply(label_report(1, b"GitHub")));
        steps.push(Step::Reply(label_report(2, &[0xFF; 16])));
        steps.push(Step::Reply(label_report(16, b"sixteen bytes!!!")));
        steps.push(Step::Timeout);
        steps.extend(frames("getkeylabels").into_iter().map(Step::ExpectWrite));
        steps.push(Step::Reply(label_report(25, b"backup")));
        steps.push(Step::Reply(label_report(31, b"deploy key")));
        steps.push(Step::Reply(label_report(44, &[])));
        let mut ok = device(steps);
        assert_eq!(
            ok.slot_labels().unwrap(),
            [
                SlotLabel {
                    slot: "1a".parse().unwrap(),
                    label: Some("GitHub".into())
                },
                SlotLabel {
                    slot: "2a".parse().unwrap(),
                    label: None
                },
                SlotLabel {
                    slot: "4b".parse().unwrap(),
                    label: Some("sixteen bytes!!!".into())
                },
            ]
        );
        assert_eq!(
            ok.key_labels().unwrap(),
            [
                KeyLabel {
                    slot: "RSA1".parse().unwrap(),
                    label: Some("backup".into())
                },
                KeyLabel {
                    slot: "ECC3".parse().unwrap(),
                    label: Some("deploy key".into())
                },
                KeyLabel {
                    slot: "ECC16".parse().unwrap(),
                    label: None
                },
            ]
        );
        ok.into_transport().assert_done();
    }

    #[test]
    fn refusals_are_translated_and_drained() {
        let ecc = [7u8; 32];
        let mut steps = Vec::new();
        // An RSA upload outside config mode is refused once per report;
        // all five refusals are consumed.
        let rsa = input("rsa2048_hex");
        steps.extend(
            frames("setkey_rsa1_2048_sign")
                .into_iter()
                .map(Step::ExpectWrite),
        );
        steps.extend((0..5).map(|_| Step::Reply(text("Error not in config mode"))));
        steps.push(Step::ExpectWrite(
            *field_report(Opcode::SetPriv, 103, 0x41, &ecc).unwrap(),
        ));
        steps.push(Step::Reply(text("Error device locked")));
        steps.extend(expect(
            "setslot_2a_label",
            "Error OnlyKey must be initialized first",
        ));
        steps.extend(expect(
            "wipekey_ecc3",
            "Error no ECC Private Key set in this slot",
        ));
        let mut ok = device(steps);
        assert!(matches!(
            ok.set_rsa_key(RsaSlot::new(1).unwrap(), KeyUsage::SIGN, &rsa),
            Err(DeviceError::ConfigModeRequired)
        ));
        assert!(matches!(
            ok.set_ecc_key(
                EccSlot::new(3).unwrap(),
                EccKeyType::Ed25519,
                KeyUsage::SIGN,
                &ecc
            ),
            Err(DeviceError::Locked)
        ));
        assert!(matches!(
            ok.set_slot_field("2a".parse().unwrap(), &SlotField::Label("GitHub")),
            Err(DeviceError::Uninitialized)
        ));
        assert!(matches!(
            ok.wipe_key("ECC3".parse().unwrap()),
            Err(DeviceError::Firmware(_))
        ));
        ok.into_transport().assert_done();
    }

    /// A Curve25519 key goes in as type 4, clamped as the firmware clamps
    /// the ones it generates; the firmware stores it big-endian.
    #[test]
    fn curve25519_keys_are_clamped_and_stored_big_endian() {
        let little_endian: [u8; 32] = std::array::from_fn(|i| 0xF0 | i as u8);
        let stored = curve25519_from_rfc7748(&little_endian);
        let mut expected: [u8; 32] = std::array::from_fn(|i| 0xF0 | (31 - i) as u8);
        expected[0] = 0x7F; // 0xFF with the top bit cleared and the next set
        expected[31] = 0xF0; // 0xF0 with the low three bits cleared
        assert_eq!(*stored, expected);
        let setpriv = |payload: &[u8]| {
            Step::ExpectWrite(
                protocol::encode_report(Opcode::SetPriv, Some(105), Some(4 | 0x20), payload)
                    .unwrap(),
            )
        };
        let mut unclamped = expected;
        unclamped[0] = 0xBF;
        unclamped[31] = 0xF7;
        let mut ok = device(vec![
            setpriv(&expected),
            Step::Reply(text("Successfully set ECC Key")),
            setpriv(&expected),
            Step::Reply(text("Successfully set ECC Key")),
            setpriv(&[0xFF; 32]),
            Step::Reply(text("Successfully set ECC Key")),
        ]);
        let slot = EccSlot::new(5).unwrap();
        ok.set_ecc_key(slot, EccKeyType::Curve25519, KeyUsage::DECRYPT, &stored)
            .unwrap();
        // A key loaded unclamped is clamped on the way.
        ok.set_ecc_key(slot, EccKeyType::Curve25519, KeyUsage::DECRYPT, &unclamped)
            .unwrap();
        // Clamping keeps a key from reading as the generate marker.
        ok.generate_ecc_key(slot, EccKeyType::Curve25519, KeyUsage::DECRYPT)
            .unwrap();
        ok.into_transport().assert_done();
    }

    #[test]
    fn kem_keys_are_read_whole_and_told_apart() {
        let request = |slot: u8| Step::ExpectWrite(protocol::getpubkey_report(slot, 0, &[0; 32]));
        // 19 reports as the firmware sends them: the key in 64-byte windows,
        // the last one's unwritten tail left from the report before.
        let replies = |len: usize| -> (Vec<u8>, Vec<Step>) {
            let key: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
            let mut window = [0u8; 64];
            let steps = key
                .chunks(64)
                .map(|chunk| {
                    window[..chunk.len()].copy_from_slice(chunk);
                    Step::Reply(window)
                })
                .collect();
            (key, steps)
        };
        let (mlkem, mlkem_steps) = replies(crate::decrypt::MLKEM768_PUBLIC_KEY_LEN);
        let (xwing, xwing_steps) = replies(crate::decrypt::XWING_PUBLIC_KEY_LEN);
        let mut steps = vec![request(108)];
        steps.extend(mlkem_steps);
        steps.push(request(109));
        steps.extend(xwing_steps);
        let mut ok = device(steps);
        let ecc = |n| Slot::Ecc(EccSlot::new(n).unwrap());
        assert_eq!(
            ok.stored_public_key(ecc(8)).unwrap(),
            Some(StoredPublicKey::MlKem768(mlkem))
        );
        assert_eq!(
            ok.stored_public_key(ecc(9)).unwrap(),
            Some(StoredPublicKey::XWing(xwing))
        );
        ok.into_transport().assert_done();
    }

    #[test]
    fn stored_public_keys_are_told_apart() {
        let request = |slot: u8| Step::ExpectWrite(protocol::getpubkey_report(slot, 0, &[0; 32]));
        let mut ed25519 = [0u8; 64];
        ed25519[..32].fill(0x42);
        // The SEC1 generator points of P-256 and secp256k1, without the 0x04.
        let p256: Report = hex::decode(concat!(
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
        ))
        .unwrap()
        .try_into()
        .unwrap();
        let k1: Report = hex::decode(concat!(
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
        ))
        .unwrap()
        .try_into()
        .unwrap();
        let modulus: Vec<Report> = (0..4u8).map(|i| [0xA0 | i; 64]).collect();
        // Asked again with type 4, an Ed25519 slot answers with another key
        // and a Curve25519 slot with the same one.
        let as_curve25519 =
            |slot: u8| Step::ExpectWrite(protocol::getpubkey_report(slot, 4, &[0; 32]));
        let mut x25519 = [0u8; 64];
        x25519[..32].fill(0x17);
        let mut steps = vec![
            request(101),
            Step::Reply(ed25519),
            as_curve25519(101),
            Step::Reply(x25519),
        ];
        steps.extend([
            request(105),
            Step::Reply(x25519),
            as_curve25519(105),
            Step::Reply(x25519),
        ]);
        steps.extend([request(102), Step::Reply(p256)]);
        steps.extend([request(103), Step::Reply(k1)]);
        steps.extend([
            request(104),
            Step::Reply(text("Error no ECC Private Key set in this slot")),
        ]);
        steps.push(request(1));
        // Uniform reports are filler, so make each one differ inside.
        steps.extend(modulus.iter().map(|r| {
            let mut r = *r;
            r[10] = 0;
            Step::Reply(r)
        }));
        steps.extend([
            request(2),
            Step::Reply(text("Error no RSA Private Key set in this slot")),
        ]);
        steps.extend([
            request(4),
            Step::Reply(text("Error use OKGETPUBKEY PQC for composite keys")),
        ]);
        steps.extend([request(3), Step::Reply(text("Error device locked"))]);
        let mut ok = device(steps);
        let ecc = |n| Slot::Ecc(EccSlot::new(n).unwrap());
        let rsa = |n| Slot::Rsa(RsaSlot::new(n).unwrap());
        assert_eq!(
            ok.stored_public_key(ecc(1)).unwrap(),
            Some(StoredPublicKey::Ssh(RawPublicKey::Ed25519([0x42; 32])))
        );
        assert_eq!(
            ok.stored_public_key(ecc(5)).unwrap(),
            Some(StoredPublicKey::Curve25519([0x17; 32]))
        );
        assert_eq!(
            ok.stored_public_key(ecc(2)).unwrap(),
            Some(StoredPublicKey::Ssh(RawPublicKey::NistP256(p256)))
        );
        assert_eq!(
            ok.stored_public_key(ecc(3)).unwrap(),
            Some(StoredPublicKey::Secp256k1(k1))
        );
        assert_eq!(ok.stored_public_key(ecc(4)).unwrap(), None);
        let Some(StoredPublicKey::Ssh(RawPublicKey::Rsa(n))) =
            ok.stored_public_key(rsa(1)).unwrap()
        else {
            panic!("expected an RSA key");
        };
        assert_eq!(n.len(), 256);
        assert_eq!(ok.stored_public_key(rsa(2)).unwrap(), None);
        // A composite post-quantum key answers with an error, not a key.
        assert_eq!(
            ok.stored_public_key(rsa(4)).unwrap(),
            Some(StoredPublicKey::CompositePqc)
        );
        assert!(matches!(
            ok.stored_public_key(rsa(3)),
            Err(DeviceError::Locked)
        ));
        ok.into_transport().assert_done();
    }

    #[test]
    fn bad_values_are_refused_before_sending() {
        let mut ok = device(vec![]);
        let slot: ButtonSlot = "1a".parse().unwrap();
        let refused = |r: Result<String, DeviceError>| matches!(r, Err(DeviceError::Manage(_)));
        assert!(refused(
            ok.set_slot_field(slot, &SlotField::Label("seventeen bytes!!"))
        ));
        assert!(refused(
            ok.set_slot_field(slot, &SlotField::Url(&"u".repeat(54)))
        ));
        assert!(refused(
            ok.set_slot_field(slot, &SlotField::Username("a\0b"))
        ));
        assert!(refused(ok.set_slot_field(slot, &SlotField::Delay1(10))));
        assert!(refused(ok.set_slot_field(slot, &SlotField::TypeSpeed(0))));
        assert!(refused(
            ok.set_slot_field(slot, &SlotField::TotpSecret(&[1, 2, 0]))
        ));
        assert!(refused(ok.set_slot_field(
            slot,
            &SlotField::TotpSecret(&[1, 0, 0, 0, 0, 2])
        )));
        assert!(refused(ok.apply_setting(Setting::TouchSense(1))));
        assert!(refused(ok.apply_setting(Setting::KeyboardLayout(29))));
        assert!(refused(ok.apply_setting(Setting::LedBrightness(0))));
        let mut marked = [1u8; 32];
        marked[..8].fill(0xFF);
        assert!(refused(ok.set_ecc_key(
            EccSlot::new(1).unwrap(),
            EccKeyType::Ed25519,
            KeyUsage::SIGN,
            &marked
        )));
        assert!(refused(ok.set_rsa_key(
            RsaSlot::new(1).unwrap(),
            KeyUsage::SIGN,
            &[1; 384]
        )));
        assert!(refused(ok.set_hmac_key(HmacSlot::new(1).unwrap(), &[])));
        assert!(refused(
            ok.set_hmac_key(HmacSlot::new(1).unwrap(), &[1; 33])
        ));
    }

    #[test]
    fn base32_decodes_totp_secrets() {
        assert_eq!(
            *totp_secret_from_base32("JBSWY3DPEHPK3PXP").unwrap(),
            b"Hello!\xde\xad\xbe\xef"
        );
        assert_eq!(*totp_secret_from_base32("MZXW6===").unwrap(), b"foo");
        assert_eq!(*totp_secret_from_base32("mzxw 6").unwrap(), b"foo");
        assert!(totp_secret_from_base32("MZ1W").is_err());
    }
}

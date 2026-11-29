//! CTAP2 `authenticatorClientPIN` (0x06): turning the user's PIN into a PIN
//! token that authorises a getAssertion.
//!
//! A credential enrolled with user verification required (`ssh-keygen -O
//! verify-required`) signs only when the getAssertion carries
//! `pinUvAuthParam`, an HMAC of `clientDataHash` under a PIN token. The token
//! comes from `getPINToken`: the host agrees an ECDH P-256 secret with the
//! authenticator and sends it the encrypted hash of the PIN.
//!
//! Both PIN/UV auth protocols are implemented: protocol 1 (CTAP2.0, AES-CBC
//! with a zero IV and 16-byte HMACs) and protocol 2 (CTAP2.1, HKDF-derived
//! keys, a random IV and 32-byte HMACs). [`Info::protocol`] picks one from
//! what the authenticator lists.

use super::FidoError;
use super::ctap_status;
use super::ctaphid::{CTAPHID_CBOR, CtapHid};
use crate::challenge::{PinAnswer, PinPrompt, PinRequest};
use crate::transport::HidTransport;
use cbc::cipher::block_padding::NoPadding;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use hmac::{Hmac, Mac};
use minicbor::{Decoder, Encoder};
use p256::elliptic_curve::sec1::{FromEncodedPoint, ToEncodedPoint};
use p256::{EncodedPoint, PublicKey, SecretKey};
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// The CTAP2 command byte of `authenticatorGetInfo`.
pub const AUTHENTICATOR_GET_INFO: u8 = 0x04;
/// The CTAP2 command byte of `authenticatorClientPIN`.
pub const AUTHENTICATOR_CLIENT_PIN: u8 = 0x06;

/// `authenticatorClientPIN` subcommands.
pub const GET_RETRIES: u8 = 0x01;
pub const GET_KEY_AGREEMENT: u8 = 0x02;
/// `setPIN` (CTAP 2.1 §6.5.5.5), for an authenticator with no PIN yet.
pub const SET_PIN: u8 = 0x03;
/// `changePIN` (CTAP 2.1 §6.5.5.6).
pub const CHANGE_PIN: u8 = 0x04;
pub const GET_PIN_TOKEN: u8 = 0x05;
/// `getPinUvAuthTokenUsingPinWithPermissions`, CTAP2.1's token request that
/// names what the token may be used for.
pub const GET_PIN_TOKEN_WITH_PERMISSIONS: u8 = 0x09;

/// CTAP2.1 PIN token permissions.
pub const PERMISSION_GET_ASSERTION: u8 = 0x02;
pub const PERMISSION_CREDENTIAL_MANAGEMENT: u8 = 0x04;

/// PIN entries asked for in one go before giving up. An authenticator wants
/// to be replugged after three wrong PINs in a row.
pub const PIN_ATTEMPTS: usize = 3;

/// Shortest PIN in Unicode code points and longest in UTF-8 bytes, as
/// CTAP2 requires. A PIN outside these bounds is refused before it reaches
/// the authenticator, so it does not cost one of the PIN's tries.
pub const MIN_PIN_CHARS: usize = 4;
pub const MAX_PIN_BYTES: usize = 63;

/// COSE key parameters for an ECDH P-256 key agreement key.
const COSE_KTY: i8 = 1;
const COSE_ALG: i8 = 3;
const COSE_CRV: i8 = -1;
const COSE_X: i8 = -2;
const COSE_Y: i8 = -3;
const KTY_OKP: i8 = 1;
const KTY_EC2: i8 = 2;
const CRV_P256: i8 = 1;
const CRV_ED25519: i8 = 6;
/// `ECDH-ES+HKDF-256`, the algorithm CTAP2 names for its key agreement key.
const ALG_ECDH_ES_HKDF_256: i8 = -25;

type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;
type HmacSha256 = Hmac<Sha256>;

/// A PIN/UV auth protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PinProtocol {
    /// Protocol 1, from CTAP2.0.
    V1,
    /// Protocol 2, from CTAP2.1.
    V2,
}

impl PinProtocol {
    /// The protocol's number on the wire.
    pub fn number(self) -> u8 {
        match self {
            PinProtocol::V1 => 1,
            PinProtocol::V2 => 2,
        }
    }

    /// The shared secret from the x-coordinate `z` of the ECDH point:
    /// `SHA-256(z)` for protocol 1, an HMAC key then an AES key derived with
    /// HKDF-SHA-256 for protocol 2.
    fn kdf(self, z: &[u8]) -> Zeroizing<Vec<u8>> {
        match self {
            PinProtocol::V1 => Zeroizing::new(Sha256::digest(z).to_vec()),
            PinProtocol::V2 => {
                let hkdf = hkdf::Hkdf::<Sha256>::new(Some(&[0u8; 32]), z);
                let mut secret = Zeroizing::new(vec![0u8; 64]);
                hkdf.expand(b"CTAP2 HMAC key", &mut secret[..32])
                    .expect("32 bytes is a valid HKDF length");
                hkdf.expand(b"CTAP2 AES key", &mut secret[32..])
                    .expect("32 bytes is a valid HKDF length");
                secret
            }
        }
    }

    /// The AES key within a shared secret.
    fn aes_key(self, key: &[u8]) -> Result<&[u8; 32], FidoError> {
        let key = match self {
            PinProtocol::V1 => key,
            PinProtocol::V2 => key.get(32..).unwrap_or_default(),
        };
        key.try_into()
            .map_err(|_| FidoError::Protocol("bad PIN protocol key length"))
    }

    /// Encrypt `plaintext`, a whole number of AES blocks, under the shared
    /// secret `key`: with a zero IV for protocol 1, and with a random IV
    /// placed before the ciphertext for protocol 2.
    pub fn encrypt(self, key: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, FidoError> {
        let mut iv = [0u8; 16];
        if self == PinProtocol::V2 {
            OsRng
                .try_fill_bytes(&mut iv)
                .map_err(|_| FidoError::Protocol("no system randomness"))?;
        }
        self.encrypt_with_iv(key, &iv, plaintext)
    }

    fn encrypt_with_iv(
        self,
        key: &[u8],
        iv: &[u8; 16],
        plaintext: &[u8],
    ) -> Result<Vec<u8>, FidoError> {
        if !plaintext.len().is_multiple_of(16) {
            return Err(FidoError::Protocol("PIN protocol data is not whole blocks"));
        }
        let mut buffer = plaintext.to_vec();
        Aes256CbcEnc::new(self.aes_key(key)?.into(), iv.into())
            .encrypt_padded_mut::<NoPadding>(&mut buffer, plaintext.len())
            .map_err(|_| FidoError::Protocol("PIN protocol data is not whole blocks"))?;
        let mut out = Vec::with_capacity(16 + buffer.len());
        if self == PinProtocol::V2 {
            out.extend_from_slice(iv);
        }
        out.extend_from_slice(&buffer);
        Ok(out)
    }

    /// Decrypt what the authenticator encrypted under the shared secret
    /// `key`.
    pub fn decrypt(self, key: &[u8], ciphertext: &[u8]) -> Result<Zeroizing<Vec<u8>>, FidoError> {
        let (iv, body) = match self {
            PinProtocol::V1 => ([0u8; 16], ciphertext),
            PinProtocol::V2 => {
                if ciphertext.len() < 16 {
                    return Err(FidoError::Protocol("short PIN protocol ciphertext"));
                }
                let (iv, body) = ciphertext.split_at(16);
                (iv.try_into().expect("split at 16"), body)
            }
        };
        if body.is_empty() || !body.len().is_multiple_of(16) {
            return Err(FidoError::Protocol("PIN protocol data is not whole blocks"));
        }
        let mut buffer = Zeroizing::new(body.to_vec());
        Aes256CbcDec::new(self.aes_key(key)?.into(), (&iv).into())
            .decrypt_padded_mut::<NoPadding>(&mut buffer)
            .map_err(|_| FidoError::Protocol("PIN protocol data is not whole blocks"))?;
        Ok(buffer)
    }

    /// HMAC-SHA-256 of `message` under `key`: its first 16 bytes for
    /// protocol 1, all 32 for protocol 2. A protocol 2 shared secret
    /// authenticates with its HMAC half; a PIN token is used whole.
    pub fn authenticate(self, key: &[u8], message: &[u8]) -> Vec<u8> {
        let key = match self {
            PinProtocol::V2 if key.len() == 64 => &key[..32],
            _ => key,
        };
        let mut mac = HmacSha256::new_from_slice(key).expect("HMAC takes any key length");
        mac.update(message);
        let tag = mac.finalize().into_bytes();
        match self {
            PinProtocol::V1 => tag[..16].to_vec(),
            PinProtocol::V2 => tag.to_vec(),
        }
    }
}

/// What `authenticatorGetInfo` says about PINs.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Info {
    /// The `clientPin` option: `Some(true)` when a PIN is set,
    /// `Some(false)` when one could be but is not, `None` when PINs are not
    /// supported.
    pub client_pin: Option<bool>,
    /// The PIN/UV auth protocols listed, in the authenticator's order.
    pub protocols: Vec<u8>,
    /// The versions listed, e.g. `FIDO_2_0` or `FIDO_2_1_PRE`.
    pub versions: Vec<String>,
    /// The `credMgmt` option: CTAP2.1 credential management (0x0A).
    pub cred_mgmt: bool,
    /// The `credentialMgmtPreview` option: the preview command (0x41).
    pub cred_mgmt_preview: bool,
    /// The `pinUvAuthToken` option: PIN tokens carry permissions (CTAP2.1).
    pub pin_uv_auth_token: bool,
}

impl Info {
    /// The protocol to use: 2 when listed, else 1. An authenticator that
    /// lists none is a CTAP2.0 one, which speaks protocol 1.
    pub fn protocol(&self) -> Option<PinProtocol> {
        if self.protocols.is_empty() {
            return Some(PinProtocol::V1);
        }
        if self.protocols.contains(&2) {
            Some(PinProtocol::V2)
        } else if self.protocols.contains(&1) {
            Some(PinProtocol::V1)
        } else {
            None
        }
    }
}

/// Ask the authenticator for its options and PIN protocols.
pub fn get_info<T: HidTransport>(hid: &mut CtapHid<T>) -> Result<Info, FidoError> {
    let reply = command(hid, &[AUTHENTICATOR_GET_INFO])?;
    parse_info(&reply)
}

fn parse_info(cbor: &[u8]) -> Result<Info, FidoError> {
    let mut d = Decoder::new(cbor);
    let mut info = Info::default();
    for _ in 0..definite_map(&mut d)? {
        match d.u8().map_err(cbor_error)? {
            1 => {
                let count = d
                    .array()
                    .map_err(cbor_error)?
                    .ok_or(FidoError::Protocol("indefinite CTAP array"))?;
                for _ in 0..count {
                    info.versions.push(d.str().map_err(cbor_error)?.to_owned());
                }
            }
            4 => {
                for _ in 0..definite_map(&mut d)? {
                    let name = d.str().map_err(cbor_error)?;
                    let flag = match name {
                        "clientPin" | "credMgmt" | "credentialMgmtPreview" | "pinUvAuthToken" => {
                            d.bool().map_err(cbor_error)?
                        }
                        _ => {
                            d.skip().map_err(cbor_error)?;
                            continue;
                        }
                    };
                    match name {
                        "clientPin" => info.client_pin = Some(flag),
                        "credMgmt" => info.cred_mgmt = flag,
                        "credentialMgmtPreview" => info.cred_mgmt_preview = flag,
                        _ => info.pin_uv_auth_token = flag,
                    }
                }
            }
            6 => {
                let count = d
                    .array()
                    .map_err(cbor_error)?
                    .ok_or(FidoError::Protocol("indefinite CTAP array"))?;
                for _ in 0..count {
                    let number = d.u64().map_err(cbor_error)?;
                    info.protocols.push(u8::try_from(number).unwrap_or(u8::MAX));
                }
            }
            _ => d.skip().map_err(cbor_error)?,
        }
    }
    Ok(info)
}

/// How many wrong PINs the authenticator still accepts before it blocks.
pub fn retries<T: HidTransport>(
    hid: &mut CtapHid<T>,
    protocol: PinProtocol,
) -> Result<u8, FidoError> {
    let request = client_pin_request(protocol, GET_RETRIES, &[])?;
    let reply = command(hid, &request)?;
    let mut d = Decoder::new(&reply);
    for _ in 0..definite_map(&mut d)? {
        match d.u8().map_err(cbor_error)? {
            3 => {
                let retries = d.u64().map_err(cbor_error)?;
                return Ok(u8::try_from(retries).unwrap_or(u8::MAX));
            }
            _ => d.skip().map_err(cbor_error)?,
        }
    }
    Err(FidoError::Protocol("getRetries reply without pinRetries"))
}

/// Whether `pin` is within the lengths CTAP2 allows.
pub fn pin_length_ok(pin: &str) -> bool {
    pin.chars().count() >= MIN_PIN_CHARS && pin.len() <= MAX_PIN_BYTES
}

/// What a CTAP2.1 PIN token is asked for: [`PERMISSION_GET_ASSERTION`]
/// and the like, and the RP ID the permission is limited to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Permissions<'a> {
    pub bits: u8,
    pub rp_id: Option<&'a str>,
}

/// Exchange `pin` for a PIN token: with `getPINToken` (0x05), or with
/// `getPinUvAuthTokenUsingPinWithPermissions` (0x09) when `permissions` is
/// given, as a CTAP2.1 authenticator listing `pinUvAuthToken` requires.
///
/// A wrong PIN fails with [`FidoError::PinInvalid`] and costs one of the
/// PIN's tries; [`FidoError::PinAuthBlocked`] means the authenticator wants
/// to be replugged before it takes another, and [`FidoError::PinBlocked`]
/// that it takes no more at all.
pub fn pin_token<T: HidTransport>(
    hid: &mut CtapHid<T>,
    protocol: PinProtocol,
    pin: &str,
    permissions: Option<Permissions>,
) -> Result<Zeroizing<Vec<u8>>, FidoError> {
    if !pin_length_ok(pin) {
        return Err(FidoError::PinLength);
    }
    let device_key = key_agreement(hid, protocol)?;
    let platform = SecretKey::random(&mut OsRng);
    let secret = shared_secret(protocol, &platform, &device_key);
    let pin_hash = Zeroizing::new(Sha256::digest(pin.as_bytes()));
    let pin_hash_enc = protocol.encrypt(&secret, &pin_hash[..16])?;
    let request = pin_token_request(protocol, &platform.public_key(), &pin_hash_enc, permissions)?;
    let reply = command(hid, &request)?;
    let mut d = Decoder::new(&reply);
    let mut encrypted = None;
    for _ in 0..definite_map(&mut d)? {
        match d.u8().map_err(cbor_error)? {
            2 => encrypted = Some(d.bytes().map_err(cbor_error)?.to_vec()),
            _ => d.skip().map_err(cbor_error)?,
        }
    }
    let encrypted = encrypted.ok_or(FidoError::Protocol("getPINToken reply without a token"))?;
    let token = protocol.decrypt(&secret, &encrypted)?;
    if !token_length_ok(protocol, token.len()) {
        return Err(FidoError::Protocol("PIN token of the wrong length"));
    }
    Ok(token)
}

/// CTAP2: a protocol 1 token is 16 or 32 bytes, a protocol 2 one 32.
fn token_length_ok(protocol: PinProtocol, len: usize) -> bool {
    match protocol {
        PinProtocol::V1 => len == 16 || len == 32,
        PinProtocol::V2 => len == 32,
    }
}

/// The smallest `paddedNewPin`: the new PIN padded with zero bytes to 64
/// (CTAP 2.1 §6.5.5.5).
pub const PADDED_PIN_LEN: usize = 64;

/// Give an authenticator that has no PIN the PIN `new_pin`, with `setPIN`
/// (CTAP 2.1 §6.5.5.5): after a key agreement, `newPinEnc` is the PIN
/// padded with zeros to 64 bytes and encrypted under the shared secret, and
/// `pinUvAuthParam` is `authenticate(sharedSecret, newPinEnc)`.
///
/// An authenticator that already has a PIN refuses, typically with
/// [`FidoError::PinAuthInvalid`]; [`get_info`]'s `client_pin` says which it
/// is beforehand.
pub fn set_pin<T: HidTransport>(
    hid: &mut CtapHid<T>,
    protocol: PinProtocol,
    new_pin: &str,
) -> Result<(), FidoError> {
    if !pin_length_ok(new_pin) {
        return Err(FidoError::PinLength);
    }
    let device_key = key_agreement(hid, protocol)?;
    let platform = SecretKey::random(&mut OsRng);
    let secret = shared_secret(protocol, &platform, &device_key);
    let new_pin_enc = protocol.encrypt(&secret, &padded_pin(new_pin)?[..])?;
    let param = protocol.authenticate(&secret, &new_pin_enc);
    let request = new_pin_request(protocol, &platform.public_key(), &param, &new_pin_enc, None)?;
    command(hid, &request)?;
    Ok(())
}

/// Replace the PIN `current_pin` with `new_pin`, with `changePIN` (CTAP 2.1
/// §6.5.5.6): as [`set_pin`], plus `pinHashEnc`, the first 16 bytes of
/// SHA-256 of the current PIN encrypted under the shared secret, and
/// `pinUvAuthParam` is `authenticate(sharedSecret, newPinEnc ||
/// pinHashEnc)`.
///
/// A wrong current PIN fails with [`FidoError::PinInvalid`] and costs one
/// of its tries, as for [`pin_token`].
pub fn change_pin<T: HidTransport>(
    hid: &mut CtapHid<T>,
    protocol: PinProtocol,
    current_pin: &str,
    new_pin: &str,
) -> Result<(), FidoError> {
    if !pin_length_ok(current_pin) || !pin_length_ok(new_pin) {
        return Err(FidoError::PinLength);
    }
    let device_key = key_agreement(hid, protocol)?;
    let platform = SecretKey::random(&mut OsRng);
    let secret = shared_secret(protocol, &platform, &device_key);
    let new_pin_enc = protocol.encrypt(&secret, &padded_pin(new_pin)?[..])?;
    let pin_hash = Zeroizing::new(Sha256::digest(current_pin.as_bytes()));
    let pin_hash_enc = protocol.encrypt(&secret, &pin_hash[..16])?;
    let mut message = new_pin_enc.clone();
    message.extend_from_slice(&pin_hash_enc);
    let param = protocol.authenticate(&secret, &message);
    let request = new_pin_request(
        protocol,
        &platform.public_key(),
        &param,
        &new_pin_enc,
        Some(&pin_hash_enc),
    )?;
    command(hid, &request)?;
    Ok(())
}

/// `pin` padded on the right with zero bytes to [`PADDED_PIN_LEN`].
fn padded_pin(pin: &str) -> Result<Zeroizing<[u8; PADDED_PIN_LEN]>, FidoError> {
    let bytes = pin.as_bytes();
    if bytes.len() > MAX_PIN_BYTES {
        return Err(FidoError::PinLength);
    }
    let mut padded = Zeroizing::new([0u8; PADDED_PIN_LEN]);
    padded[..bytes.len()].copy_from_slice(bytes);
    Ok(padded)
}

/// A `setPIN` or, with `pin_hash_enc`, `changePIN` request: after the
/// protocol (1) and subcommand (2), `keyAgreement` (3), `pinUvAuthParam`
/// (4), `newPinEnc` (5) and `pinHashEnc` (6), in canonical key order.
fn new_pin_request(
    protocol: PinProtocol,
    platform: &PublicKey,
    param: &[u8],
    new_pin_enc: &[u8],
    pin_hash_enc: Option<&[u8]>,
) -> Result<Vec<u8>, FidoError> {
    let mut extra = Vec::new();
    let mut e = Encoder::new(&mut extra);
    e.u8(3).map_err(|e| FidoError::Cbor(e.to_string()))?;
    encode_cose_key(&mut e, platform)?;
    e.u8(4)
        .and_then(|e| e.bytes(param))
        .and_then(|e| e.u8(5))
        .and_then(|e| e.bytes(new_pin_enc))
        .map_err(|e| FidoError::Cbor(e.to_string()))?;
    let (sub_command, pairs) = match pin_hash_enc {
        None => (SET_PIN, 3),
        Some(pin_hash_enc) => {
            e.u8(6)
                .and_then(|e| e.bytes(pin_hash_enc))
                .map_err(|e| FidoError::Cbor(e.to_string()))?;
            (CHANGE_PIN, 4)
        }
    };
    client_pin_request_with(protocol, sub_command, pairs, &extra)
}

/// The authenticator's key agreement public key, from `getKeyAgreement`.
fn key_agreement<T: HidTransport>(
    hid: &mut CtapHid<T>,
    protocol: PinProtocol,
) -> Result<PublicKey, FidoError> {
    let request = client_pin_request(protocol, GET_KEY_AGREEMENT, &[])?;
    let reply = command(hid, &request)?;
    let mut d = Decoder::new(&reply);
    for _ in 0..definite_map(&mut d)? {
        match d.u8().map_err(cbor_error)? {
            1 => return decode_cose_key(&mut d),
            _ => d.skip().map_err(cbor_error)?,
        }
    }
    Err(FidoError::Protocol("getKeyAgreement reply without a key"))
}

/// The protocol's shared secret between `platform` and `device`.
pub(crate) fn shared_secret(
    protocol: PinProtocol,
    platform: &SecretKey,
    device: &PublicKey,
) -> Zeroizing<Vec<u8>> {
    let shared = p256::ecdh::diffie_hellman(platform.to_nonzero_scalar(), device.as_affine());
    protocol.kdf(shared.raw_secret_bytes())
}

/// An `authenticatorClientPIN` request: `pinUvAuthProtocol` (1),
/// `subCommand` (2), then `extra`, already encoded entries with higher keys
/// counted as `extra.len()` pairs by the caller.
fn client_pin_request(
    protocol: PinProtocol,
    sub_command: u8,
    extra: &[u8],
) -> Result<Vec<u8>, FidoError> {
    client_pin_request_with(protocol, sub_command, 0, extra)
}

fn client_pin_request_with(
    protocol: PinProtocol,
    sub_command: u8,
    extra_pairs: u64,
    extra: &[u8],
) -> Result<Vec<u8>, FidoError> {
    let mut buffer = vec![AUTHENTICATOR_CLIENT_PIN];
    let mut e = Encoder::new(&mut buffer);
    e.map(2 + extra_pairs)
        .and_then(|e| e.u8(1))
        .and_then(|e| e.u8(protocol.number()))
        .and_then(|e| e.u8(2))
        .and_then(|e| e.u8(sub_command))
        .map_err(|e| FidoError::Cbor(e.to_string()))?;
    buffer.extend_from_slice(extra);
    Ok(buffer)
}

/// A PIN token request: the host's key agreement key (3) and `pinHashEnc`
/// (6) after the protocol and subcommand, then for a request with
/// permissions the permissions (9) and RP ID (10).
fn pin_token_request(
    protocol: PinProtocol,
    platform: &PublicKey,
    pin_hash_enc: &[u8],
    permissions: Option<Permissions>,
) -> Result<Vec<u8>, FidoError> {
    let mut extra = Vec::new();
    let mut e = Encoder::new(&mut extra);
    e.u8(3).map_err(|e| FidoError::Cbor(e.to_string()))?;
    encode_cose_key(&mut e, platform)?;
    e.u8(6)
        .and_then(|e| e.bytes(pin_hash_enc))
        .map_err(|e| FidoError::Cbor(e.to_string()))?;
    let Some(permissions) = permissions else {
        return client_pin_request_with(protocol, GET_PIN_TOKEN, 2, &extra);
    };
    e.u8(9)
        .and_then(|e| e.u8(permissions.bits))
        .map_err(|e| FidoError::Cbor(e.to_string()))?;
    let mut pairs = 3;
    if let Some(rp_id) = permissions.rp_id {
        e.u8(10)
            .and_then(|e| e.str(rp_id))
            .map_err(|e| FidoError::Cbor(e.to_string()))?;
        pairs += 1;
    }
    client_pin_request_with(protocol, GET_PIN_TOKEN_WITH_PERMISSIONS, pairs, &extra)
}

/// Ask the user for the PIN through `prompt` and exchange it for a PIN
/// token, asking again after a wrong PIN up to [`PIN_ATTEMPTS`] times.
///
/// `request` names what the PIN is for; the tries left and the reason for
/// asking again are filled in here. A CTAP2.1 authenticator gets a token
/// limited to `permissions`; an older one a plain token. A cancelled prompt
/// fails with [`FidoError::PinCancelled`], one that cannot be shown with
/// [`FidoError::UvRequired`].
pub fn pin_token_interactive<T: HidTransport>(
    hid: &mut CtapHid<T>,
    prompt: &dyn PinPrompt,
    request: &PinRequest,
    permissions: Permissions,
) -> Result<(PinProtocol, Zeroizing<Vec<u8>>), FidoError> {
    let info = get_info(hid)?;
    if info.client_pin != Some(true) {
        return Err(FidoError::PinNotSet);
    }
    let protocol = info.protocol().ok_or(FidoError::Unsupported)?;
    let permissions = info.pin_uv_auth_token.then_some(permissions);
    let mut problem = None;
    for _ in 0..PIN_ATTEMPTS {
        let retries = match retries(hid, protocol) {
            Ok(0) => return Err(FidoError::PinBlocked),
            Ok(retries) => Some(retries),
            Err(e) => {
                tracing::debug!(error = %e, "cannot read PIN retries");
                None
            }
        };
        let request = PinRequest {
            retries,
            problem: problem.take(),
            ..request.clone()
        };
        tracing::info!("asking for the security key's PIN");
        let pin = match prompt.pin(&request) {
            PinAnswer::Pin(pin) => pin,
            PinAnswer::Cancelled => return Err(FidoError::PinCancelled),
            PinAnswer::Unavailable => return Err(FidoError::UvRequired),
        };
        match pin_token(hid, protocol, &pin, permissions) {
            Ok(token) => return Ok((protocol, token)),
            Err(FidoError::PinInvalid) => problem = Some("Wrong PIN".to_owned()),
            Err(FidoError::PinLength) => {
                problem = Some("A PIN has 4 to 63 characters".to_owned());
            }
            Err(e) => return Err(e),
        }
    }
    Err(FidoError::PinInvalid)
}

/// Encode `key` as a COSE_Key in CTAP2 canonical order: 1, 3, -1, -2, -3.
pub(crate) fn encode_cose_key<W: minicbor::encode::Write>(
    e: &mut Encoder<W>,
    key: &PublicKey,
) -> Result<(), FidoError>
where
    W::Error: std::fmt::Display,
{
    let point = key.to_encoded_point(false);
    let x = point.x().ok_or(FidoError::Protocol("identity point"))?;
    let y = point.y().ok_or(FidoError::Protocol("identity point"))?;
    e.map(5)
        .and_then(|e| e.i8(COSE_KTY))
        .and_then(|e| e.i8(KTY_EC2))
        .and_then(|e| e.i8(COSE_ALG))
        .and_then(|e| e.i8(ALG_ECDH_ES_HKDF_256))
        .and_then(|e| e.i8(COSE_CRV))
        .and_then(|e| e.i8(CRV_P256))
        .and_then(|e| e.i8(COSE_X))
        .and_then(|e| e.bytes(x))
        .and_then(|e| e.i8(COSE_Y))
        .and_then(|e| e.bytes(y))
        .map_err(|e| FidoError::Cbor(e.to_string()))?;
    Ok(())
}

/// A public key in COSE_Key form: a credential's key, or a key agreement
/// key (always P-256).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CosePublicKey {
    Ed25519([u8; 32]),
    P256(PublicKey),
}

/// Decode a P-256 COSE_Key, checking its key type and curve.
pub(crate) fn decode_cose_key(d: &mut Decoder) -> Result<PublicKey, FidoError> {
    match decode_cose_public_key(d)? {
        CosePublicKey::P256(key) => Ok(key),
        CosePublicKey::Ed25519(_) => Err(FidoError::Protocol("key agreement key is not P-256")),
    }
}

/// Decode an Ed25519 (OKP) or P-256 (EC2) COSE_Key.
pub(crate) fn decode_cose_public_key(d: &mut Decoder) -> Result<CosePublicKey, FidoError> {
    let mut kty = None;
    let mut crv = None;
    let mut x = None;
    let mut y = None;
    for _ in 0..definite_map(d)? {
        match d.i8().map_err(cbor_error)? {
            COSE_KTY => kty = Some(d.i8().map_err(cbor_error)?),
            COSE_CRV => crv = Some(d.i8().map_err(cbor_error)?),
            COSE_X => x = Some(d.bytes().map_err(cbor_error)?.to_vec()),
            COSE_Y => y = Some(d.bytes().map_err(cbor_error)?.to_vec()),
            _ => d.skip().map_err(cbor_error)?,
        }
    }
    let x = x.ok_or(FidoError::Protocol("COSE key without x"))?;
    match (kty, crv) {
        (Some(KTY_OKP), Some(CRV_ED25519)) => x
            .try_into()
            .map(CosePublicKey::Ed25519)
            .map_err(|_| FidoError::Protocol("bad Ed25519 key length")),
        (Some(KTY_EC2), Some(CRV_P256)) => {
            let y = y.ok_or(FidoError::Protocol("COSE key without y"))?;
            if x.len() != 32 || y.len() != 32 {
                return Err(FidoError::Protocol("bad P-256 coordinate length"));
            }
            let point = EncodedPoint::from_affine_coordinates(
                x.as_slice().into(),
                y.as_slice().into(),
                false,
            );
            Option::from(PublicKey::from_encoded_point(&point))
                .map(CosePublicKey::P256)
                .ok_or(FidoError::Protocol("P-256 key is not on the curve"))
        }
        _ => Err(FidoError::Protocol("COSE key is neither Ed25519 nor P-256")),
    }
}

/// Send one CTAP2 message and return the CBOR of a successful reply.
pub(crate) fn command<T: HidTransport>(
    hid: &mut CtapHid<T>,
    message: &[u8],
) -> Result<Vec<u8>, FidoError> {
    let reply = hid.transact(CTAPHID_CBOR, message, &|| {})?;
    let (&status, cbor) = reply
        .split_first()
        .ok_or(FidoError::Protocol("empty CTAP reply"))?;
    if let Some(error) = ctap_status(status) {
        return Err(error);
    }
    Ok(cbor.to_vec())
}

pub(crate) fn definite_map(d: &mut Decoder) -> Result<u64, FidoError> {
    d.map()
        .map_err(cbor_error)?
        .ok_or(FidoError::Protocol("indefinite CTAP map"))
}

pub(crate) fn cbor_error(e: minicbor::decode::Error) -> FidoError {
    FidoError::Cbor(e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn secret_key(byte: u8) -> SecretKey {
        SecretKey::from_slice(&[byte; 32]).unwrap()
    }

    #[test]
    fn protocol_one_round_trips_with_a_zero_iv() {
        let key = [7u8; 32];
        let plaintext = [0x5Au8; 32];
        let ct = PinProtocol::V1.encrypt(&key, &plaintext).unwrap();
        assert_eq!(ct.len(), 32);
        // A zero IV makes encryption deterministic.
        assert_eq!(ct, PinProtocol::V1.encrypt(&key, &plaintext).unwrap());
        assert_eq!(
            PinProtocol::V1.decrypt(&key, &ct).unwrap().as_slice(),
            plaintext
        );
        assert_eq!(PinProtocol::V1.authenticate(&key, b"m").len(), 16);
    }

    #[test]
    fn protocol_two_prefixes_a_random_iv() {
        let key = [7u8; 64];
        let plaintext = [0x5Au8; 16];
        let a = PinProtocol::V2.encrypt(&key, &plaintext).unwrap();
        let b = PinProtocol::V2.encrypt(&key, &plaintext).unwrap();
        assert_eq!(a.len(), 32);
        assert_ne!(a, b);
        assert_eq!(
            PinProtocol::V2.decrypt(&key, &a).unwrap().as_slice(),
            plaintext
        );
        assert_eq!(PinProtocol::V2.authenticate(&key, b"m").len(), 32);
        // The shared secret authenticates with its HMAC half; a 32-byte
        // token is used whole.
        assert_eq!(
            PinProtocol::V2.authenticate(&key, b"m"),
            PinProtocol::V2.authenticate(&key[..32], b"m")
        );
    }

    #[test]
    fn partial_blocks_are_refused() {
        assert!(PinProtocol::V1.encrypt(&[0; 32], &[0; 15]).is_err());
        assert!(PinProtocol::V1.decrypt(&[0; 32], &[0; 17]).is_err());
        assert!(PinProtocol::V2.decrypt(&[0; 64], &[0; 16]).is_err());
        assert!(PinProtocol::V2.encrypt(&[0; 32], &[0; 16]).is_err());
    }

    #[test]
    fn pin_token_lengths_follow_the_protocol() {
        assert!(token_length_ok(PinProtocol::V1, 16));
        assert!(token_length_ok(PinProtocol::V1, 32));
        assert!(!token_length_ok(PinProtocol::V1, 48));
        assert!(token_length_ok(PinProtocol::V2, 32));
        assert!(!token_length_ok(PinProtocol::V2, 16));
    }

    /// pinHashEnc under protocol 1 for fixed keys and PIN "1234", checked
    /// against bytes computed independently with Python's `cryptography`:
    /// ECDH x-coordinate, SHA-256 of it, then AES-256-CBC with a zero IV
    /// over the first 16 bytes of SHA-256("1234").
    #[test]
    fn protocol_one_pin_hash_matches_a_fixed_vector() {
        let platform = secret_key(0x11);
        let device = secret_key(0x22).public_key();
        let secret = shared_secret(PinProtocol::V1, &platform, &device);
        // Both sides agree on the secret.
        assert_eq!(
            secret,
            shared_secret(PinProtocol::V1, &secret_key(0x22), &platform.public_key())
        );
        let pin_hash = Sha256::digest(b"1234");
        let enc = PinProtocol::V1.encrypt(&secret, &pin_hash[..16]).unwrap();
        assert_eq!(hex::encode(&secret), FIXED_V1_SECRET);
        assert_eq!(hex::encode(enc), FIXED_V1_PIN_HASH_ENC);
    }

    /// Protocol 2's HKDF keys for the same fixed agreement.
    #[test]
    fn protocol_two_kdf_matches_a_fixed_vector() {
        let secret = shared_secret(
            PinProtocol::V2,
            &secret_key(0x11),
            &secret_key(0x22).public_key(),
        );
        assert_eq!(hex::encode(&secret), FIXED_V2_SECRET);
        let enc = PinProtocol::V2
            .encrypt_with_iv(&secret, &[0x33; 16], &Sha256::digest(b"1234")[..16])
            .unwrap();
        assert_eq!(hex::encode(enc), FIXED_V2_PIN_HASH_ENC);
    }

    const FIXED_V1_SECRET: &str =
        "98f5bf15dbc72627acd9a8ab61ce21349ea3496d79136adf08ad381cc9c0fa25";
    const FIXED_V1_PIN_HASH_ENC: &str = "cd782dd78eb3517e6279ff687e577f00";
    const FIXED_V2_SECRET: &str = "abc3809533cb07b6ae481ea05b28ac708ffed9777147a09aabc8ab58e167ba0e\
                                   aecad75245932defecf4cd0d93420fcd05d99403d09a49655fed76fa64c2cf82";
    const FIXED_V2_PIN_HASH_ENC: &str =
        "33333333333333333333333333333333c606ac6f4acdbfa892f8587e28373e24";

    #[test]
    fn cose_key_round_trips_in_canonical_order() {
        let key = secret_key(0x11).public_key();
        let mut buffer = Vec::new();
        encode_cose_key(&mut Encoder::new(&mut buffer), &key).unwrap();
        // map(5), 1: 2, 3: -25, -1: 1, -2: bstr(32), ...
        assert_eq!(
            &buffer[..9],
            &[0xA5, 0x01, 0x02, 0x03, 0x38, 0x18, 0x20, 0x01, 0x21]
        );
        let decoded = decode_cose_key(&mut Decoder::new(&buffer)).unwrap();
        assert_eq!(decoded, key);
    }

    #[test]
    fn info_prefers_protocol_two() {
        let info = |protocols: Vec<u8>| Info {
            client_pin: Some(true),
            protocols,
            ..Info::default()
        };
        assert_eq!(info(vec![]).protocol(), Some(PinProtocol::V1));
        assert_eq!(info(vec![1]).protocol(), Some(PinProtocol::V1));
        assert_eq!(info(vec![1, 2]).protocol(), Some(PinProtocol::V2));
        assert_eq!(info(vec![2, 1]).protocol(), Some(PinProtocol::V2));
        assert_eq!(info(vec![3]).protocol(), None);
    }

    #[test]
    fn info_reads_client_pin_and_protocols() {
        let mut cbor = Vec::new();
        let mut e = Encoder::new(&mut cbor);
        e.map(3)
            .and_then(|e| e.u8(1))
            .and_then(|e| e.array(1))
            .and_then(|e| e.str("FIDO_2_0"))
            .and_then(|e| e.u8(4))
            .and_then(|e| e.map(2))
            .and_then(|e| e.str("rk"))
            .and_then(|e| e.bool(true))
            .and_then(|e| e.str("clientPin"))
            .and_then(|e| e.bool(true))
            .and_then(|e| e.u8(6))
            .and_then(|e| e.array(1))
            .and_then(|e| e.u8(1))
            .unwrap();
        let info = parse_info(&cbor).unwrap();
        assert_eq!(info.client_pin, Some(true));
        assert_eq!(info.protocols, vec![1]);
        assert_eq!(info.versions, vec!["FIDO_2_0"]);
        assert!(!info.cred_mgmt && !info.pin_uv_auth_token);
        assert_eq!(parse_info(&[0xA0]).unwrap(), Info::default());
    }

    /// The getInfo reply of a SoloKeys Solo (firmware 4.1.5), captured from
    /// the device: CTAP2.1-preview with `credMgmt`, PIN protocol 1 only.
    #[test]
    fn parses_a_solo_get_info_reply() {
        let reply = hex::decode(concat!(
            "a80183665532465f5632684649444f5f325f306c4649444f5f325f315f50524502826b",
            "6372656450726f746563746b686d61632d73656372657403508876631bd4a0427f5773",
            "0ec71c9e027904a562726bf5627570f564706c6174f468637265644d676d74f569636c",
            "69656e7450696ef5051904b00681010714081880"
        ))
        .unwrap();
        let info = parse_info(&reply).unwrap();
        assert_eq!(info.versions, ["U2F_V2", "FIDO_2_0", "FIDO_2_1_PRE"]);
        assert_eq!(info.client_pin, Some(true));
        assert!(info.cred_mgmt);
        assert!(!info.cred_mgmt_preview);
        assert!(!info.pin_uv_auth_token);
        assert_eq!(info.protocols, [1]);
        assert_eq!(info.protocol(), Some(PinProtocol::V1));
    }

    /// A token request with permissions uses subcommand 0x09 and appends
    /// the permissions (9) and RP ID (10) after `pinHashEnc`.
    #[test]
    fn token_request_with_permissions_names_them() {
        let platform = secret_key(0x11).public_key();
        let plain = pin_token_request(PinProtocol::V2, &platform, &[0xEE; 32], None).unwrap();
        let permissions = Permissions {
            bits: PERMISSION_GET_ASSERTION,
            rp_id: Some("ssh:"),
        };
        let with =
            pin_token_request(PinProtocol::V2, &platform, &[0xEE; 32], Some(permissions)).unwrap();
        // map(4) 1: 2, 2: 5 ... versus map(6) 1: 2, 2: 9 ...
        assert_eq!(
            &plain[..6],
            &[AUTHENTICATOR_CLIENT_PIN, 0xA4, 0x01, 0x02, 0x02, 0x05]
        );
        assert_eq!(
            &with[..6],
            &[AUTHENTICATOR_CLIENT_PIN, 0xA6, 0x01, 0x02, 0x02, 0x09]
        );
        assert_eq!(with[6..plain.len()], plain[6..]);
        assert_eq!(
            hex::encode(&with[plain.len()..]),
            "0902" /* 9: ga */
                .to_owned()
                + "0a"
                + "6473"
                + "73683a" /* 10: "ssh:" */
        );
    }

    #[test]
    fn decodes_an_ed25519_cose_key() {
        let mut buffer = Vec::new();
        Encoder::new(&mut buffer)
            .map(4)
            .and_then(|e| e.i8(1))
            .and_then(|e| e.i8(1))
            .and_then(|e| e.i8(3))
            .and_then(|e| e.i8(-8))
            .and_then(|e| e.i8(-1))
            .and_then(|e| e.i8(6))
            .and_then(|e| e.i8(-2))
            .and_then(|e| e.bytes(&[0x5A; 32]))
            .unwrap();
        let key = decode_cose_public_key(&mut Decoder::new(&buffer)).unwrap();
        assert_eq!(key, CosePublicKey::Ed25519([0x5A; 32]));
        // It is no key agreement key.
        assert!(decode_cose_key(&mut Decoder::new(&buffer)).is_err());
    }

    #[test]
    fn pin_lengths_follow_ctap2() {
        assert!(!pin_length_ok("123"));
        assert!(pin_length_ok("1234"));
        // Four code points, though more than four bytes.
        assert!(pin_length_ok("ééé1"));
        assert!(pin_length_ok(&"x".repeat(63)));
        assert!(!pin_length_ok(&"x".repeat(64)));
    }

    /// newPinEnc and pinUvAuthParam under protocol 1 for the fixed agreement
    /// above, new PIN "4321" and current PIN "1234", checked against bytes
    /// computed with Python's `cryptography` and `hmac`: AES-256-CBC with a
    /// zero IV over the PIN padded to 64 bytes, then the first 16 bytes of
    /// HMAC-SHA-256 over newPinEnc (setPIN) or newPinEnc || pinHashEnc
    /// (changePIN).
    #[test]
    fn protocol_one_new_pin_matches_a_fixed_vector() {
        let secret = hex::decode(FIXED_V1_SECRET).unwrap();
        let new_pin_enc = PinProtocol::V1
            .encrypt(&secret, &padded_pin("4321").unwrap()[..])
            .unwrap();
        assert_eq!(
            hex::encode(&new_pin_enc),
            "2c9d423bca236c0c1b2ca0b6583d1f9a5a43698a6acff041978d447dfc51d168\
             955d5fab005c7c7dc3b3ea810693c8fd72a21c08be11c54d6fda4c999513752f"
        );
        assert_eq!(
            hex::encode(PinProtocol::V1.authenticate(&secret, &new_pin_enc)),
            "09690bf9ec885fc1ffa4b3dd7a53ebe7"
        );
        let mut message = new_pin_enc.clone();
        message.extend_from_slice(&hex::decode(FIXED_V1_PIN_HASH_ENC).unwrap());
        assert_eq!(
            hex::encode(PinProtocol::V1.authenticate(&secret, &message)),
            "351750312c08f976446834693521cb9f"
        );
    }

    #[test]
    fn pins_are_padded_to_64_bytes() {
        let padded = padded_pin("1234").unwrap();
        assert_eq!(&padded[..4], b"1234");
        assert!(padded[4..].iter().all(|&b| b == 0));
        assert_eq!(padded_pin(&"x".repeat(63)).unwrap()[62], b'x');
        assert!(padded_pin(&"x".repeat(64)).is_err());
    }

    /// setPIN carries keys 1 to 5 and changePIN 1 to 6, in canonical order.
    #[test]
    fn new_pin_requests_are_laid_out_in_canonical_order() {
        let platform = secret_key(0x11).public_key();
        let mut cose = Vec::new();
        encode_cose_key(&mut Encoder::new(&mut cose), &platform).unwrap();
        let set =
            new_pin_request(PinProtocol::V1, &platform, &[0xAA; 16], &[0xBB; 64], None).unwrap();
        let expected = [
            "06a5", // authenticatorClientPIN, map(5)
            "0101", // pinUvAuthProtocol 1
            "0203", // subCommand: setPIN
            "03",   // keyAgreement
            &hex::encode(&cose),
            "0450", // pinUvAuthParam
            &"aa".repeat(16),
            "055840", // newPinEnc
            &"bb".repeat(64),
        ]
        .concat();
        assert_eq!(hex::encode(&set), expected);
        let change = new_pin_request(
            PinProtocol::V2,
            &platform,
            &[0xAA; 32],
            &[0xBB; 80],
            Some(&[0xCC; 32]),
        )
        .unwrap();
        let expected = [
            "06a6", // map(6)
            "0102", // pinUvAuthProtocol 2
            "0204", // subCommand: changePIN
            "03",
            &hex::encode(&cose),
            "045820",
            &"aa".repeat(32),
            "055850",
            &"bb".repeat(80),
            "065820", // pinHashEnc
            &"cc".repeat(32),
        ]
        .concat();
        assert_eq!(hex::encode(&change), expected);
    }

    use crate::fido::fake::FakeFido;

    fn fake() -> FakeFido {
        FakeFido::new(&[0x42; 32], "ssh:", &[1, 2, 3, 4], 0x01)
    }

    /// The fake takes a PIN set and then changed under either protocol,
    /// and the new PIN then gets a token.
    #[test]
    fn sets_and_changes_a_pin() {
        for protocols in [&[1u8][..], &[2], &[1, 2]] {
            let mut hid = CtapHid::new(fake().with_pin_unset(protocols));
            let info = get_info(&mut hid).unwrap();
            assert_eq!(info.client_pin, Some(false));
            let protocol = info.protocol().unwrap();
            // No PIN, no token.
            assert!(matches!(
                pin_token(&mut hid, protocol, "1234", None),
                Err(FidoError::PinNotSet)
            ));
            set_pin(&mut hid, protocol, "1234").unwrap();
            assert_eq!(hid.transport().current_pin(), Some("1234"));
            assert_eq!(get_info(&mut hid).unwrap().client_pin, Some(true));
            // A second setPIN is refused now that there is one.
            assert!(matches!(
                set_pin(&mut hid, protocol, "5678"),
                Err(FidoError::PinAuthInvalid)
            ));
            change_pin(&mut hid, protocol, "1234", "ünïcødé").unwrap();
            assert_eq!(hid.transport().current_pin(), Some("ünïcødé"));
            pin_token(&mut hid, protocol, "ünïcødé", None).unwrap();
        }
    }

    #[test]
    fn a_wrong_current_pin_is_refused_and_costs_a_try() {
        let mut hid = CtapHid::new(fake().with_pin("1234", 8, &[1]));
        let result = change_pin(&mut hid, PinProtocol::V1, "0000", "5678");
        assert!(matches!(result, Err(FidoError::PinInvalid)), "{result:?}");
        assert_eq!(hid.transport().current_pin(), Some("1234"));
        assert_eq!(retries(&mut hid, PinProtocol::V1).unwrap(), 7);
    }

    /// PINs of the wrong length never reach the authenticator.
    #[test]
    fn bad_new_pins_are_refused_before_sending() {
        let mut hid = CtapHid::new(fake().with_pin_unset(&[1]));
        for pin in ["123", &"x".repeat(64)] {
            assert!(matches!(
                set_pin(&mut hid, PinProtocol::V1, pin),
                Err(FidoError::PinLength)
            ));
        }
        assert_eq!(hid.transport().current_pin(), None);
        let mut hid = CtapHid::new(fake().with_pin("1234", 8, &[1]));
        assert!(matches!(
            change_pin(&mut hid, PinProtocol::V1, "1234", "12"),
            Err(FidoError::PinLength)
        ));
        assert_eq!(hid.transport().current_pin(), Some("1234"));
    }

    #[test]
    fn changing_needs_a_pin_set() {
        let mut hid = CtapHid::new(fake().with_pin_unset(&[1]));
        let result = change_pin(&mut hid, PinProtocol::V1, "1234", "5678");
        assert!(matches!(result, Err(FidoError::PinNotSet)), "{result:?}");
    }
}

//! `okctl key load SLOT --pgp FILE`: the private key material of an armored
//! OpenPGP private key, as the OnlyKey app and the Python client load it:
//! the primes p and q of an RSA key, the 32-byte secret of an ECC one.
//!
//! An OpenPGP key is usually several keys, a primary key and subkeys, each
//! for signing, encryption or certification. A slot holds one, so one is
//! picked: the one whose key flags suit the usage asked for (`--sign`, or
//! `--decrypt` and `--backup`, which decrypt) and whose kind suits the slot,
//! RSA in RSA1 to RSA4 and ECC in ECC1 to ECC16; `--pgp-key` names it
//! instead. The app and the Python client load the primary key whatever it
//! is for, which for a decryption key loads the wrong one.

use super::write::{UsageArgs, confirm_replace};
use anyhow::{Context, Result, anyhow, bail};
use onlykey_agent::challenge::ask_terminal;
use onlykey_agent::manage::{EccKeyType, KeySlot, KeyUsage, curve25519_from_rfc7748};
use onlykey_agent::protocol::RSA_LENGTHS;
use onlykey_agent::{HidTransport, OnlyKey, Timeouts};
use pgp::composed::{Deserializable, SignedSecretKey};
use pgp::crypto::ecc_curve::ECCCurve;
use pgp::crypto::{ecdh, ecdsa, eddsa_legacy};
use pgp::packet::{Signature, SignatureType};
use pgp::types::{
    EcdhPublicParams, EddsaLegacyPublicParams, KeyDetails, Password, PlainSecretParams,
    PublicParams,
};
use rsa::traits::PublicKeyParts;
use std::io::Read;
use std::path::Path;
use std::process::ExitCode;
use zeroize::Zeroizing;

/// What `--pgp` writes into a slot. Its Debug output shows the kind only.
#[derive(PartialEq, Eq)]
pub(super) enum PgpSecret {
    /// An Ed25519 seed, a P-256 or secp256k1 scalar, or a Curve25519 scalar
    /// in the firmware's (big-endian) order.
    Ecc(EccKeyType, Zeroizing<[u8; 32]>),
    /// The primes `p || q`, each padded to half the modulus length.
    Rsa(Zeroizing<Vec<u8>>),
}

impl std::fmt::Debug for PgpSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PgpSecret::Ecc(kind, _) => write!(f, "PgpSecret::Ecc({kind:?}, <secret>)"),
            PgpSecret::Rsa(primes) => write!(f, "PgpSecret::Rsa(<{} bytes>)", primes.len()),
        }
    }
}

/// The kind of slot a key goes in, when the OnlyKey can hold it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fits {
    Rsa,
    Ecc(EccKeyType),
}

/// One key in an OpenPGP key file: the primary key or a subkey.
#[derive(Debug, Clone)]
struct Candidate {
    /// 0 for the primary key, then the subkeys in file order.
    index: usize,
    key_id: String,
    fingerprint: String,
    /// `rsa2048`, `ed25519`, `cv25519`, `nistp256`, ... as gpg names them.
    algorithm: String,
    fits: Option<Fits>,
    sign: bool,
    /// Flagged for authentication, as gpg's `[A]` subkey for SSH is; the
    /// OnlyKey signs SSH challenges with a key loaded with --sign.
    auth: bool,
    encrypt: bool,
    revoked: bool,
}

impl Candidate {
    fn describe(&self) -> String {
        let what = if self.index == 0 {
            "primary key"
        } else {
            "subkey"
        };
        let mut usage = Vec::new();
        if self.sign {
            usage.push("sign");
        }
        if self.auth {
            usage.push("authenticate");
        }
        if self.encrypt {
            usage.push("encrypt");
        }
        if self.revoked {
            usage.push("revoked");
        }
        format!(
            "{what} {} ({}{}{})",
            self.key_id,
            self.algorithm,
            if usage.is_empty() { "" } else { ", " },
            usage.join(", ")
        )
    }

    /// Whether `wanted`, a key ID or fingerprint in hex, names this key.
    fn is(&self, wanted: &str) -> bool {
        let wanted: String = wanted
            .trim_start_matches("0x")
            .chars()
            .filter(|c| !c.is_whitespace())
            .collect::<String>()
            .to_ascii_uppercase();
        !wanted.is_empty() && (wanted == self.key_id || wanted == self.fingerprint)
    }
}

pub(super) fn load(
    slot: KeySlot,
    path: &Path,
    pgp_key: Option<&str>,
    usage: UsageArgs,
    yes: bool,
) -> Result<ExitCode> {
    let KeyFile { key, unreadable } = read_key(path)?;
    for reason in &unreadable {
        eprintln!("okctl: left out a key okctl cannot read: {reason}");
    }
    let candidates = candidates(&key);
    let chosen = choose(&candidates, slot, usage, pgp_key)?;
    let fits = chosen
        .fits
        .ok_or_else(|| anyhow!("the OnlyKey cannot hold {}", chosen.describe()))?;
    let usage = usage.for_kind(match fits {
        Fits::Rsa => super::write::KeyType::Rsa,
        Fits::Ecc(kind) => super::write::KeyType::from_ecc(kind),
    })?;
    eprintln!("okctl: loading the {}", chosen.describe());
    let shown = path.display().to_string();
    let secret = unlock(&key, chosen, &mut |prompt| {
        ask_terminal(&format!("Enter passphrase for {shown} ({prompt}):"), true)
    })?;
    let mut device = OnlyKey::open_with_timeouts(Timeouts::default())?;
    confirm_replace(slot, yes)?;
    println!("{}", write_secret(&mut device, slot, usage, &secret)?);
    Ok(ExitCode::SUCCESS)
}

/// The armored OpenPGP private key in `path` (`-` for standard input).
fn read_key(path: &Path) -> Result<KeyFile> {
    let shown = path.display();
    let mut text = Zeroizing::new(String::new());
    if path == Path::new("-") {
        std::io::stdin()
            .read_to_string(&mut text)
            .context("cannot read the OpenPGP key from standard input")?;
    } else {
        *text = std::fs::read_to_string(path).with_context(|| format!("cannot read {shown}"))?;
    }
    parse_key(&text).with_context(|| format!("cannot read {shown}"))
}

/// A parsed key file, and why any keys in it were left out.
#[derive(Debug)]
struct KeyFile {
    key: SignedSecretKey,
    unreadable: Vec<String>,
}

fn parse_key(text: &str) -> Result<KeyFile> {
    if !text.contains("-----BEGIN PGP PRIVATE KEY BLOCK-----") {
        bail!(
            "it is not an armored OpenPGP private key (one starting \
             \"-----BEGIN PGP PRIVATE KEY BLOCK-----\"); `gpg --armor \
             --export-secret-keys KEYID` writes one"
        );
    }
    let invalid = |e: pgp::errors::Error| anyhow!("it is not an OpenPGP private key: {e}");
    let mut dearmor = pgp::armor::Dearmor::new(text.as_bytes());
    dearmor.read_header().map_err(invalid)?;
    // rPGP refuses some keys the OnlyKey could take (an ECDH key on
    // secp256k1); leave a subkey it cannot read out, with its signatures,
    // rather than the whole file.
    let mut unreadable = Vec::new();
    let mut skipping = false;
    let mut packets = Vec::new();
    for packet in pgp::packet::PacketParser::new(std::io::BufReader::new(dearmor)) {
        match packet {
            Err(e) => {
                unreadable.push(e.to_string());
                skipping = true;
            }
            Ok(pgp::packet::Packet::Signature(_)) if skipping => {}
            Ok(packet) => {
                skipping = false;
                packets.push(Ok(packet));
            }
        }
    }
    let key = SignedSecretKey::from_packets(packets.into_iter().peekable())
        .next()
        .ok_or_else(|| anyhow!("it holds no OpenPGP private key"))?
        .map_err(|e| {
            anyhow!(
                "it is not an OpenPGP private key the OnlyKey can take: {e}{}",
                unreadable
                    .first()
                    .map_or_else(String::new, |first| format!(" ({first})"))
            )
        })?;
    Ok(KeyFile { key, unreadable })
}

/// The keys in `key`, primary first.
fn candidates(key: &SignedSecretKey) -> Vec<Candidate> {
    let primary = key.primary_key.public_key();
    let self_signatures = key
        .details
        .users
        .iter()
        .flat_map(|user| user.signatures.iter())
        .chain(&key.details.direct_signatures);
    let mut all = vec![candidate(
        0,
        primary,
        self_signatures,
        !key.details.revocation_signatures.is_empty(),
    )];
    for (i, sub) in key.secret_subkeys.iter().enumerate() {
        let revoked = sub
            .signatures
            .iter()
            .any(|s| s.typ() == Some(SignatureType::SubkeyRevocation));
        let bindings = sub
            .signatures
            .iter()
            .filter(|s| s.typ() == Some(SignatureType::SubkeyBinding));
        all.push(candidate(i + 1, sub.key.public_key(), bindings, revoked));
    }
    all
}

fn candidate<'a>(
    index: usize,
    key: &impl KeyDetails,
    signatures: impl Iterator<Item = &'a Signature>,
    revoked: bool,
) -> Candidate {
    let (mut sign, mut auth, mut encrypt, mut flagged) = (false, false, false, false);
    for flags in signatures.map(Signature::key_flags) {
        sign |= flags.sign();
        auth |= flags.authentication();
        encrypt |= flags.encrypt_comms() || flags.encrypt_storage();
        flagged |= flags.sign()
            || flags.authentication()
            || flags.encrypt_comms()
            || flags.encrypt_storage()
            || flags.certify();
    }
    let (algorithm, fits) = algorithm(key.public_params());
    if !flagged {
        // A key from before key flags: what its algorithm can do.
        use pgp::crypto::public_key::PublicKeyAlgorithm as Alg;
        let alg = key.algorithm();
        sign = matches!(
            alg,
            Alg::RSA | Alg::RSASign | Alg::ECDSA | Alg::EdDSALegacy | Alg::Ed25519
        );
        encrypt = matches!(alg, Alg::RSA | Alg::RSAEncrypt | Alg::ECDH | Alg::X25519);
    }
    Candidate {
        index,
        key_id: hex::encode_upper(key.legacy_key_id()),
        fingerprint: format!("{:X}", key.fingerprint()),
        algorithm,
        fits,
        sign,
        auth,
        encrypt,
        revoked,
    }
}

/// The key's algorithm, named as gpg names it, and the slot it fits.
fn algorithm(params: &PublicParams) -> (String, Option<Fits>) {
    let ecc = |name: &str, kind| (name.to_owned(), Some(Fits::Ecc(kind)));
    let curve = |curve: ECCCurve| match curve {
        ECCCurve::P256 => ecc("nistp256", EccKeyType::NistP256),
        ECCCurve::Secp256k1 => ecc("secp256k1", EccKeyType::Secp256k1),
        ECCCurve::Curve25519Legacy => ecc("cv25519", EccKeyType::Curve25519),
        ECCCurve::Ed25519Legacy => ecc("ed25519", EccKeyType::Ed25519),
        other => (other.name().to_owned(), None),
    };
    match params {
        PublicParams::RSA(rsa) => {
            let bits = rsa.key.size() * 8;
            let fits = RSA_LENGTHS.contains(&rsa.key.size()).then_some(Fits::Rsa);
            (format!("rsa{bits}"), fits)
        }
        PublicParams::EdDSALegacy(EddsaLegacyPublicParams::Ed25519 { .. })
        | PublicParams::Ed25519(_) => ecc("ed25519", EccKeyType::Ed25519),
        PublicParams::EdDSALegacy(EddsaLegacyPublicParams::Unsupported { curve: c, .. }) => {
            (c.name().to_owned(), None)
        }
        PublicParams::X25519(_) => ecc("x25519", EccKeyType::Curve25519),
        PublicParams::ECDH(ecdh) => match ecdh {
            EcdhPublicParams::Unsupported { curve: c, .. } => curve(c.clone()),
            other => curve(other.curve()),
        },
        PublicParams::ECDSA(ecdsa) => curve(ecdsa.curve()),
        other => (
            format!("{:?}", other)
                .split(['(', ' ', '{'])
                .next()
                .unwrap_or("unknown")
                .to_lowercase(),
            None,
        ),
    }
}

/// The key to load: the one `wanted` names, or else the only one that suits
/// the slot and the usage.
fn choose<'a>(
    candidates: &'a [Candidate],
    slot: KeySlot,
    usage: UsageArgs,
    wanted: Option<&str>,
) -> Result<&'a Candidate> {
    let listing = || {
        candidates
            .iter()
            .map(|c| format!("\n  {}", c.describe()))
            .collect::<String>()
    };
    let slot_fits = |c: &Candidate| {
        matches!(
            (slot, c.fits),
            (KeySlot::Rsa(_), Some(Fits::Rsa)) | (KeySlot::Ecc(_), Some(Fits::Ecc(_)))
        )
    };
    if let KeySlot::Hmac(_) = slot {
        bail!("{slot} holds HMAC keys, not OpenPGP keys; use RSA1 to RSA4 or ECC1 to ECC16");
    }
    if let Some(wanted) = wanted {
        let chosen = candidates
            .iter()
            .find(|c| c.is(wanted))
            .ok_or_else(|| anyhow!("the file has no key {wanted}; it holds:{}", listing()))?;
        if chosen.fits.is_some() && !slot_fits(chosen) {
            bail!(
                "{slot} cannot hold the {}; {}",
                chosen.describe(),
                if chosen.fits == Some(Fits::Rsa) {
                    "RSA keys go in RSA1 to RSA4"
                } else {
                    "ECC keys go in ECC1 to ECC16"
                }
            );
        }
        return Ok(chosen);
    }
    let decrypts = usage.decrypt || usage.backup;
    let suits = |c: &&Candidate| {
        !c.revoked && slot_fits(c) && (!usage.sign || c.sign || c.auth) && (!decrypts || c.encrypt)
    };
    let matching: Vec<&Candidate> = candidates.iter().filter(suits).collect();
    let purpose = match (usage.sign, decrypts) {
        (true, true) => "signs and decrypts",
        (true, false) => "signs",
        (false, true) => "decrypts",
        (false, false) => bail!("say what the key is for: --sign, --decrypt or --backup"),
    };
    let kind = if matches!(slot, KeySlot::Rsa(_)) {
        "RSA"
    } else {
        "ECC"
    };
    match matching[..] {
        [one] => Ok(one),
        [] => bail!(
            "the file has no {kind} key that {purpose}, for {slot}; it holds:{}\n\
             `--pgp-key KEYID` loads one of them anyway",
            listing()
        ),
        _ => bail!(
            "the file has more than one {kind} key that {purpose}:{}\n\
             say which with `--pgp-key KEYID`",
            matching
                .iter()
                .map(|c| format!("\n  {}", c.describe()))
                .collect::<String>()
        ),
    }
}

/// The secret of `chosen`, decrypted with a passphrase from `ask` (given a
/// description of the key; three tries) when it is protected.
fn unlock(
    key: &SignedSecretKey,
    chosen: &Candidate,
    ask: &mut dyn FnMut(&str) -> Option<Zeroizing<String>>,
) -> Result<PgpSecret> {
    let convert = |public: &PublicParams, plain: &PlainSecretParams| {
        Ok(slot_secret(public, plain).map_err(|e| e.to_string()))
    };
    let try_with = |password: &Password| -> pgp::errors::Result<pgp::errors::Result<_>> {
        if chosen.index == 0 {
            key.primary_key.unlock(password, convert)
        } else {
            key.secret_subkeys[chosen.index - 1]
                .key
                .unlock(password, convert)
        }
    };
    let encrypted = if chosen.index == 0 {
        key.primary_key.secret_params().is_encrypted()
    } else {
        key.secret_subkeys[chosen.index - 1]
            .key
            .secret_params()
            .is_encrypted()
    };
    let finish =
        |converted: std::result::Result<PgpSecret, String>| converted.map_err(|e| anyhow!(e));
    if !encrypted {
        return finish(try_with(&Password::empty())??);
    }
    let description = chosen.describe();
    let mut last = None;
    for attempt in 0..3 {
        if attempt > 0 {
            eprintln!("okctl: wrong passphrase");
        }
        let Some(passphrase) = ask(&description).filter(|p| !p.is_empty()) else {
            bail!("the {description} is protected, and no passphrase was entered");
        };
        match try_with(&Password::from(passphrase.as_str())) {
            Ok(converted) => return finish(converted?),
            Err(e) => last = Some(e),
        }
    }
    Err(anyhow!(
        "cannot unlock the {description}: {}",
        last.map_or_else(String::new, |e| e.to_string())
    ))
}

/// What the OnlyKey stores for a key with these parameters.
fn slot_secret(
    public: &PublicParams,
    plain: &PlainSecretParams,
) -> std::result::Result<PgpSecret, String> {
    let ecc = |kind, bytes: &[u8]| -> std::result::Result<PgpSecret, String> {
        // MPIs drop leading zeros; the slot wants all 32 bytes.
        let bytes = match bytes {
            [0, rest @ ..] if bytes.len() == 33 => rest,
            _ => bytes,
        };
        if bytes.len() > 32 {
            return Err(format!("the key's secret is {} bytes, not 32", bytes.len()));
        }
        let mut secret = Zeroizing::new([0u8; 32]);
        secret[32 - bytes.len()..].copy_from_slice(bytes);
        Ok(PgpSecret::Ecc(kind, secret))
    };
    let curve25519 = |little_endian: &[u8; 32]| {
        PgpSecret::Ecc(
            EccKeyType::Curve25519,
            curve25519_from_rfc7748(little_endian),
        )
    };
    let unsupported = |what: String| {
        Err(format!(
            "the OnlyKey cannot hold {what} keys; it takes RSA-2048, RSA-4096, ed25519, \
             cv25519, nistp256 and secp256k1 keys"
        ))
    };
    match plain {
        PlainSecretParams::RSA(secret) => {
            let PublicParams::RSA(rsa) = public else {
                return Err("an RSA secret with a public key that is not RSA".to_owned());
            };
            let len = rsa.key.size();
            if !RSA_LENGTHS.contains(&len) {
                return unsupported(format!("RSA-{}", len * 8));
            }
            if rsa.key.e().to_bytes_be() != [1, 0, 1] {
                return Err(
                    "the OnlyKey takes RSA keys whose public exponent is 65537; this one's is not"
                        .to_owned(),
                );
            }
            let (d, p, q, u) = secret.to_bytes().map_err(|e| e.to_string())?;
            drop((Zeroizing::new(d), Zeroizing::new(u)));
            let (p, q) = (Zeroizing::new(p), Zeroizing::new(q));
            let half = len / 2;
            let mut primes = Zeroizing::new(vec![0u8; len]);
            for (i, prime) in [&p, &q].into_iter().enumerate() {
                if prime.is_empty() || prime.len() > half {
                    return Err(
                        "this RSA key's primes are not each half the length of its modulus"
                            .to_owned(),
                    );
                }
                let end = (i + 1) * half;
                primes[end - prime.len()..end].copy_from_slice(prime);
            }
            Ok(PgpSecret::Rsa(primes))
        }
        PlainSecretParams::EdDSALegacy(eddsa_legacy::SecretKey::Ed25519(secret))
        | PlainSecretParams::Ed25519(secret) => ecc(EccKeyType::Ed25519, secret.as_bytes()),
        PlainSecretParams::X25519(secret) => Ok(curve25519(secret.as_bytes())),
        PlainSecretParams::ECDH(ecdh::SecretKey::Curve25519Legacy(secret)) => {
            // Held little-endian, as X25519 uses it; the file has it reversed.
            Ok(curve25519(secret.as_bytes()))
        }
        PlainSecretParams::ECDH(ecdh::SecretKey::P256 { secret }) => ecc(
            EccKeyType::NistP256,
            &Zeroizing::new(secret.to_bytes().to_vec()),
        ),
        PlainSecretParams::ECDSA(ecdsa::SecretKey::P256(secret)) => ecc(
            EccKeyType::NistP256,
            &Zeroizing::new(secret.to_bytes().to_vec()),
        ),
        PlainSecretParams::ECDSA(ecdsa::SecretKey::Secp256k1(secret)) => ecc(
            EccKeyType::Secp256k1,
            &Zeroizing::new(secret.to_bytes().to_vec()),
        ),
        // rPGP does no ECDH on secp256k1, but keeps its secret.
        PlainSecretParams::ECDH(ecdh::SecretKey::Unsupported {
            curve: ECCCurve::Secp256k1,
            mpi_data,
        }) => ecc(EccKeyType::Secp256k1, mpi_data),
        _ => unsupported(algorithm(public).0),
    }
}

/// Write `secret` into `slot`, which `choose` made sure can hold it.
fn write_secret<T: HidTransport>(
    device: &mut OnlyKey<T>,
    slot: KeySlot,
    usage: KeyUsage,
    secret: &PgpSecret,
) -> Result<String> {
    Ok(match (slot, secret) {
        (KeySlot::Ecc(ecc), PgpSecret::Ecc(kind, key)) => {
            device.set_ecc_key(ecc, *kind, usage, key)?
        }
        (KeySlot::Rsa(rsa), PgpSecret::Rsa(primes)) => device.set_rsa_key(rsa, usage, primes)?,
        _ => bail!("{slot} cannot hold this key"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use onlykey_agent::DeviceStatus;
    use onlykey_agent::transport::fake::{ScriptedTransport, Step};
    use std::time::Duration;

    const DATA: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/data/pgp");

    fn key(name: &str) -> SignedSecretKey {
        let file =
            parse_key(&std::fs::read_to_string(format!("{DATA}/{name}.asc")).unwrap()).unwrap();
        // Only the secp256k1 file has a key rPGP cannot read: its ECDH subkey.
        assert_eq!(
            file.unreadable.len(),
            usize::from(name == "secp256k1"),
            "{name}"
        );
        file.key
    }

    fn frames(name: &str) -> Vec<Step> {
        let all: serde_json::Value = serde_json::from_str(
            &std::fs::read_to_string(format!("{DATA}/python_frames.json")).unwrap(),
        )
        .unwrap();
        all[name]
            .as_array()
            .unwrap_or_else(|| panic!("no frames {name}"))
            .iter()
            .map(|f| {
                Step::ExpectWrite(
                    hex::decode(f.as_str().unwrap())
                        .unwrap()
                        .try_into()
                        .unwrap(),
                )
            })
            .collect()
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

    fn text(s: &str) -> [u8; 64] {
        let mut r = [0u8; 64];
        r[..s.len()].copy_from_slice(s.as_bytes());
        r
    }

    fn slot(s: &str) -> KeySlot {
        s.parse().unwrap()
    }

    const SIGN: UsageArgs = UsageArgs {
        sign: true,
        decrypt: false,
        backup: false,
    };
    const DECRYPT: UsageArgs = UsageArgs {
        sign: false,
        decrypt: true,
        backup: false,
    };

    /// gpg's `[A]` subkey, the one SSH uses: it is a signing key for the
    /// OnlyKey, and never a decryption key.
    #[test]
    fn an_authentication_key_signs_and_does_not_decrypt() {
        let key = |index, sign, auth, encrypt| Candidate {
            index,
            key_id: format!("{index:016X}"),
            fingerprint: String::new(),
            algorithm: "rsa2048".into(),
            fits: Some(Fits::Rsa),
            sign,
            auth,
            encrypt,
            revoked: false,
        };
        // A certify-only primary and an [A] RSA subkey.
        let keys = [key(0, false, false, false), key(1, false, true, false)];
        let chosen = choose(&keys, slot("RSA1"), SIGN, None).unwrap();
        assert_eq!(chosen.index, 1);
        assert!(chosen.describe().contains("authenticate"));
        assert!(choose(&keys, slot("RSA1"), DECRYPT, None).is_err());
    }

    fn no_passphrase(_: &str) -> Option<Zeroizing<String>> {
        panic!("no passphrase should be asked for")
    }

    /// The public key the OnlyKey would compute from what it is sent, as
    /// the OpenPGP file has it.
    fn public_of(secret: &PgpSecret) -> Vec<u8> {
        match secret {
            PgpSecret::Ecc(EccKeyType::Ed25519, seed) => {
                ed25519_dalek::SigningKey::from_bytes(seed)
                    .verifying_key()
                    .to_bytes()
                    .to_vec()
            }
            PgpSecret::Ecc(EccKeyType::Curve25519, stored) => {
                // The firmware reverses the stored key and multiplies.
                let mut scalar = **stored;
                scalar.reverse();
                x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(scalar))
                    .as_bytes()
                    .to_vec()
            }
            PgpSecret::Ecc(EccKeyType::NistP256, scalar) => {
                p256::SecretKey::from_slice(&scalar[..])
                    .unwrap()
                    .public_key()
                    .to_sec1_bytes()
                    .to_vec()
            }
            PgpSecret::Ecc(EccKeyType::Secp256k1, scalar) => {
                k256::SecretKey::from_slice(&scalar[..])
                    .unwrap()
                    .public_key()
                    .to_sec1_bytes()
                    .to_vec()
            }
            PgpSecret::Rsa(primes) => {
                let half = primes.len() / 2;
                let p = rsa::BigUint::from_bytes_be(&primes[..half]);
                let q = rsa::BigUint::from_bytes_be(&primes[half..]);
                (p * q).to_bytes_be()
            }
        }
    }

    /// The public key in the file, in the form `public_of` gives.
    fn file_public(params: &PublicParams) -> Vec<u8> {
        use pgp::types::EcdsaPublicParams;
        match params {
            PublicParams::RSA(rsa) => rsa.key.n().to_bytes_be(),
            PublicParams::EdDSALegacy(EddsaLegacyPublicParams::Ed25519 { key }) => {
                key.to_bytes().to_vec()
            }
            PublicParams::ECDH(EcdhPublicParams::Curve25519Legacy { p, .. }) => {
                p.as_bytes().to_vec()
            }
            PublicParams::ECDH(EcdhPublicParams::P256 { p, .. }) => p.to_sec1_bytes().to_vec(),
            PublicParams::ECDSA(EcdsaPublicParams::P256 { key }) => key.to_sec1_bytes().to_vec(),
            PublicParams::ECDSA(EcdsaPublicParams::Secp256k1 { key }) => {
                key.to_sec1_bytes().to_vec()
            }
            PublicParams::ECDH(EcdhPublicParams::Unsupported { opaque, .. }) => {
                // An MPI of the SEC1 point, after the curve OID.
                let oid_len = usize::from(opaque[0]);
                let mpi = &opaque[1 + oid_len..];
                let bits = usize::from(u16::from_be_bytes([mpi[0], mpi[1]]));
                mpi[2..2 + bits.div_ceil(8)].to_vec()
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    fn public_params(key: &SignedSecretKey, index: usize) -> &PublicParams {
        if index == 0 {
            key.primary_key.public_key().public_params()
        } else {
            key.secret_subkeys[index - 1]
                .key
                .public_key()
                .public_params()
        }
    }

    /// Every key of every test file goes in as the Python client sends it,
    /// and is the key the file holds: the public key the OnlyKey would
    /// compute from it is the file's.
    #[test]
    fn keys_go_in_as_python_sends_them() {
        let cases = [
            ("ed25519", 0, "ECC1", "s", EccKeyType::Ed25519 as u8),
            ("ed25519", 1, "ECC1", "d", EccKeyType::Curve25519 as u8),
            ("nistp256", 0, "ECC1", "s", 2),
            ("nistp256", 1, "ECC1", "d", 2),
            ("secp256k1", 0, "ECC1", "s", 3),
            ("subkeys", 1, "ECC1", "s", 1),
            ("subkeys", 2, "ECC1", "d", 4),
            ("rsa2048", 0, "RSA1", "s", 0),
            ("rsa2048", 1, "RSA1", "d", 0),
            ("subkeys", 3, "RSA1", "d", 0),
        ];
        for (name, index, slot_name, features, ecc_type) in cases {
            let key = key(name);
            let candidates = candidates(&key);
            let usage = if features == "s" { SIGN } else { DECRYPT };
            let chosen = choose(&candidates, slot(slot_name), usage, None)
                .unwrap_or_else(|e| panic!("{name} {features}: {e}"));
            assert_eq!(chosen.index, index, "{name} {features}");
            let secret = unlock(&key, chosen, &mut |_| {
                Some(Zeroizing::new("correct horse".into()))
            })
            .unwrap();
            if let PgpSecret::Ecc(kind, _) = &secret {
                assert_eq!(*kind as u8, ecc_type, "{name} {features}");
            }
            assert_eq!(
                public_of(&secret),
                file_public(public_params(&key, index)),
                "{name} {index}: the slot would hold another key"
            );
            let mut steps = frames(&format!("{name}_{index}_{features}"));
            steps.push(Step::Reply(text("Successfully set it")));
            let mut ok = device(steps);
            let key_usage = if features == "s" {
                KeyUsage::SIGN
            } else {
                KeyUsage::DECRYPT
            };
            write_secret(&mut ok, slot(slot_name), key_usage, &secret).unwrap();
            ok.into_transport().assert_done();
        }
    }

    #[test]
    fn keys_are_chosen_by_usage_and_slot() {
        let subkeys = candidates(&key("subkeys"));
        let err = |slot_name, usage, wanted| {
            choose(&subkeys, slot(slot_name), usage, wanted)
                .unwrap_err()
                .to_string()
        };
        // Only the certify-only primary key and the subkeys are there: no
        // RSA key signs, and the primary key signs nothing.
        let e = err("RSA2", SIGN, None);
        assert!(e.contains("no RSA key that signs"), "{e}");
        assert!(e.contains("primary key F67913C183E2870D (ed25519)"), "{e}");
        // Named, a key goes in whatever its flags.
        let primary = choose(&subkeys, slot("ECC3"), SIGN, Some("0xf67913c183e2870d")).unwrap();
        assert_eq!(primary.index, 0);
        // So does one named by fingerprint, spaced as gpg shows it.
        let fingerprint = subkeys[3].fingerprint.clone();
        let spaced: String = fingerprint
            .as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect::<Vec<_>>()
            .join(" ");
        assert_eq!(
            choose(&subkeys, slot("RSA3"), SIGN, Some(&spaced))
                .unwrap()
                .index,
            3
        );
        let e = err("RSA1", DECRYPT, Some("456C75587E57D56D"));
        assert!(e.contains("ECC keys go in ECC1 to ECC16"), "{e}");
        let e = err("ECC1", DECRYPT, Some("0123456789ABCDEF"));
        assert!(e.contains("no key 0123456789ABCDEF"), "{e}");
        let e = err("HMAC1", DECRYPT, None);
        assert!(e.contains("HMAC keys"), "{e}");
        // A key that signs and encrypts suits both at once.
        let both = UsageArgs {
            sign: true,
            decrypt: true,
            backup: false,
        };
        let e = err("ECC1", both, None);
        assert!(e.contains("no ECC key that signs and decrypts"), "{e}");
        // The backup key decrypts backups.
        let backup = UsageArgs {
            backup: true,
            ..UsageArgs::default()
        };
        let chosen = choose(&subkeys, slot("ECC1"), backup, None).unwrap();
        assert_eq!(chosen.algorithm, "cv25519");
    }

    #[test]
    fn more_than_one_suitable_key_must_be_named() {
        let mut keys = candidates(&key("subkeys"));
        let mut second = keys[2].clone();
        second.index = 4;
        second.key_id = "1111111111111111".into();
        keys.push(second.clone());
        let e = choose(&keys, slot("ECC1"), DECRYPT, None)
            .unwrap_err()
            .to_string();
        assert!(e.contains("more than one ECC key that decrypts"), "{e}");
        assert!(e.contains("--pgp-key"), "{e}");
        // A revoked subkey is passed over.
        keys.last_mut().unwrap().revoked = true;
        assert_eq!(choose(&keys, slot("ECC1"), DECRYPT, None).unwrap().index, 2);
    }

    #[test]
    fn protected_keys_ask_for_their_passphrase() {
        let key = key("rsa2048");
        let candidates = candidates(&key);
        let chosen = &candidates[1];
        let mut asked = Vec::new();
        let mut answers = vec!["wrong", "correct horse"].into_iter();
        let secret = unlock(&key, chosen, &mut |what| {
            asked.push(what.to_owned());
            answers.next().map(|a| Zeroizing::new(a.to_owned()))
        })
        .unwrap();
        assert!(matches!(secret, PgpSecret::Rsa(ref p) if p.len() == 256));
        assert_eq!(asked.len(), 2);
        assert!(asked[0].contains("subkey 1582673875A26F8A (rsa2048, encrypt)"));
        let e = unlock(&key, chosen, &mut |_| None).unwrap_err().to_string();
        assert!(e.contains("no passphrase was entered"), "{e}");
        let e = unlock(&key, chosen, &mut |_| Some(Zeroizing::new("nope".into())))
            .unwrap_err()
            .to_string();
        assert!(e.contains("cannot unlock"), "{e}");
        // An unprotected key asks nothing.
        let ed = super::tests::key("ed25519");
        unlock(&ed, &super::candidates(&ed)[0], &mut no_passphrase).unwrap();
    }

    /// An RFC 9580 X25519 key is held little-endian, unlike the legacy one.
    #[test]
    fn x25519_keys_are_reversed_for_the_slot() {
        let raw: [u8; 32] = std::array::from_fn(|i| i as u8 + 1);
        let secret = pgp::crypto::x25519::SecretKey::try_from_bytes(raw).unwrap();
        let public = PublicParams::X25519(pgp::types::X25519PublicParams::from(&secret));
        let PgpSecret::Ecc(EccKeyType::Curve25519, stored) =
            slot_secret(&public, &PlainSecretParams::X25519(secret)).unwrap()
        else {
            panic!("expected a Curve25519 key");
        };
        assert_eq!(*stored, *curve25519_from_rfc7748(&raw));
        assert_eq!(algorithm(&public).0, "x25519");
    }

    #[test]
    fn other_files_are_refused() {
        let e = parse_key("-----BEGIN OPENSSH PRIVATE KEY-----\n")
            .unwrap_err()
            .to_string();
        assert!(e.contains("--export-secret-keys"), "{e}");
        let public =
            "-----BEGIN PGP PRIVATE KEY BLOCK-----\n\nAAAA\n-----END PGP PRIVATE KEY BLOCK-----\n";
        assert!(parse_key(public).is_err());
    }
}

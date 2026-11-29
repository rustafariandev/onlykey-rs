//! `okctl key generate / load / wipe / label`: changing what a key slot
//! holds. Writing and wiping keys needs config mode; the token refuses
//! outside it, and okctl reports that.

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, ValueEnum};
use onlykey_agent::decrypt::KemKind;
use onlykey_agent::manage::{
    EccKeyType, HMAC_FRAME_KEY_LEN, KeySlot, KeyUsage, MAX_HMAC_KEY_LEN, curve25519_from_rfc7748,
};
use onlykey_agent::pqc::COMPOSITE_KEY_LEN;
use onlykey_agent::ssh_key::PrivateKey;
use onlykey_agent::ssh_key::private::{KeypairData, RsaKeypair};
use onlykey_agent::{HidTransport, OnlyKey, RsaSlot, Slot, Timeouts};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroizing;

/// The kinds of key `generate` and `load` write.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum KeyType {
    /// Ed25519 for signing; the same key is X25519 for decryption. ECC slot.
    Ed25519,
    /// NIST P-256. ECC slot.
    Nistp256,
    /// secp256k1. ECC slot.
    Secp256k1,
    /// Curve25519 (X25519), for decryption and backups only. ECC slot.
    Curve25519,
    /// ML-KEM-768, for decryption only. ECC slot; firmware 3.1.0 or later.
    #[value(name = "ml-kem-768")]
    MlKem768,
    /// X-Wing (ML-KEM-768 with X25519), for decryption only. ECC slot;
    /// firmware 3.1.0 or later.
    XWing,
    /// RSA-2048 or RSA-4096. RSA slot. The token cannot make RSA keys, so
    /// `generate` makes one on this computer and loads it.
    Rsa,
    /// HMAC-SHA1 challenge-response. HMAC1 or HMAC2; `load` only.
    Hmac,
    /// A composite post-quantum OpenPGP key (ML-KEM-768 + X25519 and
    /// ML-DSA-65 + Ed25519), as its 160-byte seed blob. RSA slot; `load`
    /// only; firmware 3.1.0 or later.
    PqcPgp,
}

impl KeyType {
    fn kem(self) -> Option<KemKind> {
        match self {
            KeyType::MlKem768 => Some(KemKind::MlKem768),
            KeyType::XWing => Some(KemKind::XWing),
            _ => None,
        }
    }

    fn ecc(self) -> Option<EccKeyType> {
        match self {
            KeyType::Ed25519 => Some(EccKeyType::Ed25519),
            KeyType::Nistp256 => Some(EccKeyType::NistP256),
            KeyType::Secp256k1 => Some(EccKeyType::Secp256k1),
            KeyType::Curve25519 => Some(EccKeyType::Curve25519),
            _ => None,
        }
    }

    pub(super) fn from_ecc(kind: EccKeyType) -> KeyType {
        match kind {
            EccKeyType::Ed25519 => KeyType::Ed25519,
            EccKeyType::NistP256 => KeyType::Nistp256,
            EccKeyType::Secp256k1 => KeyType::Secp256k1,
            EccKeyType::Curve25519 => KeyType::Curve25519,
        }
    }

    fn name(self) -> String {
        self.to_possible_value()
            .map(|v| v.get_name().to_owned())
            .unwrap_or_default()
    }
}

/// What a written ECC or RSA key may be used for.
#[derive(Debug, Args, Clone, Copy, Default)]
pub struct UsageArgs {
    /// The key signs (needed for okagent).
    #[arg(long)]
    pub sign: bool,
    /// The key decrypts.
    #[arg(long)]
    pub decrypt: bool,
    /// The key is the backup key, which encrypts the token's backups and
    /// decrypts them on restore. Only one key can be.
    #[arg(long)]
    pub backup: bool,
}

impl UsageArgs {
    fn any(self) -> bool {
        self.sign || self.decrypt || self.backup
    }

    fn usage(self) -> KeyUsage {
        let mut usage = KeyUsage::NONE;
        if self.sign {
            usage = usage | KeyUsage::SIGN;
        }
        if self.decrypt {
            usage = usage | KeyUsage::DECRYPT;
        }
        if self.backup {
            usage = usage | KeyUsage::BACKUP;
        }
        usage
    }

    /// The usage for a key of `kind`: ECC and RSA keys need one, and the
    /// others take none.
    pub(super) fn for_kind(self, kind: KeyType) -> Result<KeyUsage> {
        match kind {
            KeyType::Curve25519 => {
                if self.sign {
                    bail!(
                        "curve25519 keys cannot sign, only decrypt: take --decrypt or --backup \
                         (an ed25519 key signs, and decrypts as X25519 too)"
                    );
                }
                if !self.any() {
                    bail!("say what the curve25519 key is for: --decrypt, --backup or both");
                }
                Ok(self.usage())
            }
            KeyType::Ed25519 | KeyType::Nistp256 | KeyType::Secp256k1 | KeyType::Rsa => {
                if !self.any() {
                    bail!(
                        "say what the {} key is for: --sign, --decrypt or --backup (one or more)",
                        kind.name()
                    );
                }
                Ok(self.usage())
            }
            KeyType::MlKem768 | KeyType::XWing | KeyType::Hmac | KeyType::PqcPgp => {
                if self.any() {
                    bail!(
                        "{} keys take no --sign, --decrypt or --backup: {}",
                        kind.name(),
                        match kind {
                            KeyType::Hmac => "they answer HMAC challenges",
                            KeyType::PqcPgp => "they always sign and decrypt",
                            _ => "they only decrypt",
                        }
                    );
                }
                Ok(KeyUsage::NONE)
            }
        }
    }
}

#[derive(Debug, Args)]
pub struct GenerateArgs {
    /// Slot to generate the key in: ECC1 to ECC16, or RSA1 to RSA4 for an
    /// RSA key. Any key already there is replaced; the slot is not checked
    /// first.
    #[arg(value_name = "SLOT")]
    pub slot: Slot,

    /// Kind of key: ed25519, nistp256, secp256k1, curve25519, ml-kem-768 or
    /// x-wing, which the token generates, or rsa, which okctl generates.
    #[arg(long = "type", value_enum, value_name = "TYPE")]
    pub kind: KeyType,

    /// Size of an RSA key: 2048 (the default) or 4096.
    #[arg(long, value_name = "BITS")]
    pub bits: Option<usize>,

    #[command(flatten)]
    pub usage: UsageArgs,

    /// Write without asking for confirmation.
    #[arg(short, long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct LoadArgs {
    /// Slot to write the key into: ECC1 to ECC16, RSA1 to RSA4, or HMAC1 and
    /// HMAC2. Any key already there is replaced; the slot is not checked
    /// first.
    #[arg(value_name = "SLOT")]
    pub slot: KeySlot,

    /// Kind of key, which must suit the slot. Not with --pgp, where the key
    /// file says.
    #[arg(
        long = "type",
        value_enum,
        value_name = "TYPE",
        required_unless_present = "pgp",
        conflicts_with = "pgp"
    )]
    pub kind: Option<KeyType>,

    #[command(flatten)]
    pub usage: UsageArgs,

    /// File holding the private key as hex (whitespace ignored), or `-` for
    /// standard input: 32 bytes for an ECC key (an Ed25519 seed, a scalar,
    /// or an X25519 key in RFC 7748 order, as WireGuard and age write it)
    /// or the seed of an ML-KEM or X-Wing key, the primes p || q for RSA
    /// (256 bytes for RSA-2048, 512 for RSA-4096), up to 32 bytes for
    /// HMAC, and the 160-byte seed blob of a composite PQC key (what
    /// onlykey-cli's `setkey PQCn p` takes). An OpenSSH key file goes in
    /// with `okctl key import` instead.
    #[arg(
        value_name = "FILE",
        required_unless_present = "pgp",
        conflicts_with = "pgp"
    )]
    pub file: Option<PathBuf>,

    /// Load a key from an armored OpenPGP private key file (`-` for standard
    /// input), as `gpg --armor --export-secret-keys` writes it, instead: the
    /// primary key or subkey that suits the slot (RSA or ECC) and the usage
    /// (--sign, or --decrypt and --backup, which decrypt). Its passphrase,
    /// if it has one, is asked for on the terminal.
    #[arg(long, value_name = "FILE")]
    pub pgp: Option<PathBuf>,

    /// With --pgp, the key to load, by key ID or fingerprint, when more than
    /// one suits or to load one whose key flags do not.
    #[arg(long, value_name = "KEYID")]
    pub pgp_key: Option<String>,

    /// Write without asking for confirmation.
    #[arg(short, long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct WipeArgs {
    /// Slot whose key to erase: ECC1 to ECC16, RSA1 to RSA4, HMAC1 or HMAC2.
    #[arg(value_name = "SLOT")]
    pub slot: KeySlot,

    /// Wipe without asking for confirmation.
    #[arg(short, long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct LabelArgs {
    /// Slot to label: ECC1 to ECC16 or RSA1 to RSA4.
    #[arg(value_name = "SLOT")]
    pub slot: Slot,

    /// The label, at most 16 bytes; an empty one ("") clears it.
    #[arg(value_name = "TEXT")]
    pub label: String,
}

pub fn generate(args: &GenerateArgs) -> Result<ExitCode> {
    if args.kind == KeyType::Hmac {
        bail!("the OnlyKey cannot generate HMAC keys; make one elsewhere and `okctl key load` it");
    }
    if args.kind == KeyType::PqcPgp {
        bail!(
            "the OnlyKey cannot generate composite PQC keys; make one elsewhere and `okctl key \
             load` its seed blob"
        );
    }
    if args.bits.is_some() && args.kind != KeyType::Rsa {
        bail!("--bits is for RSA keys only");
    }
    if let Some(bits) = args.bits
        && bits != 2048
        && bits != 4096
    {
        bail!("the OnlyKey takes RSA-2048 and RSA-4096 keys, not RSA-{bits}");
    }
    refuse_generated_backup_key(args.usage)?;
    let usage = args.usage.for_kind(args.kind)?;
    match (args.slot, args.kind) {
        (Slot::Rsa(rsa), KeyType::Rsa) => {
            generate_rsa(rsa, args.bits.unwrap_or(2048), usage, args.yes)
        }
        (Slot::Ecc(ecc), kind) if kind != KeyType::Rsa => {
            generate_on_token(ecc, kind, usage, args.yes)
        }
        (slot, kind) => {
            let wants = if kind == KeyType::Rsa {
                "RSA1 to RSA4"
            } else {
                "ECC1 to ECC16"
            };
            bail!(
                "{slot} cannot hold {} keys; they go in {wants}",
                kind.name()
            )
        }
    }
}

/// A backup key nobody else holds makes backups that can only ever be
/// restored to this token: the firmware encrypts every backup to the backup
/// key (and puts that key in the backup, encrypted to itself), so a
/// replacement token cannot read them.
fn refuse_generated_backup_key(usage: UsageArgs) -> Result<()> {
    if usage.backup {
        bail!(
            "a generated backup key exists only on this OnlyKey, so its backups could never be \
             restored to another one; `okctl key load --backup` a key you keep a copy of, or \
             set a backup passphrase with `okctl backup passphrase`"
        );
    }
    Ok(())
}

fn generate_on_token(
    slot: onlykey_agent::EccSlot,
    kind: KeyType,
    usage: KeyUsage,
    yes: bool,
) -> Result<ExitCode> {
    confirm_replace(KeySlot::Ecc(slot), yes)?;
    let mut device = OnlyKey::open_with_timeouts(Timeouts::default())?;
    match generate_into(&mut device, slot, kind, usage)? {
        Generated::Ecc(reply) => {
            println!("{reply}");
            eprintln!(
                "okctl: the private key never leaves the OnlyKey; once it is out of config mode, \
                 `okctl key list -p {slot}` shows the public key"
            );
        }
        Generated::Kem(public) => {
            eprintln!(
                "okctl: generated {} key in {slot}; its public key ({} bytes, hex):",
                kind.name(),
                public.len()
            );
            println!("{}", hex::encode(public));
        }
    }
    Ok(ExitCode::SUCCESS)
}

/// Make an RSA key on this computer, load it into `slot`, and print its
/// public key. okctl keeps no copy of the private key.
fn generate_rsa(slot: RsaSlot, bits: usize, usage: KeyUsage, yes: bool) -> Result<ExitCode> {
    confirm_replace(KeySlot::Rsa(slot), yes)?;
    eprintln!(
        "okctl: generating an RSA-{bits} key on this computer (the OnlyKey cannot make RSA keys); \
         okctl keeps no copy once it is loaded"
    );
    let key = new_rsa_key(bits)?;
    let mut device = OnlyKey::open_with_timeouts(Timeouts::default())?;
    let reply = load_rsa_key(&mut device, slot, usage, &key)?;
    eprintln!("okctl: {reply}; its public key:");
    println!("{}", key.public_key().to_openssh()?);
    Ok(ExitCode::SUCCESS)
}

fn new_rsa_key(bits: usize) -> Result<PrivateKey> {
    let pair = RsaKeypair::random(&mut rand_core::OsRng, bits)
        .with_context(|| format!("cannot generate an RSA-{bits} key"))?;
    Ok(PrivateKey::new(KeypairData::Rsa(pair), "")?)
}

/// Load `key`'s primes into `slot`, as `key import` does.
fn load_rsa_key<T: HidTransport>(
    device: &mut OnlyKey<T>,
    slot: RsaSlot,
    usage: KeyUsage,
    key: &PrivateKey,
) -> Result<String> {
    let super::SlotSecret::Rsa(primes) = super::slot_secret(key, Slot::Rsa(slot))? else {
        bail!("{slot} cannot hold this key");
    };
    Ok(device.set_rsa_key(slot, usage, &primes)?)
}

/// What `generate` gives back: the token's reply for an ECC key, the public
/// key for an ML-KEM or X-Wing key.
#[derive(Debug, PartialEq, Eq)]
enum Generated {
    Ecc(String),
    Kem(Vec<u8>),
}

fn generate_into<T: HidTransport>(
    device: &mut OnlyKey<T>,
    slot: onlykey_agent::EccSlot,
    kind: KeyType,
    usage: KeyUsage,
) -> Result<Generated> {
    if let Some(kem) = kind.kem() {
        return Ok(Generated::Kem(device.generate_kem_key(slot, kem)?));
    }
    let ecc = kind
        .ecc()
        .ok_or_else(|| anyhow!("the OnlyKey cannot generate {} keys", kind.name()))?;
    Ok(Generated::Ecc(device.generate_ecc_key(slot, ecc, usage)?))
}

pub fn load(args: &LoadArgs) -> Result<ExitCode> {
    if let Some(pgp) = &args.pgp {
        return super::pgp::load(
            args.slot,
            pgp,
            args.pgp_key.as_deref(),
            args.usage,
            args.yes,
        );
    }
    if args.pgp_key.is_some() {
        bail!("--pgp-key picks a key in an OpenPGP key file, so it needs --pgp");
    }
    let (Some(kind), Some(file)) = (args.kind, &args.file) else {
        bail!("say which kind of key with --type, and give the key file");
    };
    let usage = args.usage.for_kind(kind)?;
    let secret = read_hex_key(file)?;
    check_load(args.slot, kind, &secret)?;
    let mut device = OnlyKey::open_with_timeouts(Timeouts::default())?;
    let framed = matches!(args.slot, KeySlot::Hmac(_)) && hmac_goes_framed(&device);
    if framed && secret.len() > HMAC_FRAME_KEY_LEN {
        bail!(
            "the HMAC key is {} bytes; OnlyKey firmware 3.1.0 and later hold at most {HMAC_FRAME_KEY_LEN}",
            secret.len()
        );
    }
    if framed {
        // The firmware's YubiKey-style path also clears the press it asks
        // for, so say so before the user agrees, not after.
        eprintln!(
            "okctl: warning: on this firmware, writing an HMAC key also stops the OnlyKey asking \
             for a button press on HMAC challenges to {}, so any program on this computer can \
             then get answers without a touch; `okctl config set hmac-press on` asks again \
             afterwards (for both HMAC slots)",
            args.slot
        );
    }
    confirm_replace(args.slot, args.yes)?;
    println!(
        "{}",
        load_into(&mut device, args.slot, kind, usage, &secret)?
    );
    if framed {
        eprintln!(
            "okctl: run `okctl config set hmac-press on` (in config mode) to require a button \
             press again"
        );
    }
    Ok(ExitCode::SUCCESS)
}

/// Whether the token takes HMAC keys only as YubiKey-style configuration,
/// as firmware 3.1.0 and later do: that holds at most 20 bytes, and it
/// turns off the button press for the slot's challenges.
fn hmac_goes_framed<T: HidTransport>(device: &OnlyKey<T>) -> bool {
    device
        .firmware_version()
        .and_then(onlykey_agent::protocol::firmware_version_numbers)
        .is_some_and(|v| v >= (3, 1, 0))
}

/// Refuse a key the slot cannot hold, or of the wrong length, before
/// anything is sent.
fn check_load(slot: KeySlot, kind: KeyType, secret: &[u8]) -> Result<()> {
    let fits = matches!(
        (slot, kind),
        (
            KeySlot::Ecc(_),
            KeyType::Ed25519
                | KeyType::Nistp256
                | KeyType::Secp256k1
                | KeyType::Curve25519
                | KeyType::MlKem768
                | KeyType::XWing
        ) | (KeySlot::Rsa(_), KeyType::Rsa | KeyType::PqcPgp)
            | (KeySlot::Hmac(_), KeyType::Hmac)
    );
    if !fits {
        let wants = match kind {
            KeyType::Rsa | KeyType::PqcPgp => "RSA1 to RSA4",
            KeyType::Hmac => "HMAC1 or HMAC2",
            _ => "ECC1 to ECC16",
        };
        bail!(
            "{slot} cannot hold {} keys; they go in {wants}",
            kind.name()
        );
    }
    let len = secret.len();
    let ok = match kind {
        KeyType::Rsa => len == 256 || len == 512,
        KeyType::Hmac => (1..=MAX_HMAC_KEY_LEN).contains(&len),
        KeyType::PqcPgp => len == COMPOSITE_KEY_LEN,
        _ => len == 32,
    };
    if !ok {
        let wants = match kind {
            KeyType::Rsa => "256 bytes (RSA-2048) or 512 (RSA-4096), the primes p || q".to_owned(),
            KeyType::Hmac => format!("1 to {MAX_HMAC_KEY_LEN} bytes"),
            KeyType::MlKem768 | KeyType::XWing => "a 32-byte seed".to_owned(),
            KeyType::PqcPgp => format!(
                "the {COMPOSITE_KEY_LEN}-byte seed blob: Ed25519 key, ML-DSA-65 seed, X25519 \
                 key and ML-KEM-768 seed"
            ),
            _ => "32 bytes".to_owned(),
        };
        bail!("the {} key is {len} bytes; it must be {wants}", kind.name());
    }
    Ok(())
}

fn load_into<T: HidTransport>(
    device: &mut OnlyKey<T>,
    slot: KeySlot,
    kind: KeyType,
    usage: KeyUsage,
    secret: &[u8],
) -> Result<String> {
    Ok(match slot {
        KeySlot::Ecc(ecc) => {
            let seed: &[u8; 32] = secret.try_into().context("an ECC key is 32 bytes")?;
            match (kind.kem(), kind.ecc()) {
                (Some(kem), _) => device.set_kem_key(ecc, kem, seed)?,
                // Given as RFC 7748 has it; the firmware keeps it reversed.
                (_, Some(EccKeyType::Curve25519)) => device.set_ecc_key(
                    ecc,
                    EccKeyType::Curve25519,
                    usage,
                    &curve25519_from_rfc7748(seed),
                )?,
                (_, Some(ecc_type)) => device.set_ecc_key(ecc, ecc_type, usage, seed)?,
                _ => bail!("{slot} cannot hold {} keys", kind.name()),
            }
        }
        KeySlot::Rsa(rsa) if kind == KeyType::PqcPgp => {
            let blob = secret
                .try_into()
                .context("a composite PQC key is 160 bytes")?;
            device.set_composite_key(rsa, blob)?
        }
        KeySlot::Rsa(rsa) => device.set_rsa_key(rsa, usage, secret)?,
        KeySlot::Hmac(hmac) => device.set_hmac_key(hmac, secret)?,
    })
}

/// The key in `path` (`-` for stdin), hex with whitespace ignored.
fn read_hex_key(path: &Path) -> Result<Zeroizing<Vec<u8>>> {
    let shown = path.display();
    let text = crate::read_secret(path, "key")?;
    // Sized up front, so no unwiped copy is left by growing.
    let mut digits = Zeroizing::new(String::with_capacity(text.len()));
    digits.extend(text.chars().filter(|c| !c.is_whitespace()));
    if digits.is_empty() {
        bail!("{shown} holds no key");
    }
    hex::decode(digits.as_bytes())
        .map(Zeroizing::new)
        .map_err(|_| anyhow!("{shown} is not a key in hex (whitespace is ignored)"))
}

pub fn wipe(args: &WipeArgs) -> Result<ExitCode> {
    eprintln!(
        "okctl: warning: this erases the key in {} for good. The OnlyKey must be in config mode.",
        args.slot
    );
    crate::confirm(
        &format!("Wipe the key in {}?", args.slot),
        args.yes,
        &format!("left {} as it was", args.slot),
    )?;
    let mut device = OnlyKey::open_with_timeouts(Timeouts::default())?;
    for line in wipe_into(&mut device, args.slot)? {
        println!("{line}");
    }
    Ok(ExitCode::SUCCESS)
}

/// Wipe the key, then clear the label of an RSA or ECC slot. The label is
/// cleared only once the wipe has succeeded: unlike the wipe, setting it
/// works outside config mode, and a refused wipe must leave the key labelled.
fn wipe_into<T: HidTransport>(device: &mut OnlyKey<T>, slot: KeySlot) -> Result<Vec<String>> {
    let mut replies = vec![device.wipe_key(slot)?];
    let labelled = match slot {
        KeySlot::Ecc(ecc) => Some(Slot::Ecc(ecc)),
        KeySlot::Rsa(rsa) => Some(Slot::Rsa(rsa)),
        KeySlot::Hmac(_) => None,
    };
    if let Some(slot) = labelled {
        let reply = device.set_key_label(slot, "").map_err(|e| {
            anyhow!(e).context(format!(
                "the key in {slot} was wiped, but clearing its label failed; `okctl key label \
                 {slot} \"\"` clears it"
            ))
        })?;
        replies.push(reply);
    }
    Ok(replies)
}

pub fn label(args: &LabelArgs) -> Result<ExitCode> {
    super::check_key_label(&args.label)?;
    let mut device = OnlyKey::open_with_timeouts(Timeouts::default())?;
    println!("{}", device.set_key_label(args.slot, &args.label)?);
    Ok(ExitCode::SUCCESS)
}

/// Warn that writing into `slot` replaces its key, and ask unless `yes`.
pub(super) fn confirm_replace(slot: KeySlot, yes: bool) -> Result<()> {
    eprintln!(
        "okctl: warning: this writes a key into {slot} and replaces any key already there, \
         which cannot be recovered. The OnlyKey must be in config mode."
    );
    crate::confirm(
        &format!("Write the key into {slot}?"),
        yes,
        &format!("left {slot} as it was"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::KeyCmd;
    use crate::{Cli, Cmd};
    use clap::Parser;
    use onlykey_agent::DeviceStatus;
    use onlykey_agent::protocol::{Opcode, Report, encode_report};
    use onlykey_agent::transport::fake::{ScriptedTransport, Step};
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

    fn setpriv(slot: u8, key_type: u8, payload: &[u8]) -> Step {
        Step::ExpectWrite(
            encode_report(Opcode::SetPriv, Some(slot), Some(key_type), payload).unwrap(),
        )
    }

    fn ecc(n: &str) -> onlykey_agent::EccSlot {
        n.parse().unwrap()
    }

    #[test]
    fn ecc_keys_are_generated_with_their_usage() {
        let mut ok = device(vec![
            setpriv(105, 0x02 | 0x40 | 0x20, &[0xFF; 32]),
            Step::Reply(text("Successfully set ECC Key")),
        ]);
        let usage = UsageArgs {
            sign: true,
            decrypt: true,
            backup: false,
        };
        let got = generate_into(
            &mut ok,
            ecc("ECC5"),
            KeyType::Nistp256,
            usage.for_kind(KeyType::Nistp256).unwrap(),
        )
        .unwrap();
        ok.into_transport().assert_done();
        assert_eq!(got, Generated::Ecc("Successfully set ECC Key".into()));
    }

    #[test]
    fn kem_keys_are_generated_and_their_public_key_returned() {
        let mut steps = vec![setpriv(106, 6 | 0x20, &[0xFF; 32])];
        steps.extend((0..19u8).map(|i| Step::Reply(std::array::from_fn(|j| i ^ j as u8))));
        let mut ok = device(steps);
        let Generated::Kem(public) =
            generate_into(&mut ok, ecc("ECC6"), KeyType::XWing, KeyUsage::NONE).unwrap()
        else {
            panic!("expected a public key");
        };
        ok.into_transport().assert_done();
        assert_eq!(public.len(), 1216);
    }

    /// An RSA key made here goes in as its primes, as `key import` sends them.
    #[test]
    fn a_generated_rsa_key_is_loaded_as_its_primes() {
        let key = new_rsa_key(2048).unwrap();
        let rsa = RsaSlot::new(3).unwrap();
        let crate::key::SlotSecret::Rsa(primes) =
            crate::key::slot_secret(&key, Slot::Rsa(rsa)).unwrap()
        else {
            panic!("expected RSA primes");
        };
        assert_eq!(primes.len(), 256);
        let mut steps: Vec<Step> = primes
            .chunks(57)
            .map(|chunk| setpriv(3, 2 | 0x40, chunk))
            .collect();
        steps.push(Step::Reply(text("Successfully set RSA Key")));
        let mut ok = device(steps);
        assert_eq!(
            load_rsa_key(&mut ok, rsa, KeyUsage::SIGN, &key).unwrap(),
            "Successfully set RSA Key"
        );
        ok.into_transport().assert_done();
        assert!(
            key.public_key()
                .to_openssh()
                .unwrap()
                .starts_with("ssh-rsa AAAA")
        );
    }

    #[test]
    fn usage_is_required_for_ecc_and_rsa_and_refused_for_the_rest() {
        let none = UsageArgs::default();
        let sign = UsageArgs {
            sign: true,
            ..UsageArgs::default()
        };
        assert!(
            none.for_kind(KeyType::Ed25519)
                .unwrap_err()
                .to_string()
                .contains("--sign")
        );
        assert!(none.for_kind(KeyType::Rsa).is_err());
        assert_eq!(sign.for_kind(KeyType::Ed25519).unwrap(), KeyUsage::SIGN);
        assert_eq!(none.for_kind(KeyType::XWing).unwrap(), KeyUsage::NONE);
        assert!(
            sign.for_kind(KeyType::MlKem768)
                .unwrap_err()
                .to_string()
                .contains("only decrypt")
        );
        assert!(sign.for_kind(KeyType::Hmac).is_err());
        assert!(
            sign.for_kind(KeyType::PqcPgp)
                .unwrap_err()
                .to_string()
                .contains("always sign and decrypt")
        );
        let backup = UsageArgs {
            backup: true,
            ..UsageArgs::default()
        };
        assert_eq!(backup.for_kind(KeyType::Rsa).unwrap(), KeyUsage::BACKUP);
    }

    #[test]
    fn loads_are_checked_against_the_slot_and_length() {
        let slot = |s: &str| s.parse::<KeySlot>().unwrap();
        assert!(check_load(slot("ECC1"), KeyType::Ed25519, &[1; 32]).is_ok());
        assert!(check_load(slot("ECC1"), KeyType::XWing, &[1; 32]).is_ok());
        assert!(check_load(slot("RSA2"), KeyType::Rsa, &[1; 512]).is_ok());
        assert!(check_load(slot("HMAC1"), KeyType::Hmac, &[1; 20]).is_ok());
        let err = |s, kind, len| {
            check_load(slot(s), kind, &vec![1; len])
                .unwrap_err()
                .to_string()
        };
        assert_eq!(
            err("RSA1", KeyType::Ed25519, 32),
            "RSA1 cannot hold ed25519 keys; they go in ECC1 to ECC16"
        );
        assert!(err("ECC1", KeyType::Hmac, 20).contains("HMAC1 or HMAC2"));
        assert!(err("ECC1", KeyType::Nistp256, 31).contains("must be 32 bytes"));
        assert!(err("RSA1", KeyType::Rsa, 300).contains("p || q"));
        assert!(err("HMAC2", KeyType::Hmac, 33).contains("1 to 32 bytes"));
        assert!(check_load(slot("RSA4"), KeyType::PqcPgp, &[1; 160]).is_ok());
        assert!(err("ECC1", KeyType::PqcPgp, 160).contains("RSA1 to RSA4"));
        assert!(err("RSA1", KeyType::PqcPgp, 256).contains("160-byte seed blob"));
    }

    #[test]
    fn loaded_keys_go_to_the_right_request() {
        let p_and_q: Vec<u8> = (0..=255).collect();
        let mut steps = vec![
            setpriv(103, 0x03 | 0x80 | 0x20, &[7; 32]),
            Step::Reply(text("Successfully set ECC Key")),
            setpriv(104, 5 | 0x20, &[8; 32]),
            Step::Reply(text("Successfully set ECC Key")),
        ];
        for chunk in p_and_q.chunks(57) {
            steps.push(setpriv(1, 2 | 0x40, chunk));
        }
        steps.push(Step::Reply(text("Successfully set RSA Key")));
        let blob: Vec<u8> = (0..160).collect();
        for chunk in blob.chunks(57) {
            steps.push(setpriv(2, 0x67, chunk));
        }
        steps.push(Step::Reply(text("Successfully set RSA Key")));
        steps.extend([
            setpriv(130, 9, &[9; 20]),
            Step::Reply(text("Successfully set HMAC Key")),
        ]);
        let mut ok = device(steps);
        let slot = |s: &str| s.parse::<KeySlot>().unwrap();
        load_into(
            &mut ok,
            slot("ECC3"),
            KeyType::Secp256k1,
            KeyUsage::BACKUP,
            &[7; 32],
        )
        .unwrap();
        load_into(
            &mut ok,
            slot("ECC4"),
            KeyType::MlKem768,
            KeyUsage::NONE,
            &[8; 32],
        )
        .unwrap();
        assert_eq!(
            load_into(
                &mut ok,
                slot("RSA1"),
                KeyType::Rsa,
                KeyUsage::SIGN,
                &p_and_q
            )
            .unwrap(),
            "Successfully set RSA Key"
        );
        load_into(
            &mut ok,
            slot("RSA2"),
            KeyType::PqcPgp,
            KeyUsage::NONE,
            &blob,
        )
        .unwrap();
        load_into(
            &mut ok,
            slot("HMAC1"),
            KeyType::Hmac,
            KeyUsage::NONE,
            &[9; 20],
        )
        .unwrap();
        ok.into_transport().assert_done();
    }

    /// A curve25519 key is given as RFC 7748 has it, and goes in reversed
    /// and clamped, as type 4; the token can generate one too.
    #[test]
    fn curve25519_keys_are_loaded_reversed_and_generated() {
        let rfc7748: Vec<u8> = (1..=32).collect();
        let mut stored: Vec<u8> = (1..=32).rev().collect();
        stored[0] = (stored[0] & 0x7F) | 0x40;
        stored[31] &= 0xF8;
        let mut ok = device(vec![
            setpriv(107, 4 | 0x20, &stored),
            Step::Reply(text("Successfully set ECC Key")),
            setpriv(108, 4 | 0x80 | 0x20, &[0xFF; 32]),
            Step::Reply(text("Successfully set ECC Key")),
        ]);
        let decrypt = UsageArgs {
            decrypt: true,
            ..UsageArgs::default()
        };
        assert!(check_load("ECC7".parse().unwrap(), KeyType::Curve25519, &rfc7748).is_ok());
        load_into(
            &mut ok,
            "ECC7".parse().unwrap(),
            KeyType::Curve25519,
            decrypt.for_kind(KeyType::Curve25519).unwrap(),
            &rfc7748,
        )
        .unwrap();
        generate_into(&mut ok, ecc("ECC8"), KeyType::Curve25519, KeyUsage::BACKUP).unwrap();
        ok.into_transport().assert_done();
        let sign = UsageArgs {
            sign: true,
            decrypt: true,
            ..UsageArgs::default()
        };
        let err = sign.for_kind(KeyType::Curve25519).unwrap_err().to_string();
        assert!(err.contains("cannot sign"), "{err}");
        let err = UsageArgs::default()
            .for_kind(KeyType::Curve25519)
            .unwrap_err()
            .to_string();
        assert!(err.contains("--decrypt"), "{err}");
    }

    #[test]
    fn pgp_loads_are_parsed() {
        let cli = Cli::try_parse_from([
            "okctl",
            "key",
            "load",
            "ECC2",
            "--pgp",
            "key.asc",
            "--decrypt",
            "--pgp-key",
            "456C75587E57D56D",
        ])
        .unwrap();
        let Cmd::Key(KeyCmd::Load(args)) = cli.command else {
            panic!("expected key load");
        };
        assert_eq!(args.pgp, Some(PathBuf::from("key.asc")));
        assert_eq!(args.pgp_key.as_deref(), Some("456C75587E57D56D"));
        assert_eq!((args.kind, args.file), (None, None));
        // --pgp takes no --type or hex file, and without it both are needed.
        for bad in [
            &[
                "okctl", "key", "load", "ECC2", "--pgp", "k", "--type", "ed25519",
            ][..],
            &["okctl", "key", "load", "ECC2", "--pgp", "k", "hex"],
            &["okctl", "key", "load", "ECC2", "--type", "ed25519"],
            &["okctl", "key", "load", "ECC2", "--sign"],
        ] {
            assert!(Cli::try_parse_from(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn hmac_keys_go_framed_on_firmware_310() {
        assert!(hmac_goes_framed(&device(vec![])));
        let older = OnlyKey::from_parts(
            ScriptedTransport::new(vec![]),
            DeviceStatus::Unlocked {
                version: "v3.0.4-prodc".into(),
            },
            Timeouts::default(),
        );
        assert!(!hmac_goes_framed(&older));
        // A locked token reports no version; the token then answers itself.
        let locked = OnlyKey::from_parts(
            ScriptedTransport::new(vec![]),
            DeviceStatus::Locked,
            Timeouts::default(),
        );
        assert!(!hmac_goes_framed(&locked));
    }

    #[test]
    fn hmac_load_on_firmware_310_writes_the_yubikey_frame() {
        // "key20" and "hmac2_key20" in tests/hmac_frames.json.
        let key: Vec<u8> = (0x40..0x54).collect();
        let frame = [
            "0000000000000080",
            "0000000000000081",
            "0000505152530082",
            "0040414243444583",
            "464748494a4b4c84",
            "4d4e4f0000000085",
            "0000000540260086",
            "00e63b0000000087",
            "0000000000000088",
            "0003955600000089",
        ];
        let idle = Step::FeatureReply([0, 2, 2, 3, 3, 3, 5, 0]);
        let mut steps = vec![
            setpriv(129, 9, &key),
            Step::Reply(text("Error cannot set key in reserved slot (117-132)")),
            Step::ExpectFeature([0, 0, 0, 0, 0, 0, 0, 0x8F]),
            idle.clone(),
        ];
        for part in frame {
            let part = hex::decode(part).unwrap();
            steps.push(idle.clone());
            steps.push(Step::ExpectFeature(part.try_into().unwrap()));
        }
        steps.extend([
            Step::FeatureReply([0, 2, 2, 3, 3, 3, 5, 0x89]),
            Step::FeatureReply([0, 2, 2, 3, 4, 3, 5, 0]),
            Step::Reply(text("Successfully set ECC Key")),
        ]);
        let mut ok = device(steps);
        let reply = load_into(
            &mut ok,
            "HMAC2".parse().unwrap(),
            KeyType::Hmac,
            KeyUsage::NONE,
            &key,
        )
        .unwrap();
        assert_eq!(reply, "Successfully set ECC Key");
        ok.into_transport().assert_done();
    }

    #[test]
    fn generated_keys_cannot_be_the_backup_key() {
        let backup = UsageArgs {
            backup: true,
            ..UsageArgs::default()
        };
        let err = refuse_generated_backup_key(backup).unwrap_err().to_string();
        assert!(err.contains("could never be restored"), "{err}");
        assert!(refuse_generated_backup_key(UsageArgs::default()).is_ok());
    }

    #[test]
    fn a_failed_label_after_a_wipe_says_the_key_is_gone() {
        let mut ok = device(vec![
            Step::ExpectWrite(encode_report(Opcode::WipePriv, Some(104), Some(0), &[]).unwrap()),
            Step::Reply(text("Successfully wiped ECC Key")),
            Step::ExpectWrite(encode_report(Opcode::SetSlot, Some(32), Some(1), &[]).unwrap()),
            Step::Reply(text("Error writing label")),
        ]);
        let err = wipe_into(&mut ok, "ECC4".parse().unwrap()).unwrap_err();
        assert!(format!("{err:#}").contains("ECC4 was wiped"), "{err:#}");
    }

    #[test]
    fn hex_key_files_ignore_whitespace() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("key.hex");
        std::fs::write(&path, "0102 0304\n0a0B\n").unwrap();
        assert_eq!(&read_hex_key(&path).unwrap()[..], [1, 2, 3, 4, 10, 11]);
        std::fs::write(&path, "not hex").unwrap();
        assert!(
            read_hex_key(&path)
                .unwrap_err()
                .to_string()
                .contains("not a key in hex")
        );
        std::fs::write(&path, " \n").unwrap();
        assert!(
            read_hex_key(&path)
                .unwrap_err()
                .to_string()
                .contains("holds no key")
        );
    }

    #[test]
    fn a_wipe_clears_the_label_only_once_it_succeeds() {
        let wipe = |slot: u8| {
            Step::ExpectWrite(encode_report(Opcode::WipePriv, Some(slot), Some(0), &[]).unwrap())
        };
        let clear_label = |number: u8| {
            Step::ExpectWrite(encode_report(Opcode::SetSlot, Some(number), Some(1), &[]).unwrap())
        };
        let mut ok = device(vec![
            wipe(103),
            Step::Reply(text("Successfully wiped ECC Key")),
            clear_label(31),
            Step::Reply(text("Successfully set Label")),
            wipe(130),
            Step::Reply(text("Successfully wiped HMAC Key")),
            wipe(2),
            Step::Reply(text("Error not in config mode")),
        ]);
        let slot = |s: &str| s.parse::<KeySlot>().unwrap();
        assert_eq!(
            wipe_into(&mut ok, slot("ECC3")).unwrap(),
            ["Successfully wiped ECC Key", "Successfully set Label"]
        );
        assert_eq!(
            wipe_into(&mut ok, slot("HMAC1")).unwrap(),
            ["Successfully wiped HMAC Key"]
        );
        let err = wipe_into(&mut ok, slot("RSA2")).unwrap_err();
        assert!(err.to_string().contains("config mode"), "{err}");
        ok.into_transport().assert_done();
    }

    #[test]
    fn key_commands_are_parsed() {
        let cli = Cli::try_parse_from([
            "okctl", "key", "generate", "ECC2", "--type", "ed25519", "--sign", "-y",
        ])
        .unwrap();
        let Cmd::Key(KeyCmd::Generate(args)) = cli.command else {
            panic!("expected key generate");
        };
        assert_eq!(args.kind, KeyType::Ed25519);
        assert!(args.usage.sign && !args.usage.decrypt && args.yes);
        let cli =
            Cli::try_parse_from(["okctl", "key", "load", "HMAC2", "--type", "hmac", "-"]).unwrap();
        let Cmd::Key(KeyCmd::Load(args)) = cli.command else {
            panic!("expected key load");
        };
        assert_eq!(args.slot, "HMAC2".parse().unwrap());
        assert_eq!(args.file, Some(PathBuf::from("-")));
        let cli = Cli::try_parse_from([
            "okctl", "key", "generate", "RSA1", "--type", "rsa", "--bits", "4096", "--sign",
        ])
        .unwrap();
        let Cmd::Key(KeyCmd::Generate(args)) = cli.command else {
            panic!("expected key generate");
        };
        assert_eq!(args.slot, "RSA1".parse().unwrap());
        assert_eq!(args.bits, Some(4096));
        assert!(
            Cli::try_parse_from(["okctl", "key", "generate", "HMAC1", "--type", "hmac"]).is_err()
        );
        assert!(Cli::try_parse_from(["okctl", "key", "wipe", "HMAC3"]).is_err());
        let cli = Cli::try_parse_from(["okctl", "key", "label", "ECC4", ""]).unwrap();
        assert!(
            matches!(cli.command, Cmd::Key(KeyCmd::Label(LabelArgs { ref label, .. })) if label.is_empty())
        );
    }
}

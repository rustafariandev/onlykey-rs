//! `okctl kem` and `okctl pqc`: the post-quantum keys. ML-KEM-768 and
//! X-Wing keys in the ECC slots, the X-Wing keys the token derives from a
//! label, and composite PQC OpenPGP keys in the RSA slots.
//!
//! Public keys, ciphertexts, digests and signatures pass through files (`-`
//! for standard input or output), never the command line: a ciphertext is
//! too long for some shells, and a shared secret must not end up in shell
//! history. Input files are hex (whitespace ignored) or raw bytes; output
//! is hex unless `--raw`.

use anyhow::{Context, Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use onlykey_agent::challenge::TtyPrompt;
use onlykey_agent::decrypt::{
    KemKind, MLKEM768_CIPHERTEXT_LEN, XWING_CIPHERTEXT_LEN, derived_xwing_label,
};
use onlykey_agent::pqc::CompositeHalf;
use onlykey_agent::{ChallengeSink, EccSlot, HidTransport, OnlyKey, RsaSlot, Slot, Timeouts};
use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroizing;

#[derive(Debug, Subcommand)]
pub enum KemCmd {
    /// Write the public key of an ML-KEM-768 or X-Wing key in an ECC slot,
    /// or of the X-Wing key the token derives from a label.
    PublicKey(PublicKeyArgs),
    /// Decapsulate a ciphertext and write the 32-byte shared secret:
    /// ML-KEM-768 or X-Wing with an ECC slot or a derived X-Wing key, or
    /// either half of a composite PQC key in an RSA slot. Confirmed on the
    /// token with the digits shown.
    Decapsulate(DecapsulateArgs),
}

#[derive(Debug, Subcommand)]
pub enum PqcCmd {
    /// Sign a digest with one half of the composite PQC OpenPGP key in an
    /// RSA slot (written with `okctl key load --type pqc-pgp`). Confirmed on
    /// the token with the digits shown.
    Sign(SignArgs),
}

/// The kinds of KEM key an ECC slot holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum KemType {
    #[value(name = "ml-kem-768")]
    MlKem768,
    XWing,
}

impl From<KemType> for KemKind {
    fn from(kind: KemType) -> Self {
        match kind {
            KemType::MlKem768 => KemKind::MlKem768,
            KemType::XWing => KemKind::XWing,
        }
    }
}

/// One half of a composite key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Half {
    /// Ed25519: a 64-byte signature.
    Ecc,
    /// ML-DSA-65: a 3309-byte signature.
    Pqc,
}

impl From<Half> for CompositeHalf {
    fn from(half: Half) -> Self {
        match half {
            Half::Ecc => CompositeHalf::Ecc,
            Half::Pqc => CompositeHalf::Pqc,
        }
    }
}

/// Where output goes, and in what form.
#[derive(Debug, Args, Clone)]
pub struct OutputArgs {
    /// File to write to, `-` (the default) for standard output. A file is
    /// created readable by its owner only.
    #[arg(long, short, value_name = "FILE", default_value = "-")]
    pub out: PathBuf,

    /// Write raw bytes instead of a line of hex. Refused on a terminal.
    #[arg(long)]
    pub raw: bool,
}

#[derive(Debug, Args)]
pub struct PublicKeyArgs {
    /// ECC slot holding the key, ECC1 to ECC16.
    #[arg(
        value_name = "SLOT",
        required_unless_present = "derived",
        conflicts_with = "derived",
        requires = "kind"
    )]
    pub slot: Option<EccSlot>,

    /// Kind of key the slot holds: ml-kem-768 (a 1184-byte public key) or
    /// x-wing (1216 bytes). The token's reply is checked against it.
    #[arg(long = "type", value_enum, value_name = "TYPE")]
    pub kind: Option<KemType>,

    /// The X-Wing key the token derives from LABEL instead (1216 bytes),
    /// named as age-plugin-onlykey names it: the label is SHA-256 of the
    /// text.
    #[arg(long, value_name = "LABEL")]
    pub derived: Option<String>,

    #[command(flatten)]
    pub output: OutputArgs,
}

#[derive(Debug, Args)]
pub struct DecapsulateArgs {
    /// Slot holding the key: ECC1 to ECC16 for an ML-KEM-768 key (1088-byte
    /// ciphertext) or an X-Wing key (1120 bytes), or RSA1 to RSA4 for a
    /// composite PQC key, whose half the token picks by the input's length
    /// (a 32-byte X25519 ephemeral key or a 1088-byte ML-KEM-768
    /// ciphertext), as onlykey-cli's `decryptpqc` does.
    #[arg(
        value_name = "SLOT",
        required_unless_present = "derived",
        conflicts_with = "derived"
    )]
    pub slot: Option<Slot>,

    /// Use the X-Wing key the token derives from LABEL instead, as for
    /// `kem public-key --derived`. The token may ask only for a button
    /// press here (see `okctl config set web-derive-input`).
    #[arg(long, value_name = "LABEL")]
    pub derived: Option<String>,

    /// File holding the ciphertext, hex or raw bytes; `-` for standard
    /// input.
    #[arg(long, value_name = "FILE")]
    pub ciphertext: PathBuf,

    #[command(flatten)]
    pub output: OutputArgs,
}

#[derive(Debug, Args)]
pub struct SignArgs {
    /// RSA slot holding the composite key, RSA1 to RSA4 (onlykey-cli's
    /// PQC1 to PQC4).
    #[arg(value_name = "SLOT")]
    pub slot: RsaSlot,

    /// Which half signs: ecc (Ed25519, a 64-byte signature) or pqc
    /// (ML-DSA-65 with an empty context, 3309 bytes).
    #[arg(long, value_enum, value_name = "HALF")]
    pub half: Half,

    /// File holding the digest to sign, hex or raw bytes; `-` for standard
    /// input. The token signs it as it is.
    #[arg(long, value_name = "FILE")]
    pub digest: PathBuf,

    #[command(flatten)]
    pub output: OutputArgs,
}

pub fn run_kem(cmd: KemCmd) -> Result<ExitCode> {
    match cmd {
        KemCmd::PublicKey(args) => public_key(&args),
        KemCmd::Decapsulate(args) => decapsulate(&args),
    }
}

pub fn run_pqc(cmd: PqcCmd) -> Result<ExitCode> {
    match cmd {
        PqcCmd::Sign(args) => sign(&args),
    }
}

/// Which key a KEM command uses.
#[derive(Debug, Clone, PartialEq, Eq)]
enum KemKey {
    Stored(EccSlot),
    Composite(RsaSlot),
    Derived([u8; 32]),
}

impl KemKey {
    fn new(slot: Option<Slot>, derived: Option<&str>) -> Result<Self> {
        match (slot, derived) {
            (_, Some(label)) => Ok(KemKey::Derived(derived_xwing_label(label))),
            (Some(Slot::Ecc(ecc)), None) => Ok(KemKey::Stored(ecc)),
            (Some(Slot::Rsa(rsa)), None) => Ok(KemKey::Composite(rsa)),
            (None, None) => bail!("name a slot, or a label with --derived"),
        }
    }
}

fn public_key(args: &PublicKeyArgs) -> Result<ExitCode> {
    let key = KemKey::new(args.slot.map(Slot::Ecc), args.derived.as_deref())?;
    if matches!(key, KemKey::Derived(_)) && args.kind == Some(KemType::MlKem768) {
        bail!("derived keys are X-Wing keys");
    }
    let mut device = OnlyKey::open_with_timeouts(Timeouts::default())?;
    let public = public_key_of(&mut device, &key, args.kind)?;
    write_output(&args.output, &public)?;
    Ok(ExitCode::SUCCESS)
}

fn public_key_of<T: HidTransport>(
    device: &mut OnlyKey<T>,
    key: &KemKey,
    kind: Option<KemType>,
) -> Result<Vec<u8>> {
    Ok(match (key, kind) {
        (KemKey::Derived(label), _) => device.derived_xwing_public_key(label)?,
        (KemKey::Stored(slot), Some(kind)) => device.kem_public_key(*slot, kind.into())?,
        (KemKey::Stored(slot), None) => bail!("say which kind of key {slot} holds with --type"),
        (KemKey::Composite(slot), _) => bail!(
            "the OnlyKey gives no public key for the composite key in {slot}; it comes from the \
             seeds, where the key was made"
        ),
    })
}

fn decapsulate(args: &DecapsulateArgs) -> Result<ExitCode> {
    let key = KemKey::new(args.slot, args.derived.as_deref())?;
    let ciphertext = read_input(&args.ciphertext, "ciphertext")?;
    check_output(&args.output)?;
    let mut device = OnlyKey::open_with_timeouts(Timeouts::default())?;
    let secret = decapsulate_with(&mut device, &key, &ciphertext, &TtyPrompt)?;
    write_output(&args.output, &secret[..])?;
    Ok(ExitCode::SUCCESS)
}

fn decapsulate_with<T: HidTransport>(
    device: &mut OnlyKey<T>,
    key: &KemKey,
    ciphertext: &[u8],
    sink: &dyn ChallengeSink,
) -> Result<Zeroizing<[u8; 32]>> {
    Ok(match key {
        KemKey::Stored(slot) => {
            let kind = match ciphertext.len() {
                MLKEM768_CIPHERTEXT_LEN => KemKind::MlKem768,
                XWING_CIPHERTEXT_LEN => KemKind::XWing,
                len => bail!(
                    "the ciphertext is {len} bytes; it must be {MLKEM768_CIPHERTEXT_LEN} \
                     (ML-KEM-768) or {XWING_CIPHERTEXT_LEN} (X-Wing)"
                ),
            };
            device.kem_decapsulate(*slot, kind, ciphertext, None, sink)?
        }
        KemKey::Composite(slot) => device.composite_decrypt(*slot, ciphertext, None, sink)?,
        KemKey::Derived(label) => {
            device.derived_xwing_decapsulate(label, ciphertext, None, sink)?
        }
    })
}

fn sign(args: &SignArgs) -> Result<ExitCode> {
    let digest = read_input(&args.digest, "digest")?;
    check_output(&args.output)?;
    let mut device = OnlyKey::open_with_timeouts(Timeouts::default())?;
    let sig = device.composite_sign(args.slot, args.half.into(), &digest, None, &TtyPrompt)?;
    write_output(&args.output, &sig)?;
    Ok(ExitCode::SUCCESS)
}

/// The most an input file may hold: the hex of the longest request, with
/// room for whitespace.
const MAX_INPUT_FILE: u64 = 16 * 1024;

/// The contents of `path`, or of standard input for `-`: hex if it is hex
/// (whitespace ignored), otherwise the raw bytes, as onlykey-cli reads its
/// ciphertext and digest files.
fn read_input(path: &Path, what: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let read = |reader: &mut dyn Read, bytes: &mut Vec<u8>| {
        reader.take(MAX_INPUT_FILE + 1).read_to_end(bytes)
    };
    if path == Path::new("-") {
        read(&mut std::io::stdin().lock(), &mut bytes)
            .with_context(|| format!("cannot read the {what} from standard input"))?;
    } else {
        std::fs::File::open(path)
            .and_then(|mut f| read(&mut f, &mut bytes))
            .with_context(|| format!("cannot read the {what} from {}", path.display()))?;
    }
    if bytes.len() as u64 > MAX_INPUT_FILE {
        bail!("the {what} is longer than {MAX_INPUT_FILE} bytes");
    }
    let decoded = decode_input(bytes).map_err(|e| anyhow::anyhow!("the {what} {e}"))?;
    if decoded.is_empty() {
        bail!("the {what} is empty");
    }
    Ok(decoded)
}

/// Hex (whitespace ignored, an optional `0x`) or else the raw bytes. Text
/// that is all hex digits but does not decode, such as an odd number of
/// them, is refused rather than signed or decrypted as text.
fn decode_input(bytes: Vec<u8>) -> Result<Vec<u8>, &'static str> {
    let digits: Vec<u8> = bytes
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    let digits = digits
        .strip_prefix(b"0x")
        .or_else(|| digits.strip_prefix(b"0X"))
        .unwrap_or(&digits);
    if digits.iter().all(u8::is_ascii_hexdigit) {
        return hex::decode(digits).map_err(|_| "looks like hex but has an odd number of digits");
    }
    Ok(bytes)
}

/// Refuse raw output to a terminal before the token is asked for anything.
fn check_output(output: &OutputArgs) -> Result<()> {
    if output.raw && output.out == Path::new("-") && std::io::stdout().is_terminal() {
        bail!("not writing raw bytes to a terminal; use --out FILE, or leave out --raw for hex");
    }
    Ok(())
}

/// Write `bytes` as `output` says: a line of hex, or raw. A file is
/// created (or truncated) readable by its owner only, since it may hold a
/// shared secret.
fn write_output(output: &OutputArgs, bytes: &[u8]) -> Result<()> {
    check_output(output)?;
    let text = Zeroizing::new(if output.raw {
        bytes.to_vec()
    } else {
        format!("{}\n", hex::encode(bytes)).into_bytes()
    });
    if output.out == Path::new("-") {
        return match std::io::stdout().write_all(&text) {
            Err(e) if e.kind() != std::io::ErrorKind::BrokenPipe => Err(e.into()),
            _ => Ok(()),
        };
    }
    let shown = output.out.display();
    // A symlink could send the secret anywhere the link points.
    if std::fs::symlink_metadata(&output.out).is_ok_and(|m| m.file_type().is_symlink()) {
        bail!("not writing a secret through the symbolic link {shown}; name the file itself");
    }
    let mut options = std::fs::File::options();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options
        .open(&output.out)
        .with_context(|| format!("cannot write {shown}"))?;
    // The mode above applies only to a new file; an existing one is made
    // owner-only too, before anything is written to it.
    #[cfg(unix)]
    file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))
        .with_context(|| format!("cannot make {shown} readable by its owner only"))?;
    file.write_all(&text)
        .with_context(|| format!("cannot write {shown}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cli, Cmd};
    use clap::Parser;
    use onlykey_agent::DeviceStatus;
    use onlykey_agent::challenge::RecordingSink;
    use onlykey_agent::protocol::{Opcode, Report, chunk_large_message_up_to, getpubkey_report};
    use onlykey_agent::transport::fake::{ScriptedTransport, Step};
    use std::time::Duration;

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

    fn data(seed: u8) -> Report {
        std::array::from_fn(|i| seed.wrapping_add(i as u8))
    }

    fn decrypt_writes(slot: u8, message: &[u8]) -> Vec<Step> {
        chunk_large_message_up_to(Opcode::Decrypt, slot, message, 2000)
            .unwrap()
            .into_iter()
            .map(Step::ExpectWrite)
            .collect()
    }

    #[test]
    fn the_ciphertext_length_picks_the_kem() {
        let slot = EccSlot::new(4).unwrap();
        for len in [MLKEM768_CIPHERTEXT_LEN, XWING_CIPHERTEXT_LEN] {
            let ciphertext = vec![3; len];
            let mut steps = decrypt_writes(104, &ciphertext);
            steps.push(Step::Reply(data(7)));
            let mut ok = device(steps);
            let sink = RecordingSink::default();
            let secret =
                decapsulate_with(&mut ok, &KemKey::Stored(slot), &ciphertext, &sink).unwrap();
            ok.into_transport().assert_done();
            assert_eq!(&secret[..], &data(7)[..32]);
            assert!(sink.0.lock().unwrap()[0].message().contains("enter "));
        }
        let mut ok = device(vec![]);
        let err = decapsulate_with(
            &mut ok,
            &KemKey::Stored(slot),
            &[3; 1000],
            &RecordingSink::default(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("1088 (ML-KEM-768)"), "{err}");
    }

    #[test]
    fn rsa_slots_and_labels_reach_their_requests() {
        let point = [5u8; 32];
        let label = derived_xwing_label("age");
        let ciphertext = [6u8; XWING_CIPHERTEXT_LEN];
        let mut derived = label.to_vec();
        derived.extend_from_slice(&ciphertext);
        let mut steps = decrypt_writes(2, &point);
        steps.push(Step::Reply(data(1)));
        steps.extend(decrypt_writes(128, &derived));
        steps.push(Step::Reply(data(2)));
        let mut ok = device(steps);
        let sink = RecordingSink::default();
        let rsa2 = KemKey::new(Some("RSA2".parse().unwrap()), None).unwrap();
        assert_eq!(rsa2, KemKey::Composite(RsaSlot::new(2).unwrap()));
        let secret = decapsulate_with(&mut ok, &rsa2, &point, &sink).unwrap();
        assert_eq!(&secret[..], &data(1)[..32]);
        let key = KemKey::new(None, Some("age")).unwrap();
        let secret = decapsulate_with(&mut ok, &key, &ciphertext, &sink).unwrap();
        assert_eq!(&secret[..], &data(2)[..32]);
        ok.into_transport().assert_done();
    }

    #[test]
    fn public_keys_need_a_type_for_a_slot() {
        let mut steps = vec![Step::ExpectWrite(getpubkey_report(103, 0, &[0; 32]))];
        steps.extend((0..19).map(|i| Step::Reply(data(i))));
        let label = derived_xwing_label("work");
        steps.push(Step::ExpectWrite(getpubkey_report(128, 6, &label)));
        steps.extend((0..19).map(|i| Step::Reply(data(i))));
        let mut ok = device(steps);
        let slot = KemKey::Stored(EccSlot::new(3).unwrap());
        assert_eq!(
            public_key_of(&mut ok, &slot, Some(KemType::XWing))
                .unwrap()
                .len(),
            1216
        );
        assert!(public_key_of(&mut ok, &slot, None).is_err());
        let derived = KemKey::Derived(label);
        assert_eq!(public_key_of(&mut ok, &derived, None).unwrap().len(), 1216);
        let composite = KemKey::Composite(RsaSlot::new(1).unwrap());
        assert!(public_key_of(&mut ok, &composite, None).is_err());
        ok.into_transport().assert_done();
    }

    #[test]
    fn inputs_are_hex_or_raw() {
        assert_eq!(
            decode_input(b"0a0B\n 0c\r\n".to_vec()).unwrap(),
            [10, 11, 12]
        );
        assert_eq!(decode_input(b"0x0a0b".to_vec()).unwrap(), [10, 11]);
        assert_eq!(
            decode_input(vec![0xff, 0x00, b'a']).unwrap(),
            [0xff, 0x00, b'a']
        );
        // A hex typo is refused, not signed as text.
        assert!(decode_input(b"abc".to_vec()).is_err());
        assert_eq!(decode_input(b"not hex".to_vec()).unwrap(), b"not hex");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ct");
        std::fs::write(&path, " \n").unwrap();
        assert!(
            read_input(&path, "ciphertext")
                .unwrap_err()
                .to_string()
                .contains("is empty")
        );
        std::fs::write(&path, vec![b'0'; MAX_INPUT_FILE as usize + 1]).unwrap();
        assert!(
            read_input(&path, "ciphertext")
                .unwrap_err()
                .to_string()
                .contains("longer than")
        );
    }

    #[test]
    fn output_files_are_hex_or_raw_and_private() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("secret");
        let output = |raw| OutputArgs {
            out: out.clone(),
            raw,
        };
        write_output(&output(false), &[1, 0xab]).unwrap();
        assert_eq!(std::fs::read_to_string(&out).unwrap(), "01ab\n");
        write_output(&output(true), &[1, 0xab]).unwrap();
        assert_eq!(std::fs::read(&out).unwrap(), [1, 0xab]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&out).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            // An existing, readable file is made owner-only too.
            let existing = dir.path().join("existing");
            std::fs::write(&existing, "old").unwrap();
            std::fs::set_permissions(&existing, std::fs::Permissions::from_mode(0o644)).unwrap();
            let into = |out: &std::path::Path| OutputArgs {
                out: out.to_owned(),
                raw: false,
            };
            write_output(&into(&existing), &[2]).unwrap();
            let mode = std::fs::metadata(&existing).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
            assert_eq!(std::fs::read_to_string(&existing).unwrap(), "02\n");
            // A symbolic link is refused, and its target left alone.
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&existing, &link).unwrap();
            let err = write_output(&into(&link), &[3]).unwrap_err().to_string();
            assert!(err.contains("symbolic link"), "{err}");
            assert_eq!(std::fs::read_to_string(&existing).unwrap(), "02\n");
        }
    }

    #[test]
    fn kem_and_pqc_commands_are_parsed() {
        let cli = Cli::try_parse_from([
            "okctl",
            "kem",
            "public-key",
            "ECC3",
            "--type",
            "x-wing",
            "--raw",
            "-o",
            "pk",
        ])
        .unwrap();
        let Cmd::Kem(KemCmd::PublicKey(args)) = cli.command else {
            panic!("expected kem public-key");
        };
        assert_eq!(args.kind, Some(KemType::XWing));
        assert!(args.output.raw);
        assert_eq!(args.output.out, PathBuf::from("pk"));
        // A slot needs --type; a label takes no slot.
        assert!(Cli::try_parse_from(["okctl", "kem", "public-key", "ECC3"]).is_err());
        assert!(
            Cli::try_parse_from(["okctl", "kem", "public-key", "ECC3", "--derived", "x"]).is_err()
        );
        assert!(Cli::try_parse_from(["okctl", "kem", "public-key", "--derived", "x"]).is_ok());
        assert!(Cli::try_parse_from(["okctl", "kem", "public-key"]).is_err());

        let cli = Cli::try_parse_from(["okctl", "kem", "decapsulate", "RSA1", "--ciphertext", "-"])
            .unwrap();
        let Cmd::Kem(KemCmd::Decapsulate(args)) = cli.command else {
            panic!("expected kem decapsulate");
        };
        assert_eq!(args.slot, Some("RSA1".parse().unwrap()));
        assert_eq!(args.output.out, PathBuf::from("-"));
        assert!(Cli::try_parse_from(["okctl", "kem", "decapsulate", "ECC1"]).is_err());

        let cli = Cli::try_parse_from([
            "okctl", "pqc", "sign", "RSA2", "--half", "pqc", "--digest", "d.hex",
        ])
        .unwrap();
        let Cmd::Pqc(PqcCmd::Sign(args)) = cli.command else {
            panic!("expected pqc sign");
        };
        assert_eq!(args.half, Half::Pqc);
        assert!(
            Cli::try_parse_from([
                "okctl", "pqc", "sign", "ECC2", "--half", "ecc", "--digest", "-"
            ])
            .is_err()
        );
    }
}

//! `okctl key`: the keys in the OnlyKey's RSA, ECC and HMAC slots.

mod pgp;
mod write;

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Subcommand};
use onlykey_agent::challenge::ask_terminal;
use onlykey_agent::manage::{EccKeyType, KeyUsage, StoredPublicKey};
use onlykey_agent::protocol::{RSA_LENGTHS, RawPublicKey};
use onlykey_agent::ssh_key::HashAlg;
use onlykey_agent::ssh_key::private::{EcdsaKeypair, KeypairData};
use onlykey_agent::ssh_key::{PrivateKey, PublicKey};
use onlykey_agent::{EccSlot, HidTransport, OnlyKey, RsaSlot, Slot, Timeouts};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroizing;

#[derive(Debug, Subcommand)]
pub enum KeyCmd {
    /// List the RSA and ECC slots: their labels, and with -f or -p the type
    /// and fingerprint or public key of the key each holds.
    List(ListArgs),
    /// Write an OpenSSH private key (ed25519, nistp256 or RSA) into one of
    /// the OnlyKey's RSA or ECC slots, for signing. Put the token in config
    /// mode first. Any key already in the slot is replaced.
    Import(ImportArgs),
    /// Have the OnlyKey generate a key in an ECC slot; the private key never
    /// leaves it. Needs config mode. Any key already in the slot is replaced.
    Generate(write::GenerateArgs),
    /// Write a private key, given in hex or as an OpenPGP key file, into an
    /// ECC, RSA or HMAC slot. Needs config mode. Any key already in the slot
    /// is replaced.
    Load(write::LoadArgs),
    /// Erase the key in a slot, and its label. Needs config mode.
    Wipe(write::WipeArgs),
    /// Set or clear the label of an RSA or ECC slot, as `key list` shows it.
    Label(write::LabelArgs),
}

#[derive(Debug, Args)]
pub struct ListArgs {
    /// Slots to list (`RSA1` to `RSA4`, `ECC1` to `ECC16`); all of them when
    /// none is given. Without -f or -p only the labels are read. With either,
    /// each slot is asked for its key, showing the key type, and the token
    /// flashes red for each empty one.
    #[arg(value_name = "SLOT")]
    pub slots: Vec<Slot>,

    /// Show each key's SHA256 fingerprint.
    #[arg(short, long)]
    pub fingerprint: bool,

    /// Show each key's public key, in authorized_keys form, under its slot.
    #[arg(short, long)]
    pub public_key: bool,
}

#[derive(Debug, Args)]
pub struct ImportArgs {
    /// Slot to write the key into: ECC1 to ECC16 for an ed25519 or nistp256
    /// key, RSA1 to RSA4 for an RSA key. Any key already there is replaced;
    /// the slot is not checked first.
    #[arg(long, value_name = "SLOT")]
    pub slot: Slot,

    /// OpenSSH private key file, as ssh-keygen writes it. Its passphrase, if
    /// it has one, is asked for on the terminal.
    #[arg(value_name = "FILE")]
    pub file: PathBuf,

    /// Write without asking for confirmation.
    #[arg(short, long)]
    pub yes: bool,

    /// Also set the slot's label, as the OnlyKey app shows it (at most 16
    /// bytes).
    #[arg(long, value_name = "TEXT")]
    pub label: Option<String>,
}

pub fn run(cmd: KeyCmd) -> Result<ExitCode> {
    match cmd {
        KeyCmd::List(args) => list(&args),
        KeyCmd::Import(args) => import(&args),
        KeyCmd::Generate(args) => write::generate(&args),
        KeyCmd::Load(args) => write::load(&args),
        KeyCmd::Wipe(args) => write::wipe(&args),
        KeyCmd::Label(args) => write::label(&args),
    }
}

fn import(args: &ImportArgs) -> Result<ExitCode> {
    if let Some(label) = &args.label {
        check_key_label(label)?;
    }
    let key = read_private_key(&args.file)?;
    let secret = slot_secret(&key, args.slot)?;
    confirm_overwrite(args.slot, args.yes)?;
    let mut device = OnlyKey::open_with_timeouts(Timeouts::default())?;
    let message = import_key(&mut device, args.slot, &key, &secret, args.label.as_deref())?;
    println!("{message}");
    eprintln!(
        "okctl: the OnlyKey signs with the key once it leaves config mode: hold button 3 \
         (or replug it) and enter your PIN; `okctl key list -f {}` then shows the key",
        args.slot
    );
    Ok(ExitCode::SUCCESS)
}

/// Warn that writing into `slot` replaces whatever key it holds, and have
/// the user agree on the terminal unless `yes`. The slot is not checked:
/// in config mode, where keys are written, the token does not say what a
/// slot holds.
fn confirm_overwrite(slot: Slot, yes: bool) -> Result<()> {
    eprintln!(
        "okctl: warning: this writes the key into {slot} and replaces any key already there, \
         which cannot be recovered. The OnlyKey must be in config mode."
    );
    if yes {
        return Ok(());
    }
    let Some(answer) = ask_terminal(&format!("Write the key into {slot}? [y/N]"), false) else {
        bail!("no terminal to confirm writing into {slot}; pass --yes to write without asking");
    };
    if !matches!(answer.trim(), "y" | "Y" | "yes" | "Yes" | "YES") {
        bail!("left {slot} as it was");
    }
    Ok(())
}

/// Refuse a label the OnlyKey would not store, before anything is written.
fn check_key_label(label: &str) -> Result<()> {
    if label.len() > onlykey_agent::manage::MAX_LABEL_LEN {
        bail!(
            "the label is {} bytes; the OnlyKey takes at most {}",
            label.len(),
            onlykey_agent::manage::MAX_LABEL_LEN
        );
    }
    if label.contains('\0') {
        bail!("the label cannot hold a zero byte");
    }
    Ok(())
}

/// An OpenSSH private key file, decrypted with a passphrase asked for on the
/// terminal (three tries) when it has one.
fn read_private_key(path: &Path) -> Result<PrivateKey> {
    let shown = path.display();
    let text = Zeroizing::new(
        std::fs::read_to_string(path).with_context(|| format!("cannot read {shown}"))?,
    );
    let key = PrivateKey::from_openssh(text.as_bytes()).with_context(|| {
        format!(
            "{shown} is not an OpenSSH private key (one starting \
             \"-----BEGIN OPENSSH PRIVATE KEY-----\"); `ssh-keygen -p -f FILE` \
             rewrites a PEM or PKCS#8 key in that format"
        )
    })?;
    if !key.is_encrypted() {
        return Ok(key);
    }
    for attempt in 0..3 {
        if attempt > 0 {
            eprintln!("okctl: wrong passphrase");
        }
        let prompt = format!("Enter passphrase for {shown}:");
        let passphrase = ask_terminal(&prompt, true).filter(|p| !p.is_empty());
        let Some(passphrase) = passphrase else {
            bail!("{shown} is encrypted, and no passphrase was entered");
        };
        match key.decrypt(passphrase.as_bytes()) {
            Ok(key) => return Ok(key),
            Err(onlykey_agent::ssh_key::Error::Crypto) => {}
            Err(e) => return Err(anyhow!(e).context(format!("cannot decrypt {shown}"))),
        }
    }
    bail!("wrong passphrase for {shown}")
}

/// What `import` writes into a slot.
#[derive(Debug, PartialEq, Eq)]
enum SlotSecret {
    /// An Ed25519 seed or a P-256 scalar.
    Ecc(EccKeyType, Zeroizing<[u8; 32]>),
    /// The primes `p || q`, each padded to half the modulus length.
    Rsa(Zeroizing<Vec<u8>>),
}

/// The private key material the OnlyKey stores for `key`, or why `slot`
/// cannot hold it.
fn slot_secret(key: &PrivateKey, slot: Slot) -> Result<SlotSecret> {
    let algorithm = key.algorithm();
    let wrong_slot = |wants: &str| {
        let kind = if matches!(slot, Slot::Rsa(_)) {
            "RSA"
        } else {
            "ECC"
        };
        anyhow!("{slot} is an {kind} slot; put this {algorithm} key in one of {wants}")
    };
    match key.key_data() {
        KeypairData::Ed25519(pair) => {
            let Slot::Ecc(_) = slot else {
                return Err(wrong_slot("ECC1 to ECC16"));
            };
            let seed = Zeroizing::new(pair.private.to_bytes());
            Ok(SlotSecret::Ecc(EccKeyType::Ed25519, seed))
        }
        KeypairData::Ecdsa(EcdsaKeypair::NistP256 { private, .. }) => {
            let Slot::Ecc(_) = slot else {
                return Err(wrong_slot("ECC1 to ECC16"));
            };
            let mut scalar = Zeroizing::new([0u8; 32]);
            scalar.copy_from_slice(private.as_slice());
            Ok(SlotSecret::Ecc(EccKeyType::NistP256, scalar))
        }
        KeypairData::Rsa(pair) => {
            let Slot::Rsa(_) = slot else {
                return Err(wrong_slot("RSA1 to RSA4"));
            };
            let modulus = pair.public.n.as_positive_bytes().unwrap_or_default();
            if !RSA_LENGTHS.contains(&modulus.len()) {
                bail!(
                    "this is a {}-bit RSA key; the OnlyKey takes RSA-2048 and RSA-4096 keys",
                    pair.public.n.as_positive_bytes().map_or(0, |n| n.len() * 8)
                );
            }
            if pair.public.e.as_positive_bytes() != Some(&[1, 0, 1][..]) {
                bail!(
                    "the OnlyKey takes RSA keys whose public exponent is 65537; this one's is not"
                );
            }
            let half = modulus.len() / 2;
            let mut primes = Zeroizing::new(vec![0u8; modulus.len()]);
            for (i, prime) in [&pair.private.p, &pair.private.q].into_iter().enumerate() {
                let bytes = prime.as_positive_bytes().unwrap_or_default();
                if bytes.is_empty() || bytes.len() > half {
                    bail!("this RSA key's primes are not each half the length of its modulus");
                }
                let end = (i + 1) * half;
                primes[end - bytes.len()..end].copy_from_slice(bytes);
            }
            Ok(SlotSecret::Rsa(primes))
        }
        _ => bail!(
            "the OnlyKey cannot hold {algorithm} keys; it takes ed25519, nistp256 and RSA keys"
        ),
    }
}

/// Write `secret`, the private half of `key`, into `slot`, replacing what
/// is there, and with `label` set the slot's label too. The token must be in
/// config mode. Returns the message to show.
fn import_key<T: HidTransport>(
    device: &mut OnlyKey<T>,
    slot: Slot,
    key: &PrivateKey,
    secret: &SlotSecret,
    label: Option<&str>,
) -> Result<String> {
    match (slot, secret) {
        (Slot::Ecc(ecc), SlotSecret::Ecc(kind, seed)) => {
            device.set_ecc_key(ecc, *kind, KeyUsage::SIGN, seed)?
        }
        (Slot::Rsa(rsa), SlotSecret::Rsa(primes)) => {
            device.set_rsa_key(rsa, KeyUsage::SIGN, primes)?
        }
        _ => bail!("{slot} cannot hold this key"),
    };
    let fingerprint = key.public_key().fingerprint(HashAlg::Sha256);
    let mut message = format!("Imported {} key {fingerprint} into {slot}", key.algorithm());
    if let Some(label) = label {
        device.set_key_label(slot, label).map_err(|e| {
            anyhow!(e).context(format!(
                "{message}, but setting its label failed; `okctl key label {slot} LABEL` sets it"
            ))
        })?;
        message.push_str(&format!(", labelled {label:?}"));
    }
    Ok(message)
}

/// One line per requested slot, or per RSA and ECC slot (RSA1 first, as in
/// the OnlyKey app) when none is named.
fn list(args: &ListArgs) -> Result<ExitCode> {
    let mut device = OnlyKey::open_with_timeouts(Timeouts::default())?;
    let view = SlotView {
        fingerprint: args.fingerprint,
        public_key: args.public_key,
    };
    if view.reads_keys() {
        eprintln!("okctl: the OnlyKey flashes red once for each empty slot it is asked about");
    }
    crate::print_lines(&slot_lines(&mut device, &args.slots, view)?)
}

/// What `key list` shows besides each slot's name and label.
#[derive(Debug, Clone, Copy, Default)]
struct SlotView {
    /// A SHA256 fingerprint column (`-f`).
    fingerprint: bool,
    /// The public key in authorized_keys form, indented on the next line (`-p`).
    public_key: bool,
}

impl SlotView {
    /// Whether the slots are asked for their keys. Only the key says whether
    /// a slot holds one and of which type, so without `-f` or `-p` only the
    /// labels are read and the token does not blink.
    fn reads_keys(self) -> bool {
        self.fingerprint || self.public_key
    }
}

/// The requested stored-key slots, or all of them when none is requested,
/// each once in the order first named, under a header line: name and label.
/// When `view` reads the
/// keys, also the key type (`empty` when it holds none) and, if asked for,
/// the SHA256 fingerprint (`-` when there is no SSH key), in aligned columns;
/// with `view.public_key` a slot holding an SSH key is followed by its public
/// key on a line of its own. Only the listed slots are asked for their key,
/// so only those can make the token blink.
fn slot_lines<T: HidTransport>(
    device: &mut OnlyKey<T>,
    requested: &[Slot],
    view: SlotView,
) -> Result<Vec<String>> {
    let mut wanted: Vec<Slot> = Vec::new();
    if requested.is_empty() {
        wanted.extend(
            (RsaSlot::MIN..=RsaSlot::MAX)
                .filter_map(|n| RsaSlot::new(n).ok().map(Slot::Rsa))
                .chain(
                    (EccSlot::MIN..=EccSlot::MAX)
                        .filter_map(|n| EccSlot::new(n).ok().map(Slot::Ecc)),
                ),
        );
    } else {
        for slot in requested {
            if !wanted.contains(slot) {
                wanted.push(*slot);
            }
        }
    }
    let labels = device.key_labels()?;
    let label_of = |slot: Slot| {
        labels
            .iter()
            .find(|l| l.slot == slot)
            .and_then(|l| l.label.clone())
            .unwrap_or_default()
    };
    if !view.reads_keys() {
        return Ok(std::iter::once(("SLOT".to_owned(), "LABEL".to_owned()))
            .chain(
                wanted
                    .into_iter()
                    .map(|slot| (slot.to_string(), label_of(slot))),
            )
            .map(|(slot, label)| format!("{slot:<5}  {label}").trim_end().to_owned())
            .collect());
    }
    let mut rows = Vec::new();
    for slot in wanted {
        let (kind, fingerprint, public_key) = match device.stored_public_key(slot)? {
            None => ("empty".to_owned(), "-".to_owned(), None),
            Some(stored) => match stored_key_kind(&stored)? {
                (kind, None) => (kind, "-".to_owned(), None),
                (kind, Some(key)) => (
                    kind,
                    key.fingerprint(HashAlg::Sha256).to_string(),
                    Some(key.to_openssh()?),
                ),
            },
        };
        rows.push((
            slot.to_string(),
            kind,
            fingerprint,
            label_of(slot),
            public_key,
        ));
    }
    let header = (
        "SLOT".to_owned(),
        "TYPE".to_owned(),
        "FINGERPRINT".to_owned(),
        "LABEL".to_owned(),
        None,
    );
    let width = rows
        .iter()
        .map(|r| r.2.len())
        .max()
        .unwrap_or(0)
        .max(header.2.len());
    // Wide enough for `secp256k1`, and wider for an `ml-kem-768` key.
    let kind_width = rows.iter().map(|r| r.1.len()).max().unwrap_or(0).max(9);
    Ok(std::iter::once(header)
        .chain(rows)
        .flat_map(|(slot, kind, fingerprint, label, public_key)| {
            let line = if view.fingerprint {
                format!("{slot:<5}  {kind:<kind_width$}  {fingerprint:<width$}  {label}")
            } else {
                format!("{slot:<5}  {kind:<kind_width$}  {label}")
            };
            let key_line = public_key
                .filter(|_| view.public_key)
                .map(|key| format!("       {key}"));
            std::iter::once(line.trim_end().to_owned()).chain(key_line)
        })
        .collect())
}

/// A stored key's type as `key list` shows it (`ed25519`, `nistp256`,
/// `rsa-2048`, `rsa-4096`, `secp256k1`, `curve25519`, `ml-kem-768` or
/// `x-wing`), and its SSH public key when SSH has an algorithm for it.
fn stored_key_kind(key: &StoredPublicKey) -> Result<(String, Option<PublicKey>)> {
    Ok(match key {
        StoredPublicKey::Secp256k1(_) => ("secp256k1".to_owned(), None),
        StoredPublicKey::Curve25519(_) => ("curve25519".to_owned(), None),
        StoredPublicKey::MlKem768(_) => ("ml-kem-768".to_owned(), None),
        StoredPublicKey::XWing(_) => ("x-wing".to_owned(), None),
        StoredPublicKey::CompositePqc => ("pqc-pgp".to_owned(), None),
        StoredPublicKey::Ssh(raw) => {
            let kind = match raw {
                RawPublicKey::Ed25519(_) => "ed25519".to_owned(),
                RawPublicKey::NistP256(_) => "nistp256".to_owned(),
                RawPublicKey::Rsa(modulus) => format!("rsa-{}", modulus.len() * 8),
            };
            (kind, Some(onlykey_agent::keys::public_key(raw, "")?))
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cli, Cmd};
    use clap::Parser;
    use onlykey_agent::DeviceStatus;
    use onlykey_agent::protocol::{Opcode, Report, encode_report};
    use onlykey_agent::ssh_key::{Algorithm, EcdsaCurve};
    use onlykey_agent::transport::fake::{ScriptedTransport, Step};
    use rand_core::OsRng;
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
            version: "v3.0.4-prodc".into(),
        };
        OnlyKey::from_parts(ScriptedTransport::new(steps), status, timeouts)
    }

    fn ed25519() -> PrivateKey {
        PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap()
    }

    fn ecc3() -> Slot {
        "ECC3".parse().unwrap()
    }

    #[test]
    fn ecc_keys_become_seeds_and_scalars() {
        let key = ed25519();
        let KeypairData::Ed25519(pair) = key.key_data() else {
            unreachable!()
        };
        assert_eq!(
            slot_secret(&key, ecc3()).unwrap(),
            SlotSecret::Ecc(EccKeyType::Ed25519, Zeroizing::new(pair.private.to_bytes()))
        );
        let algorithm = Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256,
        };
        let key = PrivateKey::random(&mut OsRng, algorithm).unwrap();
        let KeypairData::Ecdsa(EcdsaKeypair::NistP256 { private, .. }) = key.key_data() else {
            unreachable!()
        };
        let SlotSecret::Ecc(EccKeyType::NistP256, scalar) = slot_secret(&key, ecc3()).unwrap()
        else {
            panic!("expected a P-256 scalar");
        };
        assert_eq!(&scalar[..], private.as_slice());
    }

    #[test]
    fn keys_are_refused_for_the_wrong_kind_of_slot() {
        let err = slot_secret(&ed25519(), "RSA1".parse().unwrap()).unwrap_err();
        assert!(err.to_string().contains("ECC1 to ECC16"), "{err}");
        let algorithm = Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP384,
        };
        let p384 = PrivateKey::random(&mut OsRng, algorithm).unwrap();
        let err = slot_secret(&p384, ecc3()).unwrap_err();
        assert!(
            err.to_string()
                .contains("cannot hold ecdsa-sha2-nistp384 keys"),
            "{err}"
        );
    }

    #[test]
    fn rsa_keys_become_their_primes() {
        let pair = onlykey_agent::ssh_key::private::RsaKeypair::random(&mut OsRng, 2048).unwrap();
        let key = PrivateKey::new(KeypairData::Rsa(pair.clone()), "").unwrap();
        let err = slot_secret(&key, ecc3()).unwrap_err();
        assert!(err.to_string().contains("RSA1 to RSA4"), "{err}");
        let SlotSecret::Rsa(primes) = slot_secret(&key, "RSA2".parse().unwrap()).unwrap() else {
            panic!("expected RSA primes");
        };
        assert_eq!(primes.len(), 256);
        let pad = |m: &onlykey_agent::ssh_key::Mpint| {
            let bytes = m.as_positive_bytes().unwrap();
            let mut out = vec![0u8; 128 - bytes.len()];
            out.extend_from_slice(bytes);
            out
        };
        assert_eq!(primes[..128], pad(&pair.private.p)[..]);
        assert_eq!(primes[128..], pad(&pair.private.q)[..]);
    }

    #[test]
    fn a_key_is_written_and_labelled() {
        let key = ed25519();
        let secret = slot_secret(&key, ecc3()).unwrap();
        let SlotSecret::Ecc(_, seed) = &secret else {
            unreachable!()
        };
        let mut ok = device(vec![
            Step::ExpectWrite(
                encode_report(Opcode::SetPriv, Some(103), Some(0x41), &seed[..]).unwrap(),
            ),
            Step::Reply(text("Successfully set ECC Key")),
            Step::ExpectWrite(
                encode_report(Opcode::SetSlot, Some(31), Some(1), b"deploy").unwrap(),
            ),
            Step::Reply(text("Successfully set Label")),
        ]);
        let message = import_key(&mut ok, ecc3(), &key, &secret, Some("deploy")).unwrap();
        ok.into_transport().assert_done();
        let fingerprint = key.public_key().fingerprint(HashAlg::Sha256);
        assert_eq!(
            message,
            format!("Imported ssh-ed25519 key {fingerprint} into ECC3, labelled \"deploy\"")
        );
    }

    #[test]
    fn a_failed_label_after_an_import_says_the_key_is_in() {
        let key = ed25519();
        let secret = slot_secret(&key, ecc3()).unwrap();
        let SlotSecret::Ecc(_, seed) = &secret else {
            unreachable!()
        };
        let mut ok = device(vec![
            Step::ExpectWrite(
                encode_report(Opcode::SetPriv, Some(103), Some(0x41), &seed[..]).unwrap(),
            ),
            Step::Reply(text("Successfully set ECC Key")),
            Step::ExpectWrite(
                encode_report(Opcode::SetSlot, Some(31), Some(1), b"deploy").unwrap(),
            ),
            Step::Reply(text("Error writing label")),
        ]);
        let err = import_key(&mut ok, ecc3(), &key, &secret, Some("deploy")).unwrap_err();
        ok.into_transport().assert_done();
        let err = format!("{err:#}");
        assert!(err.contains("Imported ssh-ed25519 key"), "{err}");
        assert!(err.contains("setting its label failed"), "{err}");
    }

    #[test]
    fn a_token_outside_config_mode_is_reported() {
        let key = ed25519();
        let secret = slot_secret(&key, ecc3()).unwrap();
        let SlotSecret::Ecc(_, seed) = &secret else {
            unreachable!()
        };
        let mut ok = device(vec![
            Step::ExpectWrite(
                encode_report(Opcode::SetPriv, Some(103), Some(0x41), &seed[..]).unwrap(),
            ),
            Step::Reply(text("Error not in config mode")),
        ]);
        let err = import_key(&mut ok, ecc3(), &key, &secret, Some("deploy")).unwrap_err();
        ok.into_transport().assert_done();
        assert!(err.to_string().contains("config mode"), "{err}");
    }

    #[test]
    fn a_key_file_is_read_and_its_slot_is_required() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("id_ed25519");
        let key = ed25519();
        std::fs::write(&path, key.to_openssh(Default::default()).unwrap()).unwrap();
        assert_eq!(read_private_key(&path).unwrap(), key);
        let pubkey = dir.path().join("id_ed25519.pub");
        std::fs::write(&pubkey, key.public_key().to_openssh().unwrap()).unwrap();
        let err = read_private_key(&pubkey).unwrap_err();
        assert!(
            err.to_string().contains("not an OpenSSH private key"),
            "{err}"
        );

        let cli =
            Cli::try_parse_from(["okctl", "key", "import", "--slot", "ECC3", "-y", "key"]).unwrap();
        let Cmd::Key(KeyCmd::Import(args)) = cli.command else {
            panic!("expected key import");
        };
        assert_eq!(args.slot, ecc3());
        assert!(args.yes);
        assert!(Cli::try_parse_from(["okctl", "key", "import", "key"]).is_err());
        assert!(Cli::try_parse_from(["okctl", "key", "import", "--slot", "HMAC1", "key"]).is_err());
    }

    #[test]
    fn slots_lists_type_fingerprint_and_label() {
        use onlykey_agent::protocol::{Opcode, Report, encode_report, getpubkey_report};
        use onlykey_agent::transport::fake::{ScriptedTransport, Step};

        fn text(s: &str) -> Report {
            let mut r = [0u8; 64];
            r[..s.len()].copy_from_slice(s.as_bytes());
            r
        }
        fn label(number: u8, label: &str) -> Report {
            let mut r = [0u8; 64];
            r[0] = number;
            r[1] = b'|';
            r[2..2 + label.len()].copy_from_slice(label.as_bytes());
            r
        }
        let getpubkey = |slot: u8| Step::ExpectWrite(getpubkey_report(slot, 0, &[0; 32]));
        let empty = |what: &str| {
            Step::Reply(text(&format!(
                "Error no {what} Private Key set in this slot"
            )))
        };

        let mut ed25519 = [0u8; 64];
        ed25519[..32].fill(0x42);
        // The generator points of P-256 and secp256k1, without the 0x04.
        let hex64 = |s: &str| -> Report {
            std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        };
        let p256 = hex64(concat!(
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
        ));
        let k1 = hex64(concat!(
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
        ));
        let modulus: Vec<Report> = (0..4u8)
            .map(|i| std::array::from_fn(|j| 0xC1 ^ i ^ j as u8))
            .collect();

        let mut steps = vec![
            Step::ExpectWrite(encode_report(Opcode::GetLabels, Some(b'k'), None, &[]).unwrap()),
            Step::Reply(label(25, "backup")),
            Step::Reply(label(29, "deploy key")),
            Step::Reply(label(31, "wallet")),
            Step::Timeout,
            getpubkey(1),
        ];
        steps.extend(modulus.iter().map(|r| Step::Reply(*r)));
        for slot in 2..=4 {
            steps.extend([getpubkey(slot), empty("RSA")]);
        }
        // An Ed25519 reply is asked again as Curve25519: an Ed25519 slot
        // then answers with another key, a Curve25519 slot with the same.
        let as_curve25519 = |slot: u8| Step::ExpectWrite(getpubkey_report(slot, 4, &[0; 32]));
        let mut x25519 = [0u8; 64];
        x25519[..32].fill(0x17);
        steps.extend([getpubkey(101), Step::Reply(ed25519)]);
        steps.extend([as_curve25519(101), Step::Reply(x25519)]);
        steps.extend([getpubkey(102), Step::Reply(p256)]);
        steps.extend([getpubkey(103), Step::Reply(k1)]);
        steps.extend([getpubkey(104), Step::Reply(x25519)]);
        steps.extend([as_curve25519(104), Step::Reply(x25519)]);
        for slot in 105..=116 {
            steps.extend([getpubkey(slot), empty("ECC")]);
        }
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
            version: "v3.0.4-prodc".into(),
        };
        let mut device = OnlyKey::from_parts(ScriptedTransport::new(steps), status, timeouts);
        let view = SlotView {
            fingerprint: true,
            public_key: false,
        };
        let lines = slot_lines(&mut device, &[], view).unwrap();
        device.into_transport().assert_done();

        let fingerprint = |raw: RawPublicKey| {
            onlykey_agent::keys::public_key(&raw, "")
                .unwrap()
                .fingerprint(HashAlg::Sha256)
                .to_string()
        };
        let rsa = fingerprint(RawPublicKey::Rsa(modulus.concat()));
        let ed = fingerprint(RawPublicKey::Ed25519([0x42; 32]));
        let p = fingerprint(RawPublicKey::NistP256(p256));
        let w = rsa.len();
        assert_eq!(lines.len(), 21);
        // `curve25519` widens the type column by one.
        assert_eq!(
            lines[0],
            format!("SLOT   TYPE        {:<w$}  LABEL", "FINGERPRINT")
        );
        assert_eq!(lines[1], format!("RSA1   rsa-2048    {rsa:<w$}  backup"));
        assert_eq!(lines[2], "RSA2   empty       -");
        assert_eq!(lines[5], format!("ECC1   ed25519     {ed:<w$}  deploy key"));
        assert_eq!(lines[6], format!("ECC2   nistp256    {p}"));
        assert_eq!(lines[7], format!("ECC3   secp256k1   {:<w$}  wallet", "-"));
        assert_eq!(lines[8], "ECC4   curve25519  -");
        assert_eq!(lines[20], "ECC16  empty       -");
    }

    #[test]
    fn key_list_without_f_or_p_reads_only_labels() {
        use onlykey_agent::protocol::{Opcode, encode_report};
        use onlykey_agent::transport::fake::{ScriptedTransport, Step};

        let mut labelled = [0u8; 64];
        labelled[..8].copy_from_slice(b"\x19|backup");
        let steps = vec![
            Step::ExpectWrite(encode_report(Opcode::GetLabels, Some(b'k'), None, &[]).unwrap()),
            Step::Reply(labelled),
            Step::Timeout,
        ];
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
            version: "v3.0.4-prodc".into(),
        };
        let mut device = OnlyKey::from_parts(ScriptedTransport::new(steps), status, timeouts);
        let slot = |s: &str| s.parse::<Slot>().unwrap();
        let lines = slot_lines(
            &mut device,
            &[slot("RSA1"), slot("ECC16")],
            SlotView::default(),
        )
        .unwrap();
        // No public key was asked for, so nothing else was sent.
        device.into_transport().assert_done();
        assert_eq!(lines, ["SLOT   LABEL", "RSA1   backup", "ECC16"]);
    }

    #[test]
    fn slots_asks_only_the_named_slots() {
        use onlykey_agent::protocol::{Opcode, Report, encode_report, getpubkey_report};
        use onlykey_agent::transport::fake::{ScriptedTransport, Step};

        let text = |s: &str| -> Report {
            let mut r = [0u8; 64];
            r[..s.len()].copy_from_slice(s.as_bytes());
            r
        };
        let mut labelled = [0u8; 64];
        labelled[..8].copy_from_slice(b"\x1e|backup");
        let mut ed25519 = [0u8; 64];
        ed25519[..32].fill(0x42);
        let steps = vec![
            Step::ExpectWrite(encode_report(Opcode::GetLabels, Some(b'k'), None, &[]).unwrap()),
            Step::Reply(labelled),
            Step::Timeout,
            Step::ExpectWrite(getpubkey_report(102, 0, &[0; 32])),
            Step::Reply(ed25519),
            Step::ExpectWrite(getpubkey_report(102, 4, &[0; 32])),
            Step::Reply(std::array::from_fn(|i| i as u8)),
            Step::ExpectWrite(getpubkey_report(3, 0, &[0; 32])),
            Step::Reply(text("Error no RSA Private Key set in this slot")),
        ];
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
            version: "v3.0.4-prodc".into(),
        };
        let mut device = OnlyKey::from_parts(ScriptedTransport::new(steps), status, timeouts);
        let slot = |s: &str| s.parse::<Slot>().unwrap();
        // -p without -f: the public key under its slot, and no fingerprint.
        let view = SlotView {
            fingerprint: false,
            public_key: true,
        };
        let lines =
            slot_lines(&mut device, &[slot("ECC2"), slot("rsa3"), slot("2")], view).unwrap();
        device.into_transport().assert_done();
        let key = onlykey_agent::keys::public_key(&RawPublicKey::Ed25519([0x42; 32]), "")
            .unwrap()
            .to_openssh()
            .unwrap();
        assert!(key.starts_with("ssh-ed25519 AAAA"));
        assert_eq!(
            lines,
            [
                "SLOT   TYPE       LABEL".to_owned(),
                "ECC2   ed25519    backup".to_owned(),
                format!("       {key}"),
                "RSA3   empty".to_owned()
            ]
        );
    }
}

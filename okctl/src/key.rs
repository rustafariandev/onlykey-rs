//! `okctl key`: the keys in the OnlyKey's RSA and ECC slots.

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Subcommand};
use onlykey_agent::challenge::ask_terminal;
use onlykey_agent::manage::{EccKeyType, KeyUsage};
use onlykey_agent::protocol::RSA_LENGTHS;
use onlykey_agent::ssh_key::HashAlg;
use onlykey_agent::ssh_key::PrivateKey;
use onlykey_agent::ssh_key::private::{EcdsaKeypair, KeypairData};
use onlykey_agent::{HidTransport, OnlyKey, Slot, Timeouts};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroizing;

#[derive(Debug, Subcommand)]
pub enum KeyCmd {
    /// Write an OpenSSH private key (ed25519, nistp256 or RSA) into one of
    /// the OnlyKey's RSA or ECC slots, for signing. Put the token in config
    /// mode first. Any key already in the slot is replaced.
    Import(ImportArgs),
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
        KeyCmd::Import(args) => import(&args),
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
         (or replug it) and enter your PIN; `okagent slots -f {}` then shows the key",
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
        device.set_key_label(slot, label)?;
        message.push_str(&format!(", labelled {label:?}"));
    }
    Ok(message)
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
}

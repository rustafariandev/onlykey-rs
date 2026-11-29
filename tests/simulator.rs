//! End-to-end tests against the OnlyKey simulator
//! (<https://github.com/rustafariandev/onlykey-simulator>), which runs the
//! real firmware as a virtual USB device.
//!
//! Skipped unless `ONLYKEY_SIM` names the `onlykey-sim` binary:
//!
//! ```sh
//! ONLYKEY_SIM=~/onlykey-simulator/build/onlykey-sim cargo test --test simulator -- --nocapture
//! ```
//!
//! `ONLYKEY_SIM_BACKEND` picks its backend: `uhid` (the default; needs
//! `scripts/uhid-setup.sh` once) or `gadget` (needs `scripts/gadget-setup.sh`
//! once per boot). The test refuses to run while another OnlyKey is
//! attached, since it could not tell the two apart.
//!
//! It is one test, because there is one simulated token: it sets up a new
//! token, loads keys in config mode, then checks every kind of request,
//! pressing the challenge digits the library shows. It turns challenge
//! codes on for all keys first, so wrong digits would fail the test.

use ed25519_dalek::{Signature, SigningKey, Verifier, VerifyingKey};
use ml_kem::kem::Encapsulate;
use ml_kem::{EncodedSizeUser, KemCore, MlKem768};
use onlykey_agent::decrypt::{EcdhCurve, EcdhKey, KemKind};
use onlykey_agent::manage::{EccKeyType, KeyUsage, Setting, UserInput};
use onlykey_agent::setup::{PinKind, PinPrompt};
use onlykey_agent::ssh_key::HashAlg;
use onlykey_agent::transport::{DeviceKind, HidapiTransport, list_devices};
use onlykey_agent::{
    Challenge, ChallengeSink, Curve, Derivation, DeviceError, DeviceStatus, EccSlot, Identity,
    KeySpec, OnlyKey, RawPublicKey, RsaSlot, Timeouts,
};
use sha3::{Digest, Sha3_256};
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::sleep;
use std::time::{Duration, Instant};

const PIN: &str = "1234561";
/// The firmware ignores buttons during its start-up touch calibration.
const BOOT: Duration = Duration::from_secs(8);
/// Taps sent before the token has the whole request are lost, and the
/// library shows the digits just before it sends the request.
const PRESS_DELAY: Duration = Duration::from_secs(2);

type Stdin = Arc<Mutex<ChildStdin>>;

fn press(stdin: &Stdin, keys: &str) {
    let mut stdin = stdin.lock().unwrap();
    writeln!(stdin, "{keys}").unwrap();
    stdin.flush().unwrap();
}

/// The simulator process, with its state directory and button console.
struct Sim {
    binary: PathBuf,
    backend: String,
    state: PathBuf,
    child: Option<Child>,
    stdin: Option<Stdin>,
}

impl Sim {
    fn start(binary: PathBuf, backend: String, state: PathBuf) -> Sim {
        let mut sim = Sim {
            binary,
            backend,
            state,
            child: None,
            stdin: None,
        };
        sim.spawn();
        sim
    }

    fn spawn(&mut self) {
        let log = File::options()
            .create(true)
            .append(true)
            .open(self.state.join("sim.log"))
            .unwrap();
        let mut child = Command::new(&self.binary)
            .args(["-b", &self.backend, "-s"])
            .arg(&self.state)
            .stdin(Stdio::piped())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap_or_else(|e| panic!("cannot run {}: {e}", self.binary.display()));
        self.stdin = Some(Arc::new(Mutex::new(child.stdin.take().unwrap())));
        self.child = Some(child);
        wait_until(
            "the simulated OnlyKey to appear",
            Duration::from_secs(30),
            onlykey_attached,
        );
        sleep(BOOT);
    }

    fn stop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        if let Some(stdin) = self.stdin.take() {
            press(&stdin, "quit");
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while child.try_wait().unwrap().is_none() && Instant::now() < deadline {
            sleep(Duration::from_millis(100));
        }
        let _ = child.kill();
        let _ = child.wait();
        wait_until(
            "the simulated OnlyKey to go",
            Duration::from_secs(10),
            || !onlykey_attached(),
        );
    }

    /// Quit and start again on the same state, like a replug. It is also
    /// the only way to leave config mode.
    fn restart(&mut self) {
        self.stop();
        self.spawn();
    }

    fn stdin(&self) -> Stdin {
        self.stdin.clone().unwrap()
    }

    fn press(&self, keys: &str) {
        press(&self.stdin(), keys);
    }

    fn unlock(&self) {
        self.press(PIN);
        // The token drops what arrives just after the PIN is entered.
        sleep(Duration::from_secs(2));
    }

    /// Hold button 6, then enter the PIN again, as the token asks.
    fn enter_config_mode(&self) {
        // Holds are ignored while the LED fades after the unlock.
        sleep(Duration::from_secs(4));
        self.press("6!!!");
        sleep(Duration::from_secs(8));
        self.unlock();
    }

    fn open(&self) -> OnlyKey<HidapiTransport> {
        let mut last = None;
        for _ in 0..20 {
            match OnlyKey::open_with_timeouts(Timeouts::default()) {
                Ok(ok) => return ok,
                Err(e) => last = Some(e),
            }
            sleep(Duration::from_millis(500));
        }
        panic!("cannot open the simulated OnlyKey: {}", last.unwrap());
    }

    fn sink(&self) -> PressSink {
        PressSink {
            stdin: self.stdin(),
            wrong: false,
            shown: Mutex::default(),
        }
    }
}

impl Drop for Sim {
    fn drop(&mut self) {
        self.stop();
    }
}

fn onlykey_attached() -> bool {
    list_devices()
        .map(|devices| devices.iter().any(|d| d.kind == DeviceKind::OnlyKey))
        .unwrap_or(false)
}

fn wait_until(what: &str, limit: Duration, mut done: impl FnMut() -> bool) {
    let deadline = Instant::now() + limit;
    while !done() {
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        sleep(Duration::from_millis(250));
    }
}

/// Presses the digits of each challenge on the simulator's buttons, or
/// wrong ones.
struct PressSink {
    stdin: Stdin,
    wrong: bool,
    shown: Mutex<Vec<[u8; 3]>>,
}

impl ChallengeSink for PressSink {
    fn present(&self, challenge: &Challenge) {
        let mut digits = challenge.digits;
        if self.wrong {
            digits[2] = digits[2] % 6 + 1;
        }
        self.shown.lock().unwrap().push(challenge.digits);
        let keys: String = digits.iter().map(|d| char::from(b'0' + d)).collect();
        let stdin = self.stdin.clone();
        std::thread::spawn(move || {
            sleep(PRESS_DELAY);
            press(&stdin, &keys);
        });
    }
}

fn step(name: &str) {
    eprintln!("simulator: {name}");
}

fn fresh_state() -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join("onlykey-sim");
    if dir.exists() {
        std::fs::remove_dir_all(&dir).unwrap();
    }
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn identity() -> Identity {
    "ferris@example.com".parse().unwrap()
}

fn ecc(n: u8) -> EccSlot {
    EccSlot::new(n).unwrap()
}

/// RSA1's key: `tests/common/rsa2048.pem` as the token takes it, `p || q`.
fn rsa_key() -> (rsa::RsaPrivateKey, Vec<u8>) {
    use rsa::pkcs1::DecodeRsaPrivateKey;
    use rsa::traits::PrivateKeyParts;
    let key = rsa::RsaPrivateKey::from_pkcs1_pem(include_str!("common/rsa2048.pem")).unwrap();
    let mut primes = vec![0u8; 256];
    for (i, prime) in key.primes().iter().take(2).enumerate() {
        let bytes = prime.to_bytes_be();
        primes[(i + 1) * 128 - bytes.len()..(i + 1) * 128].copy_from_slice(&bytes);
    }
    (key, primes)
}

const STORED_SEED: [u8; 32] = [7; 32];

#[test]
fn simulator_end_to_end() {
    let Some(binary) = std::env::var_os("ONLYKEY_SIM") else {
        eprintln!("skipped: set ONLYKEY_SIM to the onlykey-sim binary to run it");
        return;
    };
    let backend = std::env::var("ONLYKEY_SIM_BACKEND").unwrap_or_else(|_| "uhid".into());
    assert!(
        !onlykey_attached(),
        "an OnlyKey is already attached; unplug it (or stop the simulator) first"
    );
    let state = fresh_state();
    eprintln!("simulator: state and log in {}", state.display());
    let mut sim = Sim::start(binary.into(), backend, state);

    step("set the PIN on a new token");
    {
        let mut ok = sim.open();
        assert_eq!(ok.status(), &DeviceStatus::Uninitialized);
        let stdin = sim.stdin();
        let mut prompts = Vec::new();
        ok.set_pin(PinKind::Primary, &mut |prompt: PinPrompt| {
            prompts.push(prompt);
            press(&stdin, PIN);
            sleep(Duration::from_secs(2));
            true
        })
        .unwrap();
        assert_eq!(prompts, [PinPrompt::Enter, PinPrompt::Confirm]);
    }

    step("load keys and settings in config mode");
    sim.restart();
    sim.unlock();
    sim.enter_config_mode();
    let kem_keys = {
        let mut ok = sim.open();
        assert!(matches!(ok.status(), DeviceStatus::Unlocked { .. }));
        for setting in [
            Setting::DerivedKeyInput(UserInput::ChallengeCode),
            Setting::StoredKeyInput(UserInput::ChallengeCode),
            Setting::WebDeriveInput(UserInput::ChallengeCode),
        ] {
            let reply = ok.apply_setting(setting).unwrap();
            assert!(reply.starts_with("Successfully"), "{setting:?}: {reply}");
        }
        ok.set_ecc_key(ecc(1), EccKeyType::Ed25519, KeyUsage::SIGN, &STORED_SEED)
            .unwrap();
        ok.set_rsa_key(RsaSlot::new(1).unwrap(), KeyUsage::DECRYPT, &rsa_key().1)
            .unwrap();
        (
            ok.generate_kem_key(ecc(3), KemKind::XWing).unwrap(),
            ok.generate_kem_key(ecc(4), KemKind::MlKem768).unwrap(),
        )
    };
    let (xwing_key, mlkem_key) = kem_keys;

    sim.restart();
    sim.unlock();
    let mut ok = sim.open();
    let sink = sim.sink();
    let blob = b"onlykey-rs simulator test".to_vec();

    for derivation in [Derivation::V1, Derivation::V2] {
        step(&format!("derived Ed25519 signature, {derivation:?}"));
        let key = KeySpec::derived_with(identity(), Curve::Ed25519, derivation);
        let RawPublicKey::Ed25519(public) = ok.public_key(&key).unwrap() else {
            panic!("not an Ed25519 key");
        };
        let sig = ok.sign(&key, &blob, HashAlg::Sha512, None, &sink).unwrap();
        VerifyingKey::from_bytes(&public)
            .unwrap()
            .verify(&blob, &Signature::from_slice(&sig[..64]).unwrap())
            .expect("derived signature verifies");
    }

    step("stored Ed25519 key and signature");
    let key = KeySpec::stored(identity(), Curve::Ed25519, ecc(1));
    let expected = SigningKey::from_bytes(&STORED_SEED).verifying_key();
    assert_eq!(
        ok.public_key(&key).unwrap(),
        RawPublicKey::Ed25519(expected.to_bytes())
    );
    let sig = ok.sign(&key, &blob, HashAlg::Sha512, None, &sink).unwrap();
    expected
        .verify(&blob, &Signature::from_slice(&sig[..64]).unwrap())
        .expect("stored signature verifies");

    step("derived P-256 ECDH, v2");
    let key = EcdhKey::derived_with(identity(), EcdhCurve::NistP256, Derivation::V2);
    let token_public = ok.ecdh_public_key(&key).unwrap();
    let mut sec1 = vec![4];
    sec1.extend_from_slice(&token_public);
    let token_public = p256::PublicKey::from_sec1_bytes(&sec1).unwrap();
    let ours = p256::SecretKey::random(&mut rand_core::OsRng);
    let shared = p256::ecdh::diffie_hellman(ours.to_nonzero_scalar(), token_public.as_affine());
    let peer = ours.public_key().to_sec1_bytes();
    let point = ok.ecdh(&key, &peer, None, &sink).unwrap();
    assert_eq!(&point[..32], &shared.raw_secret_bytes()[..]);

    step("RSA decryption");
    let message = b"decrypted on the simulator";
    let ciphertext = rsa::RsaPublicKey::from(&rsa_key().0)
        .encrypt(&mut rand_core::OsRng, rsa::Pkcs1v15Encrypt, message)
        .unwrap();
    let plain = ok
        .rsa_decrypt(RsaSlot::new(1).unwrap(), &ciphertext, None, &sink)
        .unwrap();
    assert!(plain.starts_with(message), "plaintext {:02x?}", &plain[..]);

    step("stored X-Wing key");
    assert_eq!(
        ok.kem_public_key(ecc(3), KemKind::XWing).unwrap(),
        xwing_key
    );
    let (ciphertext, shared) = xwing_encapsulate(&xwing_key);
    let secret = ok
        .kem_decapsulate(ecc(3), KemKind::XWing, &ciphertext, None, &sink)
        .unwrap();
    assert_eq!(&secret[..], &shared[..]);

    step("stored ML-KEM-768 key");
    assert_eq!(
        ok.kem_public_key(ecc(4), KemKind::MlKem768).unwrap(),
        mlkem_key
    );
    let (ciphertext, shared) = mlkem_encapsulate(&mlkem_key);
    let secret = ok
        .kem_decapsulate(ecc(4), KemKind::MlKem768, &ciphertext, None, &sink)
        .unwrap();
    assert_eq!(&secret[..], &shared[..]);

    step("derived X-Wing key");
    let label = [0x42; 32];
    let public = ok.derived_xwing_public_key(&label).unwrap();
    assert_eq!(ok.derived_xwing_public_key(&label).unwrap(), public);
    assert_ne!(public, xwing_key);
    let (ciphertext, shared) = xwing_encapsulate(&public);
    let secret = ok
        .derived_xwing_decapsulate(&label, &ciphertext, None, &sink)
        .unwrap();
    assert_eq!(&secret[..], &shared[..]);

    step("wrong challenge digits are refused");
    let wrong = PressSink {
        wrong: true,
        ..sim.sink()
    };
    let key = KeySpec::derived(identity(), Curve::Ed25519);
    let err = ok
        .sign(&key, &blob, HashAlg::Sha512, None, &wrong)
        .unwrap_err();
    assert!(matches!(err, DeviceError::WrongChallenge), "{err}");

    eprintln!(
        "simulator: all requests passed ({} challenges entered)",
        sink.shown.lock().unwrap().len()
    );
}

/// Encapsulate to an ML-KEM-768 public key: the ciphertext and the shared
/// secret the token should find.
fn mlkem_encapsulate(public: &[u8]) -> (Vec<u8>, [u8; 32]) {
    let encoded = public.try_into().expect("an ML-KEM-768 public key");
    let key = <MlKem768 as KemCore>::EncapsulationKey::from_bytes(encoded);
    let (ciphertext, shared) = key.encapsulate(&mut rand_core::OsRng).unwrap();
    (ciphertext.to_vec(), shared.into())
}

/// Encapsulate to an X-Wing public key (`pk_M || pk_X`), with the combiner
/// of draft-connolly-cfrg-xwing-kem-09: SHA3-256(ss_M || ss_X || ct_X ||
/// pk_X || label).
fn xwing_encapsulate(public: &[u8]) -> (Vec<u8>, [u8; 32]) {
    let (pk_m, pk_x) = public.split_at(1184);
    let (mut ciphertext, ss_m) = mlkem_encapsulate(pk_m);
    let pk_x = x25519_dalek::PublicKey::from(<[u8; 32]>::try_from(pk_x).unwrap());
    let ephemeral = x25519_dalek::StaticSecret::random_from_rng(rand_core::OsRng);
    let ct_x = x25519_dalek::PublicKey::from(&ephemeral);
    let ss_x = ephemeral.diffie_hellman(&pk_x);
    ciphertext.extend_from_slice(ct_x.as_bytes());
    let shared = Sha3_256::new()
        .chain_update(ss_m)
        .chain_update(ss_x.as_bytes())
        .chain_update(ct_x.as_bytes())
        .chain_update(pk_x.as_bytes())
        .chain_update(br"\.//^\")
        .finalize();
    (ciphertext, shared.into())
}

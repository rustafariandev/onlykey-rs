//! Composite post-quantum OpenPGP keys against the OnlyKey simulator, as
//! `tests/simulator.rs` does for the other keys:
//!
//! ```sh
//! ONLYKEY_SIM=~/onlykey-simulator/build/onlykey-sim cargo test --test simulator_pqc -- --nocapture
//! ```
//!
//! It loads a composite key whose seeds it knows into RSA2 in config mode,
//! then signs with both halves and decrypts with both, pressing the
//! challenge digits the library shows. The Ed25519 signature and both
//! shared secrets are checked against the seeds; the ML-DSA-65 signature
//! only by its length.

use ed25519_dalek::{Signature, SigningKey, Verifier};
use ml_kem::kem::Encapsulate;
use ml_kem::{B32, KemCore, MlKem768};
use onlykey_agent::manage::{Setting, UserInput};
use onlykey_agent::pqc::{COMPOSITE_KEY_LEN, CompositeHalf, MLDSA65_SIGNATURE_LEN};
use onlykey_agent::{Challenge, ChallengeSink, DeviceStatus, RsaSlot};
use sim::{Stdin, press, step};
use std::thread::sleep;
use std::time::Duration;

#[path = "common/sim.rs"]
mod sim;

const ED25519: [u8; 32] = [1; 32];
const MLDSA_SEED: [u8; 32] = [2; 32];
const X25519: [u8; 32] = [3; 32];
const MLKEM_D: [u8; 32] = [4; 32];
const MLKEM_Z: [u8; 32] = [5; 32];

/// Presses the digits of each challenge on the simulator's buttons, once
/// the token has the whole request.
struct PressSink(Stdin);

impl ChallengeSink for PressSink {
    fn present(&self, challenge: &Challenge) {
        let keys: String = challenge
            .digits
            .iter()
            .map(|d| char::from(b'0' + d))
            .collect();
        let stdin = self.0.clone();
        std::thread::spawn(move || {
            sleep(Duration::from_secs(2));
            press(&stdin, &keys);
        });
    }
}

#[test]
fn simulator_composite_keys() {
    let Some(mut sim) = sim::start("onlykey-sim-pqc") else {
        return;
    };
    let slot = RsaSlot::new(2).unwrap();

    step("set the PIN on a new token");
    sim.set_pin();

    step("load a composite key in config mode");
    sim.restart();
    sim.unlock();
    sim.enter_config_mode();
    {
        let mut ok = sim.open();
        assert!(matches!(ok.status(), DeviceStatus::Unlocked { .. }));
        ok.apply_setting(Setting::StoredKeyInput(UserInput::ChallengeCode))
            .unwrap();
        let mut blob = [0u8; COMPOSITE_KEY_LEN];
        blob[..32].copy_from_slice(&ED25519);
        blob[32..64].copy_from_slice(&MLDSA_SEED);
        blob[64..96].copy_from_slice(&X25519);
        blob[96..128].copy_from_slice(&MLKEM_D);
        blob[128..].copy_from_slice(&MLKEM_Z);
        assert_eq!(
            ok.set_composite_key(slot, &blob).unwrap(),
            "Successfully set RSA Key"
        );
    }

    sim.restart();
    sim.unlock();
    let mut ok = sim.open();
    let sink = PressSink(sim.stdin());
    let digest = [0x5A; 32];

    step("Ed25519 half signs");
    let sig = ok
        .composite_sign(slot, CompositeHalf::Ecc, &digest, None, &sink)
        .unwrap();
    SigningKey::from_bytes(&ED25519)
        .verifying_key()
        .verify(&digest, &Signature::from_slice(&sig).unwrap())
        .expect("Ed25519 signature verifies");

    step("ML-DSA-65 half signs");
    let sig = ok
        .composite_sign(slot, CompositeHalf::Pqc, &digest, None, &sink)
        .unwrap();
    assert_eq!(sig.len(), MLDSA65_SIGNATURE_LEN);

    step("X25519 half decrypts");
    let ephemeral = x25519_dalek::StaticSecret::random_from_rng(rand_core::OsRng);
    let ours = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(X25519));
    let shared = ephemeral.diffie_hellman(&ours);
    let secret = ok
        .composite_decrypt(
            slot,
            x25519_dalek::PublicKey::from(&ephemeral).as_bytes(),
            None,
            &sink,
        )
        .unwrap();
    assert_eq!(&secret[..], shared.as_bytes());

    step("ML-KEM-768 half decrypts");
    let (_, ek) = MlKem768::generate_deterministic(&B32::from(MLKEM_D), &B32::from(MLKEM_Z));
    let (ciphertext, shared) = ek.encapsulate(&mut rand_core::OsRng).unwrap();
    let secret = ok
        .composite_decrypt(slot, &ciphertext, None, &sink)
        .unwrap();
    assert_eq!(&secret[..], &shared[..]);

    eprintln!("simulator: composite key requests passed");
}

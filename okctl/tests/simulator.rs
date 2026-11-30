//! End-to-end test of the `okctl` binary against the OnlyKey simulator
//! (<https://github.com/rustafariandev/onlykey-simulator>), which runs the
//! real firmware as a virtual USB device.
//!
//! Skipped unless `ONLYKEY_SIM` names the `onlykey-sim` binary:
//!
//! ```sh
//! ONLYKEY_SIM=~/onlykey-simulator/build/onlykey-sim cargo test -p okctl --test simulator -- --nocapture
//! ```
//!
//! `ONLYKEY_SIM_BACKEND` picks the backend, as for the library's
//! `tests/simulator.rs`, whose simulator fixture this shares; for `socket`
//! (macOS), add `--features sim-socket` and set `ONLYKEY_SIM_SOCKET`.
//!
//! It is one test, because there is one simulated token: it sets the PIN on
//! a new token, runs okctl's writing commands in config mode, then restarts
//! the token and checks with okctl what they wrote. It never presses a
//! button that types: the PIN is only entered on a locked token, and the
//! only hold is button 6's, for config mode.

use onlykey_agent::ssh_key::PublicKey;
use onlykey_agent::ssh_key::public::{EcdsaPublicKey, KeyData};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use sim::step;
use std::path::Path;
use std::process::{Command, Output, Stdio};

#[path = "../../tests/common/sim.rs"]
mod sim;

/// What a run of okctl gave: its exit code, and stdout and stderr as text.
struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

impl Run {
    fn lines(&self) -> Vec<&str> {
        self.stdout.lines().collect()
    }
}

/// Run okctl with `args`, with no terminal input: every question must be
/// answered in advance with `-y`.
fn okctl(args: &[&str]) -> Run {
    let Output {
        status,
        stdout,
        stderr,
    } = Command::new(env!("CARGO_BIN_EXE_okctl"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .expect("okctl runs");
    let run = Run {
        code: status.code(),
        stdout: String::from_utf8(stdout).unwrap(),
        stderr: String::from_utf8(stderr).unwrap(),
    };
    eprintln!("simulator: okctl {} -> {:?}", args.join(" "), run.code);
    run
}

/// Run okctl, which must succeed; its standard output lines.
fn ok(args: &[&str]) -> Vec<String> {
    let run = okctl(args);
    assert_eq!(
        run.code,
        Some(0),
        "okctl {args:?} failed:\nstdout: {}\nstderr: {}",
        run.stdout,
        run.stderr
    );
    run.lines().into_iter().map(str::to_owned).collect()
}

/// Run okctl, which must fail with exit code 1 and print nothing on
/// standard output; its standard error.
fn fails(args: &[&str]) -> String {
    let run = okctl(args);
    assert_eq!(
        run.code,
        Some(1),
        "okctl {args:?} should fail:\nstdout: {}\nstderr: {}",
        run.stdout,
        run.stderr
    );
    assert_eq!(run.stdout, "", "okctl {args:?}");
    run.stderr
}

/// Each line, which must be one of the token's confirmations.
fn assert_successful(args: &[&str], lines: &[String], count: usize) {
    assert_eq!(lines.len(), count, "okctl {args:?}: {lines:?}");
    for line in lines {
        assert!(line.starts_with("Successfully"), "okctl {args:?}: {line}");
    }
}

/// Run okctl, which must succeed with `count` confirmations from the token.
fn confirmed(args: &[&str], count: usize) {
    assert_successful(args, &ok(args), count);
}

/// The columns of `line`, split on runs of spaces.
fn columns(line: &str) -> Vec<&str> {
    line.split_whitespace().collect()
}

/// The P-256 key `key load` writes, and its SSH public key, worked out here.
const P256_SCALAR: [u8; 32] = [0x5a; 32];

fn p256_public_key() -> String {
    let secret = p256::SecretKey::from_slice(&P256_SCALAR).unwrap();
    let point = secret.public_key().to_encoded_point(false);
    let key = EcdsaPublicKey::from_sec1_bytes(point.as_bytes()).unwrap();
    PublicKey::from(KeyData::Ecdsa(key))
        .to_openssh()
        .unwrap()
        .trim()
        .to_owned()
}

fn write(dir: &Path, name: &str, text: &str) -> String {
    let path = dir.join(name);
    std::fs::write(&path, text).unwrap();
    path.to_str().unwrap().to_owned()
}

#[test]
fn okctl_against_the_simulator() {
    let Some(mut sim) = sim::start("okctl-sim") else {
        return;
    };
    let files = tempfile::tempdir().unwrap();

    step("status of a new token, then set its PIN");
    assert_eq!(ok(&["status"]), ["OnlyKey has no PIN set"]);
    sim.set_pin();

    step("status locked, then unlocked");
    sim.restart();
    assert_eq!(
        ok(&["status"]),
        ["OnlyKey locked: enter your PIN on the device"]
    );
    sim.unlock();
    let status = ok(&["status"]);
    assert_eq!(status.len(), 1, "{status:?}");
    assert!(
        status[0].starts_with("OnlyKey unlocked, firmware v"),
        "{status:?}"
    );

    step("config set in config mode");
    sim.enter_config_mode();
    for args in [
        ["config", "set", "idle-timeout", "30"],
        ["config", "set", "type-speed", "7"],
        ["config", "set", "LED-Brightness", "5"],
        ["config", "set", "derived-input", "press"],
        ["config", "set", "stored-input", "challenge"],
    ] {
        confirmed(&args, 1);
    }
    // okctl refuses an out-of-range value before sending anything, and the
    // token refuses "none" unless its firmware was built to allow it.
    let err = fails(&["config", "set", "led-brightness", "11"]);
    assert!(
        err.contains("led-brightness takes a number from 1 to 10, not \"11\""),
        "{err}"
    );
    let err = fails(&["config", "set", "derived-input", "none"]);
    assert!(err.contains("Error unsupported user input mode"), "{err}");

    step("key generate: ed25519, x-wing and rsa");
    confirmed(
        &[
            "key", "generate", "ECC1", "--type", "ed25519", "--sign", "-y",
        ],
        1,
    );
    let xwing = ok(&["key", "generate", "ECC2", "--type", "x-wing", "-y"]);
    assert_eq!(xwing.len(), 1, "{xwing:?}");
    // pk_M || pk_X: 1184 + 32 bytes.
    assert_eq!(xwing[0].len(), 2 * 1216, "{xwing:?}");
    assert!(hex::decode(&xwing[0]).is_ok(), "{xwing:?}");
    let rsa = ok(&["key", "generate", "RSA1", "--type", "rsa", "--sign", "-y"]);
    assert_eq!(rsa.len(), 1, "{rsa:?}");
    assert!(rsa[0].starts_with("ssh-rsa AAAA"), "{rsa:?}");
    let rsa_public = rsa[0].trim().to_owned();

    step("key load: nistp256 from a hex file, and ed25519 to wipe");
    let p256_file = write(
        files.path(),
        "p256.hex",
        &format!("{}\n", hex::encode(P256_SCALAR)),
    );
    confirmed(
        &[
            "key", "load", "ECC3", "--type", "nistp256", "--sign", "-y", &p256_file,
        ],
        1,
    );
    let ed_file = write(files.path(), "ed25519.hex", &hex::encode([0x33u8; 32]));
    confirmed(
        &[
            "key", "load", "ECC4", "--type", "ed25519", "--sign", "-y", &ed_file,
        ],
        1,
    );

    step("key label and key wipe");
    confirmed(&["key", "label", "ECC1", "deploy"], 1);
    confirmed(&["key", "label", "ECC3", "loaded p256"], 1);
    confirmed(&["key", "label", "ECC4", "doomed"], 1);
    assert_eq!(
        ok(&["key", "list", "ECC1", "ECC3", "ECC4"]),
        [
            "SLOT   LABEL",
            "ECC1   deploy",
            "ECC3   loaded p256",
            "ECC4   doomed"
        ]
    );
    // The key, then its label.
    confirmed(&["key", "wipe", "ECC4", "-y"], 2);

    step("slot set, with the password from a file");
    let password = write(files.path(), "password", "correct horse battery\n");
    confirmed(
        &[
            "slot",
            "set",
            "2b",
            "--label",
            "okctl test",
            "--url",
            "example.com",
            "--username",
            "ferris",
            "--password-file",
            &password,
        ],
        4,
    );

    step("after a restart: key list -p");
    sim.restart();
    assert_eq!(
        ok(&["status"]),
        ["OnlyKey locked: enter your PIN on the device"]
    );
    sim.unlock();
    let lines = ok(&["key", "list", "-p", "RSA1", "ECC1", "ECC2", "ECC3", "ECC4"]);
    let p256_public = p256_public_key();
    assert_eq!(columns(&lines[0]), ["SLOT", "TYPE", "LABEL"], "{lines:?}");
    assert_eq!(columns(&lines[1]), ["RSA1", "rsa-2048"], "{lines:?}");
    assert_eq!(lines[2].trim(), rsa_public, "{lines:?}");
    assert_eq!(
        columns(&lines[3]),
        ["ECC1", "ed25519", "deploy"],
        "{lines:?}"
    );
    assert!(lines[4].trim().starts_with("ssh-ed25519 AAAA"), "{lines:?}");
    assert_eq!(columns(&lines[5]), ["ECC2", "x-wing"], "{lines:?}");
    assert_eq!(
        columns(&lines[6]),
        ["ECC3", "nistp256", "loaded", "p256"],
        "{lines:?}"
    );
    assert_eq!(lines[7].trim(), p256_public, "{lines:?}");
    assert_eq!(columns(&lines[8]), ["ECC4", "empty"], "{lines:?}");
    assert_eq!(lines.len(), 9, "{lines:?}");

    step("after a restart: slot list, slot wipe");
    let lines = ok(&["slot", "list"]);
    assert_eq!(lines.len(), 13, "{lines:?}");
    assert_eq!(lines[0], "SLOT  LABEL");
    assert_eq!(lines[4], "2b    okctl test", "{lines:?}");
    for (i, line) in lines.iter().enumerate().skip(1) {
        if i != 4 {
            assert_eq!(columns(line).len(), 1, "only 2b is labelled: {lines:?}");
        }
    }
    assert_eq!(ok(&["slot", "wipe", "2b", "-y"]), ["Wiped slot 2b"]);
    assert_eq!(ok(&["slot", "list"])[4], "2b");

    let status = ok(&["status"]);
    assert!(
        status[0].starts_with("OnlyKey unlocked, firmware v"),
        "{status:?}"
    );
    sim.stop();
    eprintln!("simulator: okctl passed");
}

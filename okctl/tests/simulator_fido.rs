//! End-to-end test of `okctl fido` against the OnlyKey simulator's FIDO
//! interface (<https://github.com/rustafariandev/onlykey-simulator>), which
//! runs the real firmware's FIDO2 code.
//!
//! Skipped unless `ONLYKEY_SIM` names the `onlykey-sim` binary:
//!
//! ```sh
//! ONLYKEY_SIM=~/onlykey-simulator/build/onlykey-sim ONLYKEY_SIM_BACKEND=gadget \
//!     cargo test -p okctl --test simulator_fido -- --nocapture
//! ```
//!
//! It sets the OnlyKey PIN on a new token and unlocks it (the token answers
//! FIDO requests only when unlocked), then pings, winks and reads random
//! bytes, sets and changes the FIDO PIN from files, lists the (no) resident
//! credentials, and resets the authenticator, touching it with a press of
//! button 1 while the reset waits. The token has no button slots set, so
//! nothing it does types.

use sim::step;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Command, Output, Stdio};

// Shared with the other simulator tests, which use more of it.
#[allow(dead_code)]
#[path = "../../tests/common/sim.rs"]
mod sim;

/// What a run of okctl gave: its exit code, and stdout and stderr as text.
struct Run {
    code: Option<i32>,
    stdout: String,
    stderr: String,
}

/// Run okctl with `args` and no terminal input.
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
    eprintln!(
        "simulator: okctl {} -> {:?}\n{}{}",
        args.join(" "),
        run.code,
        run.stdout,
        run.stderr
    );
    run
}

/// Run okctl, which must succeed; its standard output and error.
fn ok(args: &[&str]) -> (String, String) {
    let run = okctl(args);
    assert_eq!(run.code, Some(0), "okctl {args:?} failed: {}", run.stderr);
    (run.stdout, run.stderr)
}

/// Run okctl, which must fail with nothing on standard output; its
/// standard error.
fn fails(args: &[&str]) -> String {
    let run = okctl(args);
    assert_eq!(
        run.code,
        Some(1),
        "okctl {args:?} should fail: {}",
        run.stdout
    );
    assert_eq!(run.stdout, "", "okctl {args:?}");
    run.stderr
}

fn write(dir: &Path, name: &str, text: &str) -> String {
    let path = dir.join(name);
    std::fs::write(&path, text).unwrap();
    path.to_str().unwrap().to_owned()
}

#[test]
fn okctl_fido_against_the_simulator() {
    let Some(mut sim) = sim::start("okctl-fido-sim") else {
        return;
    };
    let files = tempfile::tempdir().unwrap();

    step("set the OnlyKey PIN, then unlock the token");
    sim.set_pin();
    sim.restart();
    sim.unlock();

    step("ping, wink and random bytes");
    let (out, _) = ok(&["fido", "ping"]);
    assert!(out.contains("answered a ping in"), "{out}");
    ok(&["fido", "wink"]);
    let (out, _) = ok(&["fido", "rng", "--count", "48"]);
    let bytes = hex::decode(out.trim()).unwrap();
    assert_eq!(bytes.len(), 48);
    assert!(bytes.iter().any(|&b| b != 0), "{out}");

    step("no FIDO PIN yet");
    let first = write(files.path(), "first", "first pin\n");
    let second = write(files.path(), "second", "second pin\n");
    let wrong = write(files.path(), "wrong", "wrong pin\n");
    let err = fails(&["fido", "credential", "list", "--pin-file", &first]);
    assert!(err.contains("okctl fido pin set"), "{err}");
    let err = fails(&[
        "fido",
        "pin",
        "change",
        "--pin-file",
        &first,
        "--new-pin-file",
        &second,
    ]);
    assert!(err.contains("no FIDO PIN yet"), "{err}");

    step("set and change the FIDO PIN");
    let short = write(files.path(), "short", "123\n");
    let err = fails(&["fido", "pin", "set", "--new-pin-file", &short]);
    assert!(err.contains("4 to 63 bytes"), "{err}");
    ok(&["fido", "pin", "set", "--new-pin-file", &first]);
    let err = fails(&["fido", "pin", "set", "--new-pin-file", &second]);
    assert!(err.contains("already has a FIDO PIN"), "{err}");
    let err = fails(&[
        "fido",
        "pin",
        "change",
        "--pin-file",
        &wrong,
        "--new-pin-file",
        &second,
    ]);
    assert!(err.contains("wrong current PIN"), "{err}");
    ok(&[
        "fido",
        "pin",
        "change",
        "--pin-file",
        &first,
        "--new-pin-file",
        &second,
    ]);

    step("list the resident credentials with the new PIN");
    let err = fails(&["fido", "credential", "list", "--pin-file", &first]);
    assert!(err.contains("is wrong"), "{err}");
    let (out, err) = ok(&["fido", "credential", "list", "--pin-file", &second]);
    assert_eq!(out, "");
    assert!(err.contains("no resident credentials"), "{err}");
    let err = fails(&[
        "fido",
        "credential",
        "delete",
        "CQgH",
        "--pin-file",
        &second,
        "-y",
    ]);
    assert!(err.contains("no resident credential with that ID"), "{err}");

    step("reset, touching the token when asked");
    let mut child = Command::new(env!("CARGO_BIN_EXE_okctl"))
        .args(["fido", "reset", "--yes-wipe-everything"])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = BufReader::new(child.stderr.take().unwrap());
    let mut touched = false;
    for line in stderr.lines() {
        let line = line.unwrap();
        eprintln!("simulator: okctl fido reset: {line}");
        if !touched && line.contains("touch the security key") {
            // A press while the firmware waits for presence is taken by the
            // presence test; button 1 has no slot set in any case.
            sim.press("1");
            touched = true;
        }
    }
    let output = child.wait_with_output().unwrap();
    assert!(touched, "okctl fido reset never asked for a touch");
    assert!(output.status.success(), "okctl fido reset failed");
    let out = String::from_utf8(output.stdout).unwrap();
    assert!(
        out.contains("its FIDO credentials and PIN are gone"),
        "{out}"
    );

    step("after the reset there is no FIDO PIN");
    let err = fails(&["fido", "credential", "list", "--pin-file", &second]);
    assert!(err.contains("okctl fido pin set"), "{err}");
}

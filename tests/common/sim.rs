//! The OnlyKey simulator (<https://github.com/rustafariandev/onlykey-simulator>)
//! as a test fixture, shared by `tests/simulator.rs` and
//! `okctl/tests/simulator.rs` through `#[path]`.
//!
//! [`start`] returns `None`, and the test skips, unless `ONLYKEY_SIM` names
//! the `onlykey-sim` binary. `ONLYKEY_SIM_BACKEND` picks its backend: `uhid`
//! (the default; needs `scripts/uhid-setup.sh` once) or `gadget` (needs
//! `scripts/gadget-setup.sh` once per boot). It refuses to run while another
//! OnlyKey is attached, since a test could not tell the two apart.

use onlykey_agent::setup::{PinKind, PinPrompt};
use onlykey_agent::transport::{DeviceKind, HidapiTransport, list_devices};
use onlykey_agent::{DeviceStatus, OnlyKey, Timeouts};
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::thread::sleep;
use std::time::{Duration, Instant};

pub const PIN: &str = "1234561";
/// The firmware ignores buttons during its start-up touch calibration.
const BOOT: Duration = Duration::from_secs(8);

pub type Stdin = Arc<Mutex<ChildStdin>>;

pub fn press(stdin: &Stdin, keys: &str) {
    let mut stdin = stdin.lock().unwrap();
    writeln!(stdin, "{keys}").unwrap();
    stdin.flush().unwrap();
}

/// Start the simulator on a fresh state directory `target/tmp/<name>`,
/// which also holds its log, `sim.log`; `None` when `ONLYKEY_SIM` is unset.
pub fn start(name: &str) -> Option<Sim> {
    let Some(binary) = std::env::var_os("ONLYKEY_SIM") else {
        eprintln!("skipped: set ONLYKEY_SIM to the onlykey-sim binary to run it");
        return None;
    };
    let backend = std::env::var("ONLYKEY_SIM_BACKEND").unwrap_or_else(|_| "uhid".into());
    assert!(
        !onlykey_attached(),
        "an OnlyKey is already attached; unplug it (or stop the simulator) first"
    );
    let state = fresh_state(name);
    eprintln!("simulator: state and log in {}", state.display());
    Some(Sim::start(binary.into(), backend, state))
}

/// The simulator process, with its state directory and button console.
pub struct Sim {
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

    pub fn stop(&mut self) {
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
    pub fn restart(&mut self) {
        self.stop();
        self.spawn();
    }

    pub fn stdin(&self) -> Stdin {
        self.stdin.clone().unwrap()
    }

    pub fn press(&self, keys: &str) {
        press(&self.stdin(), keys);
    }

    /// Enter the PIN. Only on a locked token: on an unlocked one the digits
    /// would press the button slots, which type.
    pub fn unlock(&self) {
        self.press(PIN);
        // The token drops what arrives just after the PIN is entered.
        sleep(Duration::from_secs(2));
    }

    /// Hold button 6, then enter the PIN again, as the token asks.
    pub fn enter_config_mode(&self) {
        // Holds are ignored while the LED fades after the unlock.
        sleep(Duration::from_secs(4));
        self.press("6!!!");
        sleep(Duration::from_secs(8));
        self.unlock();
    }

    pub fn open(&self) -> OnlyKey<HidapiTransport> {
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

    /// Set the primary PIN on a new token, entering it on the buttons when
    /// the token asks, first to enter and then to confirm it.
    pub fn set_pin(&self) {
        let mut ok = self.open();
        assert_eq!(ok.status(), &DeviceStatus::Uninitialized);
        let stdin = self.stdin();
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
}

impl Drop for Sim {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn onlykey_attached() -> bool {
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

pub fn step(name: &str) {
    eprintln!("simulator: {name}");
}

fn fresh_state(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    if dir.exists() {
        std::fs::remove_dir_all(&dir).unwrap();
    }
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

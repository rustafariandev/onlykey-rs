//! The OnlyKey simulator (<https://github.com/rustafariandev/onlykey-simulator>)
//! as a test fixture, shared by `tests/simulator.rs` and
//! `okctl/tests/simulator.rs` through `#[path]`.
//!
//! [`start`] returns `None`, and the test skips, unless `ONLYKEY_SIM` names
//! the `onlykey-sim` binary. `ONLYKEY_SIM_BACKEND` picks its backend: `uhid`
//! (the default; needs `scripts/uhid-setup.sh` once), `gadget` (needs
//! `scripts/gadget-setup.sh` once per boot) or `socket`, the only one on
//! macOS. `socket` needs the tests built with the `sim-socket` feature and
//! `ONLYKEY_SIM_SOCKET` set to the socket's path, which the simulator then
//! listens on and the library (and okctl) connect to instead of hidapi:
//!
//! ```sh
//! ONLYKEY_SIM=... ONLYKEY_SIM_BACKEND=socket ONLYKEY_SIM_SOCKET=/tmp/oksim.sock \
//!     cargo test --features sim-socket --test simulator -- --nocapture
//! ```
//!
//! It refuses to run while another OnlyKey is attached, since a test could
//! not tell the two apart.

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
/// The firmware ignores buttons during its start-up touch calibration,
/// which ends when the simulator logs this. It takes about 1.5 s on Linux
/// and several times that on a macOS runner, whose sleeps overshoot.
const READY: &str = "firmware ready";
/// How long to wait for [`READY`]; a simulator older than that line is
/// given [`OLD_BOOT`] instead.
const BOOT_LIMIT: Duration = Duration::from_secs(90);
const OLD_BOOT: Duration = Duration::from_secs(8);
/// What the simulator logs when an unlock is over: after the PIN is
/// accepted the firmware pushes UNLOCKED, fades the LED, answers requests
/// for 200 ms and then drops what else has arrived, so a request sent
/// before this line can be lost (several times as long on macOS).
const UNLOCKED: &str = "unlocked: USB input wiped";
const OLD_UNLOCK: Duration = Duration::from_secs(2);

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
    if backend == "socket" {
        assert!(
            SIM_SOCKET_BUILT,
            "ONLYKEY_SIM_BACKEND=socket needs the tests built with --features sim-socket"
        );
        assert!(
            socket().is_some(),
            "ONLYKEY_SIM_BACKEND=socket needs ONLYKEY_SIM_SOCKET set to the socket's path"
        );
    } else {
        assert!(
            socket().is_none(),
            "ONLYKEY_SIM_SOCKET is set, but ONLYKEY_SIM_BACKEND is {backend}, not socket"
        );
    }
    remove_stale_socket();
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

    fn log_lines(&self, line: &str) -> usize {
        std::fs::read_to_string(self.state.join("sim.log"))
            .map(|log| log.matches(line).count())
            .unwrap_or(0)
    }

    fn ready_lines(&self) -> usize {
        self.log_lines(READY)
    }

    fn spawn(&mut self) {
        let ready_before = self.ready_lines();
        let started = Instant::now();
        let log = File::options()
            .create(true)
            .append(true)
            .open(self.state.join("sim.log"))
            .unwrap();
        let mut command = Command::new(&self.binary);
        command.args(["-b", &self.backend, "-s"]).arg(&self.state);
        if let Some(socket) = socket() {
            command.arg("--socket").arg(socket);
        }
        let mut child = command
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
        // Wait for this start's READY line. A simulator that has never
        // logged one predates it: give it the old fixed time.
        wait_until(
            "the simulated firmware to finish starting",
            BOOT_LIMIT,
            || {
                let ready = self.ready_lines();
                ready > ready_before || (ready == 0 && started.elapsed() >= OLD_BOOT)
            },
        );
        eprintln!(
            "simulator: firmware started in {:.1} s",
            started.elapsed().as_secs_f64()
        );
    }

    pub fn stop(&mut self) {
        let Some(mut child) = self.child.take() else {
            return;
        };
        if let Some(stdin) = self.stdin.take() {
            // Not press(): a simulator that died has closed its stdin, and a
            // panic here, often in a drop while a test is already failing,
            // would abort the test run.
            let mut stdin = stdin.lock().unwrap_or_else(|p| p.into_inner());
            let _ = writeln!(stdin, "quit").and_then(|()| stdin.flush());
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        while child.try_wait().unwrap().is_none() && Instant::now() < deadline {
            sleep(Duration::from_millis(100));
        }
        let _ = child.kill();
        let _ = child.wait();
        remove_stale_socket();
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
        let before = self.log_lines(UNLOCKED);
        let pressed = Instant::now();
        self.press(PIN);
        // A simulator that has never logged UNLOCKED predates the line: give
        // it the old fixed time.
        let old = before == 0 && self.log_lines(READY) == 0;
        wait_until("the token to unlock", Duration::from_secs(30), || {
            self.log_lines(UNLOCKED) > before || (old && pressed.elapsed() >= OLD_UNLOCK)
        });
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

/// Whether the library was built to reach the simulator's socket. A
/// `static`, so the check above is not a constant assertion.
static SIM_SOCKET_BUILT: bool = cfg!(feature = "sim-socket");

/// The socket `ONLYKEY_SIM_SOCKET` names, for the socket backend.
fn socket() -> Option<PathBuf> {
    std::env::var_os("ONLYKEY_SIM_SOCKET")
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
}

/// Remove the socket a simulator that was killed (or died) left behind,
/// which would otherwise list as an attached OnlyKey.
fn remove_stale_socket() {
    #[cfg(unix)]
    if let Some(socket) = socket()
        && std::os::unix::net::UnixStream::connect(&socket).is_err()
    {
        let _ = std::fs::remove_file(&socket);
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

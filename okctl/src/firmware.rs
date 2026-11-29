//! `okctl firmware`: loading signed firmware onto the OnlyKey.

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Subcommand};
use onlykey_agent::firmware::{
    self, Firmware, FirmwareError, FirmwareTimeouts, NamedVersion, Start, UpdateEvent,
};
use onlykey_agent::protocol::firmware_version_numbers;
use onlykey_agent::transport::{self, DeviceKind, HidapiTransport};
use onlykey_agent::{DeviceError, DeviceStatus, OnlyKey, Timeouts};
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Debug, Subcommand)]
pub enum FirmwareCmd {
    /// Load a signed firmware file onto the OnlyKey, as the OnlyKey app's
    /// Firmware tab does. Put the token in config mode first. It restarts
    /// into its bootloader to take the firmware; do not unplug it until
    /// okctl says it is done.
    Update(UpdateArgs),
    /// Check a signed firmware file offline, without the token: its blocks,
    /// the version its name gives, and its SHA-256.
    Verify(VerifyArgs),
}

#[derive(Debug, Args)]
pub struct UpdateArgs {
    /// Signed firmware file from an OnlyKey firmware release, such as
    /// Signed_OnlyKey_3_1_0_STD.txt.
    #[arg(value_name = "FILE")]
    pub file: PathBuf,

    /// Refuse the file unless its SHA-256 is DIGEST, the one published with
    /// the release.
    #[arg(long, value_name = "DIGEST")]
    pub sha256: Option<String>,

    /// Load without asking for confirmation.
    #[arg(short, long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// Signed firmware file.
    #[arg(value_name = "FILE")]
    pub file: PathBuf,

    /// Fail unless the file's SHA-256 is DIGEST.
    #[arg(long, value_name = "DIGEST")]
    pub sha256: Option<String>,
}

pub fn run(cmd: FirmwareCmd) -> Result<ExitCode> {
    match cmd {
        FirmwareCmd::Update(args) => update(&args),
        FirmwareCmd::Verify(args) => verify(&args),
    }
}

/// Far larger than any release (about 0.5 MB of hex).
const MAX_FIRMWARE_FILE: u64 = 8 * 1024 * 1024;

/// Read and check `path`, and its digest if one is given.
fn read_firmware(path: &Path, sha256: Option<&str>) -> Result<Firmware> {
    let shown = path.display();
    let size = std::fs::metadata(path)
        .with_context(|| format!("cannot read {shown}"))?
        .len();
    if size > MAX_FIRMWARE_FILE {
        bail!("{shown} is {size} bytes, too large to be OnlyKey firmware");
    }
    let text = std::fs::read_to_string(path).with_context(|| format!("cannot read {shown}"))?;
    let firmware = Firmware::parse(&text).with_context(|| shown.to_string())?;
    if let Some(digest) = sha256 {
        firmware
            .check_sha256(digest)
            .with_context(|| shown.to_string())?;
    }
    Ok(firmware)
}

/// What okctl says about a firmware file: its blocks, the version its
/// name gives, and its digest.
fn describe(shown: &str, path: &Path, firmware: &Firmware, digest_checked: bool) -> Vec<String> {
    let mut lines = vec![format!(
        "{shown}: signed OnlyKey firmware, {} blocks, {} bytes",
        firmware.blocks().len(),
        firmware.byte_len()
    )];
    lines.push(match named_version(path) {
        Some(NamedVersion {
            version: (a, b, c),
            edition,
        }) => format!("{shown}: version {a}.{b}.{c}, {edition} edition, from the file name"),
        None => format!(
            "{shown}: version unknown: the file carries none, and its name is not a release's \
             (Signed_OnlyKey_3_1_0_STD.txt)"
        ),
    });
    let digest = hex::encode(firmware.sha256());
    lines.push(if digest_checked {
        format!("{shown}: SHA-256 {digest}, as expected")
    } else {
        format!("{shown}: SHA-256 {digest}; compare it with the one published with the release")
    });
    lines
}

fn named_version(path: &Path) -> Option<NamedVersion> {
    NamedVersion::from_file_name(path.file_name()?.to_str()?)
}

fn verify(args: &VerifyArgs) -> Result<ExitCode> {
    let firmware = read_firmware(&args.file, args.sha256.as_deref())?;
    let shown = args.file.display().to_string();
    let mut lines = describe(&shown, &args.file, &firmware, args.sha256.is_some());
    lines.push(format!(
        "{shown}: the OnlyKey's bootloader checks the blocks' signatures when it loads them"
    ));
    crate::print_lines(&lines)
}

/// What is attached to load firmware onto.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    /// An OnlyKey running its firmware.
    Running,
    /// An OnlyKey in its bootloader.
    InBootloader,
}

/// Choose the token to load, refusing unless exactly one is attached.
fn target(onlykeys: usize, bootloaders: usize) -> Result<Target> {
    match (onlykeys, bootloaders) {
        (1, 0) => Ok(Target::Running),
        (0, 1) => Ok(Target::InBootloader),
        (0, 0) => bail!("no OnlyKey found; is it plugged in?"),
        _ => bail!(
            "{onlykeys} OnlyKeys and {bootloaders} OnlyKey bootloaders are attached; leave only \
             the one to update plugged in"
        ),
    }
}

/// What to say about loading the file's version over `current`.
fn version_note(current: &str, file: Option<&NamedVersion>) -> Option<String> {
    let file = file?.version;
    let current = firmware_version_numbers(current)?;
    let (a, b, c) = file;
    match file.cmp(&current) {
        std::cmp::Ordering::Less => Some(format!(
            "warning: {a}.{b}.{c} is older than the firmware the OnlyKey runs: this is a downgrade"
        )),
        std::cmp::Ordering::Equal => Some(format!("the OnlyKey already runs {a}.{b}.{c}")),
        std::cmp::Ordering::Greater => None,
    }
}

/// Refuse a running token that cannot take firmware, before asking.
fn check_running(status: &DeviceStatus) -> Result<&str> {
    match status {
        DeviceStatus::Unlocked { version } if firmware::is_production(version) => Ok(version),
        DeviceStatus::Unlocked { version } => Err(FirmwareError::NotProduction {
            version: version.clone(),
        }
        .into()),
        DeviceStatus::Locked => bail!(
            "the OnlyKey is locked; put it in config mode (hold button 6 until it flashes red, \
             then enter the PIN) and try again"
        ),
        DeviceStatus::Uninitialized => bail!(
            "the OnlyKey has no PIN set; set one (okctl pin set), put it in config mode, and try \
             again, or load firmware with the OnlyKey app"
        ),
    }
}

const WARNING: &str = "warning: this replaces the OnlyKey's firmware. Keep the OnlyKey plugged \
    in and okctl running until it says it is done. If the load stops part way, the OnlyKey stays \
    in its bootloader, unusable until a load completes, and okctl says how to retry. Have a \
    current backup of the OnlyKey before you go on.";

fn update(args: &UpdateArgs) -> Result<ExitCode> {
    let firmware = read_firmware(&args.file, args.sha256.as_deref())?;
    let shown = args.file.display().to_string();
    for line in describe(&shown, &args.file, &firmware, args.sha256.is_some()) {
        eprintln!("okctl: {line}");
    }
    let onlykeys = transport::list_devices()?
        .iter()
        .filter(|d| d.kind == DeviceKind::OnlyKey)
        .count();
    let bootloaders = HidapiTransport::bootloader_paths()?.len();
    let start = match target(onlykeys, bootloaders)? {
        Target::Running => {
            let device = OnlyKey::open_with_timeouts(Timeouts::default())?;
            let version = check_running(device.status())?;
            eprintln!("okctl: the OnlyKey runs firmware {version}");
            if let Some(note) = version_note(version, named_version(&args.file).as_ref()) {
                eprintln!("okctl: {note}");
            }
            eprintln!("okctl: {WARNING}");
            eprintln!(
                "okctl: the OnlyKey must be in config mode (hold button 6 until it flashes red, \
                 then enter the PIN); it then restarts into its bootloader to take the firmware."
            );
            crate::confirm(
                "Load the firmware onto the OnlyKey?",
                args.yes,
                "left the OnlyKey as it was",
            )?;
            Start::Running(device)
        }
        Target::InBootloader => {
            eprintln!(
                "okctl: an OnlyKey is attached in its bootloader; the firmware loads straight \
                 into it"
            );
            eprintln!("okctl: {WARNING}");
            crate::confirm(
                "Load the firmware onto the OnlyKey?",
                args.yes,
                "left the OnlyKey in its bootloader",
            )?;
            let transport = HidapiTransport::open_bootloader()?
                .ok_or_else(|| anyhow!("the OnlyKey bootloader is gone; is it plugged in?"))?;
            Start::InBootloader(transport)
        }
    };
    let show_progress = std::io::stderr().is_terminal();
    let result = firmware::update(
        start,
        HidapiTransport::open_bootloader,
        &firmware,
        &FirmwareTimeouts::default(),
        &mut |event| report(event, show_progress),
    );
    if let Err(e) = result {
        if show_progress {
            eprintln!();
        }
        return Err(explain(e, &shown));
    }
    println!("Loaded {shown} onto the OnlyKey");
    eprintln!(
        "okctl: the OnlyKey now restarts into the new firmware. When it is back, enter its PIN \
         and check the version with `okctl status`. If it does not come back, unplug it and plug \
         it back in; if it is then still in its bootloader, run the update again."
    );
    Ok(ExitCode::SUCCESS)
}

fn report(event: UpdateEvent, show_progress: bool) {
    match event {
        UpdateEvent::Restarting(wait) => eprintln!(
            "okctl: the OnlyKey is restarting into its bootloader; waiting up to {} s for it",
            wait.as_secs()
        ),
        UpdateEvent::InBootloader => {
            eprintln!("okctl: loading the firmware; do not unplug the OnlyKey")
        }
        UpdateEvent::Loaded { blocks, total } if show_progress => {
            eprint!(
                "\rokctl: loaded {blocks} of {total} blocks ({}%)",
                blocks * 100 / total
            );
            if blocks == total {
                eprintln!();
            }
        }
        UpdateEvent::Loaded { .. } => {}
    }
}

/// Add to `e` what to run to retry, once the token may be in its
/// bootloader.
fn explain(e: DeviceError, shown: &str) -> anyhow::Error {
    let retry = matches!(
        e,
        DeviceError::FirmwareUpdate(
            FirmwareError::Interrupted { .. }
                | FirmwareError::BootloaderNotFound { .. }
                | FirmwareError::NoRestartReply(_)
        )
    );
    let context = if retry {
        format!("cannot load {shown} (to retry: okctl firmware update {shown})")
    } else {
        format!("cannot load {shown}")
    };
    anyhow!(e).context(context)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cli, Cmd};
    use clap::Parser;

    const BLOCKS: &str =
        "-----BEGIN SIGNED FIRMWARE-----\naabbcc\nddee\n-----END SIGNED FIRMWARE-----\n";

    #[test]
    fn update_arguments_are_parsed() {
        let cli = Cli::try_parse_from(["okctl", "firmware", "update", "-y", "fw.txt"]).unwrap();
        let Cmd::Firmware(FirmwareCmd::Update(args)) = cli.command else {
            panic!("expected firmware update");
        };
        assert_eq!(args.file, PathBuf::from("fw.txt"));
        assert!(args.yes);
        assert_eq!(args.sha256, None);
        let cli =
            Cli::try_parse_from(["okctl", "firmware", "update", "--sha256", "abcd", "fw.txt"])
                .unwrap();
        let Cmd::Firmware(FirmwareCmd::Update(args)) = cli.command else {
            panic!("expected firmware update");
        };
        assert_eq!(args.sha256.as_deref(), Some("abcd"));
        assert!(!args.yes);
        assert!(Cli::try_parse_from(["okctl", "firmware", "update"]).is_err());
    }

    #[test]
    fn verify_arguments_are_parsed() {
        let cli = Cli::try_parse_from(["okctl", "firmware", "verify", "fw.txt"]).unwrap();
        let Cmd::Firmware(FirmwareCmd::Verify(args)) = cli.command else {
            panic!("expected firmware verify");
        };
        assert_eq!(args.file, PathBuf::from("fw.txt"));
        assert!(Cli::try_parse_from(["okctl", "firmware", "verify", "-y", "fw.txt"]).is_err());
    }

    #[test]
    fn a_file_is_described() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("Signed_OnlyKey_3_1_0_STD.txt");
        std::fs::write(&path, BLOCKS).unwrap();
        let firmware = read_firmware(&path, None).unwrap();
        let lines = describe("fw", &path, &firmware, false);
        assert_eq!(lines[0], "fw: signed OnlyKey firmware, 2 blocks, 5 bytes");
        assert_eq!(
            lines[1],
            "fw: version 3.1.0, STD edition, from the file name"
        );
        let digest = hex::encode(firmware.sha256());
        assert!(lines[2].contains(&digest), "{}", lines[2]);
        assert!(lines[2].contains("compare it"), "{}", lines[2]);

        let checked = read_firmware(&path, Some(&digest)).unwrap();
        assert!(describe("fw", &path, &checked, true)[2].ends_with("as expected"));
        let err = read_firmware(&path, Some(&"00".repeat(32))).unwrap_err();
        assert!(format!("{err:#}").contains("not the expected"), "{err:#}");

        let other = dir.path().join("firmware.txt");
        std::fs::write(&other, BLOCKS).unwrap();
        let firmware = read_firmware(&other, None).unwrap();
        assert!(describe("fw", &other, &firmware, false)[1].contains("version unknown"));
    }

    #[test]
    fn a_bad_file_is_refused_with_its_name() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fw.txt");
        std::fs::write(&path, "-----BEGIN SIGNED FIRMWARE-----\naabbc\n").unwrap();
        let err = format!("{:#}", read_firmware(&path, None).unwrap_err());
        assert!(err.contains("fw.txt"), "{err}");
        assert!(err.contains("line 2"), "{err}");
        let err = read_firmware(&dir.path().join("missing"), None).unwrap_err();
        assert!(err.to_string().contains("cannot read"));
    }

    #[test]
    fn exactly_one_token_is_loaded() {
        assert_eq!(target(1, 0).unwrap(), Target::Running);
        assert_eq!(target(0, 1).unwrap(), Target::InBootloader);
        assert!(target(0, 0).unwrap_err().to_string().contains("no OnlyKey"));
        for (keys, boots) in [(1, 1), (2, 0), (0, 2)] {
            let err = target(keys, boots).unwrap_err().to_string();
            assert!(err.contains("leave only"), "{err}");
        }
    }

    #[test]
    fn downgrades_are_pointed_out() {
        let named = |v| NamedVersion {
            version: v,
            edition: "STD".into(),
        };
        let older = version_note("v3.1.0-prodc", Some(&named((3, 0, 4)))).unwrap();
        assert!(older.contains("downgrade"), "{older}");
        let same = version_note("v3.1.0-prodc", Some(&named((3, 1, 0)))).unwrap();
        assert!(same.contains("already runs"), "{same}");
        assert_eq!(version_note("v3.0.4-prodc", Some(&named((3, 1, 0)))), None);
        assert_eq!(version_note("v3.0.4-prodc", None), None);
    }

    #[test]
    fn only_an_unlocked_production_token_is_asked() {
        let unlocked = |v: &str| DeviceStatus::Unlocked { version: v.into() };
        assert_eq!(
            check_running(&unlocked("v3.1.0-prodc")).unwrap(),
            "v3.1.0-prodc"
        );
        let err = check_running(&unlocked("v3.1.0-testc")).unwrap_err();
        assert!(err.to_string().contains("not production"), "{err}");
        assert!(
            check_running(&DeviceStatus::Locked)
                .unwrap_err()
                .to_string()
                .contains("config mode")
        );
        assert!(
            check_running(&DeviceStatus::Uninitialized)
                .unwrap_err()
                .to_string()
                .contains("no PIN")
        );
    }

    #[test]
    fn errors_once_in_the_bootloader_say_how_to_retry() {
        let interrupted = DeviceError::FirmwareUpdate(FirmwareError::Interrupted {
            block: 3,
            total: 9,
            reason: "the OnlyKey stopped answering".into(),
        });
        let err = format!("{:#}", explain(interrupted, "fw.txt"));
        assert!(
            err.starts_with("cannot load fw.txt (to retry: okctl firmware update fw.txt): "),
            "{err}"
        );
        assert!(err.contains("in its bootloader"), "{err}");
        let refused = format!("{:#}", explain(DeviceError::ConfigModeRequired, "fw.txt"));
        assert!(refused.starts_with("cannot load fw.txt: "), "{refused}");
        assert!(refused.contains("config mode"), "{refused}");
    }
}

//! `okctl firmware`: loading signed firmware onto the OnlyKey.

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, Subcommand};
use onlykey_agent::firmware::{
    self, Firmware, FirmwareError, FirmwareTimeouts, NamedVersion, Retry, Start, UpdateEvent,
};
use onlykey_agent::protocol::firmware_version_numbers;
use onlykey_agent::transport::{self, DeviceKind, HidapiTransport, TransportError};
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
            "the OnlyKey is locked; unlock it with its PIN, put it in config mode ({CONFIG_MODE}), \
             and try again"
        ),
        DeviceStatus::Uninitialized => bail!(
            "the OnlyKey has no PIN set; set one (okctl pin set), put it in config mode, and try \
             again, or load firmware with the OnlyKey app"
        ),
    }
}

/// How to put an original OnlyKey in config mode, in the OnlyKey app's words.
const CONFIG_MODE: &str = "hold button 6 for 5 or more seconds and release; the light turns \
    off; re-enter the PIN, and the OnlyKey flashes red";

const WARNING: &str = "warning: this replaces the OnlyKey's firmware. Keep the OnlyKey plugged \
    in and okctl running until it says it is done. If the load stops part way, the OnlyKey stays \
    in its bootloader, unusable until a load completes, and okctl says how to retry. Have a \
    current backup of the OnlyKey before you go on.";

/// The OnlyKey app polls for the token and talks to its bootloader on its
/// own, resuming a firmware load it started, which would interleave with
/// okctl's.
const CLOSE_THE_APP: &str = "close the OnlyKey app, if it is running, before you go on: it talks \
    to the OnlyKey and its bootloader on its own and would get in the way of the load.";

/// The directories udev reads rules from, highest priority first: a file
/// in one hides a file of the same name in any later one (udev(7)).
#[cfg(target_os = "linux")]
const UDEV_RULE_DIRS: [&str; 5] = [
    "/etc/udev/rules.d",
    "/run/udev/rules.d",
    "/usr/local/lib/udev/rules.d",
    "/usr/lib/udev/rules.d",
    "/lib/udev/rules.d",
];

/// What the udev rules say about the bootloader's USB id.
#[cfg(any(target_os = "linux", test))]
#[derive(Debug, PartialEq, Eq)]
enum UdevRules {
    /// A rule in effect names it.
    Covered,
    /// Rules in effect name the OnlyKey (1d50:60fc) but not its bootloader:
    /// an older copy of 49-onlykey.rules. `hidden` pairs each rule file
    /// that does name the bootloader but is not in effect with the file of
    /// the same name that hides it.
    Missing {
        onlykey: Vec<PathBuf>,
        hidden: Vec<(PathBuf, PathBuf)>,
    },
    /// No rule in effect names either: access comes from elsewhere.
    Unknown,
}

/// Whether a non-comment line of the rule file `text` mentions `id`.
#[cfg(any(target_os = "linux", test))]
fn mentions(text: &str, id: &str) -> bool {
    text.lines().any(|line| {
        let line = line.trim();
        !line.starts_with('#') && line.to_ascii_lowercase().contains(id)
    })
}

/// Read the rule files in `dirs` (highest priority first) as udev reads
/// them, to tell whether the bootloader will be accessible.
#[cfg(any(target_os = "linux", test))]
fn udev_rules(dirs: &[&Path]) -> UdevRules {
    let mut in_effect: std::collections::BTreeMap<std::ffi::OsString, PathBuf> =
        std::collections::BTreeMap::new();
    let mut hidden_files = Vec::new();
    for dir in dirs {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        let mut names: Vec<_> = entries.flatten().map(|e| e.file_name()).collect();
        names.sort();
        for name in names {
            if !name.to_string_lossy().ends_with(".rules") {
                continue;
            }
            let path = dir.join(&name);
            match in_effect.get(&name) {
                Some(winner) => hidden_files.push((path, winner.clone())),
                None => {
                    in_effect.insert(name, path);
                }
            }
        }
    }
    let read = |path: &Path| std::fs::read_to_string(path).unwrap_or_default();
    let mut onlykey = Vec::new();
    for path in in_effect.values() {
        let text = read(path);
        if mentions(&text, "b001") {
            return UdevRules::Covered;
        }
        if mentions(&text, "60fc") {
            onlykey.push(path.clone());
        }
    }
    if onlykey.is_empty() {
        return UdevRules::Unknown;
    }
    let hidden = hidden_files
        .into_iter()
        .filter(|(path, _)| mentions(&read(path), "b001"))
        .collect();
    UdevRules::Missing { onlykey, hidden }
}

/// Refuse to send a token to its bootloader when the udev rules in effect
/// would not let okctl open the bootloader: the token would stay there,
/// and replugging it would not help.
#[cfg(any(target_os = "linux", test))]
fn check_udev_rules(rules: UdevRules) -> Result<Option<String>> {
    let rule = firmware::BOOTLOADER_UDEV_RULE;
    match rules {
        UdevRules::Covered => Ok(None),
        UdevRules::Unknown => Ok(Some(format!(
            "warning: no udev rule names the OnlyKey bootloader (USB id 0000:b001). If okctl \
             cannot open it after the OnlyKey restarts, add this line to \
             /etc/udev/rules.d/49-onlykey.rules:\n    {rule}"
        ))),
        UdevRules::Missing { onlykey, hidden } => {
            let files = onlykey
                .iter()
                .map(|p| p.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            let fix = match hidden.first() {
                Some((newer, older)) => format!(
                    "{} has it, but {} hides it. Replace the older file with the newer \
                     (sudo cp {} {}), or add this line to it:\n    {rule}\n",
                    newer.display(),
                    older.display(),
                    newer.display(),
                    older.display()
                ),
                None => format!("Add this line to {}:\n    {rule}\n", onlykey[0].display()),
            };
            bail!(
                "the udev rules in {files} let you open the OnlyKey but not its bootloader (USB \
                 id 0000:b001), which the OnlyKey restarts into to take the firmware: okctl could \
                 not open it, and the OnlyKey would stay there. {fix}then run `sudo udevadm \
                 control --reload-rules` and run the update again. The OnlyKey was left as it was."
            )
        }
    }
}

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
            #[cfg(target_os = "linux")]
            {
                let dirs: Vec<&Path> = UDEV_RULE_DIRS.iter().map(Path::new).collect();
                if let Some(warning) = check_udev_rules(udev_rules(&dirs))? {
                    eprintln!("okctl: {warning}");
                }
            }
            eprintln!("okctl: the OnlyKey runs firmware {version}");
            if let Some(note) = version_note(version, named_version(&args.file).as_ref()) {
                eprintln!("okctl: {note}");
            }
            eprintln!("okctl: {WARNING}");
            eprintln!("okctl: {CLOSE_THE_APP}");
            eprintln!(
                "okctl: the OnlyKey must be in config mode ({CONFIG_MODE}); it then restarts into \
                 its bootloader to take the firmware, and flashes white while it loads."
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
            eprintln!("okctl: {CLOSE_THE_APP}");
            crate::confirm(
                "Load the firmware onto the OnlyKey?",
                args.yes,
                "left the OnlyKey in its bootloader",
            )?;
            let transport = match HidapiTransport::open_bootloader() {
                Ok(Some(transport)) => transport,
                Ok(None) => bail!("the OnlyKey bootloader is gone; is it plugged in?"),
                Err(TransportError::PermissionDenied { path }) => {
                    let e = FirmwareError::BootloaderPermissionDenied { path };
                    return Err(explain(e.into(), &shown, args.sha256.as_deref()));
                }
                Err(e) => return Err(e.into()),
            };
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
        return Err(explain(e, &shown, args.sha256.as_deref()));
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
/// bootloader. `sha256` is the digest the file was checked against, if any.
fn explain(e: DeviceError, shown: &str, sha256: Option<&str>) -> anyhow::Error {
    let digest = sha256.map(|d| format!(" --sha256 {d}")).unwrap_or_default();
    let context = match &e {
        DeviceError::FirmwareUpdate(FirmwareError::Interrupted {
            retry: Retry::FreshFile,
            ..
        }) => match sha256 {
            // A fresh download of the same release would be the same file.
            Some(_) => format!(
                "cannot load {shown} (it matches the digest given, so a fresh copy would be \
                 refused too: check that the release is for this OnlyKey and load one that is)"
            ),
            None => format!(
                "cannot load {shown} (to retry: download the release file again, then okctl \
                 firmware update --sha256 DIGEST FILE, with the DIGEST published with the release)"
            ),
        },
        DeviceError::FirmwareUpdate(
            FirmwareError::Interrupted { .. }
            | FirmwareError::BootloaderNotFound { .. }
            | FirmwareError::BootloaderPermissionDenied { .. }
            | FirmwareError::NoRestartReply(_),
        ) => format!("cannot load {shown} (to retry: okctl firmware update{digest} {shown})"),
        DeviceError::ConfigModeRequired => {
            format!("cannot load {shown} (put the OnlyKey in config mode first: {CONFIG_MODE})")
        }
        _ => format!("cannot load {shown}"),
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
        let interrupted = |retry| {
            DeviceError::FirmwareUpdate(FirmwareError::Interrupted {
                block: 3,
                total: 9,
                reason: "the OnlyKey stopped answering".into(),
                retry,
            })
        };
        let err = format!("{:#}", explain(interrupted(Retry::Replug), "fw.txt", None));
        assert!(
            err.starts_with("cannot load fw.txt (to retry: okctl firmware update fw.txt): "),
            "{err}"
        );
        assert!(err.contains("in its bootloader"), "{err}");
        // The digest checked stays in the command.
        let err = format!(
            "{:#}",
            explain(interrupted(Retry::WaitForLight), "fw.txt", Some("ab12"))
        );
        assert!(
            err.starts_with(
                "cannot load fw.txt (to retry: okctl firmware update --sha256 ab12 fw.txt): "
            ),
            "{err}"
        );
        assert!(err.contains("flashing white"), "{err}");
        // A refused file is not to be loaded again as it is.
        let err = format!(
            "{:#}",
            explain(interrupted(Retry::FreshFile), "fw.txt", None)
        );
        assert!(!err.contains("update fw.txt"), "{err}");
        assert!(err.contains("download the release file again"), "{err}");
        let err = format!(
            "{:#}",
            explain(interrupted(Retry::FreshFile), "fw.txt", Some("ab12"))
        );
        assert!(err.contains("a fresh copy would be refused too"), "{err}");
        let denied = DeviceError::FirmwareUpdate(FirmwareError::BootloaderPermissionDenied {
            path: "/dev/hidraw9".into(),
        });
        let err = format!("{:#}", explain(denied, "fw.txt", None));
        assert!(
            err.contains("to retry: okctl firmware update fw.txt"),
            "{err}"
        );

        let refused = format!(
            "{:#}",
            explain(DeviceError::ConfigModeRequired, "fw.txt", None)
        );
        assert!(refused.starts_with("cannot load fw.txt ("), "{refused}");
        assert!(
            refused.contains("hold button 6 for 5 or more seconds"),
            "{refused}"
        );
    }

    fn rules_dirs(files: &[(&str, &str, &str)]) -> (tempfile::TempDir, Vec<PathBuf>) {
        let root = tempfile::tempdir().unwrap();
        let dirs: Vec<PathBuf> = ["etc", "run", "usr"]
            .iter()
            .map(|d| root.path().join(d))
            .collect();
        for (dir, name, text) in files {
            let dir = root.path().join(dir);
            std::fs::create_dir_all(&dir).unwrap();
            std::fs::write(dir.join(name), text).unwrap();
        }
        (root, dirs)
    }

    fn rules_of(files: &[(&str, &str, &str)]) -> (UdevRules, tempfile::TempDir) {
        let (root, dirs) = rules_dirs(files);
        let dirs: Vec<&Path> = dirs.iter().map(PathBuf::as_path).collect();
        let rules = udev_rules(&dirs);
        (rules, root)
    }

    const OLD_RULES: &str = "# OnlyKey\nSUBSYSTEMS==\"usb\", ATTRS{idVendor}==\"1d50\", ATTRS{idProduct}==\"60fc\", MODE:=\"0666\"\n# ATTRS{idProduct}==\"b001\" in a comment does not count\n";

    #[test]
    fn udev_rules_are_read_as_udev_reads_them() {
        let new_rules = include_str!("../../packaging/common/49-onlykey.rules");
        let (rules, _) = rules_of(&[("usr", "49-onlykey.rules", new_rules)]);
        assert_eq!(rules, UdevRules::Covered);
        // An older copy in /etc hides the packaged one.
        let (rules, root) = rules_of(&[
            ("etc", "49-onlykey.rules", OLD_RULES),
            ("usr", "49-onlykey.rules", new_rules),
        ]);
        assert_eq!(
            rules,
            UdevRules::Missing {
                onlykey: vec![root.path().join("etc").join("49-onlykey.rules")],
                hidden: vec![(
                    root.path().join("usr").join("49-onlykey.rules"),
                    root.path().join("etc").join("49-onlykey.rules")
                )],
            }
        );
        // The upstream rule under another name, beside the packaged one.
        let (rules, _) = rules_of(&[
            ("etc", "41-onlykey.rules", OLD_RULES),
            ("usr", "49-onlykey.rules", new_rules),
        ]);
        assert_eq!(rules, UdevRules::Covered);
        let (rules, root) = rules_of(&[("etc", "41-onlykey.rules", OLD_RULES)]);
        assert_eq!(
            rules,
            UdevRules::Missing {
                onlykey: vec![root.path().join("etc").join("41-onlykey.rules")],
                hidden: vec![],
            }
        );
        // Files that are not rules, and rules for other devices.
        let (rules, _) = rules_of(&[
            ("etc", "49-onlykey.rules.bak", OLD_RULES),
            ("etc", "70-other.rules", "ATTRS{idVendor}==\"1050\"\n"),
        ]);
        assert_eq!(rules, UdevRules::Unknown);
        let (rules, _) = rules_of(&[]);
        assert_eq!(rules, UdevRules::Unknown);
    }

    #[test]
    fn rules_without_the_bootloader_stop_the_update_before_the_restart() {
        let (rules, root) = rules_of(&[
            ("etc", "49-onlykey.rules", OLD_RULES),
            (
                "usr",
                "49-onlykey.rules",
                include_str!("../../packaging/common/49-onlykey.rules"),
            ),
        ]);
        let err = check_udev_rules(rules).unwrap_err().to_string();
        let etc = root.path().join("etc").join("49-onlykey.rules");
        let usr = root.path().join("usr").join("49-onlykey.rules");
        assert!(err.contains(firmware::BOOTLOADER_UDEV_RULE), "{err}");
        assert!(
            err.contains(&format!("sudo cp {} {}", usr.display(), etc.display())),
            "{err}"
        );
        assert!(err.contains("udevadm control --reload-rules"), "{err}");
        assert!(err.contains("left as it was"), "{err}");

        let (rules, root) = rules_of(&[("etc", "49-onlykey.rules", OLD_RULES)]);
        let err = check_udev_rules(rules).unwrap_err().to_string();
        let etc = root.path().join("etc").join("49-onlykey.rules");
        assert!(
            err.contains(&format!("Add this line to {}", etc.display())),
            "{err}"
        );

        assert_eq!(check_udev_rules(UdevRules::Covered).unwrap(), None);
        let warning = check_udev_rules(UdevRules::Unknown).unwrap().unwrap();
        assert!(
            warning.contains(firmware::BOOTLOADER_UDEV_RULE),
            "{warning}"
        );
    }

    #[test]
    fn the_packaged_rule_has_the_bootloader_line() {
        let rules = include_str!("../../packaging/common/49-onlykey.rules");
        assert!(
            rules.lines().any(|l| l == firmware::BOOTLOADER_UDEV_RULE),
            "packaging/common/49-onlykey.rules lacks {}",
            firmware::BOOTLOADER_UDEV_RULE
        );
    }
}

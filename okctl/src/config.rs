//! `okctl config`: the token's device-wide settings.

use anyhow::{Result, bail};
use clap::{Args, Subcommand, ValueEnum};
use onlykey_agent::manage::{ButtonSlot, Setting, UserInput, WebCryptPolicy, WipeMode};
use onlykey_agent::{OnlyKey, Timeouts};
use std::process::ExitCode;

#[derive(Debug, Subcommand)]
pub enum ConfigCmd {
    /// Change one setting. Most need config mode (hold button 6 until the
    /// token flashes red, then enter the PIN); the token says when it
    /// refuses. The token cannot report its settings, so there is no `get`.
    Set(SetArgs),
}

#[derive(Debug, Args)]
pub struct SetArgs {
    /// The setting to change.
    #[arg(value_enum, ignore_case = true)]
    pub name: Name,

    /// Its new value; `okctl config set --help` lists each setting's values.
    pub value: String,

    /// Do not ask before a change that cannot be undone.
    #[arg(short, long)]
    pub yes: bool,
}

/// The settings `config set` changes, with the values each takes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Name {
    /// Minutes of inactivity before the token locks: 1 to 255, or `off`.
    IdleTimeout,
    /// What a factory wipe erases: `sensitive-data` (slots and keys, the
    /// default) or `full` (firmware too). Only before the first PIN is set,
    /// and `full` also in config mode.
    WipeMode,
    /// How fast slots type by default: 1 (slowest) to 10.
    TypeSpeed,
    /// Keyboard layout, numbered as in the OnlyKey documentation: 1 (US
    /// English) to 28.
    KeyboardLayout,
    /// LED brightness: 1 to 10.
    LedBrightness,
    /// Touch sensitivity: 2 (most sensitive) to 100; below 5 is not advised.
    TouchSense,
    /// The button slot that locks the token (`1a` to `6b`), or `none`.
    LockButton,
    /// Whether HMAC challenge-response needs a button press: `on` or `off`.
    HmacPress,
    /// Let slots type modifier keys: `on` or `off`. While on, slot fields
    /// can only be changed in config mode.
    SysadminMode,
    /// How derived keys (okagent's default) confirm a request: `challenge`
    /// (the 3-digit code, the default), `press` or `none`. `none` needs
    /// firmware built to allow it.
    DerivedInput,
    /// How stored keys confirm a request: `challenge` (the default), `press`
    /// or `none`, which needs firmware built to allow it.
    StoredInput,
    /// How keys derived for web apps and the derived X-Wing key confirm a
    /// request: `press` (the default), `challenge` or `none`.
    WebDeriveInput,
    /// Whether the backup key can be replaced: `unlocked` (the default, and
    /// settable only before the first PIN is set) or `locked`, which cannot
    /// be undone without a factory reset.
    BackupKey,
    /// Which keys web apps may use over FIDO2: `derived-only`,
    /// `allow-stored-pgp` (the default) or `disabled`. Firmware 3.1.0 or
    /// later.
    WebCryptPolicy,
}

pub fn run(cmd: ConfigCmd) -> Result<ExitCode> {
    match cmd {
        ConfigCmd::Set(args) => set(&args),
    }
}

fn set(args: &SetArgs) -> Result<ExitCode> {
    let setting = setting(args.name, &args.value)?;
    if let Some(warning) = irreversible(setting) {
        eprintln!("okctl: warning: {warning}");
        crate::confirm(
            &format!("Set {} to {}?", name_of(args.name), args.value),
            args.yes,
            "left the setting as it was",
        )?;
    }
    let mut device = OnlyKey::open_with_timeouts(Timeouts::default())?;
    println!("{}", device.apply_setting(setting)?);
    Ok(ExitCode::SUCCESS)
}

/// Why `setting` deserves a second thought, if it does.
fn irreversible(setting: Setting) -> Option<&'static str> {
    match setting {
        Setting::LockBackupKey => Some(
            "a locked backup key can never be replaced, short of a factory reset, so backups \
             can only ever be restored with this key",
        ),
        Setting::WipeMode(WipeMode::FullWipe) => Some(
            "with a full wipe, a factory reset erases the firmware too, and the OnlyKey needs \
             new firmware loaded before it works again; the wipe mode cannot be changed back",
        ),
        _ => None,
    }
}

fn name_of(name: Name) -> String {
    name.to_possible_value()
        .map(|v| v.get_name().to_owned())
        .unwrap_or_default()
}

/// The setting `value` means for `name`.
fn setting(name: Name, value: &str) -> Result<Setting> {
    let value = value.trim();
    let shown = name_of(name);
    let number = |min: u8, max: u8| -> Result<u8> {
        match value.parse::<u8>() {
            Ok(n) if (min..=max).contains(&n) => Ok(n),
            _ => bail!("{shown} takes a number from {min} to {max}, not {value:?}"),
        }
    };
    let choice = |choices: &[&str]| -> Result<usize> {
        choices
            .iter()
            .position(|c| c.eq_ignore_ascii_case(value))
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "{shown} takes {}, not {value:?}",
                    choices
                        .iter()
                        .map(|c| format!("`{c}`"))
                        .collect::<Vec<_>>()
                        .join(" or ")
                )
            })
    };
    let input = || -> Result<UserInput> {
        Ok([
            UserInput::ChallengeCode,
            UserInput::ButtonPress,
            UserInput::None,
        ][choice(&["challenge", "press", "none"])?])
    };
    let on_off = || -> Result<bool> { Ok(choice(&["on", "off"])? == 0) };
    Ok(match name {
        Name::IdleTimeout => {
            if value.eq_ignore_ascii_case("off") {
                Setting::IdleTimeout(0)
            } else {
                Setting::IdleTimeout(number(1, 255).map_err(|_| {
                    anyhow::anyhow!("{shown} takes minutes from 1 to 255, or `off`, not {value:?}")
                })?)
            }
        }
        Name::WipeMode => Setting::WipeMode(
            [WipeMode::SensitiveDataOnly, WipeMode::FullWipe][choice(&["sensitive-data", "full"])?],
        ),
        Name::TypeSpeed => Setting::TypeSpeed(number(1, 10)?),
        Name::KeyboardLayout => Setting::KeyboardLayout(number(1, 28)?),
        Name::LedBrightness => Setting::LedBrightness(number(1, 10)?),
        Name::TouchSense => Setting::TouchSense(number(2, 100)?),
        Name::LockButton => {
            if value.eq_ignore_ascii_case("none") {
                Setting::LockButton(None)
            } else {
                match value.parse::<ButtonSlot>() {
                    Ok(slot) => Setting::LockButton(Some(slot)),
                    Err(_) => {
                        bail!("{shown} takes a button slot, `1a` to `6b`, or `none`, not {value:?}")
                    }
                }
            }
        }
        Name::HmacPress => Setting::HmacNeedsPress(on_off()?),
        Name::SysadminMode => Setting::SysadminMode(on_off()?),
        Name::DerivedInput => Setting::DerivedKeyInput(input()?),
        Name::StoredInput => Setting::StoredKeyInput(input()?),
        Name::WebDeriveInput => Setting::WebDeriveInput(input()?),
        Name::BackupKey => [Setting::PermitBackupKeyChanges, Setting::LockBackupKey]
            [choice(&["unlocked", "locked"])?],
        Name::WebCryptPolicy => Setting::WebCryptPolicy(
            [
                WebCryptPolicy::DerivedOnly,
                WebCryptPolicy::AllowStoredPgp,
                WebCryptPolicy::Disabled,
            ][choice(&["derived-only", "allow-stored-pgp", "disabled"])?],
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cli, Cmd};
    use clap::Parser;

    #[test]
    fn named_values_become_settings() {
        let cases = [
            (Name::IdleTimeout, "30", Setting::IdleTimeout(30)),
            (Name::IdleTimeout, "off", Setting::IdleTimeout(0)),
            (
                Name::WipeMode,
                "full",
                Setting::WipeMode(WipeMode::FullWipe),
            ),
            (
                Name::WipeMode,
                "Sensitive-Data",
                Setting::WipeMode(WipeMode::SensitiveDataOnly),
            ),
            (Name::TypeSpeed, "10", Setting::TypeSpeed(10)),
            (Name::KeyboardLayout, "3", Setting::KeyboardLayout(3)),
            (Name::LedBrightness, "1", Setting::LedBrightness(1)),
            (Name::TouchSense, "12", Setting::TouchSense(12)),
            (
                Name::LockButton,
                "6b",
                Setting::LockButton(Some("6b".parse().unwrap())),
            ),
            (Name::LockButton, "none", Setting::LockButton(None)),
            (Name::HmacPress, "off", Setting::HmacNeedsPress(false)),
            (Name::SysadminMode, "on", Setting::SysadminMode(true)),
            (
                Name::DerivedInput,
                "press",
                Setting::DerivedKeyInput(UserInput::ButtonPress),
            ),
            (
                Name::StoredInput,
                "challenge",
                Setting::StoredKeyInput(UserInput::ChallengeCode),
            ),
            (
                Name::WebDeriveInput,
                "none",
                Setting::WebDeriveInput(UserInput::None),
            ),
            (Name::BackupKey, "locked", Setting::LockBackupKey),
            (Name::BackupKey, "unlocked", Setting::PermitBackupKeyChanges),
            (
                Name::WebCryptPolicy,
                "allow-stored-pgp",
                Setting::WebCryptPolicy(WebCryptPolicy::AllowStoredPgp),
            ),
        ];
        for (name, value, want) in cases {
            assert_eq!(setting(name, value).unwrap(), want, "{name:?} {value}");
        }
    }

    #[test]
    fn bad_values_say_what_is_accepted() {
        let err = |name, value| setting(name, value).unwrap_err().to_string();
        assert_eq!(
            err(Name::LedBrightness, "11"),
            "led-brightness takes a number from 1 to 10, not \"11\""
        );
        assert_eq!(
            err(Name::DerivedInput, "yes"),
            "derived-input takes `challenge` or `press` or `none`, not \"yes\""
        );
        assert!(err(Name::IdleTimeout, "0").contains("or `off`"));
        assert!(err(Name::LockButton, "7a").contains("`1a` to `6b`"));
    }

    #[test]
    fn only_irreversible_settings_ask_first() {
        assert!(irreversible(Setting::LockBackupKey).is_some());
        assert!(irreversible(Setting::WipeMode(WipeMode::FullWipe)).is_some());
        assert!(irreversible(Setting::PermitBackupKeyChanges).is_none());
        assert!(irreversible(Setting::LedBrightness(5)).is_none());
    }

    #[test]
    fn config_set_arguments_are_parsed() {
        let cli =
            Cli::try_parse_from(["okctl", "config", "set", "derived-input", "press"]).unwrap();
        let Cmd::Config(ConfigCmd::Set(args)) = cli.command else {
            panic!("expected config set");
        };
        assert_eq!(args.name, Name::DerivedInput);
        assert_eq!(args.value, "press");
        let cli = Cli::try_parse_from(["okctl", "config", "set", "LED-Brightness", "5"]).unwrap();
        assert!(matches!(
            cli.command,
            Cmd::Config(ConfigCmd::Set(SetArgs {
                name: Name::LedBrightness,
                ..
            }))
        ));
        assert!(Cli::try_parse_from(["okctl", "config", "set", "colour", "red"]).is_err());
        assert!(Cli::try_parse_from(["okctl", "config", "set", "idle-timeout"]).is_err());
    }
}

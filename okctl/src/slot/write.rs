//! `okctl slot set / wipe`: what a button slot types.

use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, ValueEnum};
use onlykey_agent::challenge::ask_terminal;
use onlykey_agent::manage::{
    ButtonSlot, KeyAfter, MAX_FIELD_LEN, SlotField, TwoFactor, totp_secret_from_base32,
};
use onlykey_agent::{HidTransport, OnlyKey, Timeouts};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OnOff {
    On,
    Off,
}

/// What to type after a field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum After {
    Nothing,
    Tab,
    Return,
}

impl From<After> for KeyAfter {
    fn from(after: After) -> Self {
        match after {
            After::Nothing => KeyAfter::Nothing,
            After::Tab => KeyAfter::Tab,
            After::Return => KeyAfter::Return,
        }
    }
}

/// The second factor a slot types after the password.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum SecondFactor {
    /// A TOTP code, as authenticator apps make; set its secret with --totp.
    Totp,
    /// A Yubico OTP.
    YubicoOtp,
    /// U2F.
    U2f,
}

impl From<SecondFactor> for TwoFactor {
    fn from(factor: SecondFactor) -> Self {
        match factor {
            SecondFactor::Totp => TwoFactor::Totp,
            SecondFactor::YubicoOtp => TwoFactor::YubicoOtp,
            SecondFactor::U2f => TwoFactor::U2f,
        }
    }
}

#[derive(Debug, Args)]
pub struct SetArgs {
    /// Button slot: 1a to 6a (short press) or 1b to 6b (long press).
    #[arg(value_name = "SLOT")]
    pub slot: ButtonSlot,

    /// The slot's label, at most 16 bytes, as `slot list` shows it; "" clears it.
    #[arg(long, value_name = "TEXT")]
    pub label: Option<String>,

    /// URL typed first, at most 53 bytes.
    #[arg(long, value_name = "URL")]
    pub url: Option<String>,

    /// Username, at most 53 bytes.
    #[arg(long, value_name = "NAME")]
    pub username: Option<String>,

    /// Ask for the password on the terminal (twice, to check it).
    #[arg(long, conflicts_with = "password_file")]
    pub password: bool,

    /// Read the password from FILE, or `-` for standard input; one trailing
    /// newline is dropped.
    #[arg(long, value_name = "FILE")]
    pub password_file: Option<PathBuf>,

    /// Ask for a TOTP secret on the terminal, in base32 as sites show it,
    /// and make TOTP the slot's second factor.
    #[arg(long, conflicts_with = "totp_file")]
    pub totp: bool,

    /// Read the base32 TOTP secret from FILE, or `-` for standard input.
    #[arg(long, value_name = "FILE")]
    pub totp_file: Option<PathBuf>,

    /// The second factor typed after the password.
    #[arg(long, value_enum, value_name = "KIND")]
    pub two_factor: Option<SecondFactor>,

    /// Seconds, 0 to 9, of delay 1, as the OnlyKey app numbers them.
    #[arg(long, value_name = "SECONDS")]
    pub delay1: Option<u8>,

    /// Seconds, 0 to 9, of delay 2.
    #[arg(long, value_name = "SECONDS")]
    pub delay2: Option<u8>,

    /// Seconds, 0 to 9, of delay 3.
    #[arg(long, value_name = "SECONDS")]
    pub delay3: Option<u8>,

    /// Type Tab before the username.
    #[arg(long, value_enum, value_name = "ON|OFF")]
    pub tab_before_username: Option<OnOff>,

    /// What to type after the username.
    #[arg(long, value_enum, value_name = "KEY")]
    pub after_username: Option<After>,

    /// What to type after the password.
    #[arg(long, value_enum, value_name = "KEY")]
    pub after_password: Option<After>,

    /// Type Tab before the second factor.
    #[arg(long, value_enum, value_name = "ON|OFF")]
    pub tab_before_otp: Option<OnOff>,

    /// What to type after the second factor.
    #[arg(long, value_enum, value_name = "KEY")]
    pub after_otp: Option<After>,

    /// How fast this slot types, 1 (slowest) to 10.
    #[arg(long, value_name = "SPEED")]
    pub type_speed: Option<u8>,
}

#[derive(Debug, Args)]
pub struct WipeArgs {
    /// Button slot: 1a to 6b.
    #[arg(value_name = "SLOT")]
    pub slot: ButtonSlot,

    /// Wipe without asking for confirmation.
    #[arg(short, long)]
    pub yes: bool,
}

/// The secrets `slot set` reads before anything is sent.
#[derive(Default)]
struct Secrets {
    password: Option<Zeroizing<String>>,
    totp: Option<Zeroizing<Vec<u8>>>,
}

/// Shows which secrets are set, never what they are.
impl std::fmt::Debug for Secrets {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let shown = |set: bool| if set { "<set>" } else { "-" };
        f.debug_struct("Secrets")
            .field("password", &shown(self.password.is_some()))
            .field("totp", &shown(self.totp.is_some()))
            .finish()
    }
}

pub fn set(args: &SetArgs) -> Result<ExitCode> {
    let secrets = read_secrets(args)?;
    let fields = fields(args, &secrets)?;
    let mut device = OnlyKey::open_with_timeouts(Timeouts::default())?;
    for reply in set_into(&mut device, args.slot, &fields)? {
        println!("{reply}");
    }
    Ok(ExitCode::SUCCESS)
}

fn read_secrets(args: &SetArgs) -> Result<Secrets> {
    let mut secrets = Secrets::default();
    if args.password {
        secrets.password = Some(ask_password(args.slot)?);
    } else if let Some(path) = &args.password_file {
        let mut text = read_secret_file(path, "password")?;
        // One trailing newline, as `echo` or an editor leaves.
        if text.ends_with('\n') {
            text.pop();
            if text.ends_with('\r') {
                text.pop();
            }
        }
        secrets.password = Some(text);
    }
    let base32 = if args.totp {
        let Some(secret) = ask_terminal(
            &format!("TOTP secret for slot {} (base32):", args.slot),
            true,
        ) else {
            bail!("no terminal to ask for the TOTP secret on; use --totp-file");
        };
        Some(secret)
    } else if let Some(path) = &args.totp_file {
        Some(read_secret_file(path, "TOTP secret")?)
    } else {
        None
    };
    if let Some(base32) = base32 {
        let secret = totp_secret_from_base32(&base32)
            .map_err(|_| anyhow!("the TOTP secret is not base32 (A to Z and 2 to 7)"))?;
        if secret.is_empty() {
            bail!("the TOTP secret is empty");
        }
        secrets.totp = Some(secret);
    }
    Ok(secrets)
}

fn ask_password(slot: ButtonSlot) -> Result<Zeroizing<String>> {
    let ask = |prompt: &str| {
        ask_terminal(prompt, true)
            .ok_or_else(|| anyhow!("no terminal to ask for the password on; use --password-file"))
    };
    let first = ask(&format!("Password for slot {slot}:"))?;
    let again = ask("Again:")?;
    if *first != *again {
        bail!("the two passwords differ; left slot {slot} as it was");
    }
    Ok(first)
}

fn read_secret_file(path: &Path, what: &str) -> Result<Zeroizing<String>> {
    let mut text = Zeroizing::new(String::new());
    if path == Path::new("-") {
        std::io::stdin()
            .read_to_string(&mut text)
            .with_context(|| format!("cannot read the {what} from standard input"))?;
    } else {
        std::fs::File::open(path)
            .and_then(|mut f| f.read_to_string(&mut text))
            .with_context(|| format!("cannot read the {what} from {}", path.display()))?;
    }
    Ok(text)
}

/// The fields to write, in the order the slot types them, checked before
/// anything is sent.
fn fields<'a>(args: &'a SetArgs, secrets: &'a Secrets) -> Result<Vec<SlotField<'a>>> {
    let mut fields = Vec::new();
    let delay = |n: Option<u8>, which: &str| -> Result<Option<u8>> {
        match n {
            Some(n) if n > 9 => bail!("--{which} takes 0 to 9 seconds, not {n}"),
            other => Ok(other),
        }
    };
    if let Some(label) = &args.label {
        if label.len() > onlykey_agent::manage::MAX_LABEL_LEN {
            bail!(
                "the label is {} bytes; a slot label holds at most {}",
                label.len(),
                onlykey_agent::manage::MAX_LABEL_LEN
            );
        }
        fields.push(SlotField::Label(label));
    }
    for (value, what) in [(&args.url, "URL"), (&args.username, "username")] {
        if let Some(value) = value
            && value.len() > MAX_FIELD_LEN
        {
            bail!(
                "the {what} is {} bytes; a slot holds at most {MAX_FIELD_LEN}",
                value.len()
            );
        }
    }
    if let Some(url) = &args.url {
        fields.push(SlotField::Url(url));
    }
    if let Some(n) = delay(args.delay1, "delay1")? {
        fields.push(SlotField::Delay1(n));
    }
    if let Some(on) = args.tab_before_username {
        fields.push(SlotField::TabBeforeUsername(on == OnOff::On));
    }
    if let Some(username) = &args.username {
        fields.push(SlotField::Username(username));
    }
    if let Some(after) = args.after_username {
        fields.push(SlotField::AfterUsername(after.into()));
    }
    if let Some(n) = delay(args.delay2, "delay2")? {
        fields.push(SlotField::Delay2(n));
    }
    if let Some(password) = &secrets.password {
        if password.len() > MAX_FIELD_LEN {
            bail!(
                "the password is {} bytes; a slot holds at most {MAX_FIELD_LEN}",
                password.len()
            );
        }
        fields.push(SlotField::Password(password));
    }
    if let Some(after) = args.after_password {
        fields.push(SlotField::AfterPassword(after.into()));
    }
    if let Some(n) = delay(args.delay3, "delay3")? {
        fields.push(SlotField::Delay3(n));
    }
    if let Some(factor) = args.two_factor {
        if secrets.totp.is_some() && factor != SecondFactor::Totp {
            bail!("--totp sets the second factor to TOTP; drop --two-factor or make it totp");
        }
        fields.push(SlotField::TwoFactor(factor.into()));
    }
    if let Some(secret) = &secrets.totp {
        if secret.len() > MAX_FIELD_LEN {
            bail!(
                "the TOTP secret is {} bytes; a slot holds at most {MAX_FIELD_LEN}",
                secret.len()
            );
        }
        fields.push(SlotField::TotpSecret(secret));
    }
    if let Some(on) = args.tab_before_otp {
        fields.push(SlotField::TabBeforeOtp(on == OnOff::On));
    }
    if let Some(after) = args.after_otp {
        fields.push(SlotField::AfterOtp(after.into()));
    }
    if let Some(speed) = args.type_speed {
        if !(1..=10).contains(&speed) {
            bail!("--type-speed takes 1 to 10, not {speed}");
        }
        fields.push(SlotField::TypeSpeed(speed));
    }
    if fields.is_empty() {
        bail!("nothing to set; give at least one field, such as --label or --username");
    }
    Ok(fields)
}

/// Write `fields` one by one, returning the token's replies. A refusal
/// stops there and says which fields were already written.
fn set_into<T: HidTransport>(
    device: &mut OnlyKey<T>,
    slot: ButtonSlot,
    fields: &[SlotField],
) -> Result<Vec<String>> {
    let mut replies = Vec::new();
    for field in fields {
        match device.set_slot_field(slot, field) {
            Ok(reply) => replies.push(reply),
            Err(e) if replies.is_empty() => return Err(e.into()),
            Err(e) => {
                return Err(anyhow!(e).context(format!(
                    "slot {slot}: {} of the {} fields were set before this",
                    replies.len(),
                    fields.len()
                )));
            }
        }
    }
    Ok(replies)
}

pub fn wipe(args: &WipeArgs) -> Result<ExitCode> {
    eprintln!(
        "okctl: warning: this erases every field of slot {}, its password and second factor \
         included.",
        args.slot
    );
    crate::confirm(
        &format!("Wipe slot {}?", args.slot),
        args.yes,
        &format!("left slot {} as it was", args.slot),
    )?;
    let mut device = OnlyKey::open_with_timeouts(Timeouts::default())?;
    device.wipe_slot(args.slot)?;
    println!("Wiped slot {}", args.slot);
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::slot::SlotCmd;
    use crate::{Cli, Cmd};
    use clap::Parser;
    use onlykey_agent::DeviceStatus;
    use onlykey_agent::protocol::{Opcode, Report, encode_report};
    use onlykey_agent::transport::fake::{ScriptedTransport, Step};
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
            version: "v3.1.0-prodc".into(),
        };
        OnlyKey::from_parts(ScriptedTransport::new(steps), status, timeouts)
    }

    fn parse(argv: &[&str]) -> SetArgs {
        let cli = Cli::try_parse_from(argv).unwrap();
        let Cmd::Slot(SlotCmd::Set(args)) = cli.command else {
            panic!("expected slot set");
        };
        args
    }

    fn setslot(slot: u8, field: u8, value: &[u8]) -> Step {
        Step::ExpectWrite(encode_report(Opcode::SetSlot, Some(slot), Some(field), value).unwrap())
    }

    #[test]
    fn fields_are_written_in_typing_order() {
        let args = parse(&[
            "okctl",
            "slot",
            "set",
            "2b",
            "--after-username",
            "tab",
            "--username",
            "ferris",
            "--url",
            "example.com",
            "--label",
            "mail",
            "--after-password",
            "return",
            "--type-speed",
            "7",
        ]);
        let secrets = Secrets {
            password: Some(Zeroizing::new("hunter2".to_owned())),
            totp: None,
        };
        let fields = fields(&args, &secrets).unwrap();
        // 2b is wire slot 8.
        let mut steps = Vec::new();
        for (code, value) in [
            (1, &b"mail"[..]),
            (15, b"example.com"),
            (2, b"ferris"),
            (16, &[1]),
            (5, b"hunter2"),
            (3, &[2]),
            (13, &[7]),
        ] {
            steps.push(setslot(8, code, value));
            steps.push(Step::Reply(text("Successfully set it")));
        }
        let mut ok = device(steps);
        let replies = set_into(&mut ok, args.slot, &fields).unwrap();
        ok.into_transport().assert_done();
        assert_eq!(replies.len(), 7);
    }

    #[test]
    fn a_totp_secret_is_decoded_from_base32() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("totp");
        std::fs::write(&path, "JBSW Y3DP\n").unwrap();
        let args = parse(&[
            "okctl",
            "slot",
            "set",
            "1a",
            "--totp-file",
            path.to_str().unwrap(),
        ]);
        let secrets = read_secrets(&args).unwrap();
        assert_eq!(&secrets.totp.as_deref().unwrap()[..], b"Hello");
        let fields = fields(&args, &secrets).unwrap();
        assert_eq!(fields, [SlotField::TotpSecret(b"Hello")]);

        std::fs::write(&path, "not base32!").unwrap();
        assert!(
            read_secrets(&args)
                .unwrap_err()
                .to_string()
                .contains("not base32")
        );
    }

    #[test]
    fn a_password_file_loses_one_trailing_newline() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("pw");
        std::fs::write(&path, "s3cret \r\n").unwrap();
        let args = parse(&[
            "okctl",
            "slot",
            "set",
            "3a",
            "--password-file",
            path.to_str().unwrap(),
        ]);
        let secrets = read_secrets(&args).unwrap();
        assert_eq!(
            secrets.password.as_deref().map(String::as_str),
            Some("s3cret ")
        );
    }

    #[test]
    fn bad_fields_are_refused_before_sending() {
        let err = |argv: &[&str]| {
            let args = parse(argv);
            fields(&args, &Secrets::default()).unwrap_err().to_string()
        };
        assert!(err(&["okctl", "slot", "set", "1a"]).contains("nothing to set"));
        assert!(err(&["okctl", "slot", "set", "1a", "--delay2", "10"]).contains("0 to 9"));
        assert!(err(&["okctl", "slot", "set", "1a", "--type-speed", "0"]).contains("1 to 10"));
        let long = "x".repeat(17);
        assert!(err(&["okctl", "slot", "set", "1a", "--label", &long]).contains("at most 16"));
        let long = "x".repeat(54);
        assert!(err(&["okctl", "slot", "set", "1a", "--url", &long]).contains("at most 53"));
        let args = parse(&["okctl", "slot", "set", "1a", "--two-factor", "u2f"]);
        let secrets = Secrets {
            password: None,
            totp: Some(Zeroizing::new(b"Hello".to_vec())),
        };
        assert!(
            fields(&args, &secrets)
                .unwrap_err()
                .to_string()
                .contains("--totp sets")
        );
        assert!(
            Cli::try_parse_from([
                "okctl",
                "slot",
                "set",
                "1a",
                "--password",
                "--password-file",
                "x"
            ])
            .is_err()
        );
        assert!(Cli::try_parse_from(["okctl", "slot", "set", "7a", "--label", "x"]).is_err());
    }

    #[test]
    fn a_refusal_part_way_says_what_was_set() {
        let args = parse(&[
            "okctl",
            "slot",
            "set",
            "1a",
            "--label",
            "a",
            "--username",
            "b",
        ]);
        let secrets = Secrets::default();
        let fields = fields(&args, &secrets).unwrap();
        let mut ok = device(vec![
            setslot(1, 1, b"a"),
            Step::Reply(text("Successfully set Label")),
            setslot(1, 2, b"b"),
            Step::Reply(text("Error not in config mode")),
        ]);
        let err = set_into(&mut ok, args.slot, &fields).unwrap_err();
        assert!(format!("{err:#}").contains("1 of the 2 fields"), "{err:#}");
    }

    #[test]
    fn slot_wipe_is_parsed() {
        let cli = Cli::try_parse_from(["okctl", "slot", "wipe", "6B", "-y"]).unwrap();
        let Cmd::Slot(SlotCmd::Wipe(args)) = cli.command else {
            panic!("expected slot wipe");
        };
        assert_eq!(args.slot.to_string(), "6b");
        assert!(args.yes);
    }
}

//! `okctl pin set`: set one of the token's PINs, typed on its buttons. The
//! PIN never passes through the computer; okctl only tells the user when to
//! type it and the token when they have.

use anyhow::{Result, anyhow};
use clap::{Args, Subcommand};
use onlykey_agent::challenge::ask_terminal;
use onlykey_agent::setup::{PinKind, PinPrompt, SetupError};
use onlykey_agent::{DeviceError, HidTransport, OnlyKey, Timeouts};
use std::process::ExitCode;

#[derive(Debug, Subcommand)]
pub enum PinCmd {
    /// Set a PIN by typing it twice on the OnlyKey's buttons; okctl says
    /// when. The primary PIN unless another is named. The token takes this
    /// only when new or wiped, or in config mode (hold button 6 until it
    /// flashes red, then enter the PIN).
    Set(SetArgs),
}

#[derive(Debug, Args)]
pub struct SetArgs {
    /// Set the PIN that unlocks the second profile.
    #[arg(long, conflicts_with = "self_destruct")]
    pub second_profile: bool,

    /// Set the self-destruct PIN, which wipes the token when entered
    /// instead of the primary PIN.
    #[arg(long)]
    pub self_destruct: bool,
}

impl SetArgs {
    fn kind(&self) -> PinKind {
        if self.second_profile {
            PinKind::SecondProfile
        } else if self.self_destruct {
            PinKind::SelfDestruct
        } else {
            PinKind::Primary
        }
    }
}

/// What the user said at a prompt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Answer {
    /// They have typed the PIN on the token.
    Typed,
    /// There is no terminal to ask on, or its input ended (Ctrl-D).
    NoAnswer,
}

pub fn run(cmd: PinCmd) -> Result<ExitCode> {
    match cmd {
        PinCmd::Set(args) => set(&args),
    }
}

fn set(args: &SetArgs) -> Result<ExitCode> {
    let kind = args.kind();
    if kind == PinKind::SelfDestruct {
        // The PIN is typed on the buttons, so okctl cannot compare it, and
        // the firmware does not refuse one equal to the primary PIN.
        eprintln!(
            "okctl: entering the self-destruct PIN wipes the OnlyKey; make it different from \
             your primary PIN, which neither okctl nor the OnlyKey checks"
        );
    }
    let mut device = OnlyKey::open_with_timeouts(Timeouts::default())?;
    set_pin_on(&mut device, kind, &mut |prompt| match ask_terminal(
        &prompt_text(kind, prompt),
        false,
    ) {
        Some(_) => Answer::Typed,
        None => Answer::NoAnswer,
    })?;
    println!("Set the {kind} PIN");
    Ok(ExitCode::SUCCESS)
}

fn prompt_text(kind: PinKind, prompt: PinPrompt) -> String {
    match prompt {
        PinPrompt::Enter => format!(
            "Type the new {kind} PIN on the OnlyKey's buttons (7 to 10 digits), \
             then press Enter here (Ctrl-D cancels):"
        ),
        PinPrompt::Confirm => {
            format!("Type the {kind} PIN on the OnlyKey again, then press Enter here:")
        }
    }
}

/// Step the token through setting the `kind` PIN, calling `ask` each time
/// the user should type it, and say in okctl's words what went wrong.
fn set_pin_on<T: HidTransport>(
    device: &mut OnlyKey<T>,
    kind: PinKind,
    ask: &mut dyn FnMut(PinPrompt) -> Answer,
) -> Result<()> {
    // No check that the primary PIN comes first: after the first PIN is
    // set the token still reports UNINITIALIZED until it is replugged
    // (okcore.cpp set_time), which is just when it takes the other PINs.
    let mut answered = false;
    let result = device.set_pin(kind, &mut |prompt| match ask(prompt) {
        Answer::Typed => {
            answered = true;
            true
        }
        Answer::NoAnswer => false,
    });
    let unchanged = format!("the {kind} PIN is unchanged");
    match result {
        Ok(()) => Ok(()),
        Err(DeviceError::Setup(SetupError::Cancelled)) if !answered => Err(anyhow!(
            "no terminal to prompt on, or its input ended: okctl pin set asks on the terminal \
             when to type the PIN on the OnlyKey; {unchanged}"
        )),
        Err(DeviceError::Setup(SetupError::Cancelled)) => {
            Err(anyhow!("PIN setup cancelled; {unchanged}"))
        }
        Err(DeviceError::Setup(SetupError::NotAccepted)) => Err(anyhow!(
            "the OnlyKey did not take the PIN request: it sets PINs only when new or wiped, \
             or in config mode (hold button 6 until it flashes red, then enter the PIN)"
        )),
        Err(DeviceError::Setup(SetupError::EnteredPinLength)) => Err(anyhow!(
            "the PIN typed on the OnlyKey was not 7 to 10 digits; {unchanged}"
        )),
        Err(DeviceError::Setup(SetupError::PinsDontMatch)) => Err(anyhow!(
            "the two PINs typed on the OnlyKey differ; {unchanged}"
        )),
        Err(DeviceError::Locked) => Err(anyhow!(
            "the OnlyKey is locked; to change a PIN, put it in config mode (hold button 6 \
             until it flashes red, then enter the PIN)"
        )),
        Err(e) => Err(e.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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

    fn device(status: DeviceStatus, steps: Vec<Step>) -> OnlyKey<ScriptedTransport> {
        let timeouts = Timeouts {
            connect: Duration::from_millis(10),
            connect_retry: Duration::from_millis(1),
            poll: Duration::from_millis(1),
            status: Duration::from_millis(50),
            pubkey: Duration::from_millis(50),
            sign: Duration::from_millis(50),
            gap: Duration::from_millis(20),
        };
        OnlyKey::from_parts(ScriptedTransport::new(steps), status, timeouts)
    }

    fn unlocked() -> DeviceStatus {
        DeviceStatus::Unlocked {
            version: "v3.1.0-prodc".into(),
        }
    }

    fn exchange(op: Opcode, reply: &str) -> [Step; 2] {
        [
            Step::ExpectWrite(encode_report(op, None, None, &[]).unwrap()),
            Step::Reply(text(reply)),
        ]
    }

    /// The whole exchange for a PIN set with `op`, after the reset request
    /// `reset` sends the token back to its start.
    fn full_exchange(reset: Opcode, op: Opcode) -> Vec<Step> {
        let mut steps = Vec::new();
        steps.extend(exchange(reset, "OnlyKey is ready, enter your PIN"));
        steps.extend(exchange(op, "OnlyKey is ready, enter your PIN"));
        steps.extend(exchange(op, "Successful PIN entry"));
        steps.extend(exchange(
            op,
            "OnlyKey is ready, re-enter your PIN to confirm",
        ));
        steps.extend(exchange(op, "Successfully set PIN"));
        steps
    }

    fn parse(argv: &[&str]) -> Result<PinKind, clap::Error> {
        let cli = Cli::try_parse_from(argv)?;
        let Cmd::Pin(PinCmd::Set(args)) = cli.command else {
            panic!("expected pin set");
        };
        Ok(args.kind())
    }

    #[test]
    fn the_primary_pin_is_set_on_a_new_token() {
        let mut ok = device(
            DeviceStatus::Uninitialized,
            full_exchange(Opcode::PinSelfDestruct, Opcode::Pin),
        );
        let mut prompts = Vec::new();
        set_pin_on(&mut ok, PinKind::Primary, &mut |prompt| {
            prompts.push(prompt);
            Answer::Typed
        })
        .unwrap();
        ok.into_transport().assert_done();
        assert_eq!(prompts, [PinPrompt::Enter, PinPrompt::Confirm]);
    }

    #[test]
    fn the_self_destruct_pin_is_set_in_config_mode() {
        let mut ok = device(
            unlocked(),
            full_exchange(Opcode::PinSecondProfile, Opcode::PinSelfDestruct),
        );
        let mut prompts = Vec::new();
        set_pin_on(&mut ok, PinKind::SelfDestruct, &mut |prompt| {
            prompts.push(prompt);
            Answer::Typed
        })
        .unwrap();
        ok.into_transport().assert_done();
        assert_eq!(prompts, [PinPrompt::Enter, PinPrompt::Confirm]);
    }

    #[test]
    fn the_second_profile_pin_is_set_in_config_mode() {
        let mut ok = device(
            unlocked(),
            full_exchange(Opcode::PinSelfDestruct, Opcode::PinSecondProfile),
        );
        set_pin_on(&mut ok, PinKind::SecondProfile, &mut |_| Answer::Typed).unwrap();
        ok.into_transport().assert_done();
    }

    #[test]
    fn silence_outside_config_mode_is_explained() {
        let mut ok = device(
            unlocked(),
            vec![Step::ExpectWrite(
                encode_report(Opcode::PinSelfDestruct, None, None, &[]).unwrap(),
            )],
        );
        let mut asked = false;
        let err = set_pin_on(&mut ok, PinKind::Primary, &mut |_| {
            asked = true;
            Answer::Typed
        })
        .unwrap_err();
        assert!(!asked);
        let err = err.to_string();
        assert!(err.contains("config mode"), "{err}");
        assert!(err.contains("new or wiped"), "{err}");
    }

    #[test]
    fn a_locked_token_is_not_sent_anything() {
        let mut ok = device(DeviceStatus::Locked, vec![]);
        let err = set_pin_on(&mut ok, PinKind::Primary, &mut |_| Answer::Typed).unwrap_err();
        ok.into_transport().assert_done();
        assert!(err.to_string().contains("locked"), "{err}");
    }

    /// Right after the first PIN is set the token still reports UNINITIALIZED,
    /// and that is when it takes the other PINs without config mode.
    #[test]
    fn other_pins_are_set_in_the_first_session() {
        let mut ok = device(
            DeviceStatus::Uninitialized,
            full_exchange(Opcode::PinSecondProfile, Opcode::PinSelfDestruct),
        );
        set_pin_on(&mut ok, PinKind::SelfDestruct, &mut |_| Answer::Typed).unwrap();
        ok.into_transport().assert_done();
    }

    #[test]
    fn pins_that_differ_leave_the_pin_unchanged() {
        let mut steps = full_exchange(Opcode::PinSelfDestruct, Opcode::Pin);
        steps.pop();
        steps.push(Step::Reply(text("Error PINs Don't Match")));
        let mut ok = device(unlocked(), steps);
        let err = set_pin_on(&mut ok, PinKind::Primary, &mut |_| Answer::Typed).unwrap_err();
        ok.into_transport().assert_done();
        assert_eq!(
            err.to_string(),
            "the two PINs typed on the OnlyKey differ; the primary PIN is unchanged"
        );

        let mut steps = full_exchange(Opcode::PinSelfDestruct, Opcode::Pin);
        steps.truncate(5);
        steps.push(Step::Reply(text("Error PIN is not between 7 - 10 digits")));
        let mut ok = device(unlocked(), steps);
        let err = set_pin_on(&mut ok, PinKind::Primary, &mut |_| Answer::Typed).unwrap_err();
        ok.into_transport().assert_done();
        assert!(err.to_string().contains("not 7 to 10 digits"), "{err}");
    }

    #[test]
    fn no_answer_cancels_and_says_why() {
        // No terminal: the first prompt gets no answer.
        let mut steps = Vec::new();
        steps.extend(exchange(
            Opcode::PinSelfDestruct,
            "OnlyKey is ready, enter your PIN",
        ));
        steps.extend(exchange(Opcode::Pin, "OnlyKey is ready, enter your PIN"));
        steps.extend(exchange(
            Opcode::PinSelfDestruct,
            "OnlyKey is ready, enter your PIN",
        ));
        let mut ok = device(unlocked(), steps);
        let err = set_pin_on(&mut ok, PinKind::Primary, &mut |_| Answer::NoAnswer).unwrap_err();
        ok.into_transport().assert_done();
        assert!(err.to_string().contains("no terminal"), "{err}");

        // Ctrl-D at the second prompt.
        let mut steps = full_exchange(Opcode::PinSelfDestruct, Opcode::Pin);
        steps.truncate(8);
        steps.extend(exchange(
            Opcode::PinSelfDestruct,
            "OnlyKey is ready, enter your PIN",
        ));
        let mut ok = device(unlocked(), steps);
        let err = set_pin_on(&mut ok, PinKind::Primary, &mut |prompt| match prompt {
            PinPrompt::Enter => Answer::Typed,
            PinPrompt::Confirm => Answer::NoAnswer,
        })
        .unwrap_err();
        ok.into_transport().assert_done();
        assert_eq!(
            err.to_string(),
            "PIN setup cancelled; the primary PIN is unchanged"
        );
    }

    #[test]
    fn pin_set_is_parsed() {
        assert_eq!(parse(&["okctl", "pin", "set"]).unwrap(), PinKind::Primary);
        assert_eq!(
            parse(&["okctl", "pin", "set", "--self-destruct"]).unwrap(),
            PinKind::SelfDestruct
        );
        assert_eq!(
            parse(&["okctl", "pin", "set", "--second-profile"]).unwrap(),
            PinKind::SecondProfile
        );
        assert!(parse(&["okctl", "pin", "set", "--second-profile", "--self-destruct"]).is_err());
        // The PIN is typed on the token, never given here.
        assert!(parse(&["okctl", "pin", "set", "1234567"]).is_err());
        assert!(Cli::try_parse_from(["okctl", "pin"]).is_err());
    }
}

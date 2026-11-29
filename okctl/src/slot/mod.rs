//! `okctl slot`: the twelve button slots (1a to 6a for a short press, 1b to
//! 6b for a long one), which type logins and one-time codes.

mod write;

use anyhow::Result;
use clap::Subcommand;
use onlykey_agent::manage::{ButtonSlot, SlotLabel};
use onlykey_agent::{HidTransport, OnlyKey, Timeouts};
use std::process::ExitCode;

#[derive(Debug, Subcommand)]
pub enum SlotCmd {
    /// List the button slots and their labels, by button: 1a, 1b, 2a, ...
    List,
    /// Set fields of a button slot: what it types when its button is
    /// pressed. Fields not given are left as they are.
    Set(write::SetArgs),
    /// Erase every field of a button slot.
    Wipe(write::WipeArgs),
}

pub fn run(cmd: SlotCmd) -> Result<ExitCode> {
    match cmd {
        SlotCmd::List => {
            let mut device = OnlyKey::open_with_timeouts(Timeouts::default())?;
            crate::print_lines(&slot_lines(&mut device)?)
        }
        SlotCmd::Set(args) => write::set(&args),
        SlotCmd::Wipe(args) => write::wipe(&args),
    }
}

/// A header, then one line per button slot, by button and then press, as
/// the buttons are laid out; a slot without a label shows none.
fn slot_lines<T: HidTransport>(device: &mut OnlyKey<T>) -> Result<Vec<String>> {
    let labels = device.slot_labels()?;
    Ok(std::iter::once("SLOT  LABEL".to_owned())
        .chain(button_order().map(|slot| {
            let label = label_of(&labels, slot);
            format!("{:<4}  {label}", slot.to_string())
                .trim_end()
                .to_owned()
        }))
        .collect())
}

/// 1a, 1b, 2a, 2b, ... 6b.
fn button_order() -> impl Iterator<Item = ButtonSlot> {
    (1..=6u8).flat_map(|button| {
        [format!("{button}a"), format!("{button}b")]
            .map(|name| name.parse::<ButtonSlot>().expect("a button slot name"))
    })
}

fn label_of(labels: &[SlotLabel], slot: ButtonSlot) -> &str {
    labels
        .iter()
        .find(|l| l.slot == slot)
        .and_then(|l| l.label.as_deref())
        .unwrap_or_default()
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

    fn label(number: u8, label: &str) -> Report {
        let mut r = [0u8; 64];
        r[0] = number;
        r[1] = b'|';
        r[2..2 + label.len()].copy_from_slice(label.as_bytes());
        r
    }

    #[test]
    fn button_slots_are_listed_by_button() {
        // Wire numbers: 1-6 are 1a-6a, 7-9 are 1b-3b, and 4b-6b are sent as
        // 16-18.
        let steps = vec![
            Step::ExpectWrite(encode_report(Opcode::GetLabels, None, None, &[]).unwrap()),
            Step::Reply(label(1, "github")),
            Step::Reply(label(7, "email")),
            Step::Reply(label(18, "bank")),
            Step::Timeout,
        ];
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
        let mut device = OnlyKey::from_parts(ScriptedTransport::new(steps), status, timeouts);
        let lines = slot_lines(&mut device).unwrap();
        device.into_transport().assert_done();
        assert_eq!(lines.len(), 13);
        assert_eq!(lines[0], "SLOT  LABEL");
        assert_eq!(lines[1], "1a    github");
        assert_eq!(lines[2], "1b    email");
        assert_eq!(lines[3], "2a");
        assert_eq!(lines[12], "6b    bank");
    }

    #[test]
    fn slot_list_takes_no_arguments() {
        let cli = Cli::try_parse_from(["okctl", "slot", "list"]).unwrap();
        assert!(matches!(cli.command, Cmd::Slot(SlotCmd::List)));
        assert!(Cli::try_parse_from(["okctl", "slot", "list", "1a"]).is_err());
    }
}

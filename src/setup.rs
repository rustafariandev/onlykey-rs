//! Setting the token's PINs from the host: the `OKPIN`, `OKPINSD` and
//! `OKPINSEC` requests.
//!
//! The token takes these only before its first PIN is set (a new or wiped
//! token) or in config mode. Otherwise it ignores them without a reply,
//! which comes back as [`SetupError::NotAccepted`].
//!
//! There are two ways to set a PIN:
//!
//! - [`OnlyKey::set_pin`]: the user types the new PIN twice on the token's
//!   buttons, so it never passes through the host. The host steps the
//!   token through the exchange and tells the user when to type.
//! - [`OnlyKey::set_pins`]: the host sends the PINs, all in one request.
//!   This is how the OnlyKey app sets up an OnlyKey DUO.
//!
//! A PIN is 7 to 10 digits from 1 to 6, the token's buttons. Set the
//! primary PIN first: on a new token, setting it also creates the secret
//! the other two PINs are hashed with.
//!
//! ```no_run
//! use onlykey_agent::OnlyKey;
//! use onlykey_agent::setup::{PinKind, PinPrompt};
//!
//! # fn main() -> Result<(), Box<dyn std::error::Error>> {
//! let mut device = OnlyKey::open()?;
//! device.set_pin(PinKind::Primary, &mut |prompt| {
//!     match prompt {
//!         PinPrompt::Enter => println!("Type the new PIN on the OnlyKey, then press Enter"),
//!         PinPrompt::Confirm => println!("Type it again, then press Enter"),
//!     }
//!     let mut line = String::new();
//!     std::io::stdin().read_line(&mut line).is_ok()
//! })?;
//! # Ok(()) }
//! ```

use crate::device::{DeviceError, OnlyKey, is_duo};
use crate::protocol::{self, DeviceStatus, Opcode};
use crate::transport::HidTransport;
use std::fmt;
use std::time::Duration;
use thiserror::Error;
use zeroize::Zeroizing;

/// Fewest digits in a PIN.
pub const MIN_PIN_LEN: usize = 7;
/// Most digits in a PIN.
pub const MAX_PIN_LEN: usize = 10;
/// `OKPIN` slot byte that carries the PINs in the request.
const PINS_IN_REQUEST: u8 = 0xFF;
/// Bytes per PIN in that request.
const PIN_FIELD_LEN: usize = 16;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum SetupError {
    #[error(
        "the OnlyKey takes PIN changes only before its first PIN is set or in config mode; \
         put it in config mode and try again"
    )]
    NotAccepted,
    #[error("{0} PIN must be 7 to 10 digits, each 1 to 6")]
    BadPin(PinKind),
    #[error("the self-destruct PIN must differ from the primary PIN")]
    SelfDestructIsPrimary,
    #[error("no PIN given")]
    NoPin,
    #[error("the PIN entered on the OnlyKey is not 7 to 10 digits")]
    EnteredPinLength,
    #[error("the two PINs entered on the OnlyKey do not match")]
    PinsDontMatch,
    #[error("PIN setup was cancelled")]
    Cancelled,
    #[error("the OnlyKey confirmed {confirmed} of the {expected} PINs sent")]
    NotAllConfirmed { confirmed: usize, expected: usize },
    #[error("unexpected reply while setting the {kind} PIN: {reply:?}")]
    UnexpectedReply { kind: PinKind, reply: String },
}

/// Which PIN to set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinKind {
    /// The PIN that unlocks the token.
    Primary,
    /// The PIN that wipes the token when entered instead of the primary.
    SelfDestruct,
    /// The PIN that unlocks the second profile.
    SecondProfile,
}

impl PinKind {
    fn opcode(self) -> Opcode {
        match self {
            PinKind::Primary => Opcode::Pin,
            PinKind::SelfDestruct => Opcode::PinSelfDestruct,
            PinKind::SecondProfile => Opcode::PinSecondProfile,
        }
    }

    /// A request of another kind, which sends the token's PIN exchange back
    /// to its start for this kind.
    fn other(self) -> PinKind {
        match self {
            PinKind::Primary | PinKind::SecondProfile => PinKind::SelfDestruct,
            PinKind::SelfDestruct => PinKind::SecondProfile,
        }
    }
}

impl fmt::Display for PinKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PinKind::Primary => "primary",
            PinKind::SelfDestruct => "self-destruct",
            PinKind::SecondProfile => "second-profile",
        })
    }
}

/// Where the token's PIN exchange stands, from its reply to one request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinStep {
    /// The user should type the new PIN now, then the host sends the next
    /// request.
    EnterPin,
    /// The token took the first entry.
    PinEntered,
    /// The user should type the PIN again now.
    ConfirmPin,
    /// The PIN is set.
    PinSet,
}

/// What [`OnlyKey::set_pin`] asks the user to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinPrompt {
    /// Type the new PIN on the token's buttons.
    Enter,
    /// Type it again.
    Confirm,
}

/// The PINs for [`OnlyKey::set_pins`]. A PIN left out is not changed.
#[derive(Clone, Default)]
pub struct Pins<'a> {
    pub primary: Option<&'a str>,
    /// Ignored by an OnlyKey DUO.
    pub second_profile: Option<&'a str>,
    pub self_destruct: Option<&'a str>,
}

impl fmt::Debug for Pins<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let given = |pin: Option<&str>| pin.map(|_| "<set>");
        f.debug_struct("Pins")
            .field("primary", &given(self.primary))
            .field("second_profile", &given(self.second_profile))
            .field("self_destruct", &given(self.self_destruct))
            .finish()
    }
}

/// Whether `pin` is a PIN the token's buttons can enter.
pub fn is_valid_pin(pin: &str) -> bool {
    (MIN_PIN_LEN..=MAX_PIN_LEN).contains(&pin.len())
        && pin.bytes().all(|b| (b'1'..=b'6').contains(&b))
}

impl<T: HidTransport> OnlyKey<T> {
    /// Set a PIN that the user types twice on the token's buttons.
    ///
    /// `prompt` is called when the user should type: it should tell them,
    /// wait until they have, and return `true`, or return `false` to cancel
    /// ([`SetupError::Cancelled`]). The token sends nothing when the typing
    /// is done, so only the user can say when it is. A cancelled exchange
    /// is sent back to its start.
    pub fn set_pin(
        &mut self,
        kind: PinKind,
        prompt: &mut dyn FnMut(PinPrompt) -> bool,
    ) -> Result<(), DeviceError> {
        self.require_pin_setup()?;
        // The token keeps its place in an exchange left unfinished, and the
        // host cannot ask where that is. A request of another kind sends it
        // back to the start.
        // That reply comes at once, so a token that ignores PIN requests is
        // found out quickly.
        let quick = self.timeouts().pubkey;
        self.pin_request(kind.other(), quick)?;
        let steps = [
            (PinStep::EnterPin, Some(PinPrompt::Enter)),
            (PinStep::PinEntered, None),
            (PinStep::ConfirmPin, Some(PinPrompt::Confirm)),
            (PinStep::PinSet, None),
        ];
        for (expected, ask) in steps {
            let step = self.pin_step(kind)?;
            if step != expected {
                return Err(SetupError::UnexpectedReply {
                    kind,
                    reply: format!("{step:?}"),
                }
                .into());
            }
            if let Some(ask) = ask
                && !prompt(ask)
            {
                self.pin_step(kind.other()).ok();
                return Err(SetupError::Cancelled.into());
            }
        }
        Ok(())
    }

    /// Send one request of the PIN exchange for `kind` and say where it
    /// stands now. [`Self::set_pin`] runs the whole exchange; this is for a
    /// host that drives it itself.
    pub fn pin_step(&mut self, kind: PinKind) -> Result<PinStep, DeviceError> {
        // Storing the primary PIN on a new token takes several seconds.
        let timeout = self.timeouts().sign;
        self.pin_request(kind, timeout)
    }

    fn pin_request(&mut self, kind: PinKind, timeout: Duration) -> Result<PinStep, DeviceError> {
        self.require_pin_setup()?;
        self.write_reports(&[protocol::encode_report(kind.opcode(), None, None, &[])?])?;
        let reply = match self.await_text(timeout) {
            Err(DeviceError::NoResponse(_)) => return Err(SetupError::NotAccepted.into()),
            Err(DeviceError::Firmware(text)) => return Err(pin_error(text)),
            other => other?,
        };
        tracing::debug!(%kind, %reply, "PIN setup reply");
        if reply.contains("re-enter") {
            Ok(PinStep::ConfirmPin)
        } else if reply.starts_with("OnlyKey is ready") {
            Ok(PinStep::EnterPin)
        } else if reply.starts_with("Successful PIN entry") {
            Ok(PinStep::PinEntered)
        } else if reply.starts_with("Successfully set PIN") {
            Ok(PinStep::PinSet)
        } else {
            Err(SetupError::UnexpectedReply { kind, reply }.into())
        }
    }

    /// Set the PINs in `pins`, sent in the request. Returns once the token
    /// has confirmed each one.
    pub fn set_pins(&mut self, pins: &Pins) -> Result<(), DeviceError> {
        let fields = [
            (PinKind::Primary, pins.primary),
            (PinKind::SecondProfile, pins.second_profile),
            (PinKind::SelfDestruct, pins.self_destruct),
        ];
        for (kind, pin) in fields {
            if let Some(pin) = pin
                && !is_valid_pin(pin)
            {
                return Err(SetupError::BadPin(kind).into());
            }
        }
        if pins.self_destruct.is_some() && pins.self_destruct == pins.primary {
            return Err(SetupError::SelfDestructIsPrimary.into());
        }
        let count = fields.iter().filter(|(_, pin)| pin.is_some()).count();
        if count == 0 {
            return Err(SetupError::NoPin.into());
        }
        self.require_pin_setup()?;
        // Each PIN has a 16-byte field, zero-padded; a zero first byte
        // leaves that PIN as it is.
        let mut payload = Zeroizing::new([0u8; 3 * PIN_FIELD_LEN]);
        for (field, (_, pin)) in payload.chunks_mut(PIN_FIELD_LEN).zip(fields) {
            if let Some(pin) = pin {
                field[..pin.len()].copy_from_slice(pin.as_bytes());
            }
        }
        let report = Zeroizing::new(protocol::encode_report(
            Opcode::Pin,
            Some(PINS_IN_REQUEST),
            None,
            &payload[..],
        )?);
        self.write_reports(&[*report])?;
        // The token confirms each PIN in turn, blinking for 600 ms after
        // each, so wait for every reply rather than for a quiet gap; a reply
        // left unread would be taken as the answer to the next request. A
        // DUO skips the second-profile PIN without a reply. Its version is
        // only known once unlocked, but a DUO is never opened on first use:
        // the transport does not list it.
        let skipped = pins.second_profile.is_some() && self.firmware_version().is_some_and(is_duo);
        let expected = count - usize::from(skipped);
        let timeout = self.timeouts().sign;
        for confirmed in 0..expected {
            match self.await_confirmation(timeout) {
                Ok(_) => {}
                Err(DeviceError::NoResponse(_)) if confirmed == 0 => {
                    return Err(SetupError::NotAccepted.into());
                }
                Err(DeviceError::NoResponse(_)) => {
                    return Err(SetupError::NotAllConfirmed {
                        confirmed,
                        expected,
                    }
                    .into());
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// A locked token would take the requests as a login attempt, or not
    /// read them at all.
    fn require_pin_setup(&self) -> Result<(), DeviceError> {
        match self.status() {
            DeviceStatus::Locked => Err(DeviceError::Locked),
            DeviceStatus::Unlocked { .. } | DeviceStatus::Uninitialized => Ok(()),
        }
    }
}

fn pin_error(text: String) -> DeviceError {
    if text.contains("not between 7 - 10") {
        SetupError::EnteredPinLength.into()
    } else if text.contains("Don't Match") {
        SetupError::PinsDontMatch.into()
    } else {
        DeviceError::Firmware(text)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::Timeouts;
    use crate::protocol::Report;
    use crate::transport::fake::{ScriptedTransport, Step};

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

    fn text(s: &str) -> Report {
        let mut r = [0u8; 64];
        r[..s.len()].copy_from_slice(s.as_bytes());
        r
    }

    fn request(op: Opcode) -> Step {
        Step::ExpectWrite(protocol::encode_report(op, None, None, &[]).unwrap())
    }

    fn exchange(op: Opcode, reply: &str) -> [Step; 2] {
        [request(op), Step::Reply(text(reply))]
    }

    #[test]
    fn a_pin_is_set_in_four_steps_after_a_reset() {
        let mut steps = Vec::new();
        steps.extend(exchange(
            Opcode::PinSelfDestruct,
            "OnlyKey is ready, enter your self-destruct PIN",
        ));
        steps.extend(exchange(Opcode::Pin, "OnlyKey is ready, enter your PIN"));
        steps.extend(exchange(Opcode::Pin, "Successful PIN entry"));
        steps.extend(exchange(
            Opcode::Pin,
            "OnlyKey is ready, re-enter your PIN to confirm",
        ));
        steps.extend(exchange(Opcode::Pin, "Successfully set PIN"));
        let mut ok = device(DeviceStatus::Uninitialized, steps);
        let mut prompts = Vec::new();
        ok.set_pin(PinKind::Primary, &mut |prompt| {
            prompts.push(prompt);
            true
        })
        .unwrap();
        ok.into_transport().assert_done();
        assert_eq!(prompts, [PinPrompt::Enter, PinPrompt::Confirm]);
    }

    #[test]
    fn pin_entry_errors_are_named() {
        let mut steps = Vec::new();
        steps.extend(exchange(
            Opcode::PinSelfDestruct,
            "OnlyKey is ready, enter your self-destruct PIN",
        ));
        steps.extend(exchange(Opcode::Pin, "OnlyKey is ready, enter your PIN"));
        steps.extend(exchange(Opcode::Pin, "Successful PIN entry"));
        steps.extend(exchange(
            Opcode::Pin,
            "OnlyKey is ready, re-enter your PIN to confirm",
        ));
        steps.extend(exchange(Opcode::Pin, "Error PINs Don't Match"));
        let mut ok = device(DeviceStatus::Uninitialized, steps);
        let err = ok.set_pin(PinKind::Primary, &mut |_| true).unwrap_err();
        assert!(
            matches!(err, DeviceError::Setup(SetupError::PinsDontMatch)),
            "{err}"
        );

        let mut ok = device(
            DeviceStatus::Uninitialized,
            exchange(
                Opcode::PinSecondProfile,
                "Error PIN is not between 7 - 10 digits",
            )
            .to_vec(),
        );
        let err = ok.pin_step(PinKind::SecondProfile).unwrap_err();
        assert!(
            matches!(err, DeviceError::Setup(SetupError::EnteredPinLength)),
            "{err}"
        );
    }

    #[test]
    fn a_cancelled_exchange_is_sent_back_to_its_start() {
        let mut steps = Vec::new();
        steps.extend(exchange(
            Opcode::PinSecondProfile,
            "OnlyKey is ready, enter your PIN",
        ));
        steps.extend(exchange(
            Opcode::PinSelfDestruct,
            "OnlyKey is ready, enter your self-destruct PIN",
        ));
        steps.extend(exchange(
            Opcode::PinSecondProfile,
            "OnlyKey is ready, enter your PIN",
        ));
        let mut ok = device(
            DeviceStatus::Unlocked {
                version: "v3.1.0-prodc".into(),
            },
            steps,
        );
        let err = ok
            .set_pin(PinKind::SelfDestruct, &mut |_| false)
            .unwrap_err();
        ok.into_transport().assert_done();
        assert!(
            matches!(err, DeviceError::Setup(SetupError::Cancelled)),
            "{err}"
        );
    }

    #[test]
    fn silence_means_the_token_does_not_take_pin_changes_now() {
        let mut ok = device(
            DeviceStatus::Unlocked {
                version: "v3.1.0-prodc".into(),
            },
            vec![request(Opcode::PinSelfDestruct)],
        );
        let err = ok.set_pin(PinKind::Primary, &mut |_| true).unwrap_err();
        assert!(
            matches!(err, DeviceError::Setup(SetupError::NotAccepted)),
            "{err}"
        );

        let mut locked = device(DeviceStatus::Locked, vec![]);
        assert!(matches!(
            locked.set_pin(PinKind::Primary, &mut |_| true),
            Err(DeviceError::Locked)
        ));
        locked.into_transport().assert_done();
    }

    #[test]
    fn pins_in_the_request_fill_their_fields() {
        let mut payload = [0u8; 48];
        payload[..7].copy_from_slice(b"1234561");
        payload[32..42].copy_from_slice(b"6543216543");
        let mut ok = device(
            DeviceStatus::Uninitialized,
            vec![
                Step::ExpectWrite(
                    protocol::encode_report(Opcode::Pin, Some(0xFF), None, &payload).unwrap(),
                ),
                Step::Reply(text("Successfully set PIN")),
                Step::Reply(text("Successfully set PIN")),
            ],
        );
        ok.set_pins(&Pins {
            primary: Some("1234561"),
            self_destruct: Some("6543216543"),
            ..Default::default()
        })
        .unwrap();
        ok.into_transport().assert_done();
    }

    fn all_pins_request(pins: &Pins) -> Report {
        let mut payload = [0u8; 48];
        for (field, pin) in
            payload
                .chunks_mut(16)
                .zip([pins.primary, pins.second_profile, pins.self_destruct])
        {
            if let Some(pin) = pin {
                field[..pin.len()].copy_from_slice(pin.as_bytes());
            }
        }
        protocol::encode_report(Opcode::Pin, Some(0xFF), None, &payload).unwrap()
    }

    const ALL_PINS: Pins = Pins {
        primary: Some("1234561"),
        second_profile: Some("2345612"),
        self_destruct: Some("6543216543"),
    };

    /// The token blinks between confirmations for longer than the quiet gap
    /// that ends other multi-reply requests; every reply must still be read.
    #[test]
    fn each_pin_is_confirmed_even_after_a_pause() {
        // Far longer than `gap`, far shorter than `sign`: CI runners' timers
        // can run tens of milliseconds late.
        let pause = Step::Pause(Duration::from_millis(150));
        let mut steps = vec![Step::ExpectWrite(all_pins_request(&ALL_PINS))];
        for _ in 0..3 {
            steps.push(pause.clone());
            steps.push(Step::Reply(text("Successfully set PIN")));
        }
        let timeouts = Timeouts {
            sign: Duration::from_secs(2),
            gap: Duration::from_millis(20),
            ..*device(DeviceStatus::Uninitialized, vec![]).timeouts()
        };
        let mut ok = OnlyKey::from_parts(
            ScriptedTransport::new(steps),
            DeviceStatus::Uninitialized,
            timeouts,
        );
        ok.set_pins(&ALL_PINS).unwrap();
        ok.into_transport().assert_done();
    }

    #[test]
    fn a_missing_confirmation_is_an_error() {
        let mut ok = device(
            DeviceStatus::Uninitialized,
            vec![
                Step::ExpectWrite(all_pins_request(&ALL_PINS)),
                Step::Reply(text("Successfully set PIN")),
                Step::Reply(text("Successfully set PIN")),
            ],
        );
        match ok.set_pins(&ALL_PINS) {
            Err(DeviceError::Setup(SetupError::NotAllConfirmed {
                confirmed: 2,
                expected: 3,
            })) => {}
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_duo_skips_the_second_profile_pin() {
        let mut ok = device(
            DeviceStatus::Unlocked {
                version: "v3.1.0-prodp".into(),
            },
            vec![
                Step::ExpectWrite(all_pins_request(&ALL_PINS)),
                Step::Reply(text("Successfully set PIN")),
                Step::Reply(text("Successfully set PIN")),
            ],
        );
        ok.set_pins(&ALL_PINS).unwrap();
        ok.into_transport().assert_done();
    }

    #[test]
    fn pins_are_checked_before_sending() {
        let mut ok = device(DeviceStatus::Uninitialized, vec![]);
        let cases = [
            (
                Pins {
                    primary: Some("123456"),
                    ..Default::default()
                },
                SetupError::BadPin(PinKind::Primary),
            ),
            (
                Pins {
                    primary: Some("12345678901"),
                    ..Default::default()
                },
                SetupError::BadPin(PinKind::Primary),
            ),
            (
                Pins {
                    second_profile: Some("1234567"),
                    ..Default::default()
                },
                SetupError::BadPin(PinKind::SecondProfile),
            ),
            (
                Pins {
                    primary: Some("1234561"),
                    self_destruct: Some("1234561"),
                    ..Default::default()
                },
                SetupError::SelfDestructIsPrimary,
            ),
            (Pins::default(), SetupError::NoPin),
        ];
        for (pins, want) in cases {
            match ok.set_pins(&pins) {
                Err(DeviceError::Setup(got)) => assert_eq!(got, want, "{pins:?}"),
                other => panic!("{pins:?}: {other:?}"),
            }
        }
        ok.into_transport().assert_done();
        assert_eq!(
            format!(
                "{:?}",
                Pins {
                    primary: Some("1234561"),
                    ..Default::default()
                }
            ),
            "Pins { primary: Some(\"<set>\"), second_profile: None, self_destruct: None }"
        );
    }

    /// The bare requests `onlykey-cli init` (onlykey 1.3.1) sends.
    #[test]
    fn pin_requests_match_the_python_client() {
        let g = crate::goldens::load();
        for (name, kind) in [
            ("primary", PinKind::Primary),
            ("second_profile", PinKind::SecondProfile),
            ("self_destruct", PinKind::SelfDestruct),
        ] {
            let want = crate::goldens::reports(&g["pin_frames"][name]);
            let got = protocol::encode_report(kind.opcode(), None, None, &[]).unwrap();
            assert_eq!(want, vec![got], "{name}");
        }
    }
}

//! `okctl fido`: the token's FIDO2 authenticator, or another one named with
//! `--fido-device`. Wink, ping and random bytes; the resident credentials;
//! the FIDO PIN; and a factory reset. These speak CTAPHID and CTAP2 over the
//! FIDO HID interface, not the OnlyKey's own protocol, so the FIDO PIN here
//! is the one websites and `ssh-keygen -O verify-required` keys ask for, not
//! the PIN typed on the OnlyKey's buttons.

use anyhow::{Result, anyhow, bail};
use clap::{Args, Subcommand};
use onlykey_agent::HidTransport;
use onlykey_agent::challenge::{PinAnswer, PinPrompt, PinRequest, TtyPin, ask_terminal, nfc};
use onlykey_agent::fido::credman::{self, ResidentCredential};
use onlykey_agent::fido::ctaphid::CtapHid;
use onlykey_agent::fido::pin::{self, Info, PinProtocol};
use onlykey_agent::fido::{FidoError, ctap};
use onlykey_agent::transport::{DeviceEntry, DeviceKind, HidapiTransport, list_devices};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Mutex;
use std::time::Duration;
use zeroize::Zeroizing;

#[derive(Debug, Args)]
pub struct FidoArgs {
    /// FIDO authenticator to use, by HID path or a part of one that names
    /// just one (`okagent devices` lists them). Defaults to the OnlyKey's
    /// FIDO interface.
    #[arg(long, value_name = "PATH", global = true)]
    pub fido_device: Option<String>,

    #[command(subcommand)]
    pub command: FidoCmd,
}

#[derive(Debug, Subcommand)]
pub enum FidoCmd {
    /// Make the authenticator show itself; an OnlyKey flashes blue.
    Wink,
    /// Check that the authenticator answers, and say how fast.
    Ping,
    /// Print random bytes from the authenticator's generator, in hex.
    ///
    /// A SoloKeys command the OnlyKey also answers; other authenticators may
    /// not.
    Rng {
        /// How many bytes, 1 to 255.
        #[arg(long, default_value_t = 32, value_parser = clap::value_parser!(u8).range(1..))]
        count: u8,
    },
    /// The resident (discoverable) credentials: passkeys and resident SSH
    /// keys.
    ///
    /// Listing and deleting them needs the FIDO PIN.
    #[command(subcommand)]
    Credential(CredentialCmd),
    /// The FIDO PIN, which websites and verify-required SSH keys ask for.
    ///
    /// Not the PIN typed on the OnlyKey's buttons.
    #[command(subcommand)]
    Pin(PinCmd),
    /// Wipe every FIDO credential and the FIDO PIN.
    ///
    /// Resets the authenticator to its factory state. It asks twice first.
    /// The authenticator wants a touch, and many accept a reset only within
    /// seconds of being plugged in.
    Reset(ResetArgs),
}

#[derive(Debug, Subcommand)]
pub enum CredentialCmd {
    /// List the resident credentials: relying party, user and credential
    /// ID (base64).
    List(PinFileArgs),
    /// Delete one resident credential, by the ID `list` shows.
    Delete(DeleteArgs),
}

#[derive(Debug, Subcommand)]
pub enum PinCmd {
    /// Set the FIDO PIN on an authenticator that has none.
    ///
    /// The new PIN is asked twice on the terminal.
    Set(SetArgs),
    /// Change the FIDO PIN.
    ///
    /// The current PIN is asked once and the new one twice, on the terminal.
    Change(ChangeArgs),
}

#[derive(Debug, Args)]
pub struct PinFileArgs {
    /// Read the FIDO PIN from FILE (`-` for standard input) instead of
    /// asking on the terminal.
    #[arg(long, value_name = "FILE")]
    pub pin_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct DeleteArgs {
    /// The credential ID, in base64, as `okctl fido credential list` shows.
    #[arg(value_name = "ID")]
    pub id: String,

    #[command(flatten)]
    pub pin: PinFileArgs,

    /// Delete without asking for confirmation.
    #[arg(short, long)]
    pub yes: bool,
}

#[derive(Debug, Args)]
pub struct SetArgs {
    /// Read the new PIN from FILE (`-` for standard input) instead of
    /// asking on the terminal.
    #[arg(long, value_name = "FILE")]
    pub new_pin_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct ChangeArgs {
    /// Read the current PIN from FILE (`-` for standard input) instead of
    /// asking on the terminal.
    #[arg(long, value_name = "FILE")]
    pub pin_file: Option<PathBuf>,

    /// Read the new PIN from FILE (`-` for standard input) instead of
    /// asking on the terminal.
    #[arg(long, value_name = "FILE")]
    pub new_pin_file: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct ResetArgs {
    /// Reset without asking the two questions first. There is no `-y`:
    /// a reset cannot be undone.
    #[arg(long)]
    pub yes_wipe_everything: bool,
}

pub fn run(args: FidoArgs) -> Result<ExitCode> {
    let device = choose_device(&list_devices()?, args.fido_device.as_deref())?;
    let path = device.path.clone();
    // Asked before the device is opened, so nothing waits on the answers.
    match &args.command {
        FidoCmd::Reset(reset) => confirm_reset(&path, reset.yes_wipe_everything)?,
        FidoCmd::Credential(
            CredentialCmd::List(pin) | CredentialCmd::Delete(DeleteArgs { pin, .. }),
        ) if pin.pin_file.is_none() && !TtyPin.available() => {
            bail!("no terminal to ask for the FIDO PIN on; pass --pin-file");
        }
        FidoCmd::Pin(PinCmd::Change(ChangeArgs {
            pin_file: Some(current),
            new_pin_file: Some(new),
        })) if current == Path::new("-") && new == Path::new("-") => {
            bail!("only one of --pin-file and --new-pin-file can be standard input");
        }
        _ => {}
    }
    let mut hid = CtapHid::new(HidapiTransport::open_fido_at(&path)?);
    run_on(&mut hid, &path, args.command).map_err(|e| hint(e, device.is_onlykey))
}

fn run_on<T: HidTransport>(hid: &mut CtapHid<T>, path: &str, cmd: FidoCmd) -> Result<ExitCode> {
    match cmd {
        FidoCmd::Wink => {
            wink_on(hid)?;
            eprintln!("okctl: asked {path} to wink");
            Ok(ExitCode::SUCCESS)
        }
        FidoCmd::Ping => {
            let took = ping_on(hid)?;
            println!("{path} answered a ping in {}", show_duration(took));
            Ok(ExitCode::SUCCESS)
        }
        FidoCmd::Rng { count } => {
            println!("{}", hex::encode(rng_on(hid, count)?));
            Ok(ExitCode::SUCCESS)
        }
        FidoCmd::Credential(CredentialCmd::List(args)) => {
            let credentials = with_pin_prompt(args.pin_file.as_deref(), |prompt| {
                list_on(hid, prompt, path)
            })?;
            if credentials.is_empty() {
                eprintln!("okctl: no resident credentials on {path}");
                return Ok(ExitCode::SUCCESS);
            }
            crate::print_lines(&credential_lines(&credentials))
        }
        FidoCmd::Credential(CredentialCmd::Delete(args)) => {
            let id = parse_credential_id(&args.id)?;
            let deleted = with_pin_prompt(args.pin.pin_file.as_deref(), |prompt| {
                delete_on(hid, prompt, path, &id, &mut |credential| {
                    crate::confirm(
                        &format!(
                            "Delete the resident credential for {} on {path}? It cannot be \
                             recovered.",
                            describe(credential)
                        ),
                        args.yes,
                        "left the credential as it was",
                    )
                })
            })?;
            println!("Deleted the resident credential for {}", describe(&deleted));
            Ok(ExitCode::SUCCESS)
        }
        FidoCmd::Pin(PinCmd::Set(args)) => {
            set_on(hid, &mut || new_pin(args.new_pin_file.as_deref()))?;
            println!("Set the FIDO PIN on {path}");
            Ok(ExitCode::SUCCESS)
        }
        FidoCmd::Pin(PinCmd::Change(args)) => {
            change_on(
                hid,
                &mut || current_pin(args.pin_file.as_deref()),
                &mut || new_pin(args.new_pin_file.as_deref()),
            )?;
            println!("Changed the FIDO PIN on {path}");
            Ok(ExitCode::SUCCESS)
        }
        FidoCmd::Reset(_) => {
            reset_on(hid, &|| {
                eprintln!("okctl: touch the security key to confirm the reset");
            })?;
            println!("Reset {path}: its FIDO credentials and PIN are gone");
            Ok(ExitCode::SUCCESS)
        }
    }
}

/// Pick the authenticator: the one at exactly `wanted`, else the one whose
/// path contains it, else the OnlyKey's FIDO interface. Never a guess
/// between several.
fn choose_device(entries: &[DeviceEntry], wanted: Option<&str>) -> Result<DeviceEntry> {
    let fido: Vec<&DeviceEntry> = entries
        .iter()
        .filter(|e| e.kind == DeviceKind::Fido)
        .collect();
    let attached = || {
        if fido.is_empty() {
            "none is attached".to_owned()
        } else {
            let paths: Vec<String> = fido.iter().map(|e| describe_device(e)).collect();
            format!("attached: {}", paths.join(", "))
        }
    };
    let matches: Vec<&DeviceEntry> = match wanted {
        Some(wanted) => {
            if let Some(exact) = fido.iter().find(|e| e.path == wanted) {
                return Ok((*exact).clone());
            }
            fido.iter()
                .copied()
                .filter(|e| e.path.contains(wanted))
                .collect()
        }
        None => fido.iter().copied().filter(|e| e.is_onlykey).collect(),
    };
    match (matches.as_slice(), wanted) {
        ([one], _) => Ok((*one).clone()),
        ([], Some(wanted)) => bail!(
            "no FIDO authenticator's path contains {wanted:?}; {}",
            attached()
        ),
        ([], None) => bail!(
            "no OnlyKey FIDO interface found; is the OnlyKey plugged in? Another authenticator \
             can be named with --fido-device ({})",
            attached()
        ),
        (_, Some(wanted)) => bail!(
            "several FIDO authenticators' paths contain {wanted:?}; name one with \
             --fido-device ({})",
            attached()
        ),
        (_, None) => bail!(
            "several OnlyKeys are attached; name one with --fido-device ({})",
            attached()
        ),
    }
}

fn describe_device(entry: &DeviceEntry) -> String {
    let what = if entry.is_onlykey {
        "OnlyKey".to_owned()
    } else {
        entry
            .product
            .clone()
            .unwrap_or_else(|| format!("{:04x}:{:04x}", entry.vendor_id, entry.product_id))
    };
    format!("{} ({what})", entry.path)
}

/// Say why an OnlyKey may not have answered.
fn hint(e: anyhow::Error, onlykey: bool) -> anyhow::Error {
    if onlykey && matches!(e.downcast_ref::<FidoError>(), Some(FidoError::Timeout)) {
        return e.context(
            "the OnlyKey answers FIDO requests only once it is unlocked, and not in config mode",
        );
    }
    e
}

fn show_duration(took: Duration) -> String {
    format!("{:.1} ms", took.as_secs_f64() * 1000.0)
}

fn wink_on<T: HidTransport>(hid: &mut CtapHid<T>) -> Result<()> {
    match hid.wink() {
        Err(FidoError::Unsupported) => bail!("this authenticator does not offer to wink"),
        result => Ok(result?),
    }
}

/// Ping with 32 random bytes; the round trip, once they came back unchanged.
fn ping_on<T: HidTransport>(hid: &mut CtapHid<T>) -> Result<Duration> {
    let mut data = [0u8; 32];
    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut data);
    Ok(hid.ping(&data)?)
}

fn rng_on<T: HidTransport>(hid: &mut CtapHid<T>, count: u8) -> Result<Vec<u8>> {
    match hid.random_bytes(count) {
        Err(FidoError::Unsupported) => bail!(
            "this authenticator has no random number command (it is a SoloKeys command, which \
             the OnlyKey also answers)"
        ),
        result => Ok(result?),
    }
}

/// A PIN token for credential management, asked through `prompt`.
fn credential_token<T: HidTransport>(
    hid: &mut CtapHid<T>,
    prompt: &dyn PinPrompt,
    action: String,
) -> Result<(Info, PinProtocol, Zeroizing<Vec<u8>>)> {
    let info = pin::get_info(hid)?;
    if credman::command_byte(&info).is_none() {
        bail!(
            "this authenticator has no credential management, so its resident credentials \
             cannot be listed or deleted"
        );
    }
    match info.client_pin {
        Some(true) => {}
        Some(false) => bail!(
            "credential management needs the FIDO PIN, and none is set; `okctl fido pin set` \
             sets one"
        ),
        None => bail!("this authenticator has no PIN, which credential management needs"),
    }
    let request = PinRequest {
        action,
        subject: None,
        retries: None,
        problem: None,
    };
    let permissions = pin::Permissions {
        bits: pin::PERMISSION_CREDENTIAL_MANAGEMENT,
        rp_id: None,
    };
    let (protocol, token) = pin::pin_token_interactive(hid, prompt, &request, permissions)?;
    Ok((info, protocol, token))
}

fn list_on<T: HidTransport>(
    hid: &mut CtapHid<T>,
    prompt: &dyn PinPrompt,
    path: &str,
) -> Result<Vec<ResidentCredential>> {
    let (info, protocol, token) = credential_token(
        hid,
        prompt,
        format!("list the resident credentials on {path}"),
    )?;
    Ok(credman::enumerate(hid, &info, protocol, &token)?)
}

/// Find the credential `id` among those listed, call `confirm` with it,
/// and delete it; returns it.
fn delete_on<T: HidTransport>(
    hid: &mut CtapHid<T>,
    prompt: &dyn PinPrompt,
    path: &str,
    id: &[u8],
    confirm: &mut dyn FnMut(&ResidentCredential) -> Result<()>,
) -> Result<ResidentCredential> {
    let (info, protocol, token) = credential_token(
        hid,
        prompt,
        format!("delete a resident credential on {path}"),
    )?;
    let credentials = credman::enumerate(hid, &info, protocol, &token)?;
    let Some(found) = credentials.into_iter().find(|c| c.credential_id == id) else {
        bail!(
            "{path} holds no resident credential with that ID; `okctl fido credential list` \
             lists them"
        );
    };
    confirm(&found)?;
    credman::delete_credential(hid, &info, protocol, &token, id)?;
    Ok(found)
}

/// One line per credential: relying party, user name and ID, in columns.
fn credential_lines(credentials: &[ResidentCredential]) -> Vec<String> {
    let user = |c: &ResidentCredential| c.user_name.clone().unwrap_or_else(|| "-".to_owned());
    let rp_width = credentials.iter().map(|c| c.rp_id.len()).max().unwrap_or(0);
    let user_width = credentials.iter().map(|c| user(c).len()).max().unwrap_or(0);
    credentials
        .iter()
        .map(|c| {
            format!(
                "{:<rp_width$}  {:<user_width$}  {}",
                c.rp_id,
                user(c),
                encode_credential_id(&c.credential_id)
            )
        })
        .collect()
}

fn describe(credential: &ResidentCredential) -> String {
    match &credential.user_name {
        Some(user) => format!("{user} at {}", credential.rp_id),
        None => credential.rp_id.clone(),
    }
}

fn encode_credential_id(id: &[u8]) -> String {
    use base64ct::Encoding;
    base64ct::Base64::encode_string(id)
}

/// A credential ID in base64, standard or URL-safe, padded or not.
fn parse_credential_id(text: &str) -> Result<Vec<u8>> {
    use base64ct::{Base64, Base64Unpadded, Base64Url, Base64UrlUnpadded, Encoding};
    let text = text.trim();
    let decoded = Base64::decode_vec(text)
        .or_else(|_| Base64Unpadded::decode_vec(text))
        .or_else(|_| Base64Url::decode_vec(text))
        .or_else(|_| Base64UrlUnpadded::decode_vec(text));
    match decoded {
        Ok(id) if !id.is_empty() => Ok(id),
        _ => bail!(
            "{text:?} is not a credential ID; give it in base64, as `okctl fido credential \
             list` shows it"
        ),
    }
}

/// Run `f` with a prompt for the FIDO PIN: the terminal, or the PIN in
/// `pin_file`, which is tried once.
fn with_pin_prompt<R>(
    pin_file: Option<&Path>,
    f: impl FnOnce(&dyn PinPrompt) -> Result<R>,
) -> Result<R> {
    let Some(file) = pin_file else {
        return f(&TtyPin);
    };
    let prompt = FilePin {
        pin: Mutex::new(Some(read_pin_file(file, "FIDO PIN")?)),
        wrong: Mutex::new(None),
    };
    let result = f(&prompt);
    match prompt.wrong.into_inner().unwrap_or_else(|p| p.into_inner()) {
        Some(retries) if result.is_err() => bail!(
            "the PIN in {} is wrong{}",
            file.display(),
            tries_left(retries)
        ),
        _ => result,
    }
}

fn tries_left(retries: Option<u8>) -> String {
    match retries {
        Some(1) => " (1 try left)".to_owned(),
        Some(n) => format!(" ({n} tries left)"),
        None => String::new(),
    }
}

/// The PIN from a file, once; asked again (after a wrong PIN) it records
/// the tries left and gives up.
struct FilePin {
    pin: Mutex<Option<Zeroizing<String>>>,
    wrong: Mutex<Option<Option<u8>>>,
}

impl PinPrompt for FilePin {
    fn pin(&self, request: &PinRequest) -> PinAnswer {
        let mut pin = self.pin.lock().unwrap_or_else(|p| p.into_inner());
        match pin.take() {
            Some(pin) => PinAnswer::Pin(pin),
            None => {
                *self.wrong.lock().unwrap_or_else(|p| p.into_inner()) = Some(request.retries);
                PinAnswer::Cancelled
            }
        }
    }
}

/// A PIN from `path` (`-` for standard input), without one trailing
/// newline, in NFC as CTAP2 wants it.
fn read_pin_file(path: &Path, what: &str) -> Result<Zeroizing<String>> {
    let mut text = crate::read_secret(path, what)?;
    crate::drop_trailing_newline(&mut text);
    Ok(nfc(&text))
}

/// The current PIN, from `file` or asked once on the terminal.
fn current_pin(file: Option<&Path>) -> Result<Zeroizing<String>> {
    if let Some(file) = file {
        return read_pin_file(file, "current PIN");
    }
    let pin = ask_terminal("Current FIDO PIN:", true)
        .ok_or_else(|| anyhow!("no terminal to ask for the current PIN on; pass --pin-file"))?;
    if pin.is_empty() {
        bail!("no PIN entered; the PIN is unchanged");
    }
    Ok(nfc(&pin))
}

/// The new PIN, from `file` or asked twice on the terminal; checked for
/// length before it is sent.
fn new_pin(file: Option<&Path>) -> Result<Zeroizing<String>> {
    let pin = match file {
        Some(file) => read_pin_file(file, "new PIN")?,
        None => {
            let no_terminal =
                || anyhow!("no terminal to ask for the new PIN on; pass --new-pin-file");
            let first =
                ask_terminal("New FIDO PIN (4 to 63 bytes):", true).ok_or_else(no_terminal)?;
            if first.is_empty() {
                bail!("no PIN entered; the PIN is unchanged");
            }
            let first = nfc(&first);
            check_new_pin(&first)?;
            let again = ask_terminal("The new FIDO PIN again:", true).ok_or_else(no_terminal)?;
            if *nfc(&again) != *first {
                bail!("the two PINs differ; the PIN is unchanged");
            }
            first
        }
    };
    check_new_pin(&pin)?;
    Ok(pin)
}

fn check_new_pin(pin: &str) -> Result<()> {
    if !pin::pin_length_ok(pin) {
        bail!(
            "a FIDO PIN is 4 to 63 bytes (and at least 4 characters); this one is {} bytes",
            pin.len()
        );
    }
    Ok(())
}

/// The PIN protocol to use, once `info` says the authenticator has PINs.
fn protocol_of(info: &Info) -> Result<PinProtocol> {
    if info.client_pin.is_none() {
        bail!("this authenticator does not support a PIN");
    }
    info.protocol()
        .ok_or_else(|| anyhow!("this authenticator offers no PIN protocol okctl speaks"))
}

/// Set the PIN `ask` gives, after checking that none is set.
fn set_on<T: HidTransport>(
    hid: &mut CtapHid<T>,
    ask: &mut dyn FnMut() -> Result<Zeroizing<String>>,
) -> Result<()> {
    let info = pin::get_info(hid)?;
    let protocol = protocol_of(&info)?;
    if info.client_pin == Some(true) {
        bail!("this authenticator already has a FIDO PIN; `okctl fido pin change` changes it");
    }
    let new = ask()?;
    pin::set_pin(hid, protocol, &new)?;
    Ok(())
}

/// Change the PIN from the one `ask_current` gives to the one `ask_new`
/// gives, after checking that there is one to change.
fn change_on<T: HidTransport>(
    hid: &mut CtapHid<T>,
    ask_current: &mut dyn FnMut() -> Result<Zeroizing<String>>,
    ask_new: &mut dyn FnMut() -> Result<Zeroizing<String>>,
) -> Result<()> {
    let info = pin::get_info(hid)?;
    let protocol = protocol_of(&info)?;
    if info.client_pin != Some(true) {
        bail!("this authenticator has no FIDO PIN yet; `okctl fido pin set` sets one");
    }
    match pin::retries(hid, protocol) {
        Ok(0) => return Err(FidoError::PinBlocked.into()),
        Ok(_) => {}
        Err(e) => tracing::debug!(error = %e, "cannot read PIN retries"),
    }
    let current = ask_current()?;
    let new = ask_new()?;
    if *current == *new {
        bail!("the new PIN is the same as the current one; the PIN is unchanged");
    }
    match pin::change_pin(hid, protocol, &current, &new) {
        Err(FidoError::PinInvalid) => {
            let left = pin::retries(hid, protocol).ok();
            bail!(
                "wrong current PIN{}; the PIN is unchanged",
                tries_left(left)
            )
        }
        result => Ok(result?),
    }
}

/// Warn what a reset wipes, and unless `yes`, ask twice.
fn confirm_reset(path: &str, yes: bool) -> Result<()> {
    eprintln!(
        "okctl: warning: resetting the FIDO authenticator at {path} wipes every FIDO credential \
         on it for good: its passkeys and resident SSH keys, and the keys behind every site and \
         `sk-` SSH key registered with it, which then stop working. Its FIDO PIN is removed \
         too. On an OnlyKey only the FIDO side is reset: the button slots, the RSA and ECC \
         keys and the OnlyKey's own PIN are kept."
    );
    eprintln!(
        "okctl: the authenticator then asks for a touch; many also accept a reset only within \
         seconds of being plugged in (an OnlyKey does not)."
    );
    if yes {
        return Ok(());
    }
    let no_terminal = || anyhow!("no terminal to confirm on; pass --yes-wipe-everything");
    let first = ask_terminal(
        &format!("Reset {path} and wipe every FIDO credential on it? [y/N]"),
        false,
    )
    .ok_or_else(no_terminal)?;
    if !matches!(first.trim(), "y" | "Y" | "yes" | "Yes" | "YES") {
        bail!("left the authenticator as it was");
    }
    let second = ask_terminal("Type `wipe` to go ahead:", false).ok_or_else(no_terminal)?;
    if second.trim() != "wipe" {
        bail!("left the authenticator as it was");
    }
    Ok(())
}

fn reset_on<T: HidTransport>(hid: &mut CtapHid<T>, on_presence: &dyn Fn()) -> Result<()> {
    match ctap::reset(hid, on_presence) {
        Err(FidoError::Ctap(ctap::NOT_ALLOWED)) => bail!(
            "the authenticator refused the reset: it takes one only within a few seconds of \
             being plugged in. Unplug it, plug it back in, and run `okctl fido reset \
             --yes-wipe-everything` straight away"
        ),
        Err(FidoError::Denied) => {
            bail!("the authenticator was not touched in time; nothing was reset")
        }
        result => Ok(result?),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Cli, Cmd};
    use clap::Parser;
    use onlykey_agent::challenge::RecordingPin;
    use onlykey_agent::fido::fake::FakeFido;

    fn fake() -> FakeFido {
        FakeFido::new(&[0x42; 32], "ssh:okctl-test", &[9, 8, 7], 0x01)
    }

    fn resident() -> FakeFido {
        fake().with_pin("1234", 8, &[1]).resident("openssh", 1)
    }

    fn entry(path: &str, is_onlykey: bool, kind: DeviceKind) -> DeviceEntry {
        DeviceEntry {
            kind,
            path: path.to_owned(),
            vendor_id: if is_onlykey { 0x1d50 } else { 0x1050 },
            product_id: if is_onlykey { 0x60fc } else { 0x0407 },
            manufacturer: None,
            product: (!is_onlykey).then(|| "YubiKey".to_owned()),
            is_onlykey,
        }
    }

    fn owned(pin: &str) -> Zeroizing<String> {
        Zeroizing::new(pin.to_owned())
    }

    #[test]
    fn the_onlykey_is_chosen_by_default_and_never_a_guess() {
        let onlykey = entry("/dev/hidraw3", true, DeviceKind::Fido);
        let command = entry("/dev/hidraw2", true, DeviceKind::OnlyKey);
        let yubikey = entry("/dev/hidraw13", false, DeviceKind::Fido);
        let all = [command.clone(), onlykey.clone(), yubikey.clone()];
        assert_eq!(choose_device(&all, None).unwrap(), onlykey);
        // A full path wins over the paths that contain it.
        assert_eq!(choose_device(&all, Some("/dev/hidraw3")).unwrap(), onlykey);
        assert_eq!(choose_device(&all, Some("raw13")).unwrap(), yubikey);
        let several = choose_device(&all, Some("/dev/hidraw"))
            .unwrap_err()
            .to_string();
        assert!(several.contains("several"), "{several}");
        // The command interface is no FIDO authenticator.
        assert!(choose_device(&all, Some("hidraw2")).is_err());
        // Without an OnlyKey, another authenticator is not picked for it.
        let none = choose_device(std::slice::from_ref(&yubikey), None)
            .unwrap_err()
            .to_string();
        assert!(
            none.contains("--fido-device") && none.contains("YubiKey"),
            "{none}"
        );
        let two = [
            onlykey.clone(),
            entry("/dev/hidraw7", true, DeviceKind::Fido),
        ];
        assert!(
            choose_device(&two, None)
                .unwrap_err()
                .to_string()
                .contains("several")
        );
    }

    #[test]
    fn wink_ping_and_rng() {
        let mut hid = CtapHid::new(fake());
        wink_on(&mut hid).unwrap();
        assert_eq!(hid.transport().winks(), 1);
        ping_on(&mut hid).unwrap();
        assert_eq!(rng_on(&mut hid, 255).unwrap().len(), 255);
        let mut hid = CtapHid::new(fake().without_wink().without_rng());
        assert!(wink_on(&mut hid).unwrap_err().to_string().contains("wink"));
        assert!(
            rng_on(&mut hid, 8)
                .unwrap_err()
                .to_string()
                .contains("random")
        );
    }

    #[test]
    fn credentials_are_listed_in_columns() {
        let mut hid = CtapHid::new(resident());
        let prompt = RecordingPin::new(&["1234"]);
        let credentials = list_on(&mut hid, &prompt, "/dev/hidraw3").unwrap();
        assert_eq!(
            credential_lines(&credentials),
            ["ssh:okctl-test  openssh  CQgH"]
        );
        let asked = prompt.requests.lock().unwrap();
        assert_eq!(asked.len(), 1);
        assert!(
            asked[0]
                .message()
                .contains("list the resident credentials on /dev/hidraw3")
        );
    }

    #[test]
    fn listing_needs_a_pin_set() {
        let mut hid = CtapHid::new(fake().with_pin_unset(&[1]).resident("openssh", 1));
        let prompt = RecordingPin::new(&[]);
        let error = list_on(&mut hid, &prompt, "x").unwrap_err().to_string();
        assert!(error.contains("okctl fido pin set"), "{error}");
        assert!(prompt.requests.lock().unwrap().is_empty());
    }

    #[test]
    fn a_wrong_pin_from_a_file_is_tried_once() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pin");
        std::fs::write(&file, "0000\n").unwrap();
        let mut hid = CtapHid::new(resident());
        let error = with_pin_prompt(Some(&file), |prompt| list_on(&mut hid, prompt, "x"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("is wrong (7 tries left)"), "{error}");
        assert_eq!(hid.transport().pin_retries(), Some(7));
        std::fs::write(&file, "1234\n").unwrap();
        let listed = with_pin_prompt(Some(&file), |prompt| list_on(&mut hid, prompt, "x")).unwrap();
        assert_eq!(listed.len(), 1);
    }

    #[test]
    fn a_credential_is_deleted_once_confirmed() {
        let id = parse_credential_id("CQgH").unwrap();
        assert_eq!(id, [9, 8, 7]);
        // Refused at the question: nothing is deleted.
        let mut hid = CtapHid::new(resident());
        let refused = delete_on(
            &mut hid,
            &RecordingPin::new(&["1234"]),
            "x",
            &id,
            &mut |_| bail!("left the credential as it was"),
        );
        assert!(refused.is_err());
        assert!(!hid.transport().credential_gone());
        // Confirmed: deleted, and the question named it.
        let mut asked = Vec::new();
        let deleted = delete_on(
            &mut hid,
            &RecordingPin::new(&["1234"]),
            "x",
            &id,
            &mut |c| {
                asked.push(describe(c));
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(asked, ["openssh at ssh:okctl-test"]);
        assert_eq!(deleted.credential_id, id);
        assert!(hid.transport().credential_gone());
    }

    #[test]
    fn an_unknown_credential_is_not_asked_about() {
        let mut hid = CtapHid::new(resident());
        let error = delete_on(
            &mut hid,
            &RecordingPin::new(&["1234"]),
            "x",
            &[1],
            &mut |_| panic!("asked to confirm a credential that is not there"),
        )
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("no resident credential with that ID"),
            "{error}"
        );
    }

    #[test]
    fn credential_ids_are_base64_of_either_alphabet() {
        assert_eq!(parse_credential_id("+/8=").unwrap(), [0xfb, 0xff]);
        assert_eq!(parse_credential_id("-_8").unwrap(), [0xfb, 0xff]);
        assert_eq!(encode_credential_id(&[0xfb, 0xff]), "+/8=");
        assert!(parse_credential_id("not base64!").is_err());
        assert!(parse_credential_id("").is_err());
    }

    #[test]
    fn a_pin_is_set_only_when_there_is_none() {
        let mut hid = CtapHid::new(fake().with_pin_unset(&[1]));
        set_on(&mut hid, &mut || Ok(owned("4321"))).unwrap();
        assert_eq!(hid.transport().current_pin(), Some("4321"));
        let error = set_on(&mut hid, &mut || panic!("asked for a PIN"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("okctl fido pin change"), "{error}");
        let mut hid = CtapHid::new(fake());
        let error = set_on(&mut hid, &mut || panic!("asked for a PIN"))
            .unwrap_err()
            .to_string();
        assert!(error.contains("does not support a PIN"), "{error}");
    }

    #[test]
    fn a_pin_is_changed_with_the_current_one() {
        for protocols in [&[1u8][..], &[2]] {
            let mut hid = CtapHid::new(fake().with_pin("1234", 8, protocols));
            change_on(&mut hid, &mut || Ok(owned("1234")), &mut || {
                Ok(owned("new pin"))
            })
            .unwrap();
            assert_eq!(hid.transport().current_pin(), Some("new pin"));
        }
        let mut hid = CtapHid::new(fake().with_pin("1234", 8, &[1]));
        let error = change_on(&mut hid, &mut || Ok(owned("0000")), &mut || {
            Ok(owned("5678"))
        })
        .unwrap_err()
        .to_string();
        assert!(
            error.contains("wrong current PIN (7 tries left)"),
            "{error}"
        );
        assert_eq!(hid.transport().current_pin(), Some("1234"));
        let error = change_on(&mut hid, &mut || Ok(owned("1234")), &mut || {
            Ok(owned("1234"))
        })
        .unwrap_err()
        .to_string();
        assert!(error.contains("the same"), "{error}");
        let mut hid = CtapHid::new(fake().with_pin_unset(&[1]));
        let error = change_on(&mut hid, &mut || panic!(), &mut || panic!())
            .unwrap_err()
            .to_string();
        assert!(error.contains("okctl fido pin set"), "{error}");
    }

    #[test]
    fn new_pins_from_files_are_checked() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("pin");
        std::fs::write(&file, "123\n").unwrap();
        assert!(
            new_pin(Some(&file))
                .unwrap_err()
                .to_string()
                .contains("4 to 63")
        );
        std::fs::write(&file, "x".repeat(64)).unwrap();
        assert!(new_pin(Some(&file)).is_err());
        // NFC: "e" and a combining acute accent is "é".
        std::fs::write(&file, "cafe\u{301}\r\n").unwrap();
        assert_eq!(&*new_pin(Some(&file)).unwrap(), "café");
    }

    #[test]
    fn a_reset_wipes_after_a_touch() {
        let mut hid = CtapHid::new(resident().with_touch());
        let touches = std::cell::Cell::new(0);
        reset_on(&mut hid, &|| touches.set(touches.get() + 1)).unwrap();
        assert_eq!(touches.get(), 1);
        assert_eq!(hid.transport().resets(), 1);
        assert!(hid.transport().credential_gone());
        assert_eq!(hid.transport().current_pin(), None);
        let mut hid = CtapHid::new(resident().refusing_reset());
        let error = reset_on(&mut hid, &|| {}).unwrap_err().to_string();
        assert!(error.contains("plugged in"), "{error}");
        assert_eq!(hid.transport().resets(), 0);
    }

    /// `-y` alone does not reset; only the long flag skips the questions.
    #[test]
    fn reset_has_no_short_yes() {
        assert!(Cli::try_parse_from(["okctl", "fido", "reset", "-y"]).is_err());
        assert!(Cli::try_parse_from(["okctl", "fido", "reset", "--yes"]).is_err());
        let cli = Cli::try_parse_from(["okctl", "fido", "reset", "--yes-wipe-everything"]).unwrap();
        let Cmd::Fido(FidoArgs {
            command: FidoCmd::Reset(args),
            ..
        }) = cli.command
        else {
            panic!("expected fido reset");
        };
        assert!(args.yes_wipe_everything);
    }

    #[test]
    fn the_device_option_goes_anywhere_and_pins_never_on_the_command_line() {
        let cli = Cli::try_parse_from([
            "okctl",
            "fido",
            "credential",
            "list",
            "--fido-device",
            "hidraw9",
        ])
        .unwrap();
        let Cmd::Fido(args) = cli.command else {
            panic!("expected fido");
        };
        assert_eq!(args.fido_device.as_deref(), Some("hidraw9"));
        assert!(Cli::try_parse_from(["okctl", "fido", "pin", "set", "1234"]).is_err());
        assert!(Cli::try_parse_from(["okctl", "fido", "pin", "change", "--pin", "1"]).is_err());
        assert!(Cli::try_parse_from(["okctl", "fido", "rng", "--count", "0"]).is_err());
        assert!(Cli::try_parse_from(["okctl", "fido", "rng", "--count", "256"]).is_err());
    }
}

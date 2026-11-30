//! Moving 64-byte reports to and from the device.
//!
//! [`HidTransport`] is the seam between the protocol logic and the USB stack:
//! [`HidapiTransport`] talks to real hardware, and `fake::ScriptedTransport`
//! (with the `test-util` feature) replays a scripted exchange in tests.
//! With the `sim-socket` feature, `HidapiTransport` can also reach the
//! OnlyKey simulator's socket backend instead of hidapi (see
//! `sim_socket`), for the simulator tests on macOS.

use crate::protocol::{REPORT_SIZE, Report};
use hidapi::{DeviceInfo, HidApi, HidDevice, HidError};
use std::sync::{Mutex, OnceLock};
use std::time::Duration;
use thiserror::Error;

#[cfg(all(feature = "sim-socket", unix))]
mod sim_socket;
#[cfg(all(feature = "sim-socket", unix))]
pub use sim_socket::SOCKET_ENV as SIM_SOCKET_ENV;

/// USB vendor/product pairs an OnlyKey may present.
pub const USB_IDS: [(u16, u16); 2] = [(0x1D50, 0x60FC), (0x16C0, 0x0486)];
/// USB vendor/product pair of the OnlyKey's bootloader, which takes
/// firmware updates; the OnlyKey app looks for it under these ids.
pub const BOOTLOADER_USB_ID: (u16, u16) = (0x0000, 0xB001);
/// Serial string of the original OnlyKey (the DUO reports a different one).
pub const ORIGINAL_SERIAL: &str = "1000000000";
/// Vendor HID usage page of the OnlyKey command interface.
pub const COMMAND_USAGE_PAGE: u16 = 0xFFAB;
/// USB interface number of the command interface on the original OnlyKey,
/// used when the usage page is not reported.
pub const COMMAND_INTERFACE: i32 = 2;
/// HID usage page of the FIDO/U2F authenticator interface (CTAPHID).
pub const FIDO_USAGE_PAGE: u16 = 0xF1D0;
/// HID usage of the FIDO/U2F authenticator interface.
pub const FIDO_USAGE: u16 = 0x01;
/// USB interface number of the keyboard interface on the original OnlyKey,
/// which carries the YubiKey-style feature reports.
pub const KEYBOARD_INTERFACE: i32 = 0;
/// HID usage page and usage of a keyboard (Generic Desktop, Keyboard).
const KEYBOARD_USAGE: (u16, u16) = (0x0001, 0x0006);
/// Size of the keyboard interface's feature report, which has no report ID.
pub const FEATURE_REPORT_SIZE: usize = 8;

/// One feature report on the keyboard interface.
pub type FeatureReport = [u8; FEATURE_REPORT_SIZE];

#[cfg(target_os = "linux")]
const PERMISSION_HINT: &str =
    "install the OnlyKey udev rule (49-onlykey.rules) and replug the device";
#[cfg(windows)]
const PERMISSION_HINT: &str = "check that no other program has it open; \
    Windows lets only an elevated (administrator) process open a FIDO security key directly";
#[cfg(not(any(target_os = "linux", windows)))]
const PERMISSION_HINT: &str = "check that no other program has the OnlyKey open";

// Windows hides FIDO security keys from unelevated processes, so a missing
// key there reads as absent rather than as permission denied.
#[cfg(windows)]
pub(crate) const NO_FIDO_HINT: &str = "is one plugged in, and is this running as administrator? \
    Windows shows FIDO security keys only to elevated processes";
#[cfg(not(windows))]
pub(crate) const NO_FIDO_HINT: &str = "is one plugged in?";

#[derive(Debug, Error)]
pub enum TransportError {
    #[error("no OnlyKey found; is it plugged in?")]
    NotFound,
    #[error("no FIDO security key found; {NO_FIDO_HINT}")]
    NoDevice,
    #[error("permission denied opening {path}; {PERMISSION_HINT}")]
    PermissionDenied { path: String },
    #[error("USB HID error: {0}")]
    Hid(#[from] HidError),
    #[error("short write: {0} of {REPORT_SIZE} bytes")]
    ShortWrite(usize),
    #[error("cannot reach the OnlyKey's keyboard interface, which this needs")]
    NoKeyboardInterface,
    #[error("several OnlyKeys are attached; unplug all but one for this")]
    SeveralKeyboardInterfaces,
    #[error("short feature report: {0} of {FEATURE_REPORT_SIZE} bytes")]
    ShortFeature(usize),
}

impl TransportError {
    /// Whether waiting and trying again could help.
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            TransportError::NotFound | TransportError::NoDevice | TransportError::Hid(_)
        )
    }
}

/// A channel carrying whole HID reports.
pub trait HidTransport: Send {
    /// Send one report; must write all 64 bytes.
    fn write_report(&mut self, report: &Report) -> Result<(), TransportError>;
    /// Wait up to `timeout` for one report. `None` on timeout or on a report
    /// that is not exactly 64 bytes.
    fn read_report(&mut self, timeout: Duration) -> Result<Option<Report>, TransportError>;

    /// A name that stays the same while the device stays attached, such as
    /// its HID path; `None` when there is none. It keys state kept per
    /// device, such as a cached PIN token.
    fn id(&self) -> Option<String> {
        None
    }

    /// Send one feature report to the token's keyboard interface, where the
    /// firmware takes YubiKey-style configuration. Transports without one
    /// refuse with [`TransportError::NoKeyboardInterface`].
    fn write_feature(&mut self, report: &FeatureReport) -> Result<(), TransportError> {
        let _ = report;
        Err(TransportError::NoKeyboardInterface)
    }

    /// Read the keyboard interface's feature report, the YubiKey-style
    /// status: byte 4 counts completed writes, and byte 7 has bit 0x80 set
    /// while a write is pending.
    fn read_feature(&mut self) -> Result<FeatureReport, TransportError> {
        Err(TransportError::NoKeyboardInterface)
    }
}

impl HidTransport for Box<dyn HidTransport> {
    fn write_report(&mut self, report: &Report) -> Result<(), TransportError> {
        (**self).write_report(report)
    }

    fn read_report(&mut self, timeout: Duration) -> Result<Option<Report>, TransportError> {
        (**self).read_report(timeout)
    }

    fn id(&self) -> Option<String> {
        (**self).id()
    }

    fn write_feature(&mut self, report: &FeatureReport) -> Result<(), TransportError> {
        (**self).write_feature(report)
    }

    fn read_feature(&mut self) -> Result<FeatureReport, TransportError> {
        (**self).read_feature()
    }
}

fn hid_api() -> &'static Mutex<HidApi> {
    static API: OnceLock<Mutex<HidApi>> = OnceLock::new();
    API.get_or_init(|| Mutex::new(HidApi::new().expect("hidapi initialises")))
}

/// What an enumerated HID interface is to okagent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceKind {
    /// An original OnlyKey's command interface.
    OnlyKey,
    /// A FIDO authenticator's CTAPHID interface (the OnlyKey has one too).
    Fido,
}

/// An attached interface found by [`list_devices`], described from the
/// enumeration alone: nothing is opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceEntry {
    pub kind: DeviceKind,
    pub path: String,
    pub vendor_id: u16,
    pub product_id: u16,
    pub manufacturer: Option<String>,
    pub product: Option<String>,
    /// Whether the interface belongs to an OnlyKey (by USB vendor/product).
    pub is_onlykey: bool,
}

/// Classify an interface from its USB ids, serial string, top-level usage
/// and interface number; `None` for interfaces okagent does not use.
fn classify(
    usb_id: (u16, u16),
    serial: Option<&str>,
    (usage_page, usage): (u16, u16),
    interface: i32,
) -> Option<DeviceKind> {
    if USB_IDS.contains(&usb_id)
        && serial == Some(ORIGINAL_SERIAL)
        && (usage_page == COMMAND_USAGE_PAGE || interface == COMMAND_INTERFACE)
    {
        Some(DeviceKind::OnlyKey)
    } else if usage_page == FIDO_USAGE_PAGE && usage == FIDO_USAGE {
        Some(DeviceKind::Fido)
    } else {
        None
    }
}

fn classify_info(info: &DeviceInfo) -> Option<DeviceKind> {
    classify(
        (info.vendor_id(), info.product_id()),
        info.serial_number(),
        (info.usage_page(), info.usage()),
        info.interface_number(),
    )
}

/// Whether an enumerated HID interface is an original OnlyKey's command channel.
fn is_command_interface(info: &DeviceInfo) -> bool {
    classify_info(info) == Some(DeviceKind::OnlyKey)
}

/// Whether an interface is an original OnlyKey's keyboard, from its USB ids,
/// serial string, top-level usage and interface number.
fn is_keyboard(
    usb_id: (u16, u16),
    serial: Option<&str>,
    usage: (u16, u16),
    interface: i32,
) -> bool {
    USB_IDS.contains(&usb_id)
        && serial == Some(ORIGINAL_SERIAL)
        && (usage == KEYBOARD_USAGE || (usage == (0, 0) && interface == KEYBOARD_INTERFACE))
}

fn is_keyboard_interface(info: &DeviceInfo) -> bool {
    is_keyboard(
        (info.vendor_id(), info.product_id()),
        info.serial_number(),
        (info.usage_page(), info.usage()),
        info.interface_number(),
    )
}

/// Every attached OnlyKey command interface and FIDO authenticator, in path
/// order. Devices are only enumerated, never opened, so this works without
/// permission to use them.
pub fn list_devices() -> Result<Vec<DeviceEntry>, TransportError> {
    #[cfg(all(feature = "sim-socket", unix))]
    if let Some(socket) = sim_socket::socket() {
        if !sim_socket::present(&socket) {
            return Ok(Vec::new());
        }
        let entry = |kind, iface| DeviceEntry {
            kind,
            path: sim_socket::path(&socket, iface),
            vendor_id: USB_IDS[0].0,
            product_id: USB_IDS[0].1,
            manufacturer: Some("CRYPTOTRUST".into()),
            product: Some("ONLYKEY (simulator)".into()),
            is_onlykey: true,
        };
        return Ok(vec![
            entry(DeviceKind::OnlyKey, sim_socket::ONLYKEY),
            entry(DeviceKind::Fido, sim_socket::FIDO),
        ]);
    }
    let api = HidapiTransport::refreshed_api()?;
    let entries = HidapiTransport::candidates(&api, |d| classify_info(d).is_some())
        .into_iter()
        .filter_map(|info| {
            let kind = classify_info(info)?;
            let usb_id = (info.vendor_id(), info.product_id());
            Some(DeviceEntry {
                kind,
                path: info.path().to_string_lossy().into_owned(),
                vendor_id: usb_id.0,
                product_id: usb_id.1,
                manufacturer: info.manufacturer_string().map(str::to_owned),
                product: info.product_string().map(str::to_owned),
                is_onlykey: USB_IDS.contains(&usb_id),
            })
        })
        .collect();
    Ok(entries)
}

/// Whether an enumerated HID interface belongs to an OnlyKey bootloader.
fn is_bootloader(info: &DeviceInfo) -> bool {
    (info.vendor_id(), info.product_id()) == BOOTLOADER_USB_ID
}

/// What choosing a bootloader interface needs to know of one.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BootloaderInterface {
    path: String,
    /// The USB serial string; empty when the device reports none.
    serial: String,
    /// The USB interface number, -1 when unknown.
    interface: i32,
}

impl BootloaderInterface {
    fn of(info: &DeviceInfo) -> Self {
        BootloaderInterface {
            path: info.path().to_string_lossy().into_owned(),
            serial: info.serial_number().unwrap_or_default().to_owned(),
            interface: info.interface_number(),
        }
    }
}

/// The interface to load each attached bootloader through, one per USB
/// device, in path order.
///
/// hidapi lists every HID interface of a device apart, and on Linux their
/// paths (`/dev/hidrawN`) do not show which device they belong to. So
/// interfaces are grouped by serial string, and within a group each
/// interface number counts once per device: two interfaces numbered 0 are
/// two bootloaders, interfaces 0 and 1 are one. Of each device the
/// lowest-numbered interface is chosen, the one the OnlyKey app opens: it
/// takes the first interface under the bootloader's USB ids, whatever its
/// usage page.
fn choose_bootloaders(mut interfaces: Vec<BootloaderInterface>) -> Vec<BootloaderInterface> {
    interfaces
        .sort_by(|a, b| (&a.serial, a.interface, &a.path).cmp(&(&b.serial, b.interface, &b.path)));
    let mut chosen = Vec::new();
    for group in interfaces.chunk_by(|a, b| a.serial == b.serial) {
        let devices = group
            .chunk_by(|a, b| a.interface == b.interface)
            .map(<[_]>::len)
            .max()
            .unwrap_or(0);
        // The lowest-numbered interface of each device comes first; should
        // a device lack it, the next ones stand in.
        chosen.extend(group.iter().take(devices).cloned());
    }
    chosen.sort_by(|a, b| a.path.cmp(&b.path));
    chosen
}

/// Whether an enumerated HID interface is a FIDO authenticator to sign with:
/// one whose path contains `wanted`, or else any but an OnlyKey.
fn is_fido_candidate(
    usb_id: (u16, u16),
    (usage_page, usage): (u16, u16),
    path: &str,
    wanted: Option<&str>,
) -> bool {
    usage_page == FIDO_USAGE_PAGE
        && usage == FIDO_USAGE
        && match wanted {
            Some(wanted) => path.contains(wanted),
            None => !USB_IDS.contains(&usb_id),
        }
}

/// Whether an enumerated HID interface is an OnlyKey's own FIDO interface,
/// the fallback when no other authenticator is attached.
fn is_onlykey_fido(usb_id: (u16, u16), (usage_page, usage): (u16, u16)) -> bool {
    usage_page == FIDO_USAGE_PAGE && usage == FIDO_USAGE && USB_IDS.contains(&usb_id)
}

/// A real OnlyKey reached through hidapi (or, with the `sim-socket`
/// feature and `ONLYKEY_SIM_SOCKET` set, the simulator's socket).
pub struct HidapiTransport {
    device: Device,
    path: String,
}

enum Device {
    Hid {
        device: HidDevice,
        /// The same token's keyboard interface, opened on first use.
        keyboard: Option<HidDevice>,
    },
    #[cfg(all(feature = "sim-socket", unix))]
    Sim(sim_socket::SimSocket),
}

impl HidapiTransport {
    /// Enumerate and open the attached OnlyKey's command interface.
    pub fn open() -> Result<Self, TransportError> {
        #[cfg(all(feature = "sim-socket", unix))]
        if let Some(socket) = sim_socket::socket() {
            return Self::open_sim(&socket, sim_socket::ONLYKEY);
        }
        Self::open_with("OnlyKey", is_command_interface, TransportError::NotFound)
    }

    /// Open the attached OnlyKey bootloader, or `None` if there is none.
    /// Of its interfaces this takes the one the OnlyKey app takes, the
    /// first (see [`HidapiTransport::bootloader_paths`]).
    pub fn open_bootloader() -> Result<Option<Self>, TransportError> {
        #[cfg(all(feature = "sim-socket", unix))]
        if sim_socket::socket().is_some() {
            return Ok(None); // the simulator has no bootloader
        }
        let api = Self::refreshed_api()?;
        let candidates = Self::candidates(&api, is_bootloader);
        let chosen = choose_bootloaders(
            candidates
                .iter()
                .map(|info| BootloaderInterface::of(info))
                .collect(),
        );
        let Some(first) = chosen.first() else {
            return Ok(None);
        };
        if chosen.len() > 1 {
            tracing::warn!(count = chosen.len(), chosen = %first.path, "several OnlyKey bootloaders attached");
        }
        let info = candidates
            .iter()
            .find(|info| info.path().to_string_lossy() == first.path)
            .expect("chosen from the candidates");
        Self::open_info(&api, info, "OnlyKey bootloader").map(Some)
    }

    /// The path of each attached OnlyKey bootloader, one per USB device
    /// however many HID interfaces it has: the interface
    /// [`HidapiTransport::open_bootloader`] opens. Nothing is opened.
    pub fn bootloader_paths() -> Result<Vec<String>, TransportError> {
        #[cfg(all(feature = "sim-socket", unix))]
        if sim_socket::socket().is_some() {
            return Ok(Vec::new());
        }
        let api = Self::refreshed_api()?;
        let interfaces = Self::candidates(&api, is_bootloader)
            .into_iter()
            .map(BootloaderInterface::of)
            .collect();
        Ok(choose_bootloaders(interfaces)
            .into_iter()
            .map(|b| b.path)
            .collect())
    }

    /// Enumerate and open every attached FIDO security key's CTAPHID
    /// interface, in path order.
    ///
    /// `device` is an optional path substring to narrow the choice; without
    /// it the caller asks each device which one holds its credential. The
    /// OnlyKey's own FIDO interface is skipped unless `device` names it or no
    /// other authenticator is attached, so the token that serves the agent's
    /// other keys is not picked by accident alongside a separate key.
    /// Interfaces that cannot be opened are skipped with a warning; if none
    /// opens, the first error is returned.
    pub fn open_all_fido(device: Option<&str>) -> Result<Vec<Self>, TransportError> {
        #[cfg(all(feature = "sim-socket", unix))]
        if let Some(socket) = sim_socket::socket() {
            let path = sim_socket::path(&socket, sim_socket::FIDO);
            if device.is_some_and(|wanted| !path.contains(wanted)) {
                return Err(TransportError::NoDevice);
            }
            return Ok(vec![Self::open_sim(&socket, sim_socket::FIDO)?]);
        }
        let named = device.is_some();
        let device = device.map(str::to_owned);
        let filter = move |info: &DeviceInfo| {
            is_fido_candidate(
                (info.vendor_id(), info.product_id()),
                (info.usage_page(), info.usage()),
                &info.path().to_string_lossy(),
                device.as_deref(),
            )
        };
        let api = Self::refreshed_api()?;
        let mut candidates = Self::candidates(&api, filter);
        if candidates.is_empty() && !named {
            candidates = Self::candidates(&api, |info| {
                is_onlykey_fido(
                    (info.vendor_id(), info.product_id()),
                    (info.usage_page(), info.usage()),
                )
            });
            if !candidates.is_empty() {
                tracing::debug!("no other FIDO security key attached; using the OnlyKey's own");
            }
        }
        let mut opened = Vec::new();
        let mut first_error = None;
        for info in candidates {
            match Self::open_info(&api, info, "FIDO security key") {
                Ok(transport) => opened.push(transport),
                Err(e) => {
                    tracing::warn!(path = %info.path().to_string_lossy(), error = %e, "cannot open FIDO security key");
                    first_error.get_or_insert(e);
                }
            }
        }
        if opened.is_empty() {
            return Err(first_error.unwrap_or(TransportError::NoDevice));
        }
        Ok(opened)
    }

    /// Open the FIDO interface at exactly `path`, as [`list_devices`] gives
    /// it; [`TransportError::NoDevice`] when none is there.
    pub fn open_fido_at(path: &str) -> Result<Self, TransportError> {
        #[cfg(all(feature = "sim-socket", unix))]
        if let Some(socket) = sim_socket::socket() {
            if path != sim_socket::path(&socket, sim_socket::FIDO) {
                return Err(TransportError::NoDevice);
            }
            return Self::open_sim(&socket, sim_socket::FIDO);
        }
        let api = Self::refreshed_api()?;
        let candidates = Self::candidates(&api, |info| {
            info.usage_page() == FIDO_USAGE_PAGE
                && info.usage() == FIDO_USAGE
                && info.path().to_string_lossy() == path
        });
        let Some(info) = candidates.first() else {
            return Err(TransportError::NoDevice);
        };
        Self::open_info(&api, info, "FIDO security key")
    }

    #[cfg(all(feature = "sim-socket", unix))]
    fn open_sim(socket: &std::path::Path, iface: u8) -> Result<Self, TransportError> {
        Ok(HidapiTransport {
            device: Device::Sim(sim_socket::SimSocket::connect(socket, iface)?),
            path: sim_socket::path(socket, iface),
        })
    }

    /// Open the first enumerated interface matching `filter`.
    fn open_with(
        label: &str,
        filter: impl Fn(&DeviceInfo) -> bool,
        missing: TransportError,
    ) -> Result<Self, TransportError> {
        let api = Self::refreshed_api()?;
        let candidates = Self::candidates(&api, filter);
        let Some(info) = candidates.first() else {
            return Err(missing);
        };
        if candidates.len() > 1 {
            tracing::warn!(count = candidates.len(), chosen = %info.path().to_string_lossy(), "several {label} interfaces matched");
        }
        Self::open_info(&api, info, label)
    }

    fn refreshed_api() -> Result<std::sync::MutexGuard<'static, HidApi>, TransportError> {
        let mut api = hid_api().lock().unwrap_or_else(|p| p.into_inner());
        api.refresh_devices()?;
        Ok(api)
    }

    /// The interfaces matching `filter`, sorted and one per path.
    fn candidates(api: &HidApi, filter: impl Fn(&DeviceInfo) -> bool) -> Vec<&DeviceInfo> {
        let mut candidates: Vec<&DeviceInfo> = api.device_list().filter(|d| filter(d)).collect();
        candidates.sort_by_key(|d| d.path().to_bytes().to_vec());
        // macOS lists a device once per top-level usage, all with one path.
        candidates.dedup_by_key(|d| d.path().to_bytes().to_vec());
        candidates
    }

    fn open_info(api: &HidApi, info: &DeviceInfo, label: &str) -> Result<Self, TransportError> {
        Ok(HidapiTransport {
            device: Device::Hid {
                device: Self::open_device(api, info, label)?,
                keyboard: None,
            },
            path: info.path().to_string_lossy().into_owned(),
        })
    }

    fn open_device(
        api: &HidApi,
        info: &DeviceInfo,
        label: &str,
    ) -> Result<HidDevice, TransportError> {
        let path = info.path().to_string_lossy().into_owned();
        let device = match info.open_device(api) {
            Ok(device) => device,
            Err(HidError::IoError { error })
                if error.kind() == std::io::ErrorKind::PermissionDenied =>
            {
                return Err(TransportError::PermissionDenied { path });
            }
            // hidapi reports Windows errors as text: "CreateFile: (0x00000005) Access is denied."
            #[cfg(windows)]
            Err(HidError::HidApiError { message }) if message.contains("(0x00000005)") => {
                return Err(TransportError::PermissionDenied { path });
            }
            Err(e) => return Err(e.into()),
        };
        device.set_blocking_mode(true)?;
        tracing::debug!(%path, "opened {label}");
        Ok(device)
    }

    pub fn path(&self) -> &str {
        &self.path
    }

    /// The keyboard interface, opened the first time it is needed. Nothing
    /// enumerated ties it to the command interface already open, so it is
    /// opened only while a single OnlyKey is attached, never guessed among
    /// several.
    fn keyboard(keyboard: &mut Option<HidDevice>) -> Result<&HidDevice, TransportError> {
        if keyboard.is_none() {
            let api = Self::refreshed_api()?;
            let candidates = Self::candidates(&api, is_keyboard_interface);
            let info = match candidates.as_slice() {
                [] => return Err(TransportError::NoKeyboardInterface),
                [info] => *info,
                _ => return Err(TransportError::SeveralKeyboardInterfaces),
            };
            *keyboard = Some(Self::open_device(&api, info, "OnlyKey keyboard interface")?);
        }
        Ok(keyboard.as_ref().expect("opened above"))
    }
}

impl HidTransport for HidapiTransport {
    fn id(&self) -> Option<String> {
        Some(self.path.clone())
    }

    fn write_report(&mut self, report: &Report) -> Result<(), TransportError> {
        let device = match &mut self.device {
            Device::Hid { device, .. } => device,
            #[cfg(all(feature = "sim-socket", unix))]
            Device::Sim(sim) => return sim.write_report(report),
        };
        // hidapi takes the first byte as the report ID. The device numbers
        // none of its reports, so it is 0: Linux and macOS drop it before
        // sending, and Windows needs it there.
        let mut buf = [0u8; REPORT_SIZE + 1];
        buf[1..].copy_from_slice(report);
        let written = device.write(&buf)?;
        if written != buf.len() {
            return Err(TransportError::ShortWrite(written.saturating_sub(1)));
        }
        Ok(())
    }

    fn read_report(&mut self, timeout: Duration) -> Result<Option<Report>, TransportError> {
        let device = match &mut self.device {
            Device::Hid { device, .. } => device,
            #[cfg(all(feature = "sim-socket", unix))]
            Device::Sim(sim) => return sim.read_report(timeout),
        };
        let mut buf = [0u8; REPORT_SIZE];
        let millis = timeout.as_millis().clamp(1, i32::MAX as u128) as i32;
        let n = device.read_timeout(&mut buf, millis)?;
        if n == REPORT_SIZE {
            Ok(Some(buf))
        } else {
            if n != 0 {
                tracing::trace!(len = n, "ignoring short report");
            }
            Ok(None)
        }
    }

    fn write_feature(&mut self, report: &FeatureReport) -> Result<(), TransportError> {
        let keyboard = match &mut self.device {
            Device::Hid { keyboard, .. } => keyboard,
            #[cfg(all(feature = "sim-socket", unix))]
            Device::Sim(sim) => return sim.write_feature(report),
        };
        // Report ID 0 first, as for output reports: the keyboard numbers none.
        let mut buf = [0u8; FEATURE_REPORT_SIZE + 1];
        buf[1..].copy_from_slice(report);
        Self::keyboard(keyboard)?.send_feature_report(&buf)?;
        Ok(())
    }

    fn read_feature(&mut self) -> Result<FeatureReport, TransportError> {
        let keyboard = match &mut self.device {
            Device::Hid { keyboard, .. } => keyboard,
            #[cfg(all(feature = "sim-socket", unix))]
            Device::Sim(sim) => return sim.read_feature(),
        };
        let mut buf = [0u8; FEATURE_REPORT_SIZE + 1];
        let n = Self::keyboard(keyboard)?.get_feature_report(&mut buf)?;
        // hidapi counts the report ID, which it leaves in buf[0].
        if n < buf.len() {
            return Err(TransportError::ShortFeature(n.saturating_sub(1)));
        }
        let mut report = [0u8; FEATURE_REPORT_SIZE];
        report.copy_from_slice(&buf[1..]);
        Ok(report)
    }
}

/// Test doubles, built only for tests and the `test-util` feature.
#[cfg(any(test, feature = "test-util"))]
pub mod fake {
    use super::*;
    use std::collections::VecDeque;

    /// One step of a scripted exchange.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Step {
        /// The next write must be exactly this report.
        ExpectWrite(Report),
        /// The next read returns this report.
        Reply(Report),
        /// The next read returns nothing.
        Timeout,
        /// The next read returns nothing after this long, as a token
        /// that is busy between replies.
        Pause(Duration),
        /// The next feature report written must be exactly this one.
        ExpectFeature(FeatureReport),
        /// The next feature report read returns this one.
        FeatureReply(FeatureReport),
    }

    /// Replays a script and panics on any deviation from it.
    ///
    /// Reads while a write is pending return `None`, so a device loop that
    /// polls before sending simply sees silence. Once the script is exhausted
    /// every read returns `None`.
    #[derive(Debug)]
    pub struct ScriptedTransport {
        steps: VecDeque<Step>,
        writes: Vec<Report>,
    }

    impl ScriptedTransport {
        pub fn new(steps: Vec<Step>) -> Self {
            ScriptedTransport {
                steps: steps.into(),
                writes: Vec::new(),
            }
        }

        /// Every report written so far.
        pub fn writes(&self) -> &[Report] {
            &self.writes
        }

        /// Panic unless the whole script was consumed.
        pub fn assert_done(&self) {
            assert!(
                self.steps.is_empty(),
                "unconsumed script steps: {:?}",
                self.steps
            );
        }
    }

    impl HidTransport for ScriptedTransport {
        fn write_report(&mut self, report: &Report) -> Result<(), TransportError> {
            self.writes.push(*report);
            match self.steps.pop_front() {
                Some(Step::ExpectWrite(expected)) => {
                    assert_eq!(
                        hex::encode(report),
                        hex::encode(expected),
                        "unexpected report written"
                    );
                    Ok(())
                }
                other => panic!(
                    "unexpected write {}; next step was {other:?}",
                    hex::encode(report)
                ),
            }
        }

        fn read_report(&mut self, _timeout: Duration) -> Result<Option<Report>, TransportError> {
            match self.steps.front() {
                Some(Step::Reply(_)) => {
                    let Some(Step::Reply(report)) = self.steps.pop_front() else {
                        unreachable!()
                    };
                    Ok(Some(report))
                }
                Some(Step::Timeout) => {
                    self.steps.pop_front();
                    Ok(None)
                }
                Some(&Step::Pause(pause)) => {
                    self.steps.pop_front();
                    std::thread::sleep(pause);
                    Ok(None)
                }
                Some(Step::ExpectWrite(_) | Step::ExpectFeature(_) | Step::FeatureReply(_))
                | None => Ok(None),
            }
        }

        fn write_feature(&mut self, report: &FeatureReport) -> Result<(), TransportError> {
            match self.steps.pop_front() {
                Some(Step::ExpectFeature(expected)) => {
                    assert_eq!(
                        hex::encode(report),
                        hex::encode(expected),
                        "unexpected feature report written"
                    );
                    Ok(())
                }
                other => panic!(
                    "unexpected feature report {}; next step was {other:?}",
                    hex::encode(report)
                ),
            }
        }

        fn read_feature(&mut self) -> Result<FeatureReport, TransportError> {
            match self.steps.pop_front() {
                Some(Step::FeatureReply(report)) => Ok(report),
                other => panic!("unexpected feature report read; next step was {other:?}"),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fido_discovery_skips_the_onlykey_unless_named() {
        let fido = (FIDO_USAGE_PAGE, FIDO_USAGE);
        let yubikey = (0x1050, 0x0407);
        let onlykey = USB_IDS[0];
        assert!(is_fido_candidate(yubikey, fido, "/dev/hidraw3", None));
        assert!(!is_fido_candidate(onlykey, fido, "/dev/hidraw5", None));
        // Naming the OnlyKey's interface selects it after all.
        assert!(is_fido_candidate(
            onlykey,
            fido,
            "/dev/hidraw5",
            Some("hidraw5")
        ));
        assert!(!is_fido_candidate(
            yubikey,
            fido,
            "/dev/hidraw3",
            Some("hidraw5")
        ));
        // Other interfaces are never FIDO candidates.
        let keyboard = (0x0001, 0x0006);
        assert!(!is_fido_candidate(yubikey, keyboard, "/dev/hidraw3", None));
    }

    #[test]
    fn fido_fallback_takes_only_the_onlykeys_own_interface() {
        let fido = (FIDO_USAGE_PAGE, FIDO_USAGE);
        let command = (COMMAND_USAGE_PAGE, 0x01);
        assert!(is_onlykey_fido(USB_IDS[0], fido));
        assert!(is_onlykey_fido(USB_IDS[1], fido));
        assert!(!is_onlykey_fido(USB_IDS[0], command));
        assert!(!is_onlykey_fido((0x1050, 0x0407), fido));
    }

    #[test]
    fn keyboard_interface_is_the_original_onlykeys_keyboard() {
        let serial = Some(ORIGINAL_SERIAL);
        assert!(is_keyboard(USB_IDS[0], serial, KEYBOARD_USAGE, 0));
        // Without a usage page the interface number identifies it.
        assert!(is_keyboard(USB_IDS[1], serial, (0, 0), KEYBOARD_INTERFACE));
        assert!(!is_keyboard(USB_IDS[0], serial, (0, 0), COMMAND_INTERFACE));
        assert!(!is_keyboard(USB_IDS[0], serial, (COMMAND_USAGE_PAGE, 1), 0));
        // Not a DUO's, nor another vendor's keyboard.
        assert!(!is_keyboard(
            USB_IDS[0],
            Some("1000000001"),
            KEYBOARD_USAGE,
            0
        ));
        assert!(!is_keyboard((0x1050, 0x0407), None, KEYBOARD_USAGE, 0));
    }

    fn boot(path: &str, serial: &str, interface: i32) -> BootloaderInterface {
        BootloaderInterface {
            path: path.into(),
            serial: serial.into(),
            interface,
        }
    }

    #[test]
    fn a_bootloader_with_several_interfaces_counts_once() {
        let paths = |v: Vec<BootloaderInterface>| -> Vec<String> {
            choose_bootloaders(v).into_iter().map(|b| b.path).collect()
        };
        // One device, two interfaces: its first interface, whatever the paths.
        assert_eq!(
            paths(vec![
                boot("/dev/hidraw7", "", 1),
                boot("/dev/hidraw8", "", 0)
            ]),
            ["/dev/hidraw8"]
        );
        assert_eq!(paths(vec![boot("/dev/hidraw4", "", 0)]), ["/dev/hidraw4"]);
        // Two devices with the same (or no) serial: interface 0 twice.
        assert_eq!(
            paths(vec![
                boot("/dev/hidraw5", "", 1),
                boot("/dev/hidraw2", "", 0),
                boot("/dev/hidraw4", "", 0),
                boot("/dev/hidraw3", "", 1),
            ]),
            ["/dev/hidraw2", "/dev/hidraw4"]
        );
        // Two devices told apart by serial.
        assert_eq!(
            paths(vec![
                boot("/dev/hidraw2", "A", 0),
                boot("/dev/hidraw3", "A", 1),
                boot("/dev/hidraw4", "B", 0),
            ]),
            ["/dev/hidraw2", "/dev/hidraw4"]
        );
        // Interface numbers unknown: each interface counts, as before.
        assert_eq!(
            paths(vec![
                boot("/dev/hidraw3", "", -1),
                boot("/dev/hidraw2", "", -1)
            ]),
            ["/dev/hidraw2", "/dev/hidraw3"]
        );
        assert!(paths(vec![]).is_empty());
    }

    #[test]
    fn classify_finds_onlykeys_and_fido_keys() {
        let fido = (FIDO_USAGE_PAGE, FIDO_USAGE);
        let command = (COMMAND_USAGE_PAGE, 0x01);
        let keyboard = (0x0001, 0x0006);
        let onlykey = USB_IDS[0];
        let serial = Some(ORIGINAL_SERIAL);
        assert_eq!(
            classify(onlykey, serial, command, 0),
            Some(DeviceKind::OnlyKey)
        );
        // Without a usage page the interface number identifies it.
        assert_eq!(
            classify(onlykey, serial, (0, 0), COMMAND_INTERFACE),
            Some(DeviceKind::OnlyKey)
        );
        // The DUO reports another serial and is not supported.
        assert_eq!(classify(onlykey, Some("1000000001"), command, 0), None);
        // The OnlyKey's own FIDO interface is a FIDO key like any other.
        assert_eq!(classify(onlykey, serial, fido, 1), Some(DeviceKind::Fido));
        assert_eq!(
            classify((0x1050, 0x0407), None, fido, 0),
            Some(DeviceKind::Fido)
        );
        assert_eq!(classify((0x1050, 0x0407), None, keyboard, 0), None);
        assert_eq!(classify(onlykey, serial, keyboard, 0), None);
    }
}

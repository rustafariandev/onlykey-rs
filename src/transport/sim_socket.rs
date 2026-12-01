//! The OnlyKey simulator's socket backend
//! (<https://github.com/rustafariandev/onlykey-simulator>), for running the
//! simulator tests where it cannot appear as a USB device (macOS).
//!
//! Built only with the `sim-socket` feature, and used only while
//! `ONLYKEY_SIM_SOCKET` names the socket: then the simulated OnlyKey is the
//! only device [`super::list_devices`] lists and the `HidapiTransport`
//! openers open, and hidapi is not asked.
//!
//! The socket is a Unix stream socket. Each message is a 2-byte
//! little-endian length, then that many bytes: a kind, an interface number
//! and a payload. The host sends `O` (an OUT report), `S` (set a feature
//! report) and `G` (get one, answered with `F`); the simulator sends `I`
//! (an IN report). It serves one connection at a time, so only one
//! transport can be open at once.

use super::{FEATURE_REPORT_SIZE, FeatureReport, TransportError};
use crate::protocol::{REPORT_SIZE, Report};
use std::collections::VecDeque;
use std::io::{ErrorKind, Read, Write};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, Instant};

/// How long [`SimSocket::read_feature`] waits for the simulator's answer.
const FEATURE_TIMEOUT: Duration = Duration::from_secs(2);

/// The environment variable naming the simulator's socket.
pub const SOCKET_ENV: &str = "ONLYKEY_SIM_SOCKET";

/// The simulator's interfaces, numbered as on the real OnlyKey.
pub(crate) const KEYBOARD: u8 = 0;
pub(crate) const FIDO: u8 = 1;
pub(crate) const ONLYKEY: u8 = 2;

/// The socket `ONLYKEY_SIM_SOCKET` names, if it is set.
pub(crate) fn socket() -> Option<PathBuf> {
    std::env::var_os(SOCKET_ENV)
        .filter(|p| !p.is_empty())
        .map(PathBuf::from)
}

/// Whether the simulator is listening: its socket file is there. Nothing
/// is connected, since the simulator would take that as a plug-in.
pub(crate) fn present(socket: &std::path::Path) -> bool {
    use std::os::unix::fs::FileTypeExt;
    std::fs::metadata(socket).is_ok_and(|m| m.file_type().is_socket())
}

/// The path [`super::list_devices`] gives an interface of the simulator.
pub(crate) fn path(socket: &std::path::Path, iface: u8) -> String {
    match iface {
        FIDO => format!("sim:{}:fido", socket.display()),
        _ => format!("sim:{}", socket.display()),
    }
}

/// A connection to the simulator, carrying one interface's reports and the
/// keyboard interface's feature reports.
pub(crate) struct SimSocket {
    stream: UnixStream,
    iface: u8,
    /// Bytes read that do not make a whole message yet.
    buf: Vec<u8>,
    /// IN reports for `iface` read while waiting for a feature report.
    pending: VecDeque<Vec<u8>>,
    /// How long [`SimSocket::read_feature`] waits; shorter in tests.
    feature_timeout: Duration,
}

fn io_error(e: std::io::Error) -> TransportError {
    TransportError::Hid(hidapi::HidError::IoError { error: e })
}

impl SimSocket {
    pub(crate) fn connect(socket: &std::path::Path, iface: u8) -> Result<Self, TransportError> {
        if !present(socket) {
            return Err(match iface {
                FIDO => TransportError::NoDevice,
                _ => TransportError::NotFound,
            });
        }
        let stream = UnixStream::connect(socket).map_err(|e| match e.kind() {
            ErrorKind::NotFound | ErrorKind::ConnectionRefused => match iface {
                FIDO => TransportError::NoDevice,
                _ => TransportError::NotFound,
            },
            _ => io_error(e),
        })?;
        // A simulator whose firmware has stopped reading would otherwise
        // hang a write once the socket's buffer fills.
        stream
            .set_write_timeout(Some(Duration::from_secs(5)))
            .map_err(io_error)?;
        tracing::debug!(socket = %socket.display(), iface, "connected to the simulator");
        Ok(SimSocket {
            stream,
            iface,
            buf: Vec::new(),
            pending: VecDeque::new(),
            feature_timeout: FEATURE_TIMEOUT,
        })
    }

    fn send(&mut self, kind: u8, iface: u8, payload: &[u8]) -> Result<(), TransportError> {
        let len = u16::try_from(2 + payload.len()).expect("reports are small");
        let mut msg = Vec::with_capacity(4 + payload.len());
        msg.extend_from_slice(&len.to_le_bytes());
        msg.extend_from_slice(&[kind, iface]);
        msg.extend_from_slice(payload);
        self.stream.write_all(&msg).map_err(|e| match e.kind() {
            ErrorKind::WouldBlock | ErrorKind::TimedOut => io_error(std::io::Error::new(
                ErrorKind::TimedOut,
                "the simulator stopped reading",
            )),
            _ => io_error(e),
        })
    }

    /// A whole message from the bytes read so far, if there is one.
    fn take_message(&mut self) -> Option<Vec<u8>> {
        let len = usize::from(u16::from_le_bytes(self.buf.get(..2)?.try_into().ok()?));
        if self.buf.len() < 2 + len {
            return None;
        }
        let msg = self.buf[2..2 + len].to_vec();
        self.buf.drain(..2 + len);
        Some(msg)
    }

    /// The next message, waiting until `deadline`; `None` on timeout.
    fn next_message(&mut self, deadline: Instant) -> Result<Option<Vec<u8>>, TransportError> {
        loop {
            if let Some(msg) = self.take_message() {
                return Ok(Some(msg));
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(None);
            }
            self.stream
                .set_read_timeout(Some(left.max(Duration::from_millis(1))))
                .map_err(io_error)?;
            let mut chunk = [0u8; 4096];
            match self.stream.read(&mut chunk) {
                Ok(0) => {
                    return Err(io_error(std::io::Error::new(
                        ErrorKind::UnexpectedEof,
                        "the simulator closed the connection",
                    )));
                }
                Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
                Err(e) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {
                    return Ok(None);
                }
                Err(e) if e.kind() == ErrorKind::Interrupted => {}
                Err(e) => return Err(io_error(e)),
            }
        }
    }

    /// Wait until `deadline` for a message of `kind` on `iface`. IN reports
    /// for this connection's interface that come first are kept for
    /// [`SimSocket::read_report`]; anything else (what the keyboard types,
    /// say) is dropped.
    fn wait_for(
        &mut self,
        kind: u8,
        iface: u8,
        deadline: Instant,
    ) -> Result<Option<Vec<u8>>, TransportError> {
        while let Some(msg) = self.next_message(deadline)? {
            let [k, i, payload @ ..] = msg.as_slice() else {
                continue;
            };
            if (*k, *i) == (kind, iface) {
                return Ok(Some(payload.to_vec()));
            }
            if (*k, *i) == (b'I', self.iface) {
                self.pending.push_back(payload.to_vec());
            }
        }
        Ok(None)
    }

    pub(crate) fn write_report(&mut self, report: &Report) -> Result<(), TransportError> {
        self.send(b'O', self.iface, report)
    }

    pub(crate) fn read_report(
        &mut self,
        timeout: Duration,
    ) -> Result<Option<Report>, TransportError> {
        let payload = match self.pending.pop_front() {
            Some(payload) => Some(payload),
            None => self.wait_for(b'I', self.iface, Instant::now() + timeout)?,
        };
        Ok(
            payload.and_then(|p| match <Report>::try_from(p.as_slice()) {
                Ok(report) => Some(report),
                Err(_) => {
                    tracing::trace!(len = p.len(), "ignoring short report");
                    None
                }
            }),
        )
    }

    pub(crate) fn write_feature(&mut self, report: &FeatureReport) -> Result<(), TransportError> {
        self.send(b'S', KEYBOARD, report)
    }

    pub(crate) fn read_feature(&mut self) -> Result<FeatureReport, TransportError> {
        // Drop the answer to an earlier request that timed out, if it has
        // come since, so it cannot answer this one.
        while self
            .wait_for(b'F', KEYBOARD, Instant::now() + Duration::from_millis(1))?
            .is_some()
        {}
        self.send(b'G', KEYBOARD, &[])?;
        let deadline = Instant::now() + self.feature_timeout;
        let payload = self.wait_for(b'F', KEYBOARD, deadline)?.ok_or_else(|| {
            io_error(std::io::Error::new(
                ErrorKind::TimedOut,
                "the simulator did not answer a feature report request",
            ))
        })?;
        <FeatureReport>::try_from(payload.as_slice())
            .map_err(|_| TransportError::ShortFeature(payload.len().min(FEATURE_REPORT_SIZE)))
    }
}

const _: () = assert!(REPORT_SIZE == 64);

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    fn framed(kind: u8, iface: u8, payload: &[u8]) -> Vec<u8> {
        let mut m = ((2 + payload.len()) as u16).to_le_bytes().to_vec();
        m.extend_from_slice(&[kind, iface]);
        m.extend_from_slice(payload);
        m
    }

    #[test]
    fn reports_and_feature_reports_cross_the_socket() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        let listener = UnixListener::bind(&path).unwrap();
        let sim = std::thread::spawn(move || {
            let (mut c, _) = listener.accept().unwrap();
            let mut got = vec![0u8; 4 + 64];
            c.read_exact(&mut got).unwrap();
            assert_eq!(got[..4], [66, 0, b'O', ONLYKEY]);
            let mut get = [0u8; 4];
            c.read_exact(&mut get).unwrap();
            assert_eq!(get, [2, 0, b'G', KEYBOARD]);
            // Typing on the keyboard, a reply on the command interface sent
            // before the feature report, split across writes, then a short
            // report.
            let mut out = framed(b'I', KEYBOARD, &[0; 8]);
            out.extend(framed(b'I', ONLYKEY, &[7; 64]));
            out.extend(framed(b'F', KEYBOARD, &[1, 2, 3, 4, 5, 6, 7, 8]));
            out.extend(framed(b'I', ONLYKEY, &[9; 10]));
            let (a, b) = out.split_at(37);
            c.write_all(a).unwrap();
            c.flush().unwrap();
            std::thread::sleep(Duration::from_millis(50));
            c.write_all(b).unwrap();
            std::thread::sleep(Duration::from_millis(200));
        });
        let mut s = SimSocket::connect(&path, ONLYKEY).unwrap();
        s.write_report(&[5; 64]).unwrap();
        assert_eq!(s.read_feature().unwrap(), [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(
            s.read_report(Duration::from_secs(1)).unwrap(),
            Some([7; 64])
        );
        assert_eq!(s.read_report(Duration::from_secs(1)).unwrap(), None);
        assert_eq!(s.read_report(Duration::from_millis(20)).unwrap(), None);
        sim.join().unwrap();
    }

    #[test]
    fn a_late_feature_report_does_not_answer_the_next_request() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        let listener = UnixListener::bind(&path).unwrap();
        let sim = std::thread::spawn(move || {
            let (mut c, _) = listener.accept().unwrap();
            let mut get = [0u8; 4];
            c.read_exact(&mut get).unwrap();
            assert_eq!(get, [2, 0, b'G', KEYBOARD]);
            // Answer only after the request has timed out.
            std::thread::sleep(Duration::from_millis(300));
            c.write_all(&framed(b'F', KEYBOARD, &[1; 8])).unwrap();
            c.read_exact(&mut get).unwrap();
            assert_eq!(get, [2, 0, b'G', KEYBOARD]);
            c.write_all(&framed(b'F', KEYBOARD, &[2; 8])).unwrap();
            std::thread::sleep(Duration::from_millis(200));
        });
        let mut s = SimSocket::connect(&path, ONLYKEY).unwrap();
        s.feature_timeout = Duration::from_millis(100);
        let err = s.read_feature().unwrap_err();
        assert!(err.to_string().contains("did not answer"), "{err}");
        std::thread::sleep(Duration::from_millis(400));
        s.feature_timeout = Duration::from_secs(2);
        assert_eq!(s.read_feature().unwrap(), [2; 8]);
        sim.join().unwrap();
    }

    #[test]
    fn a_missing_socket_is_no_device() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("none");
        assert!(matches!(
            SimSocket::connect(&path, ONLYKEY),
            Err(TransportError::NotFound)
        ));
        assert!(matches!(
            SimSocket::connect(&path, FIDO),
            Err(TransportError::NoDevice)
        ));
    }
}

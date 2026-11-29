//! YubiKey-style configuration frames, the only way firmware 3.1.0 takes an
//! HMAC-SHA1 key: it refuses OKSETPRIV to slots 117 to 132 (`okcore.cpp`,
//! the `OKSETPRIV` case of `recvmsg`) and instead reads the key from a
//! YubiKey personalization frame on the keyboard interface
//! (`process_setreport`), as `ykpersonalize -ochal-resp -ochal-hmac` writes
//! one.
//!
//! The frame is 70 bytes: a 64-byte payload, the YubiKey command (1 for
//! configuration slot 1, 3 for slot 2), the CRC of the payload, and three
//! zero bytes. It goes out as ten 8-byte feature reports, each seven bytes
//! of the frame and a sequence byte `0x80 | n`. The firmware copies a
//! report into its `keyboard_buffer` only when the status report is read
//! next (`usb_dev.c`, `HID GET_REPORT`), and starts on the frame when the
//! status is read after part 9, so the host reads the status after every
//! report, as ykpers does while waiting for the write flag to clear.

use crate::transport::{FEATURE_REPORT_SIZE, FeatureReport};
use zeroize::Zeroizing;

/// HMAC-SHA1 key bytes a frame carries: 16 in the YubiKey key field and 4
/// in the first bytes of the uid field.
pub(crate) const KEY_LEN: usize = 20;
/// Bytes of the frame carried by each feature report.
const PART_LEN: usize = FEATURE_REPORT_SIZE - 1;
/// Feature reports per frame.
pub(crate) const PARTS: usize = 10;
/// Whole frame: payload, command, CRC and filler.
const FRAME_LEN: usize = PARTS * PART_LEN;
/// Payload of a frame, which the CRC covers.
const PAYLOAD_LEN: usize = 64;
/// Size of a YubiKey configuration (`YK_CONFIG`), up to its own CRC.
const CONFIG_LEN: usize = 52;

// Offsets in `YK_CONFIG`; `process_setreport` reads the same ones.
const UID: usize = 16;
const KEY: usize = 22;
const EXT_FLAGS: usize = 45;
const TKT_FLAGS: usize = 46;
const CFG_FLAGS: usize = 47;
const CONFIG_CRC: usize = 50;

/// `EXTFLAG_SERIAL_BTN_VISIBLE | EXTFLAG_SERIAL_API_VISIBLE`; the firmware
/// takes a write only with 5 or 0 here.
const EXT_FLAGS_VALUE: u8 = 0x05;
/// `TKTFLAG_CHAL_RESP`; the firmware takes 0x40 or 0x60 as an HMAC key.
const TKTFLAG_CHAL_RESP: u8 = 0x40;
/// `CFGFLAG_CHAL_HMAC | CFGFLAG_HMAC_LT64`, as ykpersonalize sets them for
/// HMAC-SHA1 challenge-response; the firmware does not read them.
const CFG_FLAGS_VALUE: u8 = 0x22 | 0x04;

/// Status read: bit 0x80 of byte 7 is set while a write is pending.
pub(crate) const STATUS_FLAGS: usize = 7;
pub(crate) const WRITE_PENDING: u8 = 0x80;
/// The report ykpers writes to reset the exchange: the firmware clears its
/// `keyboard_buffer` and status when the status is read after it.
pub(crate) const RESET: FeatureReport = [0, 0, 0, 0, 0, 0, 0, 0x8F];

/// CRC-16 as the YubiKey computes it (`yubikey_crc16` in `okcore.cpp`):
/// reflected polynomial 0x8408, initial value 0xFFFF, no final xor.
pub(crate) fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        crc ^= u16::from(byte);
        for _ in 0..8 {
            let carry = crc & 1;
            crc >>= 1;
            if carry != 0 {
                crc ^= 0x8408;
            }
        }
    }
    crc
}

/// The YubiKey configuration that loads `key` for HMAC-SHA1
/// challenge-response: key bytes 0 to 15 in the key field, 16 to 19 in the
/// uid field (`okcore.cpp` copies them back from `keyboard_buffer + 22` and
/// `+ 16`), and the configuration's own CRC, inverted, as ykpers adds it.
fn hmac_config(key: &[u8; KEY_LEN]) -> Zeroizing<[u8; CONFIG_LEN]> {
    let mut config = Zeroizing::new([0u8; CONFIG_LEN]);
    config[KEY..KEY + 16].copy_from_slice(&key[..16]);
    config[UID..UID + 4].copy_from_slice(&key[16..]);
    config[EXT_FLAGS] = EXT_FLAGS_VALUE;
    config[TKT_FLAGS] = TKTFLAG_CHAL_RESP;
    config[CFG_FLAGS] = CFG_FLAGS_VALUE;
    let crc = !crc16(&config[..CONFIG_CRC]);
    config[CONFIG_CRC..].copy_from_slice(&crc.to_le_bytes());
    config
}

/// The ten feature reports that write `key` with YubiKey command `command`
/// (1 or 3).
pub(crate) fn hmac_key_reports(command: u8, key: &[u8; KEY_LEN]) -> Zeroizing<Vec<FeatureReport>> {
    let mut frame = Zeroizing::new([0u8; FRAME_LEN]);
    frame[..CONFIG_LEN].copy_from_slice(&hmac_config(key)[..]);
    frame[PAYLOAD_LEN] = command;
    // `check_crc` compares bytes 65 and 66 with the payload's CRC, low first.
    let crc = crc16(&frame[..PAYLOAD_LEN]);
    frame[PAYLOAD_LEN + 1..PAYLOAD_LEN + 3].copy_from_slice(&crc.to_le_bytes());
    let mut reports = Zeroizing::new(Vec::with_capacity(PARTS));
    for (seq, part) in frame.chunks(PART_LEN).enumerate() {
        let mut report = [0u8; FEATURE_REPORT_SIZE];
        report[..PART_LEN].copy_from_slice(part);
        report[PART_LEN] = 0x80 | seq as u8;
        reports.push(report);
    }
    reports
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc_is_the_yubikey_one() {
        // CRC-16/MCRF4XX, which this is, checks to 0x6F91.
        assert_eq!(crc16(b"123456789"), 0x6F91);
        // ykpers accepts a configuration whose CRC leaves this residue.
        let config = hmac_config(&[0x5A; KEY_LEN]);
        assert_eq!(crc16(&config[..]), 0xF0B8);
    }

    #[test]
    fn key_lands_where_the_firmware_reads_it() {
        let key: [u8; KEY_LEN] = std::array::from_fn(|i| i as u8 + 1);
        let reports = hmac_key_reports(3, &key);
        let frame: Vec<u8> = reports.iter().flat_map(|r| r[..7].to_vec()).collect();
        assert_eq!(frame.len(), 70);
        assert_eq!(&frame[22..38], &key[..16]);
        assert_eq!(&frame[16..20], &key[16..]);
        assert_eq!(frame[45], 5);
        assert_eq!(frame[46], 0x40);
        assert_eq!(frame[64], 3);
        let crc = crc16(&frame[..64]);
        assert_eq!([frame[65], frame[66]], crc.to_le_bytes());
        for (seq, report) in reports.iter().enumerate() {
            assert_eq!(report[7], 0x80 | seq as u8);
        }
    }
}

"""Build the YubiKey-style frames that write an HMAC-SHA1 key on firmware 3.1.0.

Neither the OnlyKey app nor the Python client writes these (both send
OKSETPRIV, which 3.1.0 refuses for slots 117 to 132), so there is nothing to
record. The frames are built here by hand, apart from the Rust code, from
the firmware (okcore.cpp: process_setreport, check_crc, yubikey_crc16;
usb_dev.c: HID GET_REPORT) and ykpers' YK_CONFIG layout, and stored in
tests/hmac_frames.json. The Rust tests in src/manage.rs compare their
feature reports with these byte for byte.

    python3 tests/record_hmac_frames.py > tests/hmac_frames.json
"""
import json
import sys


def crc16(data):
    """yubikey_crc16 in okcore.cpp."""
    crc = 0xFFFF
    for b in data:
        crc ^= b
        for _ in range(8):
            crc = (crc >> 1) ^ 0x8408 if crc & 1 else crc >> 1
    return crc


def reports(command, key):
    """Ten feature reports writing `key` with YubiKey command 1 or 3."""
    key = key.ljust(20, b"\0")
    cfg = bytearray(52)  # YK_CONFIG
    cfg[16:20] = key[16:20]  # uid: key bytes 16-19 (firmware reads +16)
    cfg[22:38] = key[:16]  # key: key bytes 0-15 (firmware reads +22)
    cfg[45] = 0x05  # extFlags: the firmware takes 5 or 0
    cfg[46] = 0x40  # tktFlags: CHAL_RESP (firmware takes 0x40 or 0x60)
    cfg[47] = 0x26  # cfgFlags: CHAL_HMAC | HMAC_LT64, not read
    crc = ~crc16(cfg[:50]) & 0xFFFF  # ykpers' own CRC, not checked
    cfg[50:52] = crc.to_bytes(2, "little")
    payload = bytes(cfg).ljust(64, b"\0")
    crc = crc16(payload)  # check_crc: bytes 65 and 66, low first
    frame = payload + bytes([command, crc & 0xFF, crc >> 8]) + b"\0\0\0"
    return [(frame[i * 7:i * 7 + 7] + bytes([0x80 | i])).hex() for i in range(10)]


def main():
    k20 = bytes(range(0x40, 0x54))
    k10 = bytes(range(0xA1, 0xAB))
    out = {
        "_comment": "YubiKey-style HMAC-SHA1 frames as ten 8-byte feature reports, "
        "built by hand by tests/record_hmac_frames.py from the 3.1.0 firmware; "
        "the OnlyKey app has no such writer to record from.",
        "keys": {"key20": k20.hex(), "key10": k10.hex()},
        "frames": {
            "hmac1_key20": reports(1, k20),
            "hmac2_key20": reports(3, k20),
            "hmac2_key10": reports(3, k10),
        },
    }
    json.dump(out, sys.stdout, indent=2)
    print()


if __name__ == "__main__":
    main()

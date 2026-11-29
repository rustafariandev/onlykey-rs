"""Record what the Python OnlyKey client writes to load a firmware file.

Drives `OnlyKey.load_firmware` from onlykey 1.3.1 (`onlykey.client`)
against a fake HID device that gives, in order, the replies the Python
client waits for (listed under `replies` below), and stores the result in
tests/goldens_firmware.json. The Rust tests in src/firmware.rs compare with
it byte for byte. Nothing here touches a real device.

This is not how the OnlyKey app's mock bootloader answers
(`MockTransport.handleFirmware`): that sends both "NEXT BLOCK" and
"SUCCESSFULLY LOADED FW" after every block's last chunk, whichever block it
is, and the app (like the Python client) skips the one it does not expect.
The goldens keep one end-of-block reply per block, the one awaited; the
Rust test `a_load_completes_against_the_apps_mock_bootloader` covers the
mock's pattern.

    python3 -P tests/record_firmware_goldens.py

Keys written:
  python_version  the onlykey package version the goldens came from
  text            a small synthetic signed firmware file (CRLF line ends,
                  a blank line, mixed-case hex, BEGIN and END lines)
  blocks_hex      the blocks `_parse_firmware_data` reads from it
  kick_write      the report that asks the running firmware for its
                  bootloader (OKFWUPDATE with the bytes FF 12 34)
  block_writes    the reports that carry the blocks, one list per block
  replies         the replies the fake device gave, in order: the
                  firmware's "REBOOTING" line, the bootloader's
                  "BOOTLOADER" line after the client reopens the device,
                  "RECEIVED OKFWUPDATE" for every chunk, then "NEXT BLOCK"
                  after each block's last chunk and "SUCCESSFULLY LOADED FW"
                  after the last block's

The blocks are not real firmware: their lengths are chosen to cover a block
of several chunks with a short last one (130 bytes), exactly one full chunk
(57), two full chunks (114) and a single byte.
"""
import contextlib
import io
import json
import pathlib
import time
from importlib import metadata

from onlykey.client import OnlyKey

GOLDENS = pathlib.Path(__file__).with_name("goldens_firmware.json")

# The client sleeps while the token restarts; nothing here needs to wait.
time.sleep = lambda _s: None


class FakeHid:
    """Records writes; answers reads from a queue, then with nothing."""

    def __init__(self, replies=()):
        self.writes = []
        self.replies = list(replies)

    def write(self, data):
        self.writes.append(bytes(data).hex())

    def read(self, n, timeout_ms=0):
        return list(self.replies.pop(0)) if self.replies else []

    def open(self):
        pass

    def close(self):
        pass


def text_report(s):
    return s.encode().ljust(64, b"\0")


def pattern(seed, n):
    return bytes((seed + i * 7) & 0xFF for i in range(n))


BLOCK_LENGTHS = [130, 57, 114, 1]


def firmware_text():
    lines = ["-----BEGIN SIGNED FIRMWARE-----"]
    for i, n in enumerate(BLOCK_LENGTHS):
        block = pattern(0x31 + i, n).hex()
        lines.append(block.upper() if i == 1 else block)
        if i == 0:
            lines.append("")
    lines.append("-----END SIGNED FIRMWARE-----")
    return "\r\n".join(lines) + "\r\n"


def replies():
    out = [
        "SUCCESSFULL FW LOAD REQUEST, REBOOTING...",
        "BOOTLOADER",
    ]
    for i, n in enumerate(BLOCK_LENGTHS):
        chunks = (n + 56) // 57
        out += ["RECEIVED OKFWUPDATE"] * chunks
        out.append("SUCCESSFULLY LOADED FW" if i == len(BLOCK_LENGTHS) - 1 else "NEXT BLOCK")
    return out


def record():
    text = firmware_text()
    said = replies()
    ok = OnlyKey(connect=False)
    ok._hid = FakeHid([text_report(r) for r in said])
    blocks = ok._parse_firmware_data(text)
    with contextlib.redirect_stdout(io.StringIO()):
        ok.load_firmware(text)
    assert not ok._hid.replies, "the client left replies unread"
    writes = ok._hid.writes
    kick, rest = writes[0], writes[1:]
    block_writes = []
    for n in BLOCK_LENGTHS:
        chunks = (n + 56) // 57
        block_writes.append(rest[:chunks])
        rest = rest[chunks:]
    assert not rest, "more writes than chunks"
    return {
        "python_version": metadata.version("onlykey"),
        "text": text,
        "blocks_hex": blocks,
        "kick_write": kick,
        "block_writes": block_writes,
        "replies": said,
    }


GOLDENS.write_text(json.dumps(record(), indent=1) + "\n")
print(f"recorded a firmware load of {len(BLOCK_LENGTHS)} blocks in {GOLDENS}")

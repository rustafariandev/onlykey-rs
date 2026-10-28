"""Record the reports the Python onlykey client writes for management commands.

Drives `onlykey.client.OnlyKey` (the `onlykey` package, 1.2.10) against a
fake HID device and stores what it writes as `manage_frames` in
tests/goldens.json, with the key material used as `manage_inputs`. The Rust
tests in src/manage.rs compare their reports with these byte for byte.

    python3 tests/record_manage_frames.py

The Python client cannot send some requests correctly, so they are recorded
in a form it gets right: `setkey` fails for a key type with no usage flag
(an odd-length hex string), and `genkey` never reaches `setkey`. Key
generation is therefore recorded as `setkey` with 32 0xFF bytes and the sign
flag. HMAC keys are left out, since okagent sends type 9 with no usage flag,
which the Python client cannot.
"""
import json
import pathlib
import time

from onlykey.client import OnlyKey, Message, MessageField

GOLDENS = pathlib.Path(__file__).with_name("goldens.json")

# setkey and wipekey sleep before reading a reply that never comes.
time.sleep = lambda _s: None


class FakeHid:
    def __init__(self):
        self.writes = []

    def write(self, data):
        self.writes.append(bytes(data).hex())

    def read(self, n, timeout_ms=0):
        return []


def capture(fn):
    ok = OnlyKey(connect=False)
    ok._hid = FakeHid()
    fn(ok)
    return ok._hid.writes


rsa2048 = bytes((i * 7 + 3) & 0xFF for i in range(256)).hex()
rsa4096 = bytes((i * 11 + 5) & 0xFF for i in range(512)).hex()
ecc = bytes(range(1, 33)).hex()

frames = {
    "getlabels": capture(lambda ok: ok.send_message(msg=Message.OKGETLABELS)),
    "getkeylabels": capture(lambda ok: ok.send_message(msg=Message.OKGETLABELS, slot_id=107)),
    "setslot_2a_label": capture(lambda ok: ok.setslot(2, MessageField.LABEL, "GitHub")),
    "setslot_1b_url": capture(lambda ok: ok.setslot(7, MessageField.URL, "https://example.com/login")),
    "setslot_6b_username": capture(lambda ok: ok.setslot(12, MessageField.USERNAME, "ferris")),
    "setslot_3a_password": capture(lambda ok: ok.setslot(3, MessageField.PASSWORD, "hunter2!")),
    "setslot_1a_2fa_google": capture(lambda ok: ok.setslot(1, MessageField.TFATYPE, "g")),
    # `onlykey-cli setslot 1a gkey` with JBSWY3DPEHPK3PXP base32-decoded.
    "setslot_1a_totp": capture(lambda ok: ok.setslot(1, MessageField.TOTPKEY, list(bytes.fromhex("48656c6c6f21deadbeef")))),
    "setslot_4a_typespeed": capture(lambda ok: ok.setslot(4, MessageField.KEYTYPESPEED, 7)),
    "ecckeylabel_ecc3": capture(lambda ok: ok.setslot(3 + 28, MessageField.LABEL, "deploy key")),
    "rsakeylabel_rsa1": capture(lambda ok: ok.setslot(1 + 24, MessageField.LABEL, "backup")),
    "wipeslot_5b": capture(lambda ok: ok.wipeslot(11)),
    "idletimeout_30": capture(lambda ok: ok.setslot(1, MessageField.IDLETIMEOUT, 30)),
    "wipemode_2": capture(lambda ok: ok.setslot(1, MessageField.WIPEMODE, 2)),
    "ledbrightness_5": capture(lambda ok: ok.setslot(1, MessageField.LEDBRIGHTNESS, 5)),
    "touchsense_12": capture(lambda ok: ok.setslot(1, MessageField.TOUCHSENSE, 12)),
    "storedkeymode_1": capture(lambda ok: ok.setslot(1, MessageField.PGPCHALENGEMODE, 1)),
    "derivedkeymode_1": capture(lambda ok: ok.setslot(1, MessageField.SSHCHALENGEMODE, 1)),
    "backupkeymode_1": capture(lambda ok: ok.setslot(1, MessageField.BACKUPMODE, 1)),
    "keylayout_3": capture(lambda ok: ok.setslot(1, MessageField.KEYLAYOUT, 3)),
    "sysadminmode_1": capture(lambda ok: ok.setslot(1, MessageField.SYSADMINMODE, 1)),
    "lockbutton_3": capture(lambda ok: ok.setslot(1, MessageField.LOCKBUTTON, 3)),
    "hmackeymode_1": capture(lambda ok: ok.setslot(1, MessageField.HMACMODE, 1)),
    "2ndprofilemode_1": capture(lambda ok: ok.setslot(1, MessageField.SECPROFILEMODE, 1)),
    # The client turns slot 99 into 0, the default typing speed.
    "keytypespeed_global_4": capture(lambda ok: ok.setslot(99, MessageField.KEYTYPESPEED, 4)),
    "setkey_ecc3_ed25519_sign": capture(lambda ok: ok.setkey(103, "x", "s", ecc)),
    "setkey_ecc16_p256_decrypt": capture(lambda ok: ok.setkey(116, "n", "d", ecc)),
    "setkey_ecc1_secp256k1_backup": capture(lambda ok: ok.setkey(101, "s", "b", ecc)),
    "genkey_ecc2_p256_sign": capture(lambda ok: ok.setkey(102, "n", "s", "ff" * 32)),
    "setkey_rsa1_2048_sign": capture(lambda ok: ok.setkey(1, "2", "s", rsa2048)),
    "setkey_rsa4_4096_decrypt": capture(lambda ok: ok.setkey(4, "4", "d", rsa4096)),
    "wipekey_ecc3": capture(lambda ok: ok.wipekey(103)),
    "wipekey_rsa2": capture(lambda ok: ok.wipekey(2)),
    "wipekey_hmac2": capture(lambda ok: ok.wipekey(129)),
}

goldens = json.loads(GOLDENS.read_text())
goldens["manage_frames"] = frames
goldens["manage_inputs"] = {"rsa2048_hex": rsa2048, "rsa4096_hex": rsa4096, "ecc_hex": ecc}
GOLDENS.write_text(json.dumps(goldens, indent=1))
print(f"recorded {len(frames)} requests in {GOLDENS}")

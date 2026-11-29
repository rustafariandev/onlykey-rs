"""Record what the Python OnlyKey packages send and compute for the requests
added after the SSH agent: decryption, KEM keys, backup restore and PIN
setup, plus the shared challenge-code and reply rules.

Drives onlykey 1.3.1 (`onlykey.client`, `onlykey.protocol` and
`onlykey.age_plugin`) and lib-agent 1.0.9 (`libagent.device.onlykey`)
against a fake HID device, and stores the results in tests/goldens.json
under the keys below. The Rust tests in src/decrypt.rs, src/backup.rs,
src/setup.rs, src/device.rs and src/protocol.rs compare with them.

    python3 -P tests/record_python_goldens.py

Keys written:
  python_versions   the package versions the goldens came from
  challenge_codes   onlykey.protocol.challenge_code, original and DUO
  derived_xwing_challenges
                    the age plugin's digits for a derived X-Wing decryption,
                    whose confirmation hashes SHA-256(label || ciphertext)
  responses         onlykey.protocol.classify_response for known replies
  decrypt_frames    reports for ECDH (lib-agent), KEM decapsulation and the
                    derived X-Wing key (age plugin), with their challenges
  decrypt_inputs    the peer keys, ciphertexts and labels used
  sign_frames_v2    lib-agent's derived-v2 Ed25519 sign reports
  restore           a synthetic backup, its parsed bytes, and the reports
                    of restore_from_backup and set_backup_passphrase
  pin_frames        the bare PIN requests `onlykey-cli init` sends
  settings_frames   setslot reports for settings onlykey 1.2.10 lacked:
                    web derive and web crypt modes, input mode none,
                    and backup key mode 0

Left out on purpose:
  - KEM key generation and the stored KEM public key request. The age
    plugin sends the bare key type (no decrypt flag) and 8 0xFF bytes, and
    tags the public key request with the key type; okagent sends the
    decrypt flag, 32 0xFF bytes and tag 0, which the firmware also takes.
  - secp256k1 ECDH: lib-agent has no secp256k1 ECDH curve.
  - A backup whose length is a multiple of 57 bytes: the token hashes one
    more, empty line there, and the Python parser does not.
"""
import contextlib
import hashlib
import io
import json
import pathlib
import re
import time
from importlib import metadata

from onlykey import protocol
from onlykey.client import OnlyKey, Message
from onlykey.age_plugin import onlykey_hid
from onlykey.age_plugin.onlykey_hid import OnlyKeyPQ, derived_challenge_code_str, derived_label_tag
from libagent.device.interface import Identity
from libagent.device.onlykey import OnlyKey as AgentDevice

GOLDENS = pathlib.Path(__file__).with_name("goldens.json")

# The clients sleep before reading replies; nothing here needs to wait.
time.sleep = lambda _s: None
onlykey_hid.notify = lambda *_a, **_k: None


class FakeHid:
    """Records writes; answers reads from a queue, then with nothing."""

    def __init__(self, replies=()):
        self.writes = []
        self.replies = list(replies)

    def write(self, data):
        self.writes.append(bytes(data).hex())

    def read(self, n, timeout_ms=0):
        return list(self.replies.pop(0)) if self.replies else []

    def close(self):
        pass


def client(replies=()):
    ok = OnlyKey(connect=False)
    ok._hid = FakeHid(replies)
    return ok


def pattern(seed, n):
    return bytes((seed + i * 7) & 0xFF for i in range(n))


def data_reports(n, seed=1):
    """n distinct 64-byte reports that no reply rule takes for text."""
    return [bytes([0x80 | (seed + r)]) + pattern(seed + r, 63) for r in range(n)]


def agent_device(ok, slot, version="v3.1.0-prodc"):
    dev = AgentDevice()
    dev.ok = ok
    dev.okversion = version
    dev.caps = None
    dev.device_name = "OnlyKey"
    dev.skeyslot = slot
    dev.dkeyslot = slot
    return dev


def shown_digits(fn):
    """Run fn and return its result with the digits lib-agent printed."""
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        result = fn()
    m = re.search(r"enter (\d) (\d) (\d)", err.getvalue())
    return result, [int(d) for d in m.groups()]


IDENTITY = "ssh://ferris@example.com"
PEERS = {
    "nist256p1": pattern(0x11, 64),   # X || Y
    "curve25519": pattern(0x22, 32),
}
SIGN_CURVE = {"nist256p1": "nist256p1", "curve25519": "ed25519"}


def record_ecdh(slot):
    out = {}
    for curve, peer in PEERS.items():
        ok = client(data_reports(1))
        dev = agent_device(ok, slot)
        identity = Identity(IDENTITY, SIGN_CURVE[curve])
        _, digits = shown_digits(lambda: dev.ecdh(identity, peer))
        out[curve] = {"writes": ok._hid.writes, "digits": digits}
    return out


def record_kem():
    label = "age-plugin-onlykey test"
    tag = derived_label_tag(label)
    mlkem_ct = pattern(0x33, onlykey_hid.MLKEM_CT_SIZE)
    xwing_ct = pattern(0x44, onlykey_hid.XWING_CT_SIZE)
    frames = {}

    ok = client(data_reports(19))
    OnlyKeyPQ(ok).derive_recipient(label)
    frames["derived_xwing_public_key"] = {"writes": ok._hid.writes}

    ok = client(data_reports(1))
    OnlyKeyPQ(ok).derive_decaps(label, xwing_ct)
    frames["derived_xwing_decapsulate"] = {
        "writes": ok._hid.writes,
        "digits": [int(d) for d in derived_challenge_code_str(tag + xwing_ct).split()],
    }

    for name, call, ct in [
        ("xwing_decapsulate_ecc3", lambda pq: pq.xwing_decaps(xwing_ct, slot=103), xwing_ct),
        ("mlkem_decapsulate_ecc4", lambda pq: pq.mlkem_decaps(mlkem_ct, slot=104), mlkem_ct),
    ]:
        ok = client(data_reports(1))
        call(OnlyKeyPQ(ok))
        frames[name] = {"writes": ok._hid.writes, "digits": list(protocol.challenge_code(ct))}

    inputs = {
        "label": label,
        "label_tag_hex": tag.hex(),
        "mlkem_ciphertext_hex": mlkem_ct.hex(),
        "xwing_ciphertext_hex": xwing_ct.hex(),
    }
    return frames, inputs


def record_rsa():
    ciphertext = pattern(0x55, 256)
    ok = client()
    ok.send_large_message2(msg=Message.OKDECRYPT, payload=list(ciphertext), slot_id=1)
    return {"writes": ok._hid.writes, "digits": list(protocol.challenge_code(ciphertext))}, ciphertext


def record_sign_v2():
    out = {}
    for n in (56, 58, 115):
        blob = pattern(n, n)
        ok = client(data_reports(1))
        dev = agent_device(ok, 232)
        dev.sighash = None
        identity = Identity(IDENTITY, "ed25519")
        _, digits = shown_digits(lambda: dev.sign(identity, blob))
        out[str(n)] = {"blob_hex": blob.hex(), "writes": ok._hid.writes, "digits": digits}
    return out


def record_restore():
    import base64
    # 300 bytes, not a multiple of 57; the last byte names the backup key
    # (101: the ECC key in slot 1).
    data = pattern(0x66, 299) + bytes([101])
    chain = bytes(32)
    lines = ["-----BEGIN ONLYKEY BACKUP-----"]
    for i in range(0, len(data), 57):
        line = data[i:i + 57]
        chain = hashlib.sha256(chain + line).digest()
        lines.append(base64.b64encode(line).decode())
    lines.append("--" + base64.b64encode(chain).decode())
    lines.append("-----END ONLYKEY BACKUP-----")
    text = "\n".join(lines) + "\n"

    ok = client()
    parsed = bytes.fromhex(ok._parse_backup_data(text))
    with contextlib.redirect_stdout(io.StringIO()):
        ok.restore_from_backup(text)
    restore_writes = ok._hid.writes

    passphrase = "correct horse battery staple, twice"
    ok = client()
    with contextlib.redirect_stdout(io.StringIO()):
        ok.set_backup_passphrase(passphrase)
    return {
        "text": text,
        "parsed_hex": parsed.hex(),
        "restore_writes": restore_writes,
        "passphrase": passphrase,
        "passphrase_writes": ok._hid.writes,
    }


def record_pins():
    frames = {}
    for name, msg in [("primary", Message.OKSETPIN), ("second_profile", Message.OKSETPDPIN),
                      ("self_destruct", Message.OKSETSDPIN)]:
        ok = client()
        ok.send_message(msg=msg)
        frames[name] = ok._hid.writes
    return frames


def record_settings():
    from onlykey.client import MessageField
    from onlykey.cli import WEBCRYPTPOLICY_FIELD
    frames = {}
    for value in (0, 1, 2):
        ok = client()
        ok.setslot(1, MessageField.WEBDERIVEMODE, value)
        frames[f"webderivemode_{value}"] = ok._hid.writes
        ok = client()
        ok.setslot(1, WEBCRYPTPOLICY_FIELD, value)
        frames[f"webcryptpolicy_{value}"] = ok._hid.writes
    # `onlykey-cli touchsense` sets the PGP and SSH challenge modes, the
    # firmware's derived (21) and stored (22) key modes, to "none".
    for name, field in [("sshchallengemode_2", MessageField.SSHCHALENGEMODE),
                        ("pgpchallengemode_2", MessageField.PGPCHALENGEMODE)]:
        ok = client()
        ok.setslot(1, field, 2)
        frames[name] = ok._hid.writes
    ok = client()
    ok.setslot(1, MessageField.BACKUPMODE, 0)
    frames["backupkeymode_0"] = ok._hid.writes
    return frames


def record_challenges():
    payloads = [b"", b"\x00", bytes(range(32)), pattern(9, 57), pattern(10, 100),
                pattern(11, 741), pattern(12, 1152)]
    return [{"payload_hex": p.hex(),
             "digits": list(protocol.challenge_code(p)),
             "digits_duo": list(protocol.challenge_code(p, duo=True))} for p in payloads]


def record_derived_xwing_challenges():
    out = []
    for seed in (1, 2, 3):
        request = pattern(seed, 32 + onlykey_hid.XWING_CT_SIZE)
        out.append({"request_hex": request.hex(),
                    "digits": [int(d) for d in derived_challenge_code_str(request).split()],
                    "digits_duo": [int(d) for d in derived_challenge_code_str(request, duo=True).split()]})
    return out


def record_responses():
    texts = [r.value for r in protocol.KnownResponse] + [
        "UNLOCKEDv3.1.0-prodc",
        "Successfully set PIN",
        "Error PINs Don't Match",
        "Timeout occured while waiting for confirmation on OnlyKey",
    ]
    out = []
    for t in texts:
        report = t.encode().ljust(64, b"\0")
        kind = protocol.classify_response(report)[0]
        out.append({"text": t, "kind": kind})
    return out


decrypt_frames = {
    "ecdh_derived_v1": record_ecdh(132),
    "ecdh_derived_v2": record_ecdh(232),
    "ecdh_stored_ecc5": record_ecdh(105),
}
kem_frames, kem_inputs = record_kem()
decrypt_frames.update(kem_frames)
decrypt_frames["rsa_decrypt_rsa1"], rsa_ct = record_rsa()

goldens = json.loads(GOLDENS.read_text())
goldens["python_versions"] = {name: metadata.version(name) for name in ("onlykey", "lib-agent")}
goldens["challenge_codes"] = record_challenges()
goldens["derived_xwing_challenges"] = record_derived_xwing_challenges()
goldens["responses"] = record_responses()
goldens["decrypt_frames"] = decrypt_frames
goldens["decrypt_inputs"] = {
    "identity": "ferris@example.com",
    "p256_peer_hex": PEERS["nist256p1"].hex(),
    "x25519_peer_hex": PEERS["curve25519"].hex(),
    "rsa_ciphertext_hex": rsa_ct.hex(),
    **kem_inputs,
}
goldens["sign_frames_v2"] = record_sign_v2()
goldens["restore"] = record_restore()
goldens["pin_frames"] = record_pins()
goldens["settings_frames"] = record_settings()
GOLDENS.write_text(json.dumps(goldens, indent=1))
print(f"recorded {len(decrypt_frames)} decrypt requests and the rest in {GOLDENS}")

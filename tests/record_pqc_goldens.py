"""Record what the Python `onlykey-cli` sends for composite post-quantum
OpenPGP keys (`setkey PQCn p`, `signpqc`, `decryptpqc`), and what it makes
of the replies.

Drives onlykey 1.3.1 (`onlykey.client` and `onlykey.pqc`) against a fake
HID device, as tests/record_python_goldens.py does, and writes
tests/goldens_pqc.json, which the Rust tests in src/pqc.rs compare with.

    python3 -P tests/record_pqc_goldens.py

Keys written:
  python_versions   the package version the goldens came from
  load              `setkey PQC2 p <hex>`: the blob and the three reports
  sign              `pqc.sign` with each half: slot, half, digest, the
                    reports, the challenge digits, the reply reports and the
                    signature the client took from them
  decrypt           `pqc.decrypt` with an X25519 point and an ML-KEM-768
                    ciphertext: the same fields, with the shared secret

Left out on purpose:
  - `loadpqc FILE`: it reads an armored OpenPGP key through a Node.js
    bridge; what it then sends is the same as `setkey PQCn p`.
"""
import contextlib
import io
import json
import pathlib
import time
from importlib import metadata

from onlykey import pqc, protocol
from onlykey.client import OnlyKey

GOLDENS = pathlib.Path(__file__).with_name("goldens_pqc.json")

# The clients sleep before reading replies; nothing here needs to wait.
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


def text_report(text):
    return text.encode().ljust(64, b"\0")


def record_load():
    blob = pattern(0x5A, pqc.PQC_PGP_BLOB_LEN)
    ok = client([text_report("Successfully set RSA Key")])
    with contextlib.redirect_stdout(io.StringIO()):
        ok.setkey(2, "p", "", blob.hex())
    return {"slot": 2, "blob_hex": blob.hex(), "writes": ok._hid.writes}


def record_sign():
    out = {}
    for name, slot, half, digest, want in [
        ("ecc_rsa1", 1, pqc.HALF_ECC, pattern(0x10, 32), pqc.ED25519_SIG_LEN),
        ("pqc_rsa3", 3, pqc.HALF_PQC, pattern(0x20, 64), pqc.MLDSA_SIG_LEN),
    ]:
        replies = data_reports(-(-want // 64), seed=half + 1)
        ok = client(replies)
        sig = pqc.sign(ok, slot, half, digest)
        out[name] = {
            "slot": slot,
            "half": half,
            "digest_hex": digest.hex(),
            "writes": ok._hid.writes,
            "digits": list(protocol.challenge_code(bytes([half]) + digest)),
            "replies": [r.hex() for r in replies],
            "signature_hex": sig.hex(),
        }
    return out


def record_decrypt():
    out = {}
    for name, slot, data in [
        ("x25519_rsa1", 1, pattern(0x30, pqc.X25519_PT_LEN)),
        ("mlkem_rsa4", 4, pattern(0x40, pqc.MLKEM_CT_LEN)),
    ]:
        replies = data_reports(1, seed=len(data) & 0x7F)
        ok = client(replies)
        secret = pqc.decrypt(ok, slot, data)
        out[name] = {
            "slot": slot,
            "input_hex": data.hex(),
            "writes": ok._hid.writes,
            "digits": list(protocol.challenge_code(data)),
            "replies": [r.hex() for r in replies],
            "secret_hex": secret.hex(),
        }
    return out


goldens = {
    "python_versions": {"onlykey": metadata.version("onlykey")},
    "load": record_load(),
    "sign": record_sign(),
    "decrypt": record_decrypt(),
}
GOLDENS.write_text(json.dumps(goldens, indent=1) + "\n")
print(f"recorded composite PQC load, sign and decrypt requests in {GOLDENS}")

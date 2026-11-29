"""Record the reports the Python onlykey client writes to load OpenPGP keys.

Parses each throwaway test key here with the client's OpenPGP.js bridge
(`onlykey.pgp_bridge`, which needs Node.js), loads every primary key and
subkey with `OnlyKey._load_single_key` against a fake HID device, and stores
what it writes in python_frames.json. The okctl tests in
okctl/src/key/pgp.rs compare their reports with these byte for byte.

    python3 okctl/tests/data/pgp/record_python_frames.py

The client's own `loadkey` sends only the primary key to a named slot, and
gives every key of an ECC file the primary's curve; each key is recorded
here with its own curve, as `loadkey` would send it were it that key's turn.
The keys are made by gpg in a scratch GNUPGHOME and protect nothing.
"""
import json
import pathlib
import time

from onlykey import pgp_bridge
from onlykey.client import OnlyKey

HERE = pathlib.Path(__file__).parent
PASSPHRASES = {"rsa2048": "correct horse"}

# setkey sleeps before reading a reply that never comes.
time.sleep = lambda _s: None


class FakeHid:
    def __init__(self):
        self.writes = []

    def write(self, data):
        self.writes.append(bytes(data).hex())

    def read(self, n, timeout_ms=0):
        return []


def capture(key, slot, features, curve):
    ok = OnlyKey(connect=False)
    ok._hid = FakeHid()
    ok.read_string = lambda *a, **k: ""
    ok._load_single_key(key, slot, features, curve != 0, curve)
    return ok._hid.writes


out = {}
for path in sorted(HERE.glob("*.asc")):
    name = path.stem
    parsed = pgp_bridge.parse_key_file(str(path), PASSPHRASES.get(name))
    for index, k in enumerate(parsed["keys"]):
        if k["kind"] == "rsa":
            key = {"name": k["name"], "p": bytes.fromhex(k["p"]), "q": bytes.fromhex(k["q"])}
            slot, curve = 1, 0
        else:
            key = {"name": k["name"], "s": bytes.fromhex(k["s"])}
            slot, curve = 101, k["curve"]
        for features in ("s", "d"):
            out[f"{name}_{index}_{features}"] = capture(key, slot, features, curve)

(HERE / "python_frames.json").write_text(json.dumps(out, indent=1, sort_keys=True) + "\n")
print(f"recorded {len(out)} loads")

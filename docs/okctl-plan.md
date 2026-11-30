# Plan: moving onlykey-cli's commands to okctl

`okctl` manages the token itself; `okagent` signs with its keys. okctl
follows the Python `onlykey-cli` (onlykey 1.3.1) for what it can do, but
groups its commands by what they act on instead of copying the flat names.
Commands move one at a time, each in its own commit with its tests.

Done so far: all of Phase 1 (`okctl status`, `config set`, `slot list /
set / wipe`, `key list / import / generate / load / wipe / label`, `pin
set`, `backup restore / passphrase / verify`), Phase 2 (`okctl fido`, `kem`,
HMAC keys on 3.1.0, Curve25519 and OpenPGP keys) and Phase 3 (`pqc sign`,
`fido reset`, `firmware update / verify`). Only the capabilities report is
left, waiting on firmware that sends it.

## The command map

Each onlykey-cli command, the okctl command it becomes, and what the
`onlykey-agent` library already has for it.

### Phase 1: the library has it

Only the command line is missing. These can move in any order.

| onlykey-cli | okctl | Library |
| --- | --- | --- |
| `settime`, `fwversion`, `version` | `okctl status` (done) | `OnlyKey::open` (sets the time), `status`, `firmware_version` |
| `init` | `okctl pin set [--second-profile \| --self-destruct]` (done) | `setup::set_pin`, which takes the PIN on the buttons |
| `getlabels` | `okctl slot list` (done) | `slot_labels` |
| `setslot SLOT FIELD VALUE` | `okctl slot set SLOT --label/--url/--username/--password/--totp/--delay1..3/--after-username/...` (done) | `set_slot_field`, `SlotField` |
| `wipeslot SLOT` | `okctl slot wipe SLOT` (done) | `wipe_slot` |
| `getkeylabels` | `okctl key list` (done, from `okagent slots`) | `key_labels`, `stored_public_key` |
| `setkey` (hex key) | `okctl key load SLOT --type TYPE [--sign ...] FILE` (done) | `set_ecc_key`, `set_rsa_key`, `set_kem_key`, `set_hmac_key` |
| `genkey` | `okctl key generate SLOT --type TYPE [--sign ...]` (done; RSA keys, which `genkey` cannot make, are generated on the host and loaded) | `generate_ecc_key`, `generate_kem_key` |
| `wipekey SLOT` | `okctl key wipe SLOT` (done) | `wipe_key` |
| `setkey ... label` | `okctl key label SLOT TEXT` (done) | `set_key_label` |
| `idletimeout`, `wipemode`, `keytypespeed`, `ledbrightness`, `keylayout`, `lockbutton`, `hmackeymode`, `sysadminmode`, `touchsense`, `backupkeymode` | `okctl config set NAME VALUE` (done) | `apply_setting`, `Setting` |
| `derivedkeymode`, `storedkeymode`, `webderivemode` (and `touchsense`'s challenge modes) | `okctl config set derived-input / stored-input / web-derive-input` (done) | `Setting::DerivedKeyInput`, `StoredKeyInput`, `WebDeriveInput` |
| `backuppassphrase` | `okctl backup passphrase` (done) | `set_backup_passphrase` |
| (none; the app's Verify Backup) | `okctl backup verify FILE` (done) | `Backup::parse`, `is_verified`; needs no token |

### Phase 2: the library needs a little

| onlykey-cli | okctl | Missing |
| --- | --- | --- |
| `capabilities` | `okctl status --capabilities` | blocked on firmware: no firmware source we have answers the OKGETLABELS `c` report (it returns the slot labels). An implementation matching the Python client's layout is on branch `worktree-agent-aeb8f71bde94d217d` (b88ace0), ready if a firmware with the report appears |
| `webcryptpolicy 0-2` | `okctl config set web-crypt-policy` (done) | added `Setting::WebCryptPolicy` |
| `backupkeymode 0` (unlock) | `okctl config set backup-key unlocked` (done) | added `Setting::PermitBackupKeyChanges` |
| `decryptpqc`, `loadpqc` | `okctl kem decapsulate RSAn --ciphertext F` (done), `okctl key load RSAn --type pqc-pgp F` (done, from the 160-byte seed blob in hex as `setkey PQCn p` takes it; `loadpqc`'s armored OpenPGP key needs a Node.js bridge in onlykey-cli and is left out) | added `pqc::set_composite_key` and `composite_decrypt`; also `okctl kem public-key` and `kem decapsulate` for the stored and derived ML-KEM and X-Wing keys (done) |
| `wink`, `ping`, `rng` | `okctl fido wink / ping / rng` (done) | `CtapHid::wink`, `ping`, `random_bytes`; rng is the SoloKeys vendor CTAPHID command 0xE0, which the OnlyKey's FIDO code (derived from Solo's) answers |
| `credential` (list, delete) | `okctl fido credential list / delete` (done) | `credman::enumerate`, `credman::delete_credential` |
| `set-pin`, `change-pin` | `okctl fido pin set / change` (done) | `pin::set_pin`, `pin::change_pin` |

Also for Phase 2, found while moving `key load`:

| onlykey-cli | okctl | Missing |
| --- | --- | --- |
| `setkey HMAC1 h ...` on firmware 3.1.0 | `okctl key load HMAC1 --type hmac` (done) | 3.1.0 refuses HMAC keys over OKSETPRIV ("reserved slot"); `set_hmac_key` then writes them as YubiKey-style frames in feature reports on the keyboard interface (`HidTransport::write_feature`), as ykpersonalize does. The OnlyKey app sends only OKSETPRIV, so 3.1.0 refuses it too |
| `setkey ECCn c ...` | `okctl key load ECCn --type curve25519` and `key generate --type curve25519` (done) | Done: `EccKeyType::Curve25519` (type 4), decrypt and backup only. The hex key is RFC 7748 order and is reversed and clamped for the firmware, which keeps it big-endian (onlykey-cli sends it as given). `key list` tells it from Ed25519 by asking again with type 4 in the tag byte: an Ed25519 slot then answers with the seed's X25519 key, a Curve25519 slot with the same key |
| `loadkey FILE` (OpenPGP) | `okctl key load SLOT --pgp FILE [--pgp-key KEYID]` (done) | Done, with rPGP (`pgp` 0.21.1): RSA p and q, Ed25519 seeds, cv25519/X25519 as Curve25519, NIST P-256 and secp256k1 scalars. Picks the key (primary or subkey) whose flags suit the usage and whose kind suits the slot, where onlykey-cli and the app load the primary key. rPGP cannot read ECDH secp256k1 subkeys, which are left out. Composite PQC keys are not taken |

### Phase 3: new protocol work, more risk

| onlykey-cli | okctl | Notes |
| --- | --- | --- |
| `signpqc` | `okctl pqc sign SLOT --half ecc\|pqc --digest F` (done) | added `pqc::composite_sign`: Ed25519 or ML-DSA-65; requests match onlykey-cli (`tests/goldens_pqc.json`) |
| `reset` | `okctl fido reset` (done) | `ctap::reset`; wipes every FIDO credential, so it asks twice and only `--yes-wipe-everything` skips that |
| `loadfirmware` | `okctl firmware update FILE` (done), `okctl firmware verify FILE` (done) | `firmware`: `Firmware::parse`, `OnlyKey::request_bootloader`, `wait_for_bootloader`, `Bootloader::load`, `update`; tested against onlykey 1.3.1's writes (`tests/goldens_firmware.json`), never on hardware or the simulator, which has no bootloader |

### Left out

- onlykey-cli's interactive prompt (running it with no arguments).
- DUO-only paths (`getduolabels`, DUO PIN entry): the DUO is out of scope.

## Rules every moved command follows

- **No secrets on the command line.** Passwords, TOTP secrets, PINs and
  passphrases are asked for on the terminal, or read from a file or stdin,
  never taken as arguments (onlykey-cli takes several as arguments).
- **Config mode is not detected.** Like `key import`, a command that needs
  config mode says so in its help and reports the firmware's refusal; it
  does not probe the token first.
- **Destructive commands confirm**, with `-y` to skip, as `key import` and
  `backup restore` do.
- **Nothing that types is triggered in tests on the gadget backend**: the
  simulator's typing reaches the desktop. Use the socket backend instead.
- Each command gets: a section in `okctl/okctl.1`, a README row, unit tests
  against a scripted token (with Python goldens where a request is new), and
  a simulator run when the request changes the token.

## Simulator tests on Linux and macOS

The simulator tests (`tests/simulator.rs`, `tests/simulator_pqc.rs`,
`okctl/tests/simulator.rs`, `okctl/tests/simulator_fido.rs`) run in CI on
both Linux and macOS, against a pinned onlykey-simulator commit
(`SIMULATOR_REF` in `.github/workflows/ci.yml`; CI runs all but the PQC
test).

- **Linux** attaches the simulator through UHID, and the tests reach it
  through hidapi like a real OnlyKey.
- **macOS** cannot attach it as a HID device (`IOHIDUserDevice` needs an
  entitlement Apple grants), so there the tests use the simulator's socket
  backend. The `sim-socket` feature (library and okctl, Unix only, never in
  release builds) adds a transport for it: while `ONLYKEY_SIM_SOCKET` names
  the socket, `list_devices` lists only the simulated OnlyKey and FIDO
  interfaces, and the `HidapiTransport` openers connect to the socket,
  feature reports included. Run them with `ONLYKEY_SIM_BACKEND=socket` and
  `--features sim-socket`.
- **What macOS CI does not cover**: hidapi itself. Device matching and the
  keyboard-interface permission that HMAC key writes may need still need a
  real OnlyKey on a Mac.

The simulator changes this took (onlykey-simulator `3fb8102` to
`6730b2f`):

- The socket backend is a stream socket with a 2-byte length before each
  message, since macOS has no `SOCK_SEQPACKET` Unix sockets
  (`tools/okclient.py` speaks it too).
- macOS ports: only the socket backend is built there; Homebrew GCC; flash
  mapped at `0x200000000000`; `Time.h` searched only for `#include "..."`
  (case-insensitive file system); `usb_desc.c` built without weak aliases,
  which Mach-O lacks.
- Short sleeps overshoot by milliseconds on a macOS runner, which made the
  firmware several times slower. There the simulator sleeps to within 2 ms
  of each deadline and spins the rest: start-up fell from 5-10 s to 2-3 s
  (1.5 s on Linux).
- The simulator logs `firmware ready` when start-up is over and
  `unlocked: USB input wiped` when an unlock is. The test fixture waits for
  those instead of fixed times: buttons do nothing before the first, and
  the firmware drops requests that arrive before the second.

The simulator serves one connection at a time, so a test cannot hold the
OnlyKey and FIDO interfaces open together; none does.

## Order

1. Done: `okctl status`, `slot list`, `key list`.
2. Done: `config set`, `key generate / load / wipe / label`, `slot set / wipe`.
3. Done: `pin set`, `backup passphrase`, `backup verify`.
4. Phase 2, then Phase 3 only on request.

## Open questions

- Decided: `okagent status` and `okagent slots` moved to okctl
  (`okctl status`, `okctl key list`). `okagent devices` stays, since it
  lists the FIDO keys `--fido-device` chooses between.
- Decided: `okctl config set` takes names (`wipe-mode full`), not
  onlykey-cli's numbers. Value 3 of `webcryptpolicy` (both bits) is left
  out; the second-profile mode is left to first-use setup, since the token
  does not answer when it is set.
- Does okctl need a `--device PATH` to choose between several OnlyKeys?

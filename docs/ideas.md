# Ideas for 2.2.0

Candidate features for the next release. None of them is promised; each
needs a plan before work starts. They are grouped by area and, within a
group, ordered by how much they give for the effort.

## Token key management

1. **`okagent slots`**: list which of ECC1 to ECC16 and RSA1 to RSA4 hold a
   key, with its type and fingerprint. Today an empty slot only shows up as
   "Error no ECC Private Key set in this slot" when it is used.
2. **`okagent import --slot ECC3 FILE`**: write an existing ed25519,
   nistp256 or RSA private key into a slot, so the OnlyKey app is no longer
   needed for that. It overwrites whatever the slot holds, so it needs a
   confirmation step, and it needs testing on hardware.
3. **Slot labels**: read the labels the OnlyKey app gives slots and show
   them in `okagent pubkey` output and in the challenge prompt.

## FIDO

4. **`okagent keygen-sk`**: enrol `sk-ssh-ed25519` and `sk-ecdsa` keys
   (resident or not, verify-required or not) through the pure-Rust CTAP2
   client, with no libfido2 middleware. That matters most on Windows. It is
   the other half of `okagent load-resident`.
5. **`okagent fido-info`**: show an authenticator's AAGUID, firmware, PIN
   retries (read without spending one) and resident credentials.

## Workflow helpers

6. **Git commit signing**: `okagent pubkey --allowed-signers ID` prints a
   line for `gpg.ssh.allowedSignersFile`, and `okagent git-config ID` prints
   the `user.signingkey` and `gpg.format = ssh` settings.
7. **`okagent pubkey --fingerprint`**: SHA256 fingerprints, to match against
   server logs and `ssh-add -l`.
8. **Per-host identity policy**: a `hosts = ["*.example.com"]` list on an
   `[[identity]]` in the config, enforced through `session-bind@openssh.com`.
   A forwarded agent then cannot sign for unrelated keys, and ssh stops
   offering every key to every server (the "too many authentication
   failures" problem).

## Robustness and user experience

9. **Hotplug awareness**: notice when the OnlyKey is unplugged or locked and
   say "unlock your OnlyKey" through `--notify-command`, rather than failing
   the signature with no hint.
10. **`okagent doctor`**: check the udev rule and hidraw permissions, that
    `SSH_AUTH_SOCK` points at okagent, the askpass program, and that
    `ssh-copy-id` reads keys from `ssh-add -L`.

## Outside the current scope

okagent is SSH only, for the original OnlyKey. These would widen that, so
they are listed only for completeness:

- A GPG agent or an age plugin, as the Python `onlykey-agent` project has.
- OnlyKey DUO support.

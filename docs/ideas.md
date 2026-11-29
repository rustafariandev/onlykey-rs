# Ideas for 2.2.0

Candidate features for the next release. None of them is promised; each
needs a plan before work starts. They are grouped by area and, within a
group, ordered by how much they give for the effort.

## Token key management

1. **`okagent slots`** (done for 3.0.0; now `okctl key list`): list which of ECC1 to ECC16 and RSA1 to RSA4 hold a
   key, with its type and fingerprint. Today an empty slot only shows up as
   "Error no ECC Private Key set in this slot" when it is used.
2. **`okagent import --slot ECC3 FILE`** (done for 3.0.0; now `okctl key import`): write an existing ed25519,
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
   failures" problem). See [the design](#per-host-identity-policy) below.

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

## Designs

### Per-host identity policy

A draft for idea 8, not yet checked against a real `sshd`.

#### Configuration

```toml
[[identity]]
name = "git@github.com"
hosts = ["github.com"]

[[identity]]
name = "ferris@example.com"
hosts = ["*.example.com", "admin@bastion.example.com"]

[[identity]]
name = "ferris@laptop"          # no hosts: usable anywhere, as today
```

Each `hosts` entry is `[user@]host`. A user part restricts the login name
on the server.

#### How the agent knows the destination

The agent never sees a hostname. Since OpenSSH 8.9, `ssh` sends
`session-bind@openssh.com` on each agent connection after key exchange and
before it lists keys. The message carries the server's host key, signed
over the session ID. ssh-agent-kit already verifies the signature and keeps
the binding (`Connection::bindings()`).

So the names in `hosts` are turned into host keys from `~/.ssh/known_hosts`
and `/etc/ssh/ssh_known_hosts`, as `ssh-add -h github.com` does:

- Exact names match hashed entries too (`HashKnownHosts`), by hashing the
  name with each entry's salt.
- Wildcards such as `*.example.com` match plain entries only, since a hash
  cannot be matched against a pattern.
- `@cert-authority` lines cannot be used: the kit refuses
  host-certificate constraints (`CertificateAuthorityOnly`).
- `@revoked` lines remove a key.
- The files are read when needed and again when their modification time
  changes. On a first connection to a new server, `ssh` writes its host key
  after the user accepts it and before it binds and lists, so a cache that
  follows the file keeps working without an agent restart.

#### Enforcement

Two ways in, both in ssh-agent-kit:

1. Give each restricted config key a `DestinationConstraint` list, as if it
   had been added with `ssh-add -h`. The kit's matching, ported from
   OpenSSH and tested, then covers listing, signing and forwarding chains.
   This needs backend keys (OnlyKey entries) to accept constraints; today
   `KeyConstraints` is only on the `ssh-add` path, so this may need a kit
   change.
2. Implement `Policy`: `allow_list` hides a key whose hosts do not include
   the connection's last bound host key, and `allow_sign` refuses it, since
   hiding alone does not stop a client that already knows the key.
   Simpler, but forwarding becomes okagent's own logic.

Prefer the first if the kit can take it.

#### Effect

- `ssh github.com` against a long-running `okagent serve` is offered only
  the `git@github.com` key. (`okagent ssh` already avoids the "too many
  authentication failures" problem with `IdentitiesOnly`.)
- A compromised host the agent is forwarded to cannot use the GitHub key to
  sign into `example.com` servers, or the reverse.
- A connection with no binding is local use, and every key works there, as
  in OpenSSH's agent: `ssh-keygen -Y sign` (git commit signing), `ssh-add
  -l`, OpenSSH clients older than 8.9, and PuTTY or other Pageant clients.
  An optional `strict = true` could refuse restricted keys there, at the
  cost of commit signing with them.

#### Open questions

1. **Forwarding paths.** `ssh-add -h github.com` allows the key only from
   this machine straight to GitHub; through a bastion it takes
   `bastion>github.com`. The alternative, "these destinations by any path",
   is weaker against a hostile hop but is what `hosts =` suggests.
2. **Names missing from known_hosts.** Such a host can never use the key.
   Warn at startup, or report it from `okagent doctor` (idea 10).
3. **`ssh-add -s` keys.** Inherit `hosts` from a config entry with the same
   identity, or stay unrestricted unless added with `-h`.

#### Work

A `known_hosts` parser (plain, hashed, `[host]:port`, wildcards, negation,
`@revoked`), the `hosts` config field, and tests built from fake bindings
with the kit's test support. One run against a real `sshd` should confirm
that `ssh` binds before it lists.

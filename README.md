# onlykey-rs

SSH keys on an [OnlyKey](https://onlykey.io) hardware token, from Rust.

A clean-room port of the SSH half of the Python
[`onlykey-agent`](https://github.com/trustcrypto/onlykey-agent). The private
key never leaves the token: it is re-derived on the device from an identity
string such as `ferris@example.com` for every operation, and each signature is
confirmed by entering a 3-digit challenge on the buttons. Given the same
identity and curve this port derives exactly the same public key as the
Python agent, so existing `authorized_keys` entries keep working. Keys the
OnlyKey app has written into one of the token's 16 ECC slots or 4 RSA slots
("stored keys") can be used the same way.

Three crates:

- **`okagent`**: a command-line SSH agent.
- **`okctl`**: sets up and manages the token, in the spirit of the Python
  `onlykey-cli`.
- **`onlykey-agent`**: the library underneath both.

Scope: SSH only (no GPG, no age), the original OnlyKey (not DUO), Linux, macOS
and Windows.
Key types: ed25519 and nistp256 (derived or stored), RSA 2048 and 4096
(stored only). A plain ed25519, RSA or ECDSA (nistp256/384/521) private key
(and DSA, with the `dsa` build feature) can also be loaded into a running agent with `ssh-add FILE` and signed in
memory, with no token involved. FIDO security-key SSH keys
(`sk-ssh-ed25519@openssh.com` and `sk-ecdsa-sha2-nistp256@openssh.com`) can be
loaded the same way and are signed by the attached authenticator over a
pure-Rust CTAP2 client, with no C library involved.

## Setup

- A Rust toolchain (edition 2024).
- Linux: no C libraries, the HID backend is pure Rust and reads
  `/dev/hidraw*` directly. A udev rule is needed so the device can be opened
  without root: copy `packaging/common/49-onlykey.rules` to
  `/etc/udev/rules.d/` and replug the device (the packages install it).
  "Permission denied" means the rule is missing. It grants the device to the
  user at the active local session; the rule from the
  [OnlyKey docs](https://docs.crp.to/linux.html) instead lets every local
  user use the token.
- macOS: the Xcode Command Line Tools (`xcode-select --install`), which
  build hidapi's IOKit backend. No driver or permission setup is needed.
- Windows: the MSVC build tools (Visual Studio's "Desktop development with
  C++"), which build hidapi's Win32 backend, and Windows' own OpenSSH Client
  (Settings → System → Optional features). No driver is needed. See
  [Windows](#windows) for how the agent is reached there. The release zip
  needs neither the build tools nor a Visual C++ runtime.

```sh
cargo install --git https://github.com/rustafariandev/onlykey-rs okagent
cargo install --git https://github.com/rustafariandev/onlykey-rs okctl   # token management
```

Prebuilt packages and a static binary are published on the
[releases page](https://github.com/rustafariandev/onlykey-rs/releases): a
universal `x86_64` musl tarball, a `.deb` for Debian 12+ and Ubuntu 22.04+,
an `.rpm` for RHEL 8+, and a `.pkg.tar.zst` for Arch. Each installs the
`okagent` and `okctl` binaries, man pages, a systemd user unit, the udev rule, and shell completions;
see [`packaging/README.md`](packaging/README.md). For Windows there is an
`x86_64` MSI, and a zip whose `install.ps1` does the same; see
[Windows](#windows). `okagent completions SHELL` (and `okctl completions SHELL`)
prints a completion script, and `make package-all` builds every package
locally with podman.

A man page lives at `okagent/okagent.1`; `man -l okagent/okagent.1` reads it
from the checkout, or copy it to `~/.local/share/man/man1/` to get
`man okagent`.

## okagent

| Command | What it does |
| --- | --- |
| `okagent devices` | Attached OnlyKeys and FIDO security keys, with the paths `--fido-device` takes. |
| `okagent load-resident` | Add the resident SSH keys on FIDO security keys to the agent, keeping verify-required (unlike `ssh-add -K`). |
| `okagent pubkey ID...` | Public keys in `authorized_keys` format. |
| `okagent run ID... -- CMD` | Run a command with a temporary agent in `SSH_AUTH_SOCK` (and `SSH_AGENT_PID`). |
| `okagent shell ID...` | Start `$SHELL` with a temporary agent. |
| `okagent git [-i ID]... ARGS` | Run git with a temporary agent; the keys come from `-i`, the config file or `--pubkey-file`, else `git@github.com`. |
| `okagent ssh ID [ARGS]` | Connect with ssh; the host part of the identity is the destination, and a `:port` suffix is passed as `-p`. `--host` overrides the destination; `-i ID` serves extra keys for forwarding. |
| `okagent mosh ID [ARGS]` | The same with mosh; its ssh step uses the identity's key. `--host` overrides the destination, and `-i` serves extra keys. |
| `okagent ssh-copy-id ID [ARGS]` | Install the identity's public key on the host with ssh-copy-id. `--host` overrides the destination. |
| `okagent serve [ID...]` | Long-lived agent on a unix socket. |

An identity is `[user@]host`. Pass `--curve nistp256` for a P-256 key; the
default is ed25519. Identities can be omitted when the config file lists them,
or when `--pubkey-file` names them (see below). With no identities from any
source, `serve`, `run`, `shell`, `git` and `pubkey` start with an empty key list: a
long-lived agent can then be filled with `ssh-add` (`ssh-add FILE` for a plain
key, `ssh-add -s [user@]host` for an OnlyKey key) just like a bare
`ssh-agent`. `ssh`, `mosh` and `ssh-copy-id` still need an identity to know
which key to log in with. Use an empty long-lived agent in place of
`ssh-agent` by pointing `SSH_AUTH_SOCK` at its socket and using the usual
tools:

```sh
eval "$(okagent serve --daemon)"      # starts the agent, sets SSH_AUTH_SOCK
ssh-add ~/.ssh/id_ed25519             # a plain key, signed in memory
ssh-add -s ferris@example.com         # an OnlyKey key, derived on demand
ssh-add -c ~/.ssh/id_ed25519          # ...and confirm each use from now on
```

A key added with `ssh-add -c` asks before every signature: on the terminal
while okagent runs in the foreground there, else through the `--askpass`
program; with neither, the signature is refused. Destination-constrained keys (`ssh-add -h`) are
served only on a connection the OpenSSH client has bound to a permitted host
with its `session-bind@openssh.com` extension. `--key-lifetime SECONDS` gives
keys added later a default lifetime, as `ssh-agent -t` does.

By default the identity's host is also the ssh destination. Pass
`--host [user@]server[:port]` (or `-H`) to `ssh`, `mosh` or `ssh-copy-id` to connect
somewhere else while the identity still names the key. So
`okagent ssh ferris@example.com --host admin@server.example.com` signs as
`ferris@example.com` but logs in as `admin` on `server.example.com`. A
`--host` without a user keeps the identity's user; a `--host` without a port
uses the default port (the identity's `:port` is not carried over).

Pass `--slot ECC3` (slots `ECC1` to `ECC16`) or `--slot RSA1` (`RSA1` to
`RSA4`) to use the key stored in that slot instead of deriving one. The
identity then only names the key: it appears in the prompt and the key
comment, and `okagent ssh` still takes the destination from it. For an ECC
slot the curve must match the key type the slot was written with; a mismatch
is reported as such rather than producing a wrong key. An RSA slot takes no
curve, and whether it holds a 2048- or 4096-bit key is read from the token.
RSA keys are never derived, only stored. The token signs SHA-256 or SHA-512
digests, so a client asking for the legacy SHA-1 `ssh-rsa` signature is
refused; OpenSSH has asked for `rsa-sha2-*` since 7.2.

Firmware v3.1.0 adds a second derivation scheme, HKDF-SHA256 in place of the
original SHA-256. Pass `--derivation v2` (or set `derivation = "v2"` in the
config, globally or per identity) to use it. It gives a different key for the
same identity, so `v1` stays the default and existing `authorized_keys`
entries keep working; it is the same key as the Python agent's
`--skey derived-v2`. A v2 key's comment ends in `|v2`
(`<ssh://ferris@example.com|ed25519|v2>`), and on older firmware okagent
refuses it with an error naming the firmware version.

`okagent ssh-copy-id` installs the identity's public key on the host by
running `ssh-copy-id` against a temporary agent that serves only that key, so
its trial login and the install both sign with the token. The host part is the
destination, a `:port` suffix becomes `-p`, and any further arguments are
passed to `ssh-copy-id`. It needs an `ssh-copy-id` that takes keys from
`ssh-add -L`; the one shipped by current OpenSSH does.

Pass `-i [user@]host` (repeatable) to `ssh` or `mosh` to serve extra
identities from the temporary agent alongside the primary one. Only the
primary identity's key is used to log in, but the extra keys travel with
agent forwarding (`-A`), so `okagent ssh -i git@github.com ferris@example.com
-A` can run `git` on the remote host. Give `-i` before the identity, since a
literal `-i` for ssh must be passed after `--`.

A running agent can also be given keys on the fly. `ssh-add -s PROVIDER`
adds one and `ssh-add -e PROVIDER` removes it again, where `PROVIDER` is
either a bare `[user@]host` for a derived ed25519 key or a full key label as
printed by `okagent pubkey`: `<ssh://[user@]host|curve[|slot]>`. The key is
read from the OnlyKey when it is added, so `ssh-add -s` fails if the device
is unavailable or the slot is empty. Answer the PIN prompt with an empty
passphrase (or set `SSH_ASKPASS`). This is handy for long-lived agents and
for adding a key while another one is already being served:

```sh
okagent serve ferris@example.com &
ssh-add -s git@github.com                       # derived ed25519
ssh-add -s '<ssh://old@example.com|rsa|RSA1>'   # stored RSA key
ssh-add -L
ssh-add -e git@github.com
```

A plain private key can be loaded the same way with `ssh-add FILE`
(`ssh-add ~/.ssh/id_ed25519`). The agent then signs with it entirely in
memory, with no token and no button press; `ssh-add -d FILE` removes that key
(given the `.pub` of a token key, it removes that one too) and `ssh-add -D`
removes every identity, including those from the config file, until the agent
restarts or they are added back with `ssh-add -s`. ed25519, RSA, ECDSA
(`ecdsa-sha2-nistp256`, `-nistp384`, `-nistp521`) keys are accepted; an RSA key
under 1024 bits is refused, as OpenSSH refuses it. An RSA key signs
`rsa-sha2-256` or `rsa-sha2-512` (a client asking for the legacy SHA-1
`ssh-rsa` signature is refused, as with the token); ECDSA uses the curve's own
digest. DSA (`ssh-dss`) keys are accepted only when okagent is built with the
`dsa` feature (`cargo install ... okagent --features dsa`); they sign with
SHA-1 and only work with OpenSSH builds that still enable `ssh-dss`, which
OpenSSH turned off in 9.8 and removed in 10.0. A key stays loaded only for the life of the agent:

```sh
okagent serve ferris@example.com &
ssh-add ~/.ssh/id_ed25519
ssh-add ~/.ssh/id_rsa
ssh-add ~/.ssh/id_ecdsa
ssh-add -d ~/.ssh/id_rsa
```

FIDO security-key SSH keys work the same way. `ssh-add ~/.ssh/id_ed25519_sk`
(or `id_ecdsa_sk`) loads a key whose private half is actually on the
authenticator; when a client signs, okagent drives the device with a
pure-Rust CTAP2 client, so it works with any FIDO2 key (a YubiKey, the
OnlyKey's own FIDO applet, and so on) and needs no C library. Older U2F-only
(CTAP1) keys are not supported. A key made with
`ssh-keygen -t ed25519-sk` or `-t ecdsa-sk` must be touched to sign; a key
made with `-O verify-required` also needs the authenticator's PIN: okagent
asks for it with `--askpass` (default `$SSH_ASKPASS`, e.g.
`/usr/libexec/openssh/ssh-askpass`), or on the terminal when there is no
askpass program, then waits for the touch. `--pin-cache SECONDS` (or
`pin-cache` in the config) reuses the PIN for that long; by default it is
asked for at every signature. Load resident keys (`ssh-keygen -O resident`)
with `okagent load-resident` rather than `ssh-add -K`, which drops the
verify-required flag so the authenticator hides such a key and it cannot sign.
With several authenticators attached, okagent
asks each one silently which holds the credential, so only that one asks
for a touch. The OnlyKey's own FIDO applet is left out unless no other
authenticator is attached; to sign with it alongside another, or
to pin one device, pass `--fido-device /dev/hidrawN` (or set `fido-device`
in the config):

```sh
okagent serve ferris@example.com &
ssh-add ~/.ssh/id_ed25519_sk
export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/okagent/agent.sock"
ssh ferris@example.com          # touch the key to sign
```

If the key's public key is already known there is no need to read it from
the device: start the agent with `--pubkey-file` and an add for one of those
identities is served from the file, so `ssh-add -s` works with the OnlyKey
unplugged. The provider string must match a label in the file exactly:

```sh
okagent pubkey git@github.com > ~/.ssh/onlykey.pub
okagent serve --pubkey-file ~/.ssh/onlykey.pub ferris@example.com &
ssh-add -s git@github.com                       # no device needed
```

### Certificates

OpenSSH certificates work for every kind of key the agent serves. Each is
listed as an identity of its own and signs with the key it certifies:

- `ssh-add FILE` also loads `FILE-cert.pub` when it exists, as with
  OpenSSH's agent (`ssh-add -C FILE` loads only the certificate). This works
  for plain keys and `sk-` keys alike.
- `ssh-add -s IDENTITY CERT…` attaches certificates to an OnlyKey key in a
  running agent (`-C` serves the certificates without the plain key);
  `ssh-add -e IDENTITY` removes the key and its certificates.

```sh
okagent pubkey ferris@example.com > ~/.ssh/onlykey.pub
ssh-keygen -s ca -I ferris -n ferris ~/.ssh/onlykey.pub   # writes onlykey-cert.pub
eval "$(okagent serve --daemon)"
ssh-add -s ferris@example.com ~/.ssh/onlykey-cert.pub   # serves the key and its certificate
ssh ferris@example.com             # offers the certificate as well
```

The agent checks each certificate's CA signature when it is loaded;
whether that CA is trusted is up to the server. An expired certificate is
no longer listed, and `ssh-add` gives an added one a lifetime that ends
with its validity.

```sh
okagent pubkey ferris@example.com >> authorized_keys   # copy to the server
okagent ssh-copy-id ferris@example.com                 # ...or let ssh-copy-id do it
okagent run ferris@example.com -- ssh example.com
okagent ssh ferris@example.com
okagent ssh ferris@example.com --host admin@server.example.com   # key ferris, login admin@server
okagent ssh -i git@github.com ferris@example.com -A     # forward the git key too
okagent git push                                         # config's keys, else git@github.com
okagent ssh ferris@legacy.example.com --slot ECC3       # key stored by the OnlyKey app
okagent ssh ferris@old.example.com --slot RSA1          # RSA key stored by the OnlyKey app
eval "$(okagent serve --daemon ferris@example.com)"     # background agent
ssh-agent -k                                             # ...and stop it again
ssh-add -L
```

When a signature is requested, `okagent` prints something like

```
OnlyKey: enter 3 1 5 to sign as ferris@example.com (ssh-connection login as "ferris"), or press any button if challenge mode is off
```

on the controlling terminal, or on stderr when there is none. For a background
agent, pass `--notify-command "notify-send OnlyKey"` (or set it in the config)
to get a desktop notification instead.

### Config file

`~/.config/okagent/config.toml` (or `$XDG_CONFIG_HOME/okagent/config.toml`,
or `--config`) supplies defaults so identities need not be repeated:

```toml
curve = "ed25519"                       # default for identities without a curve
# derivation = "v2"                     # default key derivation; v1 unless set
notify-command = "notify-send OnlyKey"  # optional
# socket = "/run/user/1000/okagent/agent.sock"
# pubkey-file = "/home/ferris/.ssh/onlykey.pub"
# log-file = "/home/ferris/.local/state/okagent.log"
# fido-device = "/dev/hidraw5"          # optional, for several FIDO keys
# askpass = "/usr/libexec/openssh/ssh-askpass"  # asks for security key PINs and ssh-add -c confirmation
# pin-cache = 300                       # seconds to reuse a PIN; 0 asks every time
# key-lifetime = 600                    # default lifetime for keys added later; 0 = until removed

[[identity]]
name = "ferris@example.com"

[[identity]]
name = "git@github.com"
curve = "nistp256"

[[identity]]
name = "ferris@new.example.com"
derivation = "v2"                       # HKDF derivation, firmware v3.1.0+

[[identity]]
name = "ferris@legacy.example.com"
slot = "ECC3"                           # stored key; `slot = 3` also works

[[identity]]
name = "ferris@old.example.com"
slot = "RSA1"                           # RSA keys take no curve
```

`pubkey-file` (or `--pubkey-file`) points at a file of lines from
`okagent pubkey`. Matching keys are listed even while the OnlyKey is unplugged
or locked, so `ssh` can pick the right key before you unlock the device. When
neither the command line nor the config file gives any identities, the file's
comments name them, so an exported file is all a background agent needs:

```sh
okagent pubkey ferris@example.com git@github.com > ~/.ssh/onlykey.pub
okagent serve --daemon --pubkey-file ~/.ssh/onlykey.pub
```

`pubkey`, `run`, `shell`, `git`, `serve`, `ssh`, `mosh` and `ssh-copy-id` all accept
the flag. The remote commands take a required identity, so for them the file
only preloads the matching key: `okagent ssh --pubkey-file ~/.ssh/onlykey.pub
ferris@example.com` hands `ssh` the right key before the device is unlocked.
The flag must come before the identity, since anything after it is passed
through to the remote command.

`run`, `shell` and `serve` also accept `-i`/`--identity ID` (repeatable) to
add identities on top of the positional, config-file or `--pubkey-file` list
instead of replacing it. So `okagent serve --pubkey-file keys.pub -i
extra@example.com` serves the keys named by the file plus `extra@example.com`.
`--slot` and `--curve` apply to these `-i` identities too.

`okagent git` is short for `okagent run ... -- git`, and every argument after
okagent's own options goes to git. As it has no positional identities, its
`-i` identities replace the config-file or `--pubkey-file` list rather than
adding to it, and without any `-i` it serves that list. When none of these
names a key, it serves `git@github.com`, to which `--curve` and `--slot` then
apply:

```sh
okagent git push                                   # keys from the config file, else git@github.com
okagent git --slot ECC3 push                       # git@github.com's key stored in ECC3
okagent git -i git@github.com clone git@github.com:ferris/project.git
```

Give okagent's options before git's: in `okagent git log -i`, the `-i` is
git's.

`log-file` (or `--log-file`) appends log output to a file instead of stderr,
which is where a background agent's messages would otherwise be lost.

### systemd user unit

A user service is a safer alternative to `--daemon`:

```ini
# ~/.config/systemd/user/okagent.service
[Unit]
Description=OnlyKey SSH agent

[Service]
ExecStart=%h/.cargo/bin/okagent serve --notify-command "notify-send OnlyKey"
Restart=on-failure

[Install]
WantedBy=default.target
```

Then `systemctl --user enable --now okagent` and
`export SSH_AUTH_SOCK="$XDG_RUNTIME_DIR/okagent/agent.sock"`.

### launchd agent (macOS)

macOS has no `$XDG_RUNTIME_DIR`, so the default socket is
`$TMPDIR/okagent/agent.sock`. launchd does not expand `~` or `$TMPDIR`, so
give the service a fixed socket and absolute paths (replace `you`):

```xml
<!-- ~/Library/LaunchAgents/local.okagent.plist -->
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>local.okagent</string>
  <key>ProgramArguments</key>
  <array>
    <string>/Users/you/.cargo/bin/okagent</string>
    <string>serve</string>
    <string>--socket</string><string>/Users/you/.okagent/agent.sock</string>
    <string>--notify-command</string>
    <string>/opt/homebrew/bin/terminal-notifier -title OnlyKey -message</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
</dict>
</plist>
```

Then `launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/local.okagent.plist`
and `export SSH_AUTH_SOCK="$HOME/.okagent/agent.sock"`. The notifier is
`brew install terminal-notifier`; the prompt is appended as the message.

### Windows

The release MSI, `okagent-VERSION-x86_64-pc-windows-msvc.msi`, installs
okagent for the current user (no administrator rights needed), starts the
agent, and starts it again at every logon. Upgrade by installing a newer one,
and remove it from Settings → Apps. `msiexec /i okagent-….msi AUTOSTART=0`
installs it without autostart, and `AUTHSOCK=0` leaves `SSH_AUTH_SOCK` alone;
see [`packaging/README.md`](packaging/README.md#msi).

The release zip, `okagent-VERSION-x86_64-pc-windows-msvc.zip`, does the same
without Windows Installer: it holds `okagent.exe` and an installer script.
From the unzipped folder:

```powershell
powershell -ExecutionPolicy Bypass -File .\install.ps1 -Autostart
```

It copies okagent to `%LOCALAPPDATA%\Programs\okagent`, adds that to your
`PATH`, sets `SSH_AUTH_SOCK` for your user to the agent's pipe, and with
`-Autostart` starts the agent now and at every logon. Run it again from a
newer zip to upgrade. `-NoAuthSock` leaves `SSH_AUTH_SOCK` alone, and
`install.ps1 -Uninstall`, run from the install folder, removes it all again.
It prints the line to add to `$PROFILE` for tab completion.

The agent listens on a named pipe, `\\.\pipe\okagent-USER` by default, which
Windows' OpenSSH finds through `SSH_AUTH_SOCK` like a socket. In PowerShell:

```powershell
okagent serve --daemon | Invoke-Expression   # sets $env:SSH_AUTH_SOCK and $env:SSH_AGENT_PID
ssh-add -L
Stop-Process -Id $env:SSH_AGENT_PID          # stop it again
```

Without `--daemon` it serves in the foreground and prints the same two lines.
Without the installer, to have every new shell use it, set `SSH_AUTH_SOCK`
for your user once:
`[Environment]::SetEnvironmentVariable('SSH_AUTH_SOCK', '\\.\pipe\okagent-USER', 'User')`,
with your user name in place of `USER`. A shortcut in `shell:startup` running
`okagent.exe serve --daemon` starts the agent at logon.

- **Pageant.** `okagent serve --pageant` (or `pageant = true` in the config)
  also answers PuTTY, WinSCP, and other tools that talk to Pageant, on both
  Pageant's pipe and its window. Either is skipped, with a warning, when a
  real Pageant is already running. See [PuTTY](#putty) below.
- **Git Bash, MSYS2 and Cygwin.** The `ssh` and `ssh-add` these bundle
  cannot open a named pipe, so `serve` also listens on a Cygwin-style
  socket, `%LOCALAPPDATA%\okagent\agent.sock`. Only you can read it, and
  clients running as other users are refused. In Git Bash:

  ```sh
  eval "$(okagent serve --daemon)"   # sh, pointing at the Cygwin socket
  ssh-add -L
  ```

  okagent spots Git Bash and MSYS2 by `MSYSTEM`, unless it was started from
  cmd or PowerShell, which inherit it when opened from Git Bash. From there,
  `serve` prints sh instead of PowerShell, `shell` starts Git Bash's shell
  rather than `%COMSPEC%`, and `run`, `shell`, `git`, `ssh` and `ssh-copy-id` hand
  their command a Cygwin socket rather than a pipe. An agent on another
  pipe gets a socket named after it, `pipe-work.sock` for `\\.\pipe\work`,
  next to `agent.sock`. In Git Bash, single-quote a pipe name, as in
  `--socket '\\.\pipe\work'`; unquoted, bash drops its backslashes.
  Cygwin's own shell sets no `MSYSTEM`, so there, export
  `SSH_AUTH_SOCK=/cygdrive/c/Users/USER/AppData/Local/okagent/agent.sock`
  yourself.
- **Git from PowerShell or cmd.** Git for Windows runs its bundled `ssh` even
  from PowerShell, and that `ssh` cannot reach the pipe. `okagent run`,
  `okagent shell` and `okagent git` set `GIT_SSH` to Windows' OpenSSH,
  unless `GIT_SSH` or `GIT_SSH_COMMAND` is already set. With
  `okagent serve`, point Git at it yourself:
  `git config --global core.sshCommand C:/Windows/System32/OpenSSH/ssh.exe`.
- **Windows' ssh-agent service.** It is separate from okagent. If it is
  running, its keys are not okagent's; it can stay stopped
  (`Get-Service ssh-agent`).
- **Prompts.** The challenge digits and `ssh-add -c` confirmations appear in
  the console the agent was started from. A `--daemon` agent has no console,
  so use `--notify-command`, or an askpass program for security-key PINs.
- **FIDO security keys (`sk-` keys).** Windows lets only an elevated
  (administrator) process open a FIDO authenticator directly; everyone else
  must go through Windows Hello. okagent talks to the authenticator directly,
  so `sk-` keys need an elevated agent on Windows. OnlyKey keys, derived or
  stored, need nothing special.
- **Config.** The config file is `%APPDATA%\okagent\config.toml`.

#### PuTTY

PuTTY, Plink, PSCP, PSFTP, WinSCP and FileZilla look for Pageant, so okagent
stands in for it. Quit Pageant first: okagent will not take over a Pageant
that is already running.

1. Turn on Pageant support. The agent the installer starts at logon runs
   plain `okagent serve --daemon`, so put it in the config,
   `%APPDATA%\okagent\config.toml`, along with the keys to offer:

   ```toml
   pageant = true

   [[identity]]
   name = "ferris@example.com"
   ```

   Then restart the agent (or log off and on again):

   ```powershell
   Stop-Process -Name okagent
   okagent serve --daemon | Invoke-Expression
   ```

   To try it without touching the config, run
   `okagent serve --pageant ferris@example.com` in a console instead; it
   serves in the foreground until Ctrl+C. Keys can also be added to a
   running agent with `ssh-add -s ferris@example.com`.

2. Put the public key on the server. `okagent pubkey ferris@example.com`
   prints the line for its `~/.ssh/authorized_keys`.

3. Connect. PuTTY asks Pageant for keys by default (Connection → SSH →
   Auth → Credentials, "Attempt authentication using Pageant"), so set only
   the host and user name, and leave the private key file empty. From the
   command line, `plink ferris@example.com` works the same way, and
   `GIT_SSH=C:\Program Files\PuTTY\plink.exe` makes Git (and TortoiseGit)
   use it.

On each login, press the button the OnlyKey lights up. The challenge digits
show in the console the agent runs in; the agent started at logon has none,
so add `notify-command` to the config to see them.

## okctl

Managing the token itself, in the spirit of the Python `onlykey-cli`, with
commands grouped by what they act on; signing with its keys is okagent's. `man okctl` has
the details.

| Command | What it does |
| --- | --- |
| `okctl status` | Lock state of the attached token, and its firmware version once unlocked. |
| `okctl slot list` | The labels of the twelve button slots, 1a to 6b. |
| `okctl slot set SLOT [--label T] [--url T] [--username T] [--password\|--password-file F] [--totp\|--totp-file F] [...]` | Set a button slot's fields, several at once: what it types, delays, Tab/Return after each, second factor and typing speed. The password and TOTP secret are asked for on the terminal or read from a file, never taken as arguments. |
| `okctl slot wipe SLOT` | Erase every field of a button slot; asks first, `-y` skips the question. |
| `okctl key list [-f] [-p] [SLOT...]` | The labels of the token's RSA1-4 and ECC1-16 slots (or only the named ones, e.g. `RSA1 ECC3`). `-f` adds the key type (or `empty`) and SHA256 fingerprint, `-p` the key type and public key; with either, the token flashes red for each empty slot. |
| `okctl config set NAME VALUE` | Change a device setting by name, e.g. `derived-input press`, `idle-timeout 30`, `led-brightness 5`, `web-crypt-policy derived-only`; `okctl config set --help` lists them all with their values. Most need config mode. `backup-key locked` and `wipe-mode full` cannot be undone, so okctl asks first (`-y` skips the question). |
| `okctl key import --slot SLOT FILE` | Write an OpenSSH private key (ed25519 or nistp256 into ECC1-16, RSA-2048 or RSA-4096 into RSA1-4) into a slot, for signing, so the OnlyKey app is not needed for that. Put the token in config mode first (hold button 6, then enter the PIN). The slot is not checked, so any key already there is replaced: okctl warns and asks first, and `-y` writes without asking. `--label` sets the slot's label. |
| `okctl key generate SLOT --type TYPE [--bits N] [--sign] [--decrypt] [--backup]` | Have the token generate an ed25519, nistp256, secp256k1, curve25519, ML-KEM-768 or X-Wing key in an ECC slot (config mode). For `--type rsa` (2048 or `--bits 4096` bits), which the token cannot make, okctl generates the key on the computer, loads it into the RSA slot, prints its public key and keeps no copy. ECC and RSA keys need at least one usage flag; ML-KEM and X-Wing keys print their public key in hex. |
| `okctl key load SLOT --type TYPE [...] FILE` | Write a raw private key, in hex from FILE or `-` (stdin), into an ECC, RSA or HMAC slot (config mode); never from the command line. RSA keys are the primes p \|\| q; curve25519 keys (decrypt and backup only) are in RFC 7748 order, as WireGuard and age write them. On firmware 3.1.0, HMAC keys (at most 20 bytes) go in as YubiKey-style configuration on the keyboard interface. |
| `okctl key load SLOT --pgp FILE [--pgp-key KEYID] [--sign] [--decrypt] [--backup]` | Write a key from an armored OpenPGP private key (`gpg --armor --export-secret-keys`) into an RSA or ECC slot (config mode): the primary key or subkey whose key flags suit the usage and whose kind (RSA, or ed25519, cv25519, nistp256, secp256k1) suits the slot, or the one `--pgp-key` names. A passphrase is asked for on the terminal. |
| `okctl key wipe SLOT` | Erase a slot's key (config mode), then clear its label; asks first, `-y` skips the question. |
| `okctl key label SLOT TEXT` | Set or (with `""`) clear an RSA or ECC slot's label. |
| `okctl pin set [--second-profile\|--self-destruct]` | Set the primary PIN (or the second-profile or self-destruct PIN) by typing it twice on the token's buttons; okctl tells you when on the terminal, and the PIN never passes through the computer. The token takes this only when new or wiped, or in config mode. |
| `okctl kem public-key (SLOT --type T \| --derived LABEL) [-o F] [--raw]` | The public key of an ML-KEM-768 or X-Wing key in an ECC slot (`--type ml-kem-768` or `x-wing`), or of the X-Wing key the token derives from a label (as age-plugin-onlykey names them), in hex, or raw with `--raw`. Firmware 3.1.0. |
| `okctl kem decapsulate (SLOT \| --derived LABEL) --ciphertext F [-o F] [--raw]` | Decapsulate a ciphertext from a file (hex or raw, `-` for stdin) and write the 32-byte shared secret, after you enter the digits okctl shows on the token. An ECC slot's kind comes from the ciphertext's length; in RSA1-4, a composite PQC key's half comes from the input's, as onlykey-cli's `decryptpqc` does (a 32-byte X25519 key or a 1088-byte ML-KEM ciphertext). `-o` files are created owner-only. |
| `okctl pqc sign SLOT --half ecc\|pqc --digest F [-o F] [--raw]` | Sign a digest with one half of the composite PQC OpenPGP key in RSA1-4, after confirmation on the token: a 64-byte Ed25519 or 3309-byte ML-DSA-65 signature, as onlykey-cli's `signpqc`. The key goes in with `okctl key load SLOT --type pqc-pgp FILE` (its 160-byte seed blob in hex, as `setkey PQCn p` takes it). |
| `okctl firmware update FILE [--sha256 DIGEST]` | Load a signed firmware release (`Signed_OnlyKey_X_Y_Z_STD.txt`) onto the token through its bootloader, as the OnlyKey app's Firmware tab does. **This replaces the firmware; a load that stops part way leaves the token unusable until a load completes.** Put the token in config mode first (hold button 6 for 5+ seconds and release, re-enter the PIN; it flashes red), close the OnlyKey app, keep the token plugged in until okctl says it is done, and have a backup. okctl checks the whole file, which must end with its `-----END SIGNED FIRMWARE-----` line (and its SHA-256 with `--sha256`), before touching the token, shows the file's blocks and version and the token's, and asks first (`-y` skips the question). On Linux it first checks that the udev rules let it open the bootloader (USB id 0000:b001): an older copy of `49-onlykey.rules` in `/etc/udev/rules.d` hides the packaged one, and okctl then says what line to add. If the load stops, the token stays in its bootloader and okctl says how to retry: if the bootloader stopped answering, wait until the token's light stops flashing white, replug it and run the same command again; if it refused the file, download the release again. `okctl firmware verify FILE` makes the same checks offline. |
| `okctl fido wink`, `okctl fido ping`, `okctl fido rng [--count N]` | Talk to the token's FIDO2 authenticator over its FIDO interface: make it flash, time a round trip, or print random bytes from its generator in hex. Every `okctl fido` command uses the OnlyKey's FIDO interface unless `--fido-device PATH` names another authenticator, and never guesses between several. The token answers only when unlocked. |
| `okctl fido credential list`, `okctl fido credential delete ID` | List the resident credentials (relying party, user, credential ID in base64), or delete one by its ID after asking (`-y` skips the question). Both ask for the FIDO PIN on the terminal, or read it from `--pin-file FILE`. |
| `okctl fido pin set`, `okctl fido pin change` | Set the FIDO PIN on an authenticator that has none, or change it. The FIDO PIN is the one websites and verify-required `sk-` SSH keys use, not the one typed on the buttons. New PINs (4 to 63 bytes) are asked twice on the terminal, or read from `--new-pin-file FILE`; never on the command line. |
| `okctl fido reset [--yes-wipe-everything]` | Reset the FIDO authenticator: every FIDO credential and the FIDO PIN are wiped (on an OnlyKey, the slots, keys and button PIN are kept). Asks twice; only `--yes-wipe-everything` skips that. The authenticator then wants a touch, and many take a reset only within seconds of being plugged in. |
| `okctl backup restore FILE` | Restore a backup the OnlyKey typed out (button 1 held for 5 seconds) onto the token, as the OnlyKey app's Restore tab does. Put the token in config mode first. It must hold the backup passphrase (set when the token was set up) or backup key the backup was made with. okctl checks the backup's hash, warns that the restore replaces what the backup holds and asks first (`-y` restores without asking). The token restarts when done: replug it and enter the PIN. |
| `okctl backup passphrase [--file F]` | Set the backup passphrase, the key that encrypts the token's backups and decrypts them on restore (config mode, or right after the first PIN is set). Asked for twice on the terminal, or read from a file or `-` (stdin), never taken as an argument; at least 25 characters. It replaces the current backup key, so backups made with the old one can no longer be restored to this token: okctl asks first (`-y` skips the question). |
| `okctl backup verify FILE` | Check a backup offline, without the token: its size, the kind of key it was encrypted to, and its hash. Exits 0 only for a verified backup; one from older firmware has no hash and cannot be verified, and one whose hash does not match is corrupt. |

## The onlykey-agent library

```toml
[dependencies]
onlykey-agent = { git = "https://github.com/rustafariandev/onlykey-rs" }
```

```rust
use onlykey_agent::{Curve, KeySpec, OnlyKey, challenge::TtyPrompt, ssh_key::HashAlg};

let key = KeySpec::derived("ferris@example.com".parse()?, Curve::Ed25519);
let mut device = OnlyKey::open()?;                       // finds the token, syncs its clock
let public = device.ssh_public_key(&key)?;
println!("{}", public.to_openssh()?);                    // authorized_keys line

// Shows the challenge on the terminal, waits for the buttons, verifies the result.
// The hash only matters for RSA keys.
let sig = device.ssh_sign(&key, &public, b"hello", HashAlg::Sha512, None, &TtyPrompt)?;

// Keys the OnlyKey app wrote into slots ECC3 and RSA1.
let stored = KeySpec::stored("ferris@example.com".parse()?, Curve::Ed25519, "ECC3".parse()?);
println!("{}", device.ssh_public_key(&stored)?.to_openssh()?);
let rsa = KeySpec::rsa("ferris@example.com".parse()?, "RSA1".parse()?);
println!("{}", device.ssh_public_key(&rsa)?.to_openssh()?);
```

The crate docs (`cargo doc --open`) show how to run the agent from your own
program and describe each layer. The seams:

- `ChallengeSink` decides how the challenge reaches the user: `TtyPrompt`,
  `CommandNotifier` (run a program such as `notify-send`), `MultiSink`, and
  `RecordingSink` for tests.
- `HidTransport` is the boundary to the USB stack: `HidapiTransport` for
  hardware, `transport::fake::ScriptedTransport` for scripted exchanges, or
  your own implementation.
- `Agent::handle` is the whole agent as a function from request body to reply
  body, for serving over something other than a unix socket.
- `protocol`, `device` and `keys` are public for callers that need the raw
  key or signature bytes rather than SSH types.
- `OnlyKey` also covers the rest of the token's raw HID requests: `manage`
  (labels, slot fields, settings, writing and wiping keys), `decrypt` (RSA
  decryption, ECDH on P-256, secp256k1 and X25519 with stored or derived
  keys, ML-KEM-768 and X-Wing decapsulation, each confirmed on the token like
  a signature), `setup` (setting the PINs) and `backup` (restoring a backup
  the token made).
- The `serde` feature derives `Serialize`/`Deserialize` on `Curve`.
- `ssh_key` is re-exported so `PublicKey` and `Signature` can be named
  without pinning the version yourself.

Examples: `cargo run --example pubkey -- ferris@example.com` and
`echo -n hi | cargo run --example sign -- ferris@example.com`.

## How it works

- The identity is transliterated to ASCII and hashed with SHA-256. A
  `scheme://`, `:port` or `/path` is accepted and ignored, as in the Python
  agent. Identities that transliterate alike (Cyrillic `а` and Latin `a`,
  `é` and `e`) therefore derive the same key; a warning is logged when an
  identity is transliterated.
- Public key: `OKGETPUBKEY` with slot 132 and payload `curve tag || hash`.
- Signature: `OKSIGN` with slot 201 (ed25519) or 202 (nistp256) and payload
  `data || hash`, split into 57-byte HID reports. The device strips the hash,
  derives the key, and signs `data`. The challenge digits are bytes 0, 15 and
  31 of `SHA-256(data || hash)`, each `% 6 + 1`.
- Derivation v2 (firmware v3.1.0+) uses the same requests with other slot
  numbers: `OKGETPUBKEY` slot 232, `OKSIGN` slot 221 (ed25519) or 222
  (nistp256). The token derives the key as
  `HKDF-SHA256(salt = 0x20 || hash, ikm = slot-132 secret, info = "onlykey/agent/v2")`
  instead of `SHA-256(secret || hash)`. Older firmware does not answer slot
  232 at all, so okagent checks the version from the `OKSETTIME` reply first.
- The firmware reassembles at most 13 reports, 741 bytes, and answers a 14th
  with "packets received exceeded size limit". Ed25519 signs the message
  itself, so an ed25519 blob is limited to 709 bytes (derived) or 741 bytes
  (stored); SSH authentication requests are far smaller. For nistp256 the
  token signs `SHA-256(data)` and takes a 32-byte payload as that digest
  ready-made, so the agent sends the digest instead of the data (the same
  deterministic signature results, verified on hardware) and a nistp256 blob
  can be any length, as can RSA. After a size error the firmware keeps the
  half-assembled request for about five seconds and rejects anything sent in
  that window.
- Stored keys use the slot number itself, 101 to 116 for `ECC1` to `ECC16`:
  `OKGETPUBKEY` with that slot (the same payload is sent and ignored), and
  `OKSIGN` with that slot and `data` alone, so the challenge is over
  `SHA-256(data)`. This is what the Python agent's `--skey ECC3` does. The
  slot's key type is fixed when it is written, so the reply is checked
  against the requested curve. The key comment gains a third field,
  `<ssh://ferris@example.com|ed25519|ECC3>`, so a derived and a stored key for
  the same identity never share a label.
- RSA keys use slots 1 to 4 for `RSA1` to `RSA4`. `OKGETPUBKEY` is sent with
  tag `0x00 || hash` and the token answers with the modulus alone, 256 or 512
  bytes over four or eight reports (the exponent is always 65537); the agent
  reads until the token goes quiet, so the key size need not be declared.
  `OKSIGN` carries `SHA-256(data)` or `SHA-512(data)`, chosen by the SSH
  client's `rsa-sha2-256` / `rsa-sha2-512` request flag; the token applies
  the PKCS#1 v1.5 padding and returns the signature over four or eight
  reports. The challenge digits are over `SHA-256(digest)`. The comment is
  `<ssh://ferris@example.com|rsa|RSA1>`.
- FIDO `sk-` keys carry no secret: `ssh-add FILE` sends the public key,
  application and key handle, which the agent holds. Signing opens the
  authenticator's CTAPHID interface (HID usage page `0xF1D0`), allocates a
  channel with `CTAPHID_INIT`, and sends CTAP2 `authenticatorGetAssertion`
  with `rpId = application`, `clientDataHash = SHA-256(data)` and the key
  handle in the allow list. The assertion signs `SHA-256(application) ||
  flags || counter || SHA-256(data)`, which is exactly the SSH `sk-`
  signature, so the flags and counter from the authenticator data are appended
  to the signature as `PROTOCOL.u2f` requires. The whole exchange is a
  pure-Rust implementation of CTAPHID and CTAP2, with CBOR from `minicbor`.
- With several authenticators attached, each is first sent a silent
  assertion (`up = false`) for the key handle; the first that does not answer
  `CTAP2_ERR_NO_CREDENTIALS` signs, as OpenSSH picks a device. A key whose
  application is not `ssh:` signs only SSH userauth requests and SSHSIG
  blobs, as in OpenSSH, so it cannot be used to answer a website's challenge.
- Every signature is verified against the public key before it is returned.
  Any device error, timeout or wrong challenge answers the SSH client with
  `SSH_AGENT_FAILURE` and keeps the agent running.
- `SSH2_AGENTC_REQUEST_IDENTITIES`, `SSH2_AGENTC_SIGN_REQUEST`,
  `SSH_AGENTC_LOCK` and `SSH_AGENTC_UNLOCK` are implemented. `ssh-add -x`
  locks the agent with a passphrase (kept only as a salted hash) and until
  `ssh-add -X` unlocks it the agent lists no keys and refuses to sign, add
  or remove keys; this is separate from the OnlyKey's PIN. `SSH_AGENTC_ADD_SMARTCARD_KEY` (and its
  constrained form) backs `ssh-add -s`, which adds the identity named by the
  provider string to a running agent; `SSH_AGENTC_REMOVE_SMARTCARD_KEY`
  backs `ssh-add -e`. The key is derived and verified against the token when
  it is added, so an absent device, an empty slot or a bad provider is
  reported as `SSH_AGENT_FAILURE`. The lifetime constraint of
  `ssh-add -t` is honoured, for `ssh-add -s` and `ssh-add FILE` alike, as
  are the certificates of `ssh-add -s IDENTITY CERT…`
  (`associated-certs-v00@openssh.com`). The provider's PIN is ignored. The
  confirm constraint (`ssh-add -c`) is honoured: the user is asked to allow
  each signature, on the terminal or through the askpass program. Destination
  constraints (`ssh-add -h`, `restrict-destination-v00@openssh.com`) are
  stored and enforced: the OpenSSH client's `session-bind@openssh.com`
  extension is verified against the server's host-key signature and recorded
  per connection, and a constrained key signs only on a connection bound to a
  permitted host. As in OpenSSH, a forwarded connection cannot add or remove
  token keys.
  `SSH2_AGENTC_ADD_IDENTITY` (and its constrained form) backs `ssh-add FILE`,
  which loads a plain ed25519, RSA or ECDSA (or, with the `dsa` feature, DSA)
  private key into the agent, and its `*-cert-v01@openssh.com` certificate;
  the agent signs with it in memory, with no token and no challenge, and `SSH2_AGENTC_REMOVE_IDENTITY`
  / `SSH_AGENTC_REMOVE_ALL_IDENTITIES` back `ssh-add -d` and `-D`. The key
  types the agent can load are pluggable: implement
  `okagent::agent::KeyDecoder` and register it with
  `Agent::with_key_type`; the built-in ed25519, RSA,
  ECDSA, FIDO `sk-` and (with the `dsa` feature) DSA types are registered the same way, and a later
  registration under a name wins. An in-memory key is signed by a
  `LocalKey` implementation. RSA keys are signed with the `rsa` crate, whose
  private-key operations are not constant-time (RUSTSEC-2023-0071, the
  Marvin attack; no fixed release exists yet): a client that can time many
  signatures, such as a host the agent is forwarded to, may learn about the
  key. Prefer ed25519 or ECDSA for keys loaded into the agent, or keep RSA
  keys on the OnlyKey. SSH protocol extension
  requests are pluggable too: implement `okagent::agent::Extension` and
  register it with `Agent::with_extension`, and the
  handler answers the `SSH_AGENTC_EXTENSION` requests whose name it matches,
  seeing whether the agent is locked through `ExtensionContext`. A handler is
  not refused automatically while locked, so it decides for itself.
  The built-in `query` and `session-bind@openssh.com` extensions are answered
  before a registered handler is consulted.
  Unregistered extensions get `SSH_AGENT_EXTENSION_FAILURE` and the SSH
  protocol 1 listing an empty `SSH_AGENT_RSA_IDENTITIES_ANSWER`, as OpenSSH's
  agent replies; everything else gets a failure reply, which OpenSSH treats as
  "unsupported".

Differences from the Python agent:

- A payload whose length is a multiple of 57 is sent correctly (the Python
  client never terminates it and the device times out).
- The socket is created with owner-only permissions in a directory other
  users cannot write to, and a live socket is never replaced.
- The challenge prompt goes to the terminal or a notify command, not stdout.

## Development

The agent is built on [ssh-agent-kit](https://github.com/rustafariandev/ssh-agent-kit),
which Cargo fetches from crates.io. To work on both at once, check it out next
to this repository and point Cargo at it with a `.cargo/config.toml`
(git-ignored):

```sh
git clone https://github.com/rustafariandev/ssh-agent-kit ../ssh-agent-kit
mkdir -p .cargo
cat > .cargo/config.toml <<'TOML'
[patch.crates-io]
ssh-agent-kit = { path = "../ssh-agent-kit" }
TOML
```

```sh
cargo test --workspace          # unit tests plus end-to-end tests with ssh-add / ssh-keygen
cargo clippy --workspace --all-targets
```

`tests/goldens.json` holds vectors recorded from the Python implementation
(identity hashes, HID frames, challenge digits, `.pub` lines). Its
management frames come from `tests/record_manage_frames.py`, which drives the
Python `onlykey` client against a fake device and rewrites them. No client
writes the YubiKey-style HMAC frames firmware 3.1.0 needs, so
`tests/hmac_frames.json` is built by hand from the firmware by
`tests/record_hmac_frames.py`. The end-to-end
tests run the real agent against a fake token that actually signs.

With hardware attached:

```sh
okctl status
okagent pubkey ferris@example.com             # must equal the Python agent's output
okagent debug-sign ferris@example.com         # hidden; 114-byte payload proves 57-multiple chunking
okagent run ferris@example.com -- ssh-add -L
okagent pubkey ferris@example.com --slot ECC3 # same key as `onlykey-agent ferris@example.com -sk ECC3`
okagent pubkey ferris@example.com --slot RSA1 # same key as `onlykey-agent ferris@example.com -sk RSA1 -e rsa2048`
okagent pubkey ferris@example.com --derivation v2 # same key as `onlykey-agent ferris@example.com --skey derived-v2`
```

An empty ECC slot answers "Error no ECC Private Key set in this slot" and an
empty RSA slot "Error no RSA Private Key set in this slot"; ECC slots above
16 get no answer at all from firmware v3.0.4. Checked on hardware so far:
derived ed25519 and stored RSA (2048-bit) public keys are byte-identical to
the Python agent's. `OKAGENT_LOG=onlykey_agent=trace` logs every report the
token sends, which is the quickest way to see what a slot really answers.

## License

MIT.

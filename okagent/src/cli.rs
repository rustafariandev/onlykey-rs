//! Command-line interface.

use crate::config::Config;
use anyhow::{Context, Result, anyhow, bail};
use clap::{Args, CommandFactory, Parser, Subcommand};
#[cfg(unix)]
use nix::unistd::{ForkResult, fork, setsid};
use okagent::agent::{self, Agent, Opener, SkOpener};
use okagent::agent::{client, sk};
use onlykey_agent::challenge::{
    AskpassConfirm, AskpassPin, ChainPin, ChallengeSink, CommandNotifier, MultiSink, PinPrompt,
    PinRequest, TtyPin, TtyPrompt, ask_terminal,
};
use onlykey_agent::device::{DeviceError, OnlyKey, Timeouts};
use onlykey_agent::fido::credman;
use onlykey_agent::fido::ctaphid::CtapHid;
use onlykey_agent::fido::pin;
use onlykey_agent::identity::{
    Curve, Derivation, EccSlot, Identity, KeyKind, KeySpec, RsaSlot, Slot,
};
use onlykey_agent::manage::{EccKeyType, KeyUsage, StoredPublicKey};
use onlykey_agent::protocol::{DeviceStatus, RSA_LENGTHS, RawPublicKey};
use onlykey_agent::ssh_key::HashAlg;
use onlykey_agent::ssh_key::private::{EcdsaKeypair, KeypairData};
use onlykey_agent::ssh_key::{PrivateKey, PublicKey};
use onlykey_agent::transport::{
    DeviceEntry, DeviceKind, HidTransport, HidapiTransport, list_devices,
};
use std::io::{IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tracing_subscriber::EnvFilter;
use zeroize::Zeroizing;

/// SSH agent backed by an OnlyKey hardware token.
#[derive(Debug, Parser)]
#[command(name = "okagent", version, about)]
pub struct Cli {
    /// More log output (repeat for more).
    #[arg(short, long, action = clap::ArgAction::Count, global = true, help_heading = "Global options")]
    pub verbose: u8,

    /// Append log output to this file instead of stderr.
    #[arg(
        long,
        global = true,
        value_name = "FILE",
        help_heading = "Global options"
    )]
    pub log_file: Option<PathBuf>,

    /// Config file (default: $XDG_CONFIG_HOME/okagent/config.toml, or
    /// %APPDATA%\okagent\config.toml on Windows).
    #[arg(
        long,
        global = true,
        env = "OKAGENT_CONFIG",
        help_heading = "Global options"
    )]
    pub config: Option<PathBuf>,

    #[command(subcommand)]
    pub command: Cmd,
}

/// How identities given on the command line map to OnlyKey keys.
#[derive(Debug, Args, Default, Clone)]
#[command(next_help_heading = "Key options")]
pub struct KeyArgs {
    /// Curve for identities given on the command line: ed25519 or nistp256.
    #[arg(long)]
    pub curve: Option<Curve>,

    /// Use the key stored in this slot (ECC1 to ECC16, or RSA1 to RSA4) for
    /// identities given on the command line, instead of deriving one.
    #[arg(long, value_name = "SLOT")]
    pub slot: Option<Slot>,

    /// Key derivation for identities given on the command line: v1 (the
    /// default) or v2, the HKDF scheme of firmware v3.1.0 and later. The two
    /// give different keys for the same identity.
    #[arg(long, value_name = "VERSION", conflicts_with = "slot")]
    pub derivation: Option<Derivation>,
}

/// Which FIDO security key signs for `sk-` keys, and how its PIN is asked.
#[derive(Debug, Args, Default, Clone)]
#[command(next_help_heading = "Security key options")]
pub struct SkArgs {
    /// FIDO security key to use for `sk-` keys, by HID path substring.
    /// Defaults to whichever attached authenticator, other than the OnlyKey,
    /// holds the key; the OnlyKey's own when it is the only one.
    #[arg(long, value_name = "PATH")]
    pub fido_device: Option<String>,

    /// Program that asks for a security key's PIN, for `sk-` keys enrolled
    /// with verify-required (default: the config's `askpass`, then
    /// $SSH_ASKPASS). Without one, the PIN is read from the terminal.
    #[arg(long, value_name = "PROGRAM")]
    pub askpass: Option<String>,
}

/// Options for commands that run an agent.
#[derive(Debug, Args, Default, Clone)]
#[command(next_help_heading = "Agent options")]
pub struct AgentArgs {
    /// Command run with the challenge prompt as its last argument
    /// (e.g. "notify-send OnlyKey"); also used when no terminal is available.
    #[arg(long)]
    pub notify_command: Option<String>,

    /// Seconds to reuse a security key's PIN before asking again; 0 (the
    /// default) asks for every signature.
    #[arg(long, value_name = "SECONDS")]
    pub pin_cache: Option<u64>,

    /// Default lifetime in seconds for keys added later with `ssh-add` that
    /// do not give their own `-t`; 0 (the default) keeps them until removed.
    #[arg(long, value_name = "SECONDS")]
    pub key_lifetime: Option<u32>,

    #[command(flatten)]
    pub sk: SkArgs,
}

#[derive(Debug, Subcommand)]
pub enum Cmd {
    /// Show firmware version and lock state of the attached OnlyKey.
    Status,
    /// List attached OnlyKeys and FIDO security keys.
    Devices(DevicesArgs),
    /// List the OnlyKey's RSA and ECC slots: key type, fingerprint and label.
    Slots(SlotsArgs),
    /// Write an OpenSSH private key (ed25519, nistp256 or RSA) into one of
    /// the OnlyKey's RSA or ECC slots, for signing. Start it with the token
    /// unlocked as usual: okagent checks the slot, then asks you to put the
    /// token in config mode for the write.
    Import(ImportArgs),
    /// Print public keys in authorized_keys format.
    Pubkey(PubkeyArgs),
    /// Add the SSH keys stored on FIDO security keys (resident keys) to the
    /// agent, keeping whether each needs its PIN (unlike `ssh-add -K`).
    LoadResident(LoadResidentArgs),
    /// Run the agent on a unix socket (a named pipe on Windows).
    Serve(ServeArgs),
    /// Run a command with SSH_AUTH_SOCK and SSH_AGENT_PID set for a temporary agent.
    Run(RunArgs),
    /// Start $SHELL (%COMSPEC% on Windows, except from Git Bash) with
    /// SSH_AUTH_SOCK and SSH_AGENT_PID set for a temporary agent.
    Shell(ShellArgs),
    /// Run git with SSH_AUTH_SOCK and SSH_AGENT_PID set for a temporary agent.
    Git(GitArgs),
    /// Connect with ssh using the identity's key.
    Ssh(SshArgs),
    /// Connect with mosh, whose ssh step uses the identity's key.
    Mosh(SshArgs),
    /// Install the identity's public key on the remote host with ssh-copy-id.
    SshCopyId(SshCopyIdArgs),
    /// Sign a fixed test message and verify it (hardware check).
    #[command(hide = true)]
    DebugSign(DebugSignArgs),
    /// Print a shell completion script for the given shell.
    Completions(CompletionsArgs),
}

/// Identities given as positional arguments, with `--pubkey-file`.
#[derive(Debug, Args, Default)]
pub struct IdentityArgs {
    /// Identities as [user@]host; defaults to the config file's list, then
    /// to the comments in the public key file.
    pub identity: Vec<String>,

    /// Exported public keys to serve while the device is absent or locked;
    /// also names the identities when no other source gives any.
    #[arg(long)]
    pub pubkey_file: Option<PathBuf>,

    /// Identity served when no other source names any; `--curve` and
    /// `--slot` then apply to it.
    #[arg(skip)]
    pub fallback: Option<String>,
}

/// Positional identities plus extra identities given with `-i`/`--identity`,
/// which are added to the list rather than replacing it.
#[derive(Debug, Args, Default)]
pub struct ExtraIdentityArgs {
    #[command(flatten)]
    pub base: IdentityArgs,

    /// Additional identities, added to the positional or config-file list
    /// instead of replacing it.
    #[arg(short = 'i', long = "identity", value_name = "IDENTITY")]
    pub additional: Vec<String>,
}

#[derive(Debug, Args)]
pub struct PubkeyArgs {
    #[command(flatten)]
    pub identities: IdentityArgs,

    #[command(flatten)]
    pub key: KeyArgs,
}

#[derive(Debug, Args)]
pub struct ShellArgs {
    #[command(flatten)]
    pub identities: ExtraIdentityArgs,

    #[command(flatten)]
    pub key: KeyArgs,

    #[command(flatten)]
    pub agent: AgentArgs,
}

#[derive(Debug, Args)]
pub struct ServeArgs {
    #[command(flatten)]
    pub identities: ExtraIdentityArgs,

    /// Socket path (default: $XDG_RUNTIME_DIR/okagent/agent.sock, or
    /// $TMPDIR/okagent/agent.sock on macOS; the pipe \\.\pipe\okagent-USER
    /// on Windows).
    #[arg(long)]
    pub socket: Option<PathBuf>,

    /// Run in the background and print shell commands (PowerShell on
    /// Windows, except sh from Git Bash) that set SSH_AUTH_SOCK and
    /// SSH_AGENT_PID.
    #[arg(long, short)]
    pub daemon: bool,

    /// Also answer PuTTY, WinSCP and other Pageant clients (Windows only).
    #[arg(long, hide = cfg!(not(windows)))]
    pub pageant: bool,

    /// Set by `serve --daemon` on the background copy it starts: the pipe
    /// it waits on, so the copy binds that one and does not start another.
    #[cfg(windows)]
    #[arg(long, hide = true, value_name = "PIPE")]
    pub detached: Option<PathBuf>,

    #[command(flatten)]
    pub key: KeyArgs,

    #[command(flatten)]
    pub agent: AgentArgs,
}

#[derive(Debug, Args)]
pub struct RunArgs {
    #[command(flatten)]
    pub identities: ExtraIdentityArgs,

    /// Command to run after "--".
    #[arg(last = true, required = true)]
    pub command: Vec<String>,

    #[command(flatten)]
    pub key: KeyArgs,

    #[command(flatten)]
    pub agent: AgentArgs,
}

/// The key `okagent git` serves when no identity is given or configured.
const GIT_FALLBACK_IDENTITY: &str = "git@github.com";

#[derive(Debug, Args)]
pub struct GitArgs {
    /// Identities to serve; repeatable. Defaults to the config file's list,
    /// then to the comments in the public key file, then to git@github.com.
    #[arg(short = 'i', long = "identity", value_name = "IDENTITY")]
    pub identity: Vec<String>,

    /// Exported public keys to serve while the device is absent or locked;
    /// also names the identities when no other source gives any.
    #[arg(long)]
    pub pubkey_file: Option<PathBuf>,

    /// Arguments passed to git.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub args: Vec<String>,

    #[command(flatten)]
    pub key: KeyArgs,

    #[command(flatten)]
    pub agent: AgentArgs,
}

#[derive(Debug, Args)]
pub struct SshArgs {
    /// Identity as [user@]host[:port] naming the key.
    pub identity: String,

    /// Server to connect to as [user@]host[:port]; defaults to the identity's
    /// host. Use it to connect to a different server than the identity names.
    /// Without a user the identity's user is kept; without a port the default
    /// port is used (the identity's :port is not carried over).
    #[arg(short = 'H', long, value_name = "HOST")]
    pub host: Option<String>,

    /// Exported public keys to serve while the device is absent or locked.
    #[arg(long)]
    pub pubkey_file: Option<PathBuf>,

    /// Additional identities to serve alongside the primary one, for example
    /// for agent forwarding (-A). Repeatable; give it before the identity so
    /// it is not mistaken for ssh's own -i.
    #[arg(short = 'i', long = "identity", value_name = "IDENTITY")]
    pub additional: Vec<String>,

    /// Extra arguments passed after the destination (a remote command).
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub args: Vec<String>,

    #[command(flatten)]
    pub key: KeyArgs,

    #[command(flatten)]
    pub agent: AgentArgs,
}

#[derive(Debug, Args)]
pub struct SshCopyIdArgs {
    /// Identity as [user@]host[:port] naming the key.
    pub identity: String,

    /// Server to connect to as [user@]host[:port]; defaults to the identity's
    /// host. Use it to install the key on a different server than the identity
    /// names. Without a user the identity's user is kept; without a port the
    /// default port is used (the identity's :port is not carried over).
    #[arg(short = 'H', long, value_name = "HOST")]
    pub host: Option<String>,

    /// Exported public keys to serve while the device is absent or locked.
    #[arg(long)]
    pub pubkey_file: Option<PathBuf>,

    /// Extra arguments for ssh-copy-id (for example -f or -n), passed before
    /// the destination.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pub args: Vec<String>,

    #[command(flatten)]
    pub key: KeyArgs,

    #[command(flatten)]
    pub agent: AgentArgs,
}

/// Which remote-shell program `SshArgs` drives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Remote {
    Ssh,
    Mosh,
}

#[derive(Debug, Args)]
pub struct DebugSignArgs {
    pub identity: String,
    /// Length of the test message; 82 makes the device payload exactly 114 bytes.
    #[arg(long, default_value_t = 82)]
    pub len: usize,
    /// Digest for an RSA key: sha256 or sha512.
    #[arg(long, default_value = "sha512")]
    pub hash: String,
    #[command(flatten)]
    pub key: KeyArgs,
    #[command(flatten)]
    pub agent: AgentArgs,
}

#[derive(Debug, Args)]
pub struct LoadResidentArgs {
    /// Agent socket to add the keys to (default: $SSH_AUTH_SOCK, then the
    /// config's `socket`, then okagent's default socket).
    #[arg(long)]
    pub socket: Option<PathBuf>,

    #[command(flatten)]
    pub sk: SkArgs,
}

#[derive(Debug, Args)]
pub struct DevicesArgs {
    /// List only OnlyKeys.
    #[arg(long)]
    pub onlykey: bool,

    /// List only FIDO security keys (including the OnlyKey's FIDO interface).
    #[arg(long)]
    pub fido: bool,
}

#[derive(Debug, Args)]
pub struct SlotsArgs {
    /// Slots to list (`RSA1` to `RSA4`, `ECC1` to `ECC16`); all of them when
    /// none is given. Without -f or -v only the labels are read. With either,
    /// each slot is asked for its key, showing the key type, and the token
    /// flashes red for each empty one. Pass -v to also print the public keys.
    #[arg(value_name = "SLOT")]
    pub slots: Vec<Slot>,

    /// Show each key's SHA256 fingerprint.
    #[arg(short, long)]
    pub fingerprint: bool,
}

#[derive(Debug, Args)]
pub struct ImportArgs {
    /// Slot to write the key into: ECC1 to ECC16 for an ed25519 or nistp256
    /// key, RSA1 to RSA4 for an RSA key. A different key already there is
    /// replaced only once you agree, or with --yes. A token already in
    /// config mode cannot say what the slot holds, so then the write is
    /// asked about whatever the slot holds.
    #[arg(long, value_name = "SLOT")]
    pub slot: Slot,

    /// OpenSSH private key file, as ssh-keygen writes it. Its passphrase, if
    /// it has one, is asked for on the terminal.
    #[arg(value_name = "FILE")]
    pub file: PathBuf,

    /// Replace a different key already in the slot, or write without
    /// checking the slot when the token is already in config mode, without
    /// asking.
    #[arg(short, long)]
    pub yes: bool,

    /// Also set the slot's label, as the OnlyKey app shows it (at most 16
    /// bytes).
    #[arg(long, value_name = "TEXT")]
    pub label: Option<String>,
}

#[derive(Debug, Args)]
pub struct CompletionsArgs {
    /// Shell to generate a completion script for.
    #[arg(value_enum)]
    pub shell: clap_complete::Shell,
}

/// Everything resolved from flags plus config.
struct Context_ {
    config: Config,
    curve: Curve,
    /// Whether `--curve` was given explicitly rather than defaulted.
    curve_given: bool,
    /// Applies to identities on the command line only.
    slot: Option<Slot>,
    /// Derivation scheme for derived keys on the command line.
    derivation: Derivation,
    sink: Arc<dyn ChallengeSink>,
    timeouts: Timeouts,
    /// Optional FIDO device path for `sk-` keys.
    fido_device: Option<String>,
    /// Asks for security key PINs.
    pin_prompt: Arc<dyn PinPrompt>,
    pin_cache: Duration,
    /// Default lifetime for keys added later, from `--key-lifetime`.
    key_lifetime: Option<u32>,
}

impl Context_ {
    fn key(&self, identity: &str) -> Result<KeySpec> {
        let kind = match self.slot {
            None => KeyKind::Derived(self.curve, self.derivation),
            Some(Slot::Ecc(slot)) => KeyKind::StoredEcc {
                slot,
                curve: self.curve,
            },
            Some(Slot::Rsa(slot)) => {
                if self.curve_given {
                    bail!("--curve does not apply to RSA slot {slot}");
                }
                KeyKind::StoredRsa(slot)
            }
        };
        Ok(KeySpec {
            identity: identity.parse::<Identity>()?,
            kind,
        })
    }

    /// Identities in order of preference: the command line, then the config
    /// file, then the comments of `preloaded` public keys. `additional`
    /// identities are appended to whichever list is chosen.
    ///
    /// An empty list is allowed: an agent started with no identities serves no
    /// keys until `ssh-add` adds some. Callers that need a key to connect
    /// (`ssh`, `mosh`, `ssh-copy-id`) check for one themselves.
    fn entries(
        &self,
        args: &IdentityArgs,
        additional: &[String],
        preloaded: &[PublicKey],
    ) -> Result<Vec<KeySpec>> {
        let named = |ids: &[String]| ids.iter().map(|s| self.key(s)).collect::<Result<Vec<_>>>();
        let mut entries = if !args.identity.is_empty() {
            named(&args.identity)?
        } else {
            let mut found = self.config.entries(self.curve, self.derivation)?;
            if found.is_empty() {
                found = entries_from_keys(preloaded);
            }
            match &args.fallback {
                Some(fallback) if found.is_empty() && additional.is_empty() => {
                    named(std::slice::from_ref(fallback))?
                }
                _ => {
                    if self.slot.is_some() && additional.is_empty() {
                        bail!(
                            "--slot applies to identities given on the command line; use `slot` in [[identity]] for config entries"
                        );
                    }
                    found
                }
            }
        };
        for identity in additional {
            entries.push(self.key(identity)?);
        }
        if entries.is_empty() {
            tracing::info!("no identities given; serving no keys until ssh-add adds some");
        }
        for e in &entries {
            if e.identity.is_transliterated() {
                tracing::warn!(identity = %e.identity, ascii = e.identity.derivation_input(), "identity was transliterated to ASCII before hashing: it derives the same key as the ASCII identity, and as any other that transliterates to it");
            }
        }
        Ok(entries)
    }

    fn agent(&self, args: &IdentityArgs, additional: &[String]) -> Result<Arc<Agent>> {
        let pubkey_file = args
            .pubkey_file
            .clone()
            .or_else(|| self.config.pubkey_file.clone());
        let keys = match &pubkey_file {
            Some(path) => read_pubkey_file(path)?,
            None => Vec::new(),
        };
        let entries = self.entries(args, additional, &keys)?;
        let timeouts = self.timeouts;
        let opener: Opener = Arc::new(move || Ok(OnlyKey::open_with_timeouts(timeouts)?.boxed()));
        let fido_device = self.fido_device.clone();
        let sk_opener: SkOpener = Arc::new(move || {
            Ok(HidapiTransport::open_all_fido(fido_device.as_deref())?
                .into_iter()
                .map(|t| Box::new(t) as Box<dyn HidTransport>)
                .collect())
        });
        let agent = Agent::new(entries, opener, Arc::clone(&self.sink))
            .with_sk_opener(sk_opener)
            .with_pin_prompt(Arc::clone(&self.pin_prompt))
            .with_pin_cache(self.pin_cache)
            .with_default_lifetime(self.key_lifetime);
        if let Some(path) = pubkey_file {
            let matched = agent.preload(keys);
            tracing::info!(matched, path = %path.display(), "preloaded public keys");
        }
        Ok(Arc::new(agent))
    }
}

/// Parse a file of `authorized_keys` lines as written by `okagent pubkey`.
/// Blank lines and `#` comments are skipped.
fn read_pubkey_file(path: &Path) -> Result<Vec<PublicKey>> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    text.lines()
        .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
        .map(|l| {
            PublicKey::from_openssh(l).with_context(|| format!("parsing key in {}", path.display()))
        })
        .collect()
}

/// Identities named by the comments of exported keys, in file order without
/// duplicates. A comment that is not an `okagent` label is skipped with a
/// warning, as is a key whose type contradicts its label.
fn entries_from_keys(keys: &[PublicKey]) -> Vec<KeySpec> {
    let mut entries: Vec<KeySpec> = Vec::new();
    for key in keys {
        let spec = match KeySpec::from_label(key.comment()) {
            Ok(spec) => spec,
            Err(e) => {
                tracing::warn!(error = %e, "skipping public key: comment does not name an identity");
                continue;
            }
        };
        if key.algorithm() != spec.kind.public_algorithm() {
            tracing::warn!(label = %spec.label(), algorithm = %key.algorithm(), "skipping public key: type does not match its comment");
            continue;
        }
        if !entries.contains(&spec) {
            entries.push(spec);
        }
    }
    entries
}

/// Send log output to `log_file` (appended, owner-readable) or to stderr.
/// `OKAGENT_LOG` overrides the level chosen by `verbose`.
pub fn init_logging(verbose: u8, log_file: Option<&Path>) -> Result<()> {
    let level = match verbose {
        0 => "warn",
        1 => "info",
        2 => "debug",
        _ => "trace",
    };
    let filter = EnvFilter::try_from_env("OKAGENT_LOG").unwrap_or_else(|_| EnvFilter::new(level));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false);
    match log_file {
        Some(path) => {
            let mut options = std::fs::OpenOptions::new();
            options.create(true).append(true);
            // On Windows a new file inherits its directory's access list,
            // which in the user's profile is the user's alone.
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            let file = options
                .open(path)
                .with_context(|| format!("opening log file {}", path.display()))?;
            builder
                .with_writer(Mutex::new(file))
                .with_ansi(false)
                .init();
        }
        None => builder
            .with_writer(std::io::stderr)
            .with_ansi(std::io::stderr().is_terminal())
            .init(),
    }
    Ok(())
}

/// Run the CLI; returns the process exit code.
pub fn main(cli: Cli) -> Result<ExitCode> {
    if let Cmd::Completions(args) = &cli.command {
        return completions(args);
    }
    let config = Config::load(cli.config.as_deref())?;
    init_logging(
        cli.verbose,
        cli.log_file.as_deref().or(config.log_file.as_deref()),
    )?;
    let (key, opts) = cli.command.options();
    let ctx = context(config, &key, &opts)?;

    match cli.command {
        Cmd::Status => status(&ctx),
        Cmd::Devices(args) => devices(&args),
        Cmd::Slots(args) => slots(&ctx, &args, cli.verbose > 0),
        Cmd::Import(args) => import(&ctx, &args),
        Cmd::Pubkey(args) => pubkey(&ctx, &args.identities),
        Cmd::LoadResident(args) => load_resident(&ctx, &args),
        Cmd::Serve(args) => serve(&ctx, args),
        Cmd::Run(args) => run(&ctx, &args.identities, args.command),
        Cmd::Shell(args) => {
            #[cfg(unix)]
            let shell = std::env::var("SHELL").unwrap_or_else(|_| "/bin/sh".into());
            #[cfg(windows)]
            let shell = windows_shell();
            // As a Unix shell takes the terminal's foreground: the agent
            // must not read the console that the shell and its ssh read.
            #[cfg(windows)]
            onlykey_agent::challenge::give_up_console();
            run(&ctx, &args.identities, vec![shell])
        }
        Cmd::Git(args) => {
            // -i names the keys as positional identities do for run, so
            // they replace the config file's list rather than add to it.
            let identities = ExtraIdentityArgs {
                base: IdentityArgs {
                    identity: args.identity,
                    pubkey_file: args.pubkey_file,
                    fallback: Some(GIT_FALLBACK_IDENTITY.to_owned()),
                },
                additional: Vec::new(),
            };
            let command = std::iter::once("git".to_owned()).chain(args.args).collect();
            run(&ctx, &identities, command)
        }
        Cmd::Ssh(args) => connect(&ctx, args, Remote::Ssh),
        Cmd::Mosh(args) => connect(&ctx, args, Remote::Mosh),
        Cmd::SshCopyId(args) => ssh_copy_id(&ctx, args),
        Cmd::DebugSign(args) => debug_sign(&ctx, args),
        Cmd::Completions(args) => completions(&args),
    }
}

impl Cmd {
    /// The key and agent options this command takes; defaults for the ones
    /// it does not, so the config file still fills them in.
    fn options(&self) -> (KeyArgs, AgentArgs) {
        match self {
            Cmd::Pubkey(args) => (args.key.clone(), AgentArgs::default()),
            Cmd::LoadResident(args) => (
                KeyArgs::default(),
                AgentArgs {
                    sk: args.sk.clone(),
                    ..AgentArgs::default()
                },
            ),
            Cmd::Serve(ServeArgs { key, agent, .. })
            | Cmd::Run(RunArgs { key, agent, .. })
            | Cmd::Shell(ShellArgs { key, agent, .. })
            | Cmd::Git(GitArgs { key, agent, .. })
            | Cmd::Ssh(SshArgs { key, agent, .. })
            | Cmd::Mosh(SshArgs { key, agent, .. })
            | Cmd::SshCopyId(SshCopyIdArgs { key, agent, .. })
            | Cmd::DebugSign(DebugSignArgs { key, agent, .. }) => (key.clone(), agent.clone()),
            Cmd::Status
            | Cmd::Devices(_)
            | Cmd::Slots(_)
            | Cmd::Import(_)
            | Cmd::Completions(_) => (KeyArgs::default(), AgentArgs::default()),
        }
    }
}

/// Resolve the command's options against the config file and defaults.
fn context(config: Config, key: &KeyArgs, opts: &AgentArgs) -> Result<Context_> {
    let curve = key.curve.or(config.curve).unwrap_or_default();
    let derivation = key.derivation.or(config.derivation).unwrap_or_default();
    let mut sinks: Vec<Box<dyn ChallengeSink>> = vec![Box::new(TtyPrompt)];
    if let Some(cmd) = opts
        .notify_command
        .as_deref()
        .or(config.notify_command.as_deref())
    {
        let notifier =
            CommandNotifier::parse(cmd).ok_or_else(|| anyhow!("empty notify command"))?;
        sinks.push(Box::new(notifier));
    }
    let fido_device = opts
        .sk
        .fido_device
        .clone()
        .or_else(|| config.fido_device.clone());
    let askpass = opts
        .sk
        .askpass
        .clone()
        .or_else(|| config.askpass.clone())
        .or_else(|| std::env::var("SSH_ASKPASS").ok())
        .filter(|program| !program.is_empty());
    // `ssh-add -c` confirmation goes through the same askpass program, when
    // one is configured and no terminal is available.
    if let Some(program) = askpass.clone() {
        sinks.push(Box::new(AskpassConfirm::new(program)));
    }
    let pin_cache = Duration::from_secs(opts.pin_cache.or(config.pin_cache).unwrap_or(0));
    let key_lifetime = opts.key_lifetime.or(config.key_lifetime);
    Ok(Context_ {
        pin_prompt: Arc::new(pin_prompt(askpass)),
        pin_cache,
        key_lifetime,
        config,
        curve,
        curve_given: key.curve.is_some(),
        slot: key.slot,
        derivation,
        sink: Arc::new(MultiSink(sinks)),
        timeouts: Timeouts::default(),
        fido_device,
    })
}

/// Ask for PINs with the askpass program when there is one, else on the
/// terminal.
fn pin_prompt(askpass: Option<String>) -> ChainPin {
    let mut prompts: Vec<Box<dyn PinPrompt>> = Vec::new();
    if let Some(program) = askpass {
        prompts.push(Box::new(AskpassPin::new(program)));
    }
    prompts.push(Box::new(TtyPin));
    ChainPin(prompts)
}

fn completions(args: &CompletionsArgs) -> Result<ExitCode> {
    let mut cmd = Cli::command();
    let name = cmd.get_name().to_string();
    // Buffer first: `generate` writes into a `Vec`, so a closed stdout (for
    // example `okagent completions bash | head`) is an ordinary I/O error
    // rather than a panic inside clap_complete.
    let mut buf = Vec::new();
    clap_complete::generate(args.shell, &mut cmd, name, &mut buf);
    match std::io::stdout().write_all(&buf) {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(ExitCode::SUCCESS),
        Err(e) => Err(e.into()),
    }
}

fn status(ctx: &Context_) -> Result<ExitCode> {
    let device = OnlyKey::open_with_timeouts(ctx.timeouts)?;
    match device.status() {
        DeviceStatus::Unlocked { version } => println!("OnlyKey unlocked, firmware {version}"),
        DeviceStatus::Locked => println!("OnlyKey locked: enter your PIN on the device"),
        DeviceStatus::Uninitialized => println!("OnlyKey has no PIN set"),
    }
    Ok(ExitCode::SUCCESS)
}

/// List the attached devices, one per line; fails when none matches.
fn devices(args: &DevicesArgs) -> Result<ExitCode> {
    let all = !args.onlykey && !args.fido;
    let entries: Vec<DeviceEntry> = list_devices()?
        .into_iter()
        .filter(|e| match e.kind {
            DeviceKind::OnlyKey => all || args.onlykey,
            DeviceKind::Fido => all || args.fido,
        })
        .collect();
    if entries.is_empty() {
        eprintln!("okagent: no devices found");
        return Ok(ExitCode::FAILURE);
    }
    let width = entries.iter().map(|e| e.path.len()).max().unwrap_or(0);
    let text: String = entries
        .iter()
        .map(|e| format!("{}\n", format_entry(e, width)))
        .collect();
    match std::io::stdout().write_all(text.as_bytes()) {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(ExitCode::SUCCESS),
        Err(e) => Err(e.into()),
    }
}

/// One `devices` line: kind, path padded to `width`, USB ids and names.
fn format_entry(entry: &DeviceEntry, width: usize) -> String {
    let kind = match entry.kind {
        DeviceKind::OnlyKey => "onlykey",
        DeviceKind::Fido => "fido",
    };
    let name = [entry.manufacturer.as_deref(), entry.product.as_deref()]
        .into_iter()
        .flatten()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    let mut line = format!(
        "{kind:<7}  {:<width$}  {:04x}:{:04x}",
        entry.path, entry.vendor_id, entry.product_id
    );
    if !name.is_empty() {
        line.push_str("  ");
        line.push_str(&name);
    }
    if entry.kind == DeviceKind::Fido && entry.is_onlykey {
        line.push_str(" (OnlyKey FIDO interface)");
    }
    line
}

/// One `slots` line per requested slot, or per RSA and ECC slot (RSA1 first,
/// as in the OnlyKey app) when none is named.
/// `--fingerprint` adds each key's SHA256 fingerprint and `public_keys` (the
/// global `-v`) the public key itself.
fn slots(ctx: &Context_, args: &SlotsArgs, public_keys: bool) -> Result<ExitCode> {
    let mut device = OnlyKey::open_with_timeouts(ctx.timeouts)?;
    let view = SlotView {
        fingerprint: args.fingerprint,
        public_key: public_keys,
    };
    if view.reads_keys() {
        eprintln!("okagent: the OnlyKey flashes red once for each empty slot it is asked about");
    }
    let text: String = slot_lines(&mut device, &args.slots, view)?
        .iter()
        .map(|line| format!("{line}\n"))
        .collect();
    match std::io::stdout().write_all(text.as_bytes()) {
        Ok(()) => Ok(ExitCode::SUCCESS),
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => Ok(ExitCode::SUCCESS),
        Err(e) => Err(e.into()),
    }
}

/// What `slots` shows besides each slot's name and label.
#[derive(Debug, Clone, Copy, Default)]
struct SlotView {
    /// A SHA256 fingerprint column (`-f`).
    fingerprint: bool,
    /// The public key in authorized_keys form, indented on the next line (`-v`).
    public_key: bool,
}

impl SlotView {
    /// Whether the slots are asked for their keys. Only the key says whether
    /// a slot holds one and of which type, so without `-f` or `-v` only the
    /// labels are read and the token does not blink.
    fn reads_keys(self) -> bool {
        self.fingerprint || self.public_key
    }
}

/// The requested stored-key slots, or all of them when none is requested,
/// each once in the order first named, under a header line: name and label.
/// When `view` reads the
/// keys, also the key type (`empty` when it holds none) and, if asked for,
/// the SHA256 fingerprint (`-` when there is no SSH key), in aligned columns;
/// with `view.public_key` a slot holding an SSH key is followed by its public
/// key on a line of its own. Only the listed slots are asked for their key,
/// so only those can make the token blink.
fn slot_lines<T: HidTransport>(
    device: &mut OnlyKey<T>,
    requested: &[Slot],
    view: SlotView,
) -> Result<Vec<String>> {
    let mut wanted: Vec<Slot> = Vec::new();
    if requested.is_empty() {
        wanted.extend(
            (RsaSlot::MIN..=RsaSlot::MAX)
                .filter_map(|n| RsaSlot::new(n).ok().map(Slot::Rsa))
                .chain(
                    (EccSlot::MIN..=EccSlot::MAX)
                        .filter_map(|n| EccSlot::new(n).ok().map(Slot::Ecc)),
                ),
        );
    } else {
        for slot in requested {
            if !wanted.contains(slot) {
                wanted.push(*slot);
            }
        }
    }
    let labels = device.key_labels()?;
    let label_of = |slot: Slot| {
        labels
            .iter()
            .find(|l| l.slot == slot)
            .and_then(|l| l.label.clone())
            .unwrap_or_default()
    };
    if !view.reads_keys() {
        return Ok(std::iter::once(("SLOT".to_owned(), "LABEL".to_owned()))
            .chain(
                wanted
                    .into_iter()
                    .map(|slot| (slot.to_string(), label_of(slot))),
            )
            .map(|(slot, label)| format!("{slot:<5}  {label}").trim_end().to_owned())
            .collect());
    }
    let mut rows = Vec::new();
    for slot in wanted {
        let (kind, fingerprint, public_key) = match device.stored_public_key(slot)? {
            None => ("empty".to_owned(), "-".to_owned(), None),
            Some(stored) => match stored_key_kind(&stored)? {
                (kind, None) => (kind, "-".to_owned(), None),
                (kind, Some(key)) => (
                    kind,
                    key.fingerprint(HashAlg::Sha256).to_string(),
                    Some(key.to_openssh()?),
                ),
            },
        };
        rows.push((
            slot.to_string(),
            kind,
            fingerprint,
            label_of(slot),
            public_key,
        ));
    }
    let header = (
        "SLOT".to_owned(),
        "TYPE".to_owned(),
        "FINGERPRINT".to_owned(),
        "LABEL".to_owned(),
        None,
    );
    let width = rows
        .iter()
        .map(|r| r.2.len())
        .max()
        .unwrap_or(0)
        .max(header.2.len());
    Ok(std::iter::once(header)
        .chain(rows)
        .flat_map(|(slot, kind, fingerprint, label, public_key)| {
            let line = if view.fingerprint {
                format!("{slot:<5}  {kind:<9}  {fingerprint:<width$}  {label}")
            } else {
                format!("{slot:<5}  {kind:<9}  {label}")
            };
            let key_line = public_key
                .filter(|_| view.public_key)
                .map(|key| format!("       {key}"));
            std::iter::once(line.trim_end().to_owned()).chain(key_line)
        })
        .collect())
}

/// A stored key's type as `slots` shows it (`ed25519`, `nistp256`,
/// `rsa-2048`, `rsa-4096` or `secp256k1`), and its SSH public key when SSH
/// has an algorithm for it.
fn stored_key_kind(key: &StoredPublicKey) -> Result<(String, Option<PublicKey>)> {
    Ok(match key {
        StoredPublicKey::Secp256k1(_) => ("secp256k1".to_owned(), None),
        StoredPublicKey::Ssh(raw) => {
            let kind = match raw {
                RawPublicKey::Ed25519(_) => "ed25519".to_owned(),
                RawPublicKey::NistP256(_) => "nistp256".to_owned(),
                RawPublicKey::Rsa(modulus) => format!("rsa-{}", modulus.len() * 8),
            };
            (kind, Some(onlykey_agent::keys::public_key(raw, "")?))
        }
    })
}

/// Write the private key in `args.file` into `args.slot`.
fn import(ctx: &Context_, args: &ImportArgs) -> Result<ExitCode> {
    if let Some(label) = &args.label {
        check_key_label(label)?;
    }
    let key = read_private_key(&args.file)?;
    let secret = slot_secret(&key, args.slot)?;
    let mut device = OnlyKey::open_with_timeouts(ctx.timeouts)?;
    eprintln!(
        "okagent: checking what {} holds; the OnlyKey flashes red if it is empty",
        args.slot
    );
    let mut ui = TerminalImport {
        slot: args.slot,
        yes: args.yes,
    };
    let outcome = import_key(
        &mut device,
        args.slot,
        &key,
        &secret,
        args.label.as_deref(),
        &mut ui,
        &ConfigWait::default(),
    )?;
    println!("{}", outcome.message);
    if outcome.written {
        eprintln!(
            "okagent: the OnlyKey signs with the key once it leaves config mode: hold button 3 \
             (or replug it) and enter your PIN; `okagent slots -f {}` then shows the key",
            args.slot
        );
    }
    Ok(ExitCode::SUCCESS)
}

/// The questions `import` asks, and what it tells the user meanwhile.
trait ImportUi {
    /// Whether to replace `existing`, a different key the slot holds.
    fn replace(&mut self, existing: &str) -> Result<bool>;
    /// Whether to write although the token, already in config mode, cannot
    /// say what the slot holds.
    fn write_unchecked(&mut self) -> Result<bool>;
    /// Tell the user to put the token in config mode now.
    fn enter_config_mode(&mut self);
}

/// [`ImportUi`] on the terminal, with `--yes` answering yes.
struct TerminalImport {
    slot: Slot,
    yes: bool,
}

impl TerminalImport {
    fn ask(&self, question: &str, refusal: &str) -> Result<bool> {
        if self.yes {
            return Ok(true);
        }
        let Some(answer) = ask_terminal(question, false) else {
            bail!("{refusal}; pass --yes to go ahead without asking");
        };
        Ok(matches!(answer.trim(), "y" | "Y" | "yes" | "Yes" | "YES"))
    }
}

impl ImportUi for TerminalImport {
    fn replace(&mut self, existing: &str) -> Result<bool> {
        let slot = self.slot;
        self.ask(
            &format!("{slot} already holds a key ({existing}). Replace it? [y/N]"),
            &format!("{slot} already holds a key ({existing})"),
        )
    }

    fn write_unchecked(&mut self) -> Result<bool> {
        let slot = self.slot;
        self.ask(
            &format!(
                "The OnlyKey is in config mode, where it cannot say what {slot} holds; \
                 a key there would be replaced. (Run import outside config mode to have it \
                 checked first.) Write anyway? [y/N]"
            ),
            &format!("the OnlyKey is in config mode, where it cannot say what {slot} holds"),
        )
    }

    fn enter_config_mode(&mut self) {
        eprintln!(
            "okagent: now put the OnlyKey in config mode: hold button 6 until it flashes red \
             (about 5 seconds), then enter your PIN. Waiting up to {} seconds...",
            ConfigWait::default().limit.as_secs()
        );
    }
}

/// How `import` waits for the user to put the token in config mode.
struct ConfigWait {
    /// Time between status checks.
    poll: Duration,
    /// Give up after this long.
    limit: Duration,
    /// Pause after the unlock before writing. For 200 ms after the PIN is
    /// entered the firmware answers the requests queued while it was locked,
    /// then wipes its USB input, so a request sent in that window is lost.
    settle: Duration,
    /// The time sent with each status check.
    epoch: fn() -> u32,
}

impl Default for ConfigWait {
    fn default() -> Self {
        ConfigWait {
            poll: Duration::from_millis(500),
            limit: Duration::from_secs(120),
            settle: Duration::from_secs(1),
            epoch: || {
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map(|d| d.as_secs() as u32)
                    .unwrap_or(0)
            },
        }
    }
}

/// Wait for the token to lock and then unlock again, which is what entering
/// config mode looks like from the host: the firmware reports config mode
/// as plain "unlocked".
fn wait_for_config_mode<T: HidTransport>(device: &mut OnlyKey<T>, wait: &ConfigWait) -> Result<()> {
    let deadline = Instant::now() + wait.limit;
    let mut locked = false;
    loop {
        match device.refresh_status_at((wait.epoch)()) {
            Ok(DeviceStatus::Locked) => locked = true,
            Ok(DeviceStatus::Unlocked { .. }) if locked => {
                std::thread::sleep(wait.settle);
                device.discard_replies();
                return Ok(());
            }
            Ok(DeviceStatus::Uninitialized) => bail!("the OnlyKey has no PIN set"),
            Ok(DeviceStatus::Unlocked { .. }) | Err(DeviceError::NoResponse(_)) => {}
            Err(e) => return Err(e.into()),
        }
        if Instant::now() >= deadline {
            bail!(
                "the OnlyKey did not enter config mode within {} seconds; nothing was written",
                wait.limit.as_secs()
            );
        }
        std::thread::sleep(wait.poll);
    }
}

/// Refuse a label the OnlyKey would not store, before anything is written.
fn check_key_label(label: &str) -> Result<()> {
    if label.len() > onlykey_agent::manage::MAX_LABEL_LEN {
        bail!(
            "the label is {} bytes; the OnlyKey takes at most {}",
            label.len(),
            onlykey_agent::manage::MAX_LABEL_LEN
        );
    }
    if label.contains('\0') {
        bail!("the label cannot hold a zero byte");
    }
    Ok(())
}

/// An OpenSSH private key file, decrypted with a passphrase asked for on the
/// terminal (three tries) when it has one.
fn read_private_key(path: &Path) -> Result<PrivateKey> {
    let shown = path.display();
    let text = Zeroizing::new(
        std::fs::read_to_string(path).with_context(|| format!("cannot read {shown}"))?,
    );
    let key = PrivateKey::from_openssh(text.as_bytes()).with_context(|| {
        format!(
            "{shown} is not an OpenSSH private key (one starting \
             \"-----BEGIN OPENSSH PRIVATE KEY-----\"); `ssh-keygen -p -f FILE` \
             rewrites a PEM or PKCS#8 key in that format"
        )
    })?;
    if !key.is_encrypted() {
        return Ok(key);
    }
    for attempt in 0..3 {
        if attempt > 0 {
            eprintln!("okagent: wrong passphrase");
        }
        let prompt = format!("Enter passphrase for {shown}:");
        let passphrase = ask_terminal(&prompt, true).filter(|p| !p.is_empty());
        let Some(passphrase) = passphrase else {
            bail!("{shown} is encrypted, and no passphrase was entered");
        };
        match key.decrypt(passphrase.as_bytes()) {
            Ok(key) => return Ok(key),
            Err(onlykey_agent::ssh_key::Error::Crypto) => {}
            Err(e) => return Err(anyhow!(e).context(format!("cannot decrypt {shown}"))),
        }
    }
    bail!("wrong passphrase for {shown}")
}

/// What `import` writes into a slot.
#[derive(Debug, PartialEq, Eq)]
enum SlotSecret {
    /// An Ed25519 seed or a P-256 scalar.
    Ecc(EccKeyType, Zeroizing<[u8; 32]>),
    /// The primes `p || q`, each padded to half the modulus length.
    Rsa(Zeroizing<Vec<u8>>),
}

/// The private key material the OnlyKey stores for `key`, or why `slot`
/// cannot hold it.
fn slot_secret(key: &PrivateKey, slot: Slot) -> Result<SlotSecret> {
    let algorithm = key.algorithm();
    let wrong_slot = |wants: &str| {
        let kind = if matches!(slot, Slot::Rsa(_)) {
            "RSA"
        } else {
            "ECC"
        };
        anyhow!("{slot} is an {kind} slot; put this {algorithm} key in one of {wants}")
    };
    match key.key_data() {
        KeypairData::Ed25519(pair) => {
            let Slot::Ecc(_) = slot else {
                return Err(wrong_slot("ECC1 to ECC16"));
            };
            let seed = Zeroizing::new(pair.private.to_bytes());
            Ok(SlotSecret::Ecc(EccKeyType::Ed25519, seed))
        }
        KeypairData::Ecdsa(EcdsaKeypair::NistP256 { private, .. }) => {
            let Slot::Ecc(_) = slot else {
                return Err(wrong_slot("ECC1 to ECC16"));
            };
            let mut scalar = Zeroizing::new([0u8; 32]);
            scalar.copy_from_slice(private.as_slice());
            Ok(SlotSecret::Ecc(EccKeyType::NistP256, scalar))
        }
        KeypairData::Rsa(pair) => {
            let Slot::Rsa(_) = slot else {
                return Err(wrong_slot("RSA1 to RSA4"));
            };
            let modulus = pair.public.n.as_positive_bytes().unwrap_or_default();
            if !RSA_LENGTHS.contains(&modulus.len()) {
                bail!(
                    "this is a {}-bit RSA key; the OnlyKey takes RSA-2048 and RSA-4096 keys",
                    pair.public.n.as_positive_bytes().map_or(0, |n| n.len() * 8)
                );
            }
            if pair.public.e.as_positive_bytes() != Some(&[1, 0, 1][..]) {
                bail!(
                    "the OnlyKey takes RSA keys whose public exponent is 65537; this one's is not"
                );
            }
            let half = modulus.len() / 2;
            let mut primes = Zeroizing::new(vec![0u8; modulus.len()]);
            for (i, prime) in [&pair.private.p, &pair.private.q].into_iter().enumerate() {
                let bytes = prime.as_positive_bytes().unwrap_or_default();
                if bytes.is_empty() || bytes.len() > half {
                    bail!("this RSA key's primes are not each half the length of its modulus");
                }
                let end = (i + 1) * half;
                primes[end - bytes.len()..end].copy_from_slice(bytes);
            }
            Ok(SlotSecret::Rsa(primes))
        }
        _ => bail!(
            "the OnlyKey cannot hold {algorithm} keys; it takes ed25519, nistp256 and RSA keys"
        ),
    }
}

/// What [`import_key`] did, to show the user.
#[derive(Debug)]
struct ImportOutcome {
    message: String,
    /// Whether the key was written, leaving the token in config mode.
    written: bool,
}

/// Write `secret`, the private half of `key`, into `slot`.
///
/// The firmware writes keys only in config mode, and in config mode it does
/// not answer a request for a slot's public key at all. So the slot is
/// checked first, with the token unlocked as usual: the same key already
/// there is left as it is, and a different one is replaced only when `ui`
/// agrees. Then `ui` asks the user to enter config mode, and the key is
/// written once the token has locked and unlocked again. A token that does
/// not answer the check is taken to be in config mode already, and the write
/// goes ahead only when `ui` agrees to it unchecked. With `label`, the
/// slot's label is set too.
fn import_key<T: HidTransport>(
    device: &mut OnlyKey<T>,
    slot: Slot,
    key: &PrivateKey,
    secret: &SlotSecret,
    label: Option<&str>,
    ui: &mut dyn ImportUi,
    wait: &ConfigWait,
) -> Result<ImportOutcome> {
    let wanted = key.public_key().key_data();
    let fingerprint = key.public_key().fingerprint(HashAlg::Sha256);
    let holds_key = |stored: &StoredPublicKey| -> Result<bool> {
        Ok(stored_key_kind(stored)?
            .1
            .is_some_and(|public| public.key_data() == wanted))
    };
    let checked = match device.stored_public_key(slot) {
        Ok(stored) => Some(stored),
        Err(DeviceError::NoResponse(_)) => None,
        Err(e) => return Err(e.into()),
    };
    match checked {
        Some(Some(stored)) if holds_key(&stored)? => {
            let mut message = format!("{slot} already holds {} key {fingerprint}", key.algorithm());
            if let Some(label) = label {
                device.set_key_label(slot, label)?;
                message.push_str(&format!(", labelled {label:?}"));
            }
            return Ok(ImportOutcome {
                message,
                written: false,
            });
        }
        Some(existing) => {
            if let Some(stored) = existing {
                let (kind, public) = stored_key_kind(&stored)?;
                let existing = match public {
                    Some(public) => format!("{kind} {}", public.fingerprint(HashAlg::Sha256)),
                    None => kind,
                };
                if !ui.replace(&existing)? {
                    bail!("left {slot} as it was");
                }
            }
            ui.enter_config_mode();
            wait_for_config_mode(device, wait)?;
        }
        None => {
            if !ui.write_unchecked()? {
                bail!("left {slot} as it was");
            }
        }
    }
    match (slot, secret) {
        (Slot::Ecc(ecc), SlotSecret::Ecc(kind, seed)) => {
            device.set_ecc_key(ecc, *kind, KeyUsage::SIGN, seed)?
        }
        (Slot::Rsa(rsa), SlotSecret::Rsa(primes)) => {
            device.set_rsa_key(rsa, KeyUsage::SIGN, primes)?
        }
        _ => bail!("{slot} cannot hold this key"),
    };
    let mut message = format!("Imported {} key {fingerprint} into {slot}", key.algorithm());
    if let Some(label) = label {
        device.set_key_label(slot, label)?;
        message.push_str(&format!(", labelled {label:?}"));
    }
    Ok(ImportOutcome {
        message,
        written: true,
    })
}

fn pubkey(ctx: &Context_, args: &IdentityArgs) -> Result<ExitCode> {
    let agent = ctx.agent(args, &[])?;
    let keys = agent.derive_all()?;
    let mut out = std::io::stdout().lock();
    for key in keys {
        writeln!(out, "{}", key.to_openssh()?)?;
    }
    Ok(ExitCode::SUCCESS)
}

/// Read the resident SSH keys of every attached security key (or the one
/// `--fido-device` names) and add them to the agent; fails when none is
/// added.
fn load_resident(ctx: &Context_, args: &LoadResidentArgs) -> Result<ExitCode> {
    let socket = args
        .socket
        .clone()
        .or_else(|| {
            std::env::var_os("SSH_AUTH_SOCK")
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
        })
        .or_else(|| ctx.config.socket.clone())
        .unwrap_or_else(agent::default_socket_path);
    if !ctx.pin_prompt.available() {
        bail!(
            "listing resident keys needs the security key's PIN, but there is no askpass program (--askpass or SSH_ASKPASS) or terminal to ask with"
        );
    }
    let mut added = 0;
    for transport in HidapiTransport::open_all_fido(ctx.fido_device.as_deref())? {
        let path = transport.path().to_owned();
        let mut hid = CtapHid::new(transport);
        match load_resident_from(ctx, &mut hid, &path, &socket) {
            Ok(count) => added += count,
            Err(e) => eprintln!("okagent: {path}: {e:#}"),
        }
    }
    if added == 0 {
        eprintln!("okagent: no resident SSH keys added");
        return Ok(ExitCode::FAILURE);
    }
    Ok(ExitCode::SUCCESS)
}

/// Add a key to the agent at `socket`.
#[cfg(unix)]
fn add_identity(socket: &Path, body: &[u8]) -> Result<(), client::ClientError> {
    client::add_identity(socket, body)
}

/// Add a key to the agent at `socket`: a pipe name, or the Cygwin socket
/// that `serve`, `run` and `shell` put in Git Bash's `SSH_AUTH_SOCK`.
#[cfg(windows)]
fn add_identity(socket: &Path, body: &[u8]) -> Result<(), client::ClientError> {
    use client::ClientError;
    use okagent::agent::wire;
    if is_pipe_name(socket) {
        return client::add_identity(socket, body);
    }
    let mut stream = agent::connect_cygwin(socket).map_err(|source| ClientError::Connect {
        path: socket.to_owned(),
        source,
    })?;
    let mut request = Vec::with_capacity(1 + body.len());
    request.push(wire::SSH2_AGENTC_ADD_IDENTITY);
    request.extend_from_slice(body);
    wire::write_frame(&mut stream, &request)?;
    match wire::read_frame(&mut stream)?.as_deref() {
        Some([wire::SSH_AGENT_SUCCESS]) => Ok(()),
        Some(_) => Err(ClientError::Refused),
        None => Err(ClientError::Closed),
    }
}

/// Add one security key's resident SSH keys to the agent at `socket`;
/// returns how many.
fn load_resident_from(
    ctx: &Context_,
    hid: &mut CtapHid<HidapiTransport>,
    path: &str,
    socket: &Path,
) -> Result<usize> {
    let info = pin::get_info(hid)?;
    if credman::command_byte(&info).is_none() {
        bail!("no credential management, so its resident keys cannot be listed");
    }
    let request = PinRequest {
        action: format!("list the resident keys on {path}"),
        subject: None,
        retries: None,
        problem: None,
    };
    let permissions = pin::Permissions {
        bits: pin::PERMISSION_CREDENTIAL_MANAGEMENT,
        rp_id: None,
    };
    let (protocol, token) =
        pin::pin_token_interactive(hid, ctx.pin_prompt.as_ref(), &request, permissions)?;
    let credentials = credman::enumerate(hid, &info, protocol, &token)?;
    let mut added = 0;
    for credential in &credentials {
        if !credential.rp_id.starts_with("ssh:") {
            tracing::debug!(
                rp = credential.rp_id,
                "skipping a resident credential not for SSH"
            );
            continue;
        }
        let verify = credman::needs_verification(hid, credential)?;
        let (public, body) = sk::resident_key(credential, verify)?;
        add_identity(socket, &body)?;
        eprintln!(
            "Resident key added: {} ({} {}{})",
            public.comment(),
            public.algorithm(),
            public.fingerprint(HashAlg::Sha256),
            if verify { ", verify-required" } else { "" }
        );
        added += 1;
    }
    if added == 0 {
        eprintln!("okagent: {path}: no resident SSH keys");
    }
    Ok(added)
}

fn shutdown_flag() -> Result<Arc<AtomicBool>> {
    let flag = Arc::new(AtomicBool::new(false));
    for sig in [
        signal_hook::consts::SIGINT,
        signal_hook::consts::SIGTERM,
        #[cfg(unix)]
        signal_hook::consts::SIGHUP,
    ] {
        signal_hook::flag::register(sig, Arc::clone(&flag))?;
    }
    Ok(flag)
}

fn serve(ctx: &Context_, args: ServeArgs) -> Result<ExitCode> {
    // Built before `serve --daemon` respawns on Windows, though the copy
    // builds it again: the copy has no stderr, so a bad identity or pubkey
    // file is reported here rather than as an exit code.
    let agent = ctx.agent(&args.identities.base, &args.identities.additional)?;
    let path = args
        .socket
        .or_else(|| ctx.config.socket.clone())
        .unwrap_or_else(agent::default_socket_path);
    if cfg!(not(windows)) {
        if args.pageant {
            bail!("--pageant is only available on Windows");
        }
        // A config shared with a Windows machine may ask for it.
        if ctx.config.pageant == Some(true) {
            tracing::debug!("ignoring `pageant` in the config: Pageant is Windows only");
        }
    }
    // A pipe cannot be handed to another process, so on Windows the
    // background copy binds it itself.
    #[cfg(windows)]
    let path = match args.detached {
        Some(pipe) => pipe,
        None if args.daemon => return respawn_detached(&path),
        None => path,
    };
    // Bound before the pipe, so the socket is ready by the time
    // respawn_detached sees the pipe answer and prints its path.
    #[cfg(windows)]
    let cygwin = bind_cygwin(&path)?;
    let (listener, guard) = agent::bind_socket(&path)?;
    if args.daemon {
        #[cfg(unix)]
        daemonize(&path)?;
        // As daemonize does on Unix: Windows locks a process's working
        // directory, which would keep the folder serve was started in from
        // being deleted, or its drive from being ejected.
        #[cfg(windows)]
        if let Some(root) = std::env::var_os("SystemRoot") {
            let _ = std::env::set_current_dir(root);
        }
    } else {
        eprint!("{}", serve_env_snippet(&path, std::process::id()));
    }
    let shutdown = shutdown_flag()?;
    #[cfg(windows)]
    let cygwin = cygwin.map(|(listener, guard)| {
        let (agent, shutdown) = (Arc::clone(&agent), Arc::clone(&shutdown));
        std::thread::spawn(move || {
            let _guard = guard;
            if let Err(e) = agent::serve(listener, agent, shutdown) {
                tracing::error!("Cygwin socket: {e}");
            }
        })
    });
    #[cfg(windows)]
    if args.pageant || ctx.config.pageant.unwrap_or(false) {
        serve_as_pageant(&agent, &shutdown);
    }
    let served = agent::serve(listener, agent, Arc::clone(&shutdown));
    // The process exits without waiting for other threads, so wait for this
    // one to remove its socket file.
    #[cfg(windows)]
    if let Some(cygwin) = cygwin {
        shutdown.store(true, Ordering::SeqCst);
        let _ = cygwin.join();
    }
    served?;
    drop(guard);
    Ok(ExitCode::SUCCESS)
}

/// Answer PuTTY's tools too, on threads of their own: newer ones on
/// Pageant's pipe, older ones through its window. Either is skipped, with a
/// warning, when a Pageant already has it.
#[cfg(windows)]
fn serve_as_pageant(agent: &Arc<Agent>, shutdown: &Arc<AtomicBool>) {
    let pipe = agent::pageant_pipe_name()
        .map_err(anyhow::Error::from)
        .and_then(|name| Ok(agent::bind_socket(&name)?));
    match pipe {
        Ok((listener, guard)) => {
            let (agent, shutdown) = (Arc::clone(agent), Arc::clone(shutdown));
            std::thread::spawn(move || {
                let _guard = guard;
                if let Err(e) = agent::serve(listener, agent, shutdown) {
                    tracing::error!("Pageant pipe: {e}");
                }
            });
        }
        Err(e) => tracing::warn!("not serving Pageant's pipe: {e:#}"),
    }
    let (agent, shutdown) = (Arc::clone(agent), Arc::clone(shutdown));
    std::thread::spawn(move || {
        if let Err(e) = agent::serve_pageant_window(agent, shutdown) {
            tracing::warn!("not serving Pageant's window: {e}");
        }
    });
}

/// Bind the Cygwin-style socket that the ssh bundled with Git for Windows,
/// MSYS2 and Cygwin reaches the agent on. From an MSYS2 shell such as Git
/// Bash a failure is an error, since the snippet points there; elsewhere
/// it is a warning, and the pipe still serves.
#[cfg(windows)]
fn bind_cygwin(pipe: &Path) -> Result<Option<(agent::CygwinListener, agent::SocketGuard)>> {
    match agent::bind_cygwin_socket(&agent::cygwin_socket_path(pipe)) {
        Ok(bound) => Ok(Some(bound)),
        Err(e) if msys_shell() => Err(e.into()),
        Err(e) => {
            tracing::warn!("not serving a Cygwin socket for Git Bash's ssh: {e}");
            Ok(None)
        }
    }
}

/// Whether `path` is a pipe name, `\\.\pipe\NAME`.
#[cfg(windows)]
fn is_pipe_name(path: &Path) -> bool {
    const PIPE_PREFIX: &str = r"\\.\pipe\";
    path.to_str()
        .and_then(|s| s.get(..PIPE_PREFIX.len()))
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case(PIPE_PREFIX))
        && path.as_os_str().len() > PIPE_PREFIX.len()
}

/// The shells of MSYS2 and Git Bash, whose `ssh` is a Cygwin program.
#[cfg(windows)]
const MSYS_SHELLS: [&str; 6] = [
    "bash.exe", "sh.exe", "dash.exe", "zsh.exe", "fish.exe", "mksh.exe",
];

/// Windows' own shells, whose `ssh` is Windows' OpenSSH.
#[cfg(windows)]
const WINDOWS_SHELLS: [&str; 3] = ["cmd.exe", "powershell.exe", "pwsh.exe"];

/// Whether okagent was started from an MSYS2 shell, such as Git Bash, whose
/// `ssh` reaches the agent only through a Cygwin-style socket: `MSYSTEM`
/// says so, and the nearest shell okagent descends from is an MSYS2 one.
/// cmd and PowerShell started from Git Bash inherit `MSYSTEM` too, and so
/// may a program started from Explorer. Worked out once, as it walks every
/// process on the system.
#[cfg(windows)]
fn msys_shell() -> bool {
    static MSYS_SHELL: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *MSYS_SHELL.get_or_init(|| {
        std::env::var_os("MSYSTEM").is_some_and(|s| !s.is_empty())
            && launching_shell()
                .is_some_and(|exe| MSYS_SHELLS.iter().any(|s| exe.eq_ignore_ascii_case(s)))
    })
}

/// The file name of the nearest shell okagent descends from, looking past
/// other programs in between: okagent itself, as the background copy of
/// `serve --daemon` was started by another, or one such as cargo or make.
/// `None` if there is none or it cannot be told.
#[cfg(windows)]
fn launching_shell() -> Option<String> {
    use std::collections::HashMap;
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW,
        TH32CS_SNAPPROCESS,
    };

    // SAFETY: no pointers are passed; the result is checked.
    let snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    if snapshot == INVALID_HANDLE_VALUE {
        return None;
    }
    // Each process's parent and file name.
    let mut processes = HashMap::new();
    let mut entry = PROCESSENTRY32W {
        dwSize: size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    // SAFETY: `snapshot` is open and `entry` is a PROCESSENTRY32W with its
    // size set, as both calls require.
    let mut more = unsafe { Process32FirstW(snapshot, &mut entry) } != 0;
    while more {
        let len = entry.szExeFile.iter().position(|&c| c == 0).unwrap_or(260);
        let exe = String::from_utf16_lossy(&entry.szExeFile[..len]);
        processes.insert(entry.th32ProcessID, (entry.th32ParentProcessID, exe));
        // SAFETY: as above.
        more = unsafe { Process32NextW(snapshot, &mut entry) } != 0;
    }
    // SAFETY: `snapshot` is open and not used again.
    unsafe { CloseHandle(snapshot) };

    let mut child = std::process::id();
    let mut child_started = started(child)?;
    // Bounded, in case reused process ids make a loop.
    for _ in 0..processes.len() {
        let (parent, _) = processes.get(&child)?;
        let (_, exe) = processes.get(parent)?;
        // A parent that has exited may have left its id to a newer process.
        let parent_started = started(*parent)?;
        if parent_started > child_started {
            return None;
        }
        if MSYS_SHELLS
            .iter()
            .chain(&WINDOWS_SHELLS)
            .any(|shell| exe.eq_ignore_ascii_case(shell))
        {
            return Some(exe.clone());
        }
        (child, child_started) = (*parent, parent_started);
    }
    None
}

/// When the process `pid` started, in 100 ns units since 1601.
#[cfg(windows)]
fn started(pid: u32) -> Option<u64> {
    use windows_sys::Win32::Foundation::{CloseHandle, FILETIME};
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    // SAFETY: no pointers are passed; the result is checked.
    let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    if process.is_null() {
        return None;
    }
    let mut times = [FILETIME::default(); 4];
    let [created, exited, kernel, user] = &mut times;
    // SAFETY: `process` is open with the access GetProcessTimes needs, and
    // each FILETIME outlives the call.
    let ok = unsafe { GetProcessTimes(process, created, exited, kernel, user) } != 0;
    // SAFETY: `process` is open and not used again.
    unsafe { CloseHandle(process) };
    ok.then(|| u64::from(times[0].dwHighDateTime) << 32 | u64::from(times[0].dwLowDateTime))
}

/// The shell `okagent shell` starts: Git Bash's own from there, else
/// `%COMSPEC%`. Git Bash hands `SHELL` to Windows programs as a Windows
/// path.
#[cfg(windows)]
fn windows_shell() -> String {
    std::env::var("SHELL")
        .ok()
        .filter(|shell| {
            msys_shell() && Path::new(shell).is_absolute() && Path::new(shell).is_file()
        })
        .or_else(|| std::env::var("COMSPEC").ok())
        .unwrap_or_else(|| "cmd.exe".into())
}

/// `path` as MSYS2 and Cygwin take it in `SSH_AUTH_SOCK`: forward slashes.
#[cfg(windows)]
fn msys_path(path: &Path) -> String {
    path.display().to_string().replace('\\', "/")
}

/// What `serve` prints: on Windows, sh for an MSYS2 shell, whose ssh uses
/// the Cygwin socket, else PowerShell for the pipe.
#[cfg(unix)]
fn serve_env_snippet(socket: &Path, pid: u32) -> String {
    agent_env_snippet(socket, pid)
}

#[cfg(windows)]
fn serve_env_snippet(pipe: &Path, pid: u32) -> String {
    if msys_shell() {
        sh_env_snippet(&msys_path(&agent::cygwin_socket_path(pipe)), pid)
    } else {
        agent_env_snippet(pipe, pid)
    }
}

/// The lines `ssh-agent -s` would print: the socket and the agent's pid,
/// so that `ssh-agent -k` can stop it.
#[cfg(unix)]
fn agent_env_snippet(socket: &Path, pid: u32) -> String {
    sh_env_snippet(&socket.display().to_string(), pid)
}

fn sh_env_snippet(socket: &str, pid: u32) -> String {
    format!(
        "SSH_AUTH_SOCK={}; export SSH_AUTH_SOCK;\nSSH_AGENT_PID={pid}; export SSH_AGENT_PID;\n",
        shell_quote(socket)
    )
}

/// `text` as one shell word: unchanged when it is plain, else single-quoted,
/// so a socket path from `--socket` or the environment cannot run commands
/// under `eval "$(okagent serve --daemon)"`.
fn shell_quote(text: &str) -> String {
    let plain = !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "/._-+:@%,=".contains(c));
    if plain {
        text.to_owned()
    } else {
        format!("'{}'", text.replace('\'', r"'\''"))
    }
}

/// The PowerShell equivalent, for `okagent serve --daemon | Invoke-Expression`.
#[cfg(windows)]
fn agent_env_snippet(socket: &Path, pid: u32) -> String {
    format!(
        "$env:SSH_AUTH_SOCK = {};\n$env:SSH_AGENT_PID = '{pid}';\n",
        powershell_quote(&socket.display().to_string())
    )
}

/// `text` as a PowerShell string literal that expands nothing. PowerShell
/// also takes the typographic single quotes as quotes, so those are doubled
/// as well.
#[cfg(windows)]
fn powershell_quote(text: &str) -> String {
    let mut quoted = String::with_capacity(text.len() + 2);
    quoted.push('\'');
    for c in text.chars() {
        if matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            quoted.push(c);
        }
        quoted.push(c);
    }
    quoted.push('\'');
    quoted
}

/// Start this command again as a detached process with no console, wait
/// until it answers on `socket`, then print the PowerShell snippet. Windows
/// has no fork, and the console is what a detached agent must give up.
#[cfg(windows)]
fn respawn_detached(socket: &Path) -> Result<ExitCode> {
    use std::os::windows::io::AsRawHandle;
    use std::os::windows::process::CommandExt;
    use std::process::Stdio;
    use std::time::Instant;
    use windows_sys::Win32::Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation};
    use windows_sys::Win32::System::Threading::{CREATE_NEW_PROCESS_GROUP, DETACHED_PROCESS};

    // Checked here, as the copy reports nothing but its exit code.
    if !is_pipe_name(socket) {
        bail!(
            r"cannot bind {}: not a pipe name (\\.\pipe\NAME)",
            socket.display()
        );
    }
    if client::connect(socket).is_ok() {
        bail!("an agent is already serving {}", socket.display());
    }
    // A child inherits every inheritable handle, not only the three it is
    // given. Holding on to this process's stdout would keep the pipe of
    // `okagent serve --daemon | Invoke-Expression` open after it exits.
    for handle in [
        std::io::stdin().as_raw_handle(),
        std::io::stdout().as_raw_handle(),
        std::io::stderr().as_raw_handle(),
    ] {
        // SAFETY: changes only the flags of this process's own std handle;
        // a null or invalid one makes the call fail harmlessly.
        unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0) };
    }
    let exe = std::env::current_exe().context("finding okagent's own path")?;
    let mut child = Command::new(exe)
        .args(detached_args(std::env::args_os().skip(1).collect(), socket))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP)
        .spawn()
        .context("starting the agent in the background")?;
    let deadline = Instant::now() + Duration::from_secs(10);
    while client::connect(socket).is_err() {
        if let Some(status) = child.try_wait()? {
            bail!("the background agent exited ({status}); run `okagent serve` to see why");
        }
        if Instant::now() > deadline {
            bail!(
                "the background agent (pid {}) did not start serving {}",
                child.id(),
                socket.display()
            );
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    print!("{}", serve_env_snippet(socket, child.id()));
    Ok(ExitCode::SUCCESS)
}

/// The arguments for the background copy of `serve --daemon`: this
/// command's own, with `--detached socket` passed on rather than resolved
/// again, so the copy binds the pipe this process waits on. It goes before
/// any `--`, after which it would be taken for two identities, and the copy
/// would start a copy of its own, and so on.
#[cfg(windows)]
fn detached_args(mut args: Vec<std::ffi::OsString>, socket: &Path) -> Vec<std::ffi::OsString> {
    let at = args
        .iter()
        .position(|arg| arg == "--")
        .unwrap_or(args.len());
    args.splice(at..at, ["--detached".into(), socket.into()]);
    args
}

/// Fork into the background. The parent prints the shell snippet and exits;
/// the child detaches from the terminal.
#[cfg(unix)]
fn daemonize(socket: &Path) -> Result<()> {
    // SAFETY: no threads have been spawned yet and the child only continues
    // with async-signal-safe setup before returning to normal execution.
    match unsafe { fork() }.context("fork")? {
        ForkResult::Parent { child } => {
            print!("{}", agent_env_snippet(socket, child.as_raw() as u32));
            std::process::exit(0);
        }
        ForkResult::Child => {
            setsid().context("setsid")?;
            let _ = std::env::set_current_dir("/");
            let devnull = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open("/dev/null")?;
            nix::unistd::dup2_stdin(&devnull).context("redirect stdin")?;
            nix::unistd::dup2_stdout(&devnull).context("redirect stdout")?;
            Ok(())
        }
    }
}

/// Start an agent on a private socket, run `command` with `SSH_AUTH_SOCK`
/// and `SSH_AGENT_PID` set, and stop the agent when it exits.
fn run(ctx: &Context_, identities: &ExtraIdentityArgs, command: Vec<String>) -> Result<ExitCode> {
    let agent = ctx.agent(&identities.base, &identities.additional)?;
    let (program, args) = command
        .split_first()
        .ok_or_else(|| anyhow!("no command given"))?;
    let shutdown = shutdown_flag()?;
    let mut child = Command::new(program);
    child
        .args(args)
        .env("SSH_AGENT_PID", std::process::id().to_string());
    // From Git Bash, the command's ssh is Git's own, which reaches only a
    // Cygwin-style socket.
    #[cfg(windows)]
    let cygwin = if msys_shell() {
        let path = agent::ephemeral_cygwin_socket_path();
        let (listener, guard) = agent::bind_cygwin_socket(&path)?;
        child.env("SSH_AUTH_SOCK", msys_path(&path));
        Some((guard, spawn_server(listener, &agent, &shutdown)))
    } else {
        None
    };
    #[cfg(unix)]
    let cygwin = None;
    let (guard, server) = match cygwin {
        Some(served) => served,
        None => {
            let (listener, guard) = agent::bind_socket(&agent::ephemeral_socket_path())?;
            child.env("SSH_AUTH_SOCK", guard.path());
            #[cfg(windows)]
            if let Some(ssh) = git_ssh() {
                child.env("GIT_SSH", ssh);
            }
            (guard, spawn_server(listener, &agent, &shutdown))
        }
    };
    let status = child.status().with_context(|| format!("running {program}"));
    shutdown.store(true, Ordering::SeqCst);
    let _ = server.join();
    drop(guard);
    let status = status?;
    Ok(match status.code() {
        Some(code) => ExitCode::from(code.clamp(0, 255) as u8),
        None => ExitCode::from(128),
    })
}

/// Serve `agent` on `listener` on a thread of its own until `shutdown`.
fn spawn_server<L: agent::Listener + 'static>(
    listener: L,
    agent: &Arc<Agent>,
    shutdown: &Arc<AtomicBool>,
) -> std::thread::JoinHandle<std::io::Result<()>> {
    let (agent, shutdown) = (Arc::clone(agent), Arc::clone(shutdown));
    std::thread::spawn(move || agent::serve(listener, agent, shutdown))
}

/// Windows' OpenSSH, for git to use under `run`. Git for Windows otherwise
/// runs its bundled ssh, which cannot reach the agent's named pipe. `None`
/// when the user already chose an ssh for git (git prefers
/// `GIT_SSH_COMMAND` and `core.sshCommand` over `GIT_SSH`, so those still
/// win) or Windows' OpenSSH is not installed.
#[cfg(windows)]
fn git_ssh() -> Option<PathBuf> {
    if std::env::var_os("GIT_SSH").is_some() || std::env::var_os("GIT_SSH_COMMAND").is_some() {
        return None;
    }
    let root = std::env::var_os("SystemRoot")?;
    let ssh = Path::new(&root).join(r"System32\OpenSSH\ssh.exe");
    ssh.is_file().then_some(ssh)
}

/// Run ssh or mosh against the identity's host with a temporary agent that
/// serves only that key. ssh is told to offer nothing else; mosh gets the
/// same ssh command line through `--ssh`.
fn connect(ctx: &Context_, args: SshArgs, remote: Remote) -> Result<ExitCode> {
    let (identity, port) = Identity::parse_with_port(&args.identity)?;
    let (destination, port) = destination(&identity, port, args.host.as_deref())?;
    let id_args = ExtraIdentityArgs {
        base: IdentityArgs {
            identity: vec![args.identity.clone()],
            pubkey_file: args.pubkey_file.clone(),
            fallback: None,
        },
        additional: args.additional.clone(),
    };
    let agent = ctx.agent(&id_args.base, &id_args.additional)?;
    let primary = agent
        .entries()
        .into_iter()
        .next()
        .ok_or_else(|| anyhow!("no identities given"))?;
    let key = agent.derive_one(&primary)?;
    let dir = tempfile::tempdir()?;
    let pub_path = dir.path().join("id.pub");
    std::fs::write(&pub_path, format!("{}\n", key.to_openssh()?))?;
    let mut ssh = vec![
        "ssh".to_owned(),
        "-o".into(),
        "IdentitiesOnly=yes".into(),
        "-o".into(),
        format!("IdentityFile={}", pub_path.display()),
    ];
    if let Some(port) = port {
        ssh.push("-p".into());
        ssh.push(port.to_string());
    }
    let command = match remote {
        Remote::Ssh => {
            let mut command = ssh;
            if let Some(user) = &destination.user {
                command.push("-l".into());
                command.push(user.clone());
            }
            command.push(destination.host.clone());
            command
        }
        Remote::Mosh => {
            // mosh splits --ssh on whitespace, so the temporary path must
            // not contain any.
            let ssh_line = ssh.join(" ");
            if ssh_line.split_whitespace().count() != ssh.len() {
                bail!(
                    "temporary directory path {} contains whitespace, which mosh --ssh cannot carry",
                    dir.path().display()
                );
            }
            let mut command = vec!["mosh".to_owned(), format!("--ssh={ssh_line}")];
            command.push(destination.to_string());
            command
        }
    };
    let command = command.into_iter().chain(args.args).collect();
    run(ctx, &id_args, command)
}

/// The ssh destination: `--host` when given, else the identity itself. A
/// `--host` without a user keeps the identity's user, so the key's identity
/// and the login name stay independent of the server's address. A `--host`
/// without a port uses the default port; the identity's `:port` belongs to
/// the identity's host and is not carried over.
fn destination(
    identity: &Identity,
    port: Option<u16>,
    host: Option<&str>,
) -> Result<(Identity, Option<u16>)> {
    let (dest, port) = match host {
        None => (identity.clone(), port),
        Some(host) => {
            let (dest, dest_port) = Identity::parse_with_port(host)?;
            let user = dest.user.or_else(|| identity.user.clone());
            (Identity::new(user.as_deref(), &dest.host), dest_port)
        }
    };
    // ssh, mosh and ssh-copy-id would read such a word as an option, such as
    // -oProxyCommand=...
    if dest.host.starts_with('-') || dest.user.as_deref().is_some_and(|u| u.starts_with('-')) {
        bail!("destination {dest} must not start with '-'");
    }
    Ok((dest, port))
}

/// Install the identity's public key on the remote host by running
/// `ssh-copy-id` with a temporary agent that serves only that key.
/// ssh-copy-id reads the key from `ssh-add -L` and uses it both for its trial
/// login and for the install, so no public key file is needed.
fn ssh_copy_id(ctx: &Context_, args: SshCopyIdArgs) -> Result<ExitCode> {
    let (identity, port) = Identity::parse_with_port(&args.identity)?;
    let (destination, port) = destination(&identity, port, args.host.as_deref())?;
    let id_args = ExtraIdentityArgs {
        base: IdentityArgs {
            identity: vec![args.identity.clone()],
            pubkey_file: args.pubkey_file.clone(),
            fallback: None,
        },
        additional: Vec::new(),
    };
    let command = ssh_copy_id_command(&destination, port, args.args);
    run(ctx, &id_args, command)
}

/// The ssh-copy-id command line: options first, the destination last. The
/// identity's port becomes `-p`, and `extra` is passed through unchanged.
fn ssh_copy_id_command(identity: &Identity, port: Option<u16>, extra: Vec<String>) -> Vec<String> {
    let mut command = vec!["ssh-copy-id".to_owned()];
    if let Some(port) = port {
        command.push("-p".into());
        command.push(port.to_string());
    }
    command.extend(extra);
    command.push(identity.to_string());
    command
}

fn debug_sign(ctx: &Context_, args: DebugSignArgs) -> Result<ExitCode> {
    let spec = ctx.key(&args.identity)?;
    let message: Vec<u8> = (0..args.len).map(|i| i as u8).collect();
    let mut device = OnlyKey::open_with_timeouts(ctx.timeouts)?;
    let key = device.ssh_public_key(&spec)?;
    println!("{}", key.to_openssh()?);
    let hash = match args.hash.to_ascii_lowercase().as_str() {
        "sha256" => HashAlg::Sha256,
        "sha512" => HashAlg::Sha512,
        other => bail!("unknown hash {other:?}; use sha256 or sha512"),
    };
    let sig = device.ssh_sign(
        &spec,
        &key,
        &message,
        hash,
        Some("debug-sign".into()),
        ctx.sink.as_ref(),
    )?;
    println!(
        "{} signature over {} bytes verified ({} device payload bytes)",
        sig.algorithm(),
        args.len,
        spec.sign_message(&message, hash)?.len()
    );
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;
    use onlykey_agent::ssh_key::public::{Ed25519PublicKey, KeyData};

    fn key(comment: &str) -> PublicKey {
        PublicKey::new(KeyData::Ed25519(Ed25519PublicKey([7; 32])), comment)
    }

    #[test]
    fn entries_come_from_labels_in_order_without_duplicates() {
        let keys = [
            key("<ssh://ferris@example.com|ed25519>"),
            key("ferris@laptop"),
            key("<ssh://ferris@example.com|nist256p1>"),
            key("<ssh://git@github.com|ed25519|ECC3>"),
            key("<ssh://ferris@example.com|ed25519>"),
        ];
        let entries = entries_from_keys(&keys);
        let labels: Vec<String> = entries.iter().map(KeySpec::label).collect();
        assert_eq!(
            labels,
            [
                "<ssh://ferris@example.com|ed25519>",
                "<ssh://git@github.com|ed25519|ECC3>"
            ]
        );
        assert!(entries_from_keys(&[]).is_empty());
    }

    #[test]
    fn ssh_copy_id_command_puts_options_before_destination() {
        let id: Identity = "user@example.com".parse().unwrap();
        assert_eq!(
            ssh_copy_id_command(&id, Some(2222), vec!["-f".to_owned()]),
            vec!["ssh-copy-id", "-p", "2222", "-f", "user@example.com"]
        );
        let id: Identity = "example.com".parse().unwrap();
        assert_eq!(
            ssh_copy_id_command(&id, None, Vec::new()),
            vec!["ssh-copy-id", "example.com"]
        );
    }

    #[cfg(unix)]
    #[test]
    fn env_snippet_matches_ssh_agent_output() {
        assert_eq!(
            agent_env_snippet(Path::new("/run/a.sock"), 42),
            "SSH_AUTH_SOCK=/run/a.sock; export SSH_AUTH_SOCK;\nSSH_AGENT_PID=42; export SSH_AGENT_PID;\n"
        );
    }

    #[test]
    fn remote_commands_accept_pubkey_file() {
        for cmd in ["ssh", "mosh"] {
            let cli = Cli::try_parse_from([
                "okagent",
                cmd,
                "--pubkey-file",
                "keys.pub",
                "user@example.com",
                "-o",
                "BatchMode=yes",
            ])
            .unwrap();
            match cli.command {
                Cmd::Ssh(args) | Cmd::Mosh(args) => {
                    assert_eq!(args.pubkey_file.as_deref(), Some(Path::new("keys.pub")));
                    assert_eq!(args.identity, "user@example.com");
                    assert_eq!(args.args, vec!["-o".to_owned(), "BatchMode=yes".to_owned()]);
                }
                other => panic!("unexpected command {other:?}"),
            }
        }

        let cli = Cli::try_parse_from([
            "okagent",
            "ssh-copy-id",
            "--pubkey-file",
            "keys.pub",
            "example.com",
        ])
        .unwrap();
        match cli.command {
            Cmd::SshCopyId(args) => {
                assert_eq!(args.pubkey_file.as_deref(), Some(Path::new("keys.pub")));
                assert_eq!(args.identity, "example.com");
            }
            other => panic!("unexpected command {other:?}"),
        }
    }

    /// A path the shell would split or expand is single-quoted, so `eval`
    /// sets it literally.
    #[cfg(unix)]
    #[test]
    fn env_snippet_quotes_a_path_the_shell_would_change() {
        let path = "/tmp/a b;$(touch x)'q";
        let snippet = agent_env_snippet(Path::new(path), 42);
        assert!(snippet.starts_with(r"SSH_AUTH_SOCK='/tmp/a b;$(touch x)'\''q';"));
        let out = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("{snippet}printf %s \"$SSH_AUTH_SOCK\""))
            .output()
            .unwrap();
        assert_eq!(String::from_utf8(out.stdout).unwrap(), path);
    }

    /// On Windows the snippet is PowerShell, and PowerShell sets a path
    /// with quotes or `$(...)` in it literally.
    #[cfg(windows)]
    #[test]
    fn env_snippet_is_powershell_that_sets_the_path_literally() {
        assert_eq!(
            agent_env_snippet(Path::new(r"\\.\pipe\okagent-ferris"), 42),
            "$env:SSH_AUTH_SOCK = '\\\\.\\pipe\\okagent-ferris';\n$env:SSH_AGENT_PID = '42';\n"
        );
        let path = r"\\.\pipe\a b;$(Write-Output x)'q’r";
        let snippet = agent_env_snippet(Path::new(path), 42);
        let out = std::process::Command::new("powershell")
            .args(["-NoProfile", "-NonInteractive", "-Command"])
            .arg(format!(
                "{snippet}[Console]::OutputEncoding = [Text.Encoding]::UTF8; \
                 [Console]::Out.Write($env:SSH_AUTH_SOCK)"
            ))
            .output()
            .unwrap();
        assert_eq!(String::from_utf8(out.stdout).unwrap(), path);
    }

    /// A destination ssh would read as an option is refused.
    #[test]
    fn a_destination_starting_with_a_dash_is_refused() {
        let identity: Identity = "ferris@example.com".parse().unwrap();
        assert!(destination(&identity, None, Some("-oProxyCommand=x")).is_err());
        assert!(destination(&identity, None, Some("-oProxyCommand=x@host")).is_err());
        if let Ok(identity) = "-oProxyCommand=x".parse::<Identity>() {
            assert!(destination(&identity, None, None).is_err());
        }
        assert!(destination(&identity, None, Some("server-1.example")).is_ok());
    }

    #[test]
    fn host_option_separates_destination_from_identity() {
        let cli = Cli::try_parse_from([
            "okagent",
            "ssh",
            "key@identity.example",
            "--host",
            "ferris@server.example:2222",
            "-o",
            "BatchMode=yes",
        ])
        .unwrap();
        let Cmd::Ssh(args) = cli.command else {
            panic!("unexpected command");
        };
        assert_eq!(args.identity, "key@identity.example");
        assert_eq!(args.host.as_deref(), Some("ferris@server.example:2222"));
        assert_eq!(args.args, vec!["-o".to_owned(), "BatchMode=yes".to_owned()]);

        let identity: Identity = "key@identity.example".parse().unwrap();
        let (dest, port) = destination(&identity, None, args.host.as_deref()).unwrap();
        assert_eq!(dest.to_string(), "ferris@server.example");
        assert_eq!(port, Some(2222));

        // A --host without a user keeps the identity's user, but a --host
        // without a port uses the default port: the identity's :port is not
        // carried over.
        let (dest, port) = destination(&identity, None, Some("server.example")).unwrap();
        assert_eq!(dest.to_string(), "key@server.example");
        assert_eq!(port, None);
        let (dest, port) = destination(&identity, Some(2222), Some("server.example")).unwrap();
        assert_eq!(dest.to_string(), "key@server.example");
        assert_eq!(port, None);

        // Without --host the identity is the destination, port and all.
        let (dest, port) = destination(&identity, Some(2222), None).unwrap();
        assert_eq!(dest, identity);
        assert_eq!(port, Some(2222));

        // A bad port in --host is reported against the override.
        assert!(destination(&identity, None, Some("server.example:0")).is_err());

        let cli = Cli::try_parse_from([
            "okagent",
            "ssh-copy-id",
            "key@identity.example",
            "--host",
            "server.example",
        ])
        .unwrap();
        let Cmd::SshCopyId(args) = cli.command else {
            panic!("unexpected command");
        };
        assert_eq!(args.identity, "key@identity.example");
        assert_eq!(args.host.as_deref(), Some("server.example"));
    }

    #[test]
    fn pubkey_file_skips_blanks_and_comments() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("keys.pub");
        let line = key("<ssh://ferris@example.com|ed25519>")
            .to_openssh()
            .unwrap();
        std::fs::write(&path, format!("# exported\n\n{line}\n")).unwrap();
        let keys = read_pubkey_file(&path).unwrap();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].comment(), "<ssh://ferris@example.com|ed25519>");
        std::fs::write(&path, "not a key\n").unwrap();
        assert!(read_pubkey_file(&path).is_err());
        assert!(read_pubkey_file(&dir.path().join("missing")).is_err());
    }

    fn context(config: Config) -> Context_ {
        Context_ {
            config,
            curve: Curve::default(),
            curve_given: false,
            slot: None,
            derivation: Derivation::V1,
            sink: Arc::new(TtyPrompt),
            timeouts: Timeouts::default(),
            fido_device: None,
            pin_prompt: Arc::new(ChainPin::default()),
            pin_cache: Duration::ZERO,
            key_lifetime: None,
        }
    }

    #[test]
    fn ssh_accepts_additional_identities_before_the_identity() {
        for cmd in ["ssh", "mosh"] {
            let cli = Cli::try_parse_from([
                "okagent",
                cmd,
                "-i",
                "git@github.com",
                "--identity",
                "other@example.com",
                "ferris@example.com",
            ])
            .unwrap();
            match cli.command {
                Cmd::Ssh(args) | Cmd::Mosh(args) => {
                    assert_eq!(args.identity, "ferris@example.com");
                    assert_eq!(args.additional, ["git@github.com", "other@example.com"]);
                }
                other => panic!("unexpected command {other:?}"),
            }
        }
    }

    #[test]
    fn ssh_identity_flag_is_parsed_or_passed_through_after_dash_dash() {
        // The flag is recognised even after the identity.
        let cli = Cli::try_parse_from([
            "okagent",
            "ssh",
            "ferris@example.com",
            "-i",
            "git@github.com",
        ])
        .unwrap();
        let Cmd::Ssh(args) = cli.command else {
            panic!("unexpected command");
        };
        assert_eq!(args.identity, "ferris@example.com");
        assert_eq!(args.additional, ["git@github.com"]);
        assert!(args.args.is_empty());

        // After "--" a literal -i can still be handed to ssh.
        let cli = Cli::try_parse_from([
            "okagent",
            "ssh",
            "ferris@example.com",
            "--",
            "-i",
            "~/.ssh/id_rsa",
        ])
        .unwrap();
        let Cmd::Ssh(args) = cli.command else {
            panic!("unexpected command");
        };
        assert!(args.additional.is_empty());
        assert_eq!(args.args, ["-i", "~/.ssh/id_rsa"]);
    }

    #[test]
    fn agent_commands_accept_additional_identities() {
        let argvs = [
            vec![
                "okagent",
                "run",
                "-i",
                "extra@example.com",
                "base@example.com",
                "--",
                "true",
            ],
            vec![
                "okagent",
                "shell",
                "-i",
                "extra@example.com",
                "base@example.com",
            ],
            vec![
                "okagent",
                "serve",
                "-i",
                "extra@example.com",
                "base@example.com",
            ],
        ];
        for argv in argvs {
            let cli = Cli::try_parse_from(argv).unwrap();
            let (base, additional) = match cli.command {
                Cmd::Run(args) => (args.identities.base, args.identities.additional),
                Cmd::Shell(args) => (args.identities.base, args.identities.additional),
                Cmd::Serve(args) => (args.identities.base, args.identities.additional),
                other => panic!("unexpected command {other:?}"),
            };
            assert_eq!(base.identity, ["base@example.com"]);
            assert_eq!(additional, ["extra@example.com"]);
        }
    }

    /// okagent's options come before git's arguments; from the first git
    /// argument on, everything is git's, its own `-i` and `-C` included.
    #[test]
    fn git_passes_its_arguments_through() {
        let cli = Cli::try_parse_from([
            "okagent",
            "git",
            "-i",
            "git@github.com",
            "--slot",
            "ECC3",
            "-C",
            "repo",
            "log",
            "-i",
            "--oneline",
        ])
        .unwrap();
        let Cmd::Git(args) = cli.command else {
            panic!("unexpected command");
        };
        assert_eq!(args.identity, ["git@github.com"]);
        assert!(args.key.slot.is_some());
        assert_eq!(args.args, ["-C", "repo", "log", "-i", "--oneline"]);

        let cli = Cli::try_parse_from(["okagent", "git", "push"]).unwrap();
        let Cmd::Git(args) = cli.command else {
            panic!("unexpected command");
        };
        assert!(args.identity.is_empty());
        assert_eq!(args.args, ["push"]);
    }

    #[test]
    fn load_resident_takes_a_socket() {
        let cli =
            Cli::try_parse_from(["okagent", "load-resident", "--socket", "/tmp/a.sock"]).unwrap();
        let Cmd::LoadResident(args) = cli.command else {
            panic!("unexpected command");
        };
        assert_eq!(args.socket.as_deref(), Some(Path::new("/tmp/a.sock")));
    }

    /// `load-resident` adds keys over the Cygwin socket that Git Bash's
    /// `SSH_AUTH_SOCK` names, written with forward slashes.
    #[cfg(windows)]
    #[test]
    fn adds_a_key_over_a_cygwin_socket() {
        use onlykey_agent::challenge::RecordingSink;
        use onlykey_agent::ssh_key::private::Ed25519Keypair;
        use ssh_encoding::Encode;

        let opener: Opener = Arc::new(|| panic!("OnlyKey must not be opened"));
        let agent = Arc::new(Agent::new(
            Vec::new(),
            opener,
            Arc::new(RecordingSink::default()),
        ));
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("agent.sock");
        let (listener, guard) = agent::bind_cygwin_socket(&socket).unwrap();
        let shutdown = Arc::new(AtomicBool::new(false));
        let server = spawn_server(listener, &agent, &shutdown);

        let pair = Ed25519Keypair::from_seed(&[0x5A; 32]);
        let mut body = Vec::new();
        "ssh-ed25519".encode(&mut body).unwrap();
        pair.encode(&mut body).unwrap();
        "ferris@example.com".encode(&mut body).unwrap();
        let sock_env = PathBuf::from(msys_path(&socket));
        add_identity(&sock_env, &body).unwrap();
        let served = agent.public_keys();
        assert_eq!(served.len(), 1);
        assert_eq!(served[0].comment(), "ferris@example.com");
        assert!(matches!(
            add_identity(&dir.path().join("missing.sock"), &body),
            Err(client::ClientError::Connect { .. })
        ));

        shutdown.store(true, Ordering::SeqCst);
        server.join().unwrap().unwrap();
        drop(guard);
    }

    #[cfg(windows)]
    #[test]
    fn pipe_names_are_told_from_paths() {
        assert!(is_pipe_name(Path::new(r"\\.\pipe\okagent")));
        assert!(is_pipe_name(Path::new(r"\\.\PIPE\okagent")));
        assert!(!is_pipe_name(Path::new(r"\\.\pipe\")));
        assert!(!is_pipe_name(Path::new("C:/Users/ferris/agent.sock")));
        assert!(!is_pipe_name(Path::new("/run/user/1000/okagent.sock")));
    }

    /// `serve --daemon` reports a socket that is not a pipe name itself,
    /// before starting a copy that could only exit.
    #[cfg(windows)]
    #[test]
    fn daemon_refuses_a_socket_that_is_not_a_pipe() {
        let error = respawn_detached(Path::new("/run/user/1000/okagent.sock")).unwrap_err();
        assert!(error.to_string().contains("not a pipe name"), "{error:#}");
    }

    /// The background copy of `serve --daemon` is told its pipe however
    /// the command was written, so it never starts a copy of its own.
    #[cfg(windows)]
    #[test]
    fn the_detached_copy_is_told_its_pipe() {
        let pipe = Path::new(r"\\.\pipe\okagent-test");
        for command in [
            &["-v", "serve", "--daemon"][..],
            &["serve", "--daemon", "ferris@example.com"],
            &["serve", "--daemon", "--", "ferris@example.com", "--"],
        ] {
            let args = command.iter().map(Into::into).collect();
            let args = std::iter::once("okagent".into()).chain(detached_args(args, pipe));
            let Cmd::Serve(serve) = Cli::try_parse_from(args).unwrap().command else {
                panic!("unexpected command");
            };
            assert_eq!(serve.detached.as_deref(), Some(pipe), "{command:?}");
            assert!(
                !serve
                    .identities
                    .base
                    .identity
                    .iter()
                    .any(|i| i == "--detached"),
                "{command:?}"
            );
        }
    }

    /// Commands take only the options they use.
    #[test]
    fn commands_reject_options_they_do_not_use() {
        for argv in [
            &["okagent", "devices", "--curve", "ed25519"][..],
            &["okagent", "status", "--pin-cache", "5"],
            &["okagent", "completions", "bash", "--slot", "ECC1"],
            &["okagent", "load-resident", "--key-lifetime", "5"],
            &["okagent", "load-resident", "--curve", "ed25519"],
            &["okagent", "pubkey", "--notify-command", "x"],
            &["okagent", "--curve", "ed25519", "serve"],
        ] {
            assert!(Cli::try_parse_from(argv).is_err(), "{argv:?} parsed");
        }
    }

    #[test]
    fn option_groups_parse_on_the_commands_that_use_them() {
        let cli = Cli::try_parse_from([
            "okagent",
            "load-resident",
            "--fido-device",
            "hidraw7",
            "--askpass",
            "ask",
        ])
        .unwrap();
        let (_, opts) = cli.command.options();
        assert_eq!(opts.sk.fido_device.as_deref(), Some("hidraw7"));
        assert_eq!(opts.sk.askpass.as_deref(), Some("ask"));

        let cli = Cli::try_parse_from([
            "okagent",
            "serve",
            "--curve",
            "nistp256",
            "--notify-command",
            "notify-send OnlyKey",
            "--pin-cache",
            "30",
        ])
        .unwrap();
        let (key, opts) = cli.command.options();
        assert_eq!(key.curve, Some(Curve::NistP256));
        assert_eq!(opts.notify_command.as_deref(), Some("notify-send OnlyKey"));
        assert_eq!(opts.pin_cache, Some(30));

        // Global options still go before the command.
        let cli = Cli::try_parse_from(["okagent", "-v", "--config", "c.toml", "devices"]).unwrap();
        assert_eq!(cli.verbose, 1);
        assert_eq!(cli.config.as_deref(), Some(Path::new("c.toml")));
    }

    /// `--slot` after the identity is okagent's, not passed on to ssh.
    #[test]
    fn ssh_takes_slot_after_the_identity() {
        let cli = Cli::try_parse_from([
            "okagent",
            "ssh",
            "ferris@legacy.example.com",
            "--slot",
            "ECC3",
        ])
        .unwrap();
        let Cmd::Ssh(args) = cli.command else {
            panic!("unexpected command");
        };
        assert_eq!(args.key.slot, Some("ECC3".parse().unwrap()));
        assert!(args.args.is_empty());
    }

    #[test]
    fn devices_parses_filters() {
        let cli = Cli::try_parse_from(["okagent", "devices", "--fido"]).unwrap();
        let Cmd::Devices(args) = cli.command else {
            panic!("unexpected command");
        };
        assert!(args.fido && !args.onlykey);
    }

    #[test]
    fn device_lines_show_kind_path_ids_and_name() {
        let solo = DeviceEntry {
            kind: DeviceKind::Fido,
            path: "/dev/hidraw7".into(),
            vendor_id: 0x1209,
            product_id: 0xbeee,
            manufacturer: Some("SoloKeys".into()),
            product: Some("Solo 4".into()),
            is_onlykey: false,
        };
        assert_eq!(
            format_entry(&solo, 13),
            "fido     /dev/hidraw7   1209:beee  SoloKeys Solo 4"
        );
        let onlykey_fido = DeviceEntry {
            path: "/dev/hidraw5".into(),
            vendor_id: 0x1d50,
            product_id: 0x60fc,
            manufacturer: None,
            product: None,
            is_onlykey: true,
            ..solo.clone()
        };
        assert_eq!(
            format_entry(&onlykey_fido, 12),
            "fido     /dev/hidraw5  1d50:60fc (OnlyKey FIDO interface)"
        );
        let onlykey = DeviceEntry {
            kind: DeviceKind::OnlyKey,
            product: Some("ONLYKEY".into()),
            ..onlykey_fido
        };
        assert_eq!(
            format_entry(&onlykey, 12),
            "onlykey  /dev/hidraw5  1d50:60fc  ONLYKEY"
        );
    }

    #[test]
    fn pubkey_rejects_additional_identity_flag() {
        assert!(Cli::try_parse_from(["okagent", "pubkey", "-i", "extra@example.com"]).is_err());
    }

    #[test]
    fn additional_identities_extend_the_list() {
        let config = Config::parse("[[identity]]\nname = \"config@example.com\"\n").unwrap();
        let ctx = context(config);
        let extra = ["extra@example.com".to_owned()];

        // With no positional identities, -i extends the config list.
        let entries = ctx.entries(&IdentityArgs::default(), &extra, &[]).unwrap();
        let labels: Vec<String> = entries.iter().map(KeySpec::label).collect();
        assert_eq!(
            labels,
            [
                "<ssh://config@example.com|ed25519>",
                "<ssh://extra@example.com|ed25519>"
            ]
        );

        // Positional identities replace the config list; -i is still appended.
        let base = IdentityArgs {
            identity: vec!["pos@example.com".to_owned()],
            pubkey_file: None,
            fallback: None,
        };
        let entries = ctx.entries(&base, &extra, &[]).unwrap();
        let labels: Vec<String> = entries.iter().map(KeySpec::label).collect();
        assert_eq!(
            labels,
            [
                "<ssh://pos@example.com|ed25519>",
                "<ssh://extra@example.com|ed25519>"
            ]
        );
    }

    #[test]
    fn slot_applies_to_additional_identities() {
        let ctx = Context_ {
            slot: Some("ECC3".parse().unwrap()),
            ..context(Config::default())
        };

        // With only -i, --slot is allowed and applies to the -i identity.
        let entries = ctx
            .entries(
                &IdentityArgs::default(),
                &["stored@example.com".to_owned()],
                &[],
            )
            .unwrap();
        assert_eq!(
            entries[0].kind,
            KeyKind::StoredEcc {
                slot: "ECC3".parse().unwrap(),
                curve: Curve::default()
            }
        );

        // With no command-line identities at all, --slot still errors.
        assert!(ctx.entries(&IdentityArgs::default(), &[], &[]).is_err());
    }

    #[test]
    fn no_identities_yields_an_empty_keyless_list() {
        let ctx = context(Config::default());
        let entries = ctx.entries(&IdentityArgs::default(), &[], &[]).unwrap();
        assert!(entries.is_empty());
    }

    #[test]
    fn fallback_is_served_only_when_nothing_else_names_a_key() {
        let labels = |ctx: &Context_, base: &IdentityArgs, keys: &[PublicKey]| {
            let entries = ctx.entries(base, &[], keys).unwrap();
            entries.iter().map(KeySpec::label).collect::<Vec<_>>()
        };
        let base = IdentityArgs {
            fallback: Some("git@github.com".to_owned()),
            ..IdentityArgs::default()
        };

        let ctx = context(Config::default());
        assert_eq!(labels(&ctx, &base, &[]), ["<ssh://git@github.com|ed25519>"]);

        // A key file's comments, the config list and command-line
        // identities each come before it.
        let keys = [key("<ssh://ferris@example.com|ed25519>")];
        assert_eq!(
            labels(&ctx, &base, &keys),
            ["<ssh://ferris@example.com|ed25519>"]
        );
        let config = Config::parse("[[identity]]\nname = \"config@example.com\"\n").unwrap();
        assert_eq!(
            labels(&context(config), &base, &[]),
            ["<ssh://config@example.com|ed25519>"]
        );
        let named = IdentityArgs {
            identity: vec!["pos@example.com".to_owned()],
            fallback: Some("git@github.com".to_owned()),
            ..IdentityArgs::default()
        };
        assert_eq!(
            labels(&ctx, &named, &[]),
            ["<ssh://pos@example.com|ed25519>"]
        );

        // --slot applies to the fallback, as to a command-line identity.
        let ctx = Context_ {
            slot: Some("ECC3".parse().unwrap()),
            ..context(Config::default())
        };
        assert_eq!(
            labels(&ctx, &base, &[]),
            ["<ssh://git@github.com|ed25519|ECC3>"]
        );
    }

    #[test]
    fn slots_lists_type_fingerprint_and_label() {
        use onlykey_agent::protocol::{Opcode, Report, encode_report, getpubkey_report};
        use onlykey_agent::transport::fake::{ScriptedTransport, Step};

        fn text(s: &str) -> Report {
            let mut r = [0u8; 64];
            r[..s.len()].copy_from_slice(s.as_bytes());
            r
        }
        fn label(number: u8, label: &str) -> Report {
            let mut r = [0u8; 64];
            r[0] = number;
            r[1] = b'|';
            r[2..2 + label.len()].copy_from_slice(label.as_bytes());
            r
        }
        let getpubkey = |slot: u8| Step::ExpectWrite(getpubkey_report(slot, 0, &[0; 32]));
        let empty = |what: &str| {
            Step::Reply(text(&format!(
                "Error no {what} Private Key set in this slot"
            )))
        };

        let mut ed25519 = [0u8; 64];
        ed25519[..32].fill(0x42);
        // The generator points of P-256 and secp256k1, without the 0x04.
        let hex64 = |s: &str| -> Report {
            std::array::from_fn(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
        };
        let p256 = hex64(concat!(
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
        ));
        let k1 = hex64(concat!(
            "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
            "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8"
        ));
        let modulus: Vec<Report> = (0..4u8)
            .map(|i| std::array::from_fn(|j| 0xC1 ^ i ^ j as u8))
            .collect();

        let mut steps = vec![
            Step::ExpectWrite(encode_report(Opcode::GetLabels, Some(b'k'), None, &[]).unwrap()),
            Step::Reply(label(25, "backup")),
            Step::Reply(label(29, "deploy key")),
            Step::Reply(label(31, "wallet")),
            Step::Timeout,
            getpubkey(1),
        ];
        steps.extend(modulus.iter().map(|r| Step::Reply(*r)));
        for slot in 2..=4 {
            steps.extend([getpubkey(slot), empty("RSA")]);
        }
        steps.extend([getpubkey(101), Step::Reply(ed25519)]);
        steps.extend([getpubkey(102), Step::Reply(p256)]);
        steps.extend([getpubkey(103), Step::Reply(k1)]);
        for slot in 104..=116 {
            steps.extend([getpubkey(slot), empty("ECC")]);
        }
        let timeouts = Timeouts {
            connect: Duration::from_millis(10),
            connect_retry: Duration::from_millis(1),
            poll: Duration::from_millis(1),
            status: Duration::from_millis(50),
            pubkey: Duration::from_millis(50),
            sign: Duration::from_millis(50),
            gap: Duration::from_millis(20),
        };
        let status = DeviceStatus::Unlocked {
            version: "v3.0.4-prodc".into(),
        };
        let mut device = OnlyKey::from_parts(ScriptedTransport::new(steps), status, timeouts);
        let view = SlotView {
            fingerprint: true,
            public_key: false,
        };
        let lines = slot_lines(&mut device, &[], view).unwrap();
        device.into_transport().assert_done();

        let fingerprint = |raw: RawPublicKey| {
            onlykey_agent::keys::public_key(&raw, "")
                .unwrap()
                .fingerprint(HashAlg::Sha256)
                .to_string()
        };
        let rsa = fingerprint(RawPublicKey::Rsa(modulus.concat()));
        let ed = fingerprint(RawPublicKey::Ed25519([0x42; 32]));
        let p = fingerprint(RawPublicKey::NistP256(p256));
        let w = rsa.len();
        assert_eq!(lines.len(), 21);
        assert_eq!(
            lines[0],
            format!("SLOT   TYPE       {:<w$}  LABEL", "FINGERPRINT")
        );
        assert_eq!(lines[1], format!("RSA1   rsa-2048   {rsa:<w$}  backup"));
        assert_eq!(lines[2], "RSA2   empty      -");
        assert_eq!(lines[5], format!("ECC1   ed25519    {ed:<w$}  deploy key"));
        assert_eq!(lines[6], format!("ECC2   nistp256   {p}"));
        assert_eq!(lines[7], format!("ECC3   secp256k1  {:<w$}  wallet", "-"));
        assert_eq!(lines[20], "ECC16  empty      -");
    }

    #[test]
    fn slots_without_f_or_v_reads_only_labels() {
        use onlykey_agent::protocol::{Opcode, encode_report};
        use onlykey_agent::transport::fake::{ScriptedTransport, Step};

        let mut labelled = [0u8; 64];
        labelled[..8].copy_from_slice(b"\x19|backup");
        let steps = vec![
            Step::ExpectWrite(encode_report(Opcode::GetLabels, Some(b'k'), None, &[]).unwrap()),
            Step::Reply(labelled),
            Step::Timeout,
        ];
        let timeouts = Timeouts {
            connect: Duration::from_millis(10),
            connect_retry: Duration::from_millis(1),
            poll: Duration::from_millis(1),
            status: Duration::from_millis(50),
            pubkey: Duration::from_millis(50),
            sign: Duration::from_millis(50),
            gap: Duration::from_millis(20),
        };
        let status = DeviceStatus::Unlocked {
            version: "v3.0.4-prodc".into(),
        };
        let mut device = OnlyKey::from_parts(ScriptedTransport::new(steps), status, timeouts);
        let slot = |s: &str| s.parse::<Slot>().unwrap();
        let lines = slot_lines(
            &mut device,
            &[slot("RSA1"), slot("ECC16")],
            SlotView::default(),
        )
        .unwrap();
        // No public key was asked for, so nothing else was sent.
        device.into_transport().assert_done();
        assert_eq!(lines, ["SLOT   LABEL", "RSA1   backup", "ECC16"]);
    }

    #[test]
    fn slots_asks_only_the_named_slots() {
        use onlykey_agent::protocol::{Opcode, Report, encode_report, getpubkey_report};
        use onlykey_agent::transport::fake::{ScriptedTransport, Step};

        let text = |s: &str| -> Report {
            let mut r = [0u8; 64];
            r[..s.len()].copy_from_slice(s.as_bytes());
            r
        };
        let mut labelled = [0u8; 64];
        labelled[..8].copy_from_slice(b"\x1e|backup");
        let mut ed25519 = [0u8; 64];
        ed25519[..32].fill(0x42);
        let steps = vec![
            Step::ExpectWrite(encode_report(Opcode::GetLabels, Some(b'k'), None, &[]).unwrap()),
            Step::Reply(labelled),
            Step::Timeout,
            Step::ExpectWrite(getpubkey_report(102, 0, &[0; 32])),
            Step::Reply(ed25519),
            Step::ExpectWrite(getpubkey_report(3, 0, &[0; 32])),
            Step::Reply(text("Error no RSA Private Key set in this slot")),
        ];
        let timeouts = Timeouts {
            connect: Duration::from_millis(10),
            connect_retry: Duration::from_millis(1),
            poll: Duration::from_millis(1),
            status: Duration::from_millis(50),
            pubkey: Duration::from_millis(50),
            sign: Duration::from_millis(50),
            gap: Duration::from_millis(20),
        };
        let status = DeviceStatus::Unlocked {
            version: "v3.0.4-prodc".into(),
        };
        let mut device = OnlyKey::from_parts(ScriptedTransport::new(steps), status, timeouts);
        let slot = |s: &str| s.parse::<Slot>().unwrap();
        // -v without -f: the public key under its slot, and no fingerprint.
        let view = SlotView {
            fingerprint: false,
            public_key: true,
        };
        let lines =
            slot_lines(&mut device, &[slot("ECC2"), slot("rsa3"), slot("2")], view).unwrap();
        device.into_transport().assert_done();
        let key = onlykey_agent::keys::public_key(&RawPublicKey::Ed25519([0x42; 32]), "")
            .unwrap()
            .to_openssh()
            .unwrap();
        assert!(key.starts_with("ssh-ed25519 AAAA"));
        assert_eq!(
            lines,
            [
                "SLOT   TYPE       LABEL".to_owned(),
                "ECC2   ed25519    backup".to_owned(),
                format!("       {key}"),
                "RSA3   empty".to_owned()
            ]
        );
    }

    mod import {
        use super::*;
        use onlykey_agent::protocol::{Opcode, Report, encode_report, getpubkey_report};
        use onlykey_agent::ssh_key::{Algorithm, EcdsaCurve};
        use onlykey_agent::transport::fake::{ScriptedTransport, Step};
        use rand_core::OsRng;

        fn text(s: &str) -> Report {
            let mut r = [0u8; 64];
            r[..s.len()].copy_from_slice(s.as_bytes());
            r
        }

        fn device(steps: Vec<Step>) -> OnlyKey<ScriptedTransport> {
            let timeouts = Timeouts {
                connect: Duration::from_millis(10),
                connect_retry: Duration::from_millis(1),
                poll: Duration::from_millis(1),
                status: Duration::from_millis(50),
                pubkey: Duration::from_millis(50),
                sign: Duration::from_millis(50),
                gap: Duration::from_millis(20),
            };
            let status = DeviceStatus::Unlocked {
                version: "v3.0.4-prodc".into(),
            };
            OnlyKey::from_parts(ScriptedTransport::new(steps), status, timeouts)
        }

        fn ed25519() -> PrivateKey {
            PrivateKey::random(&mut OsRng, Algorithm::Ed25519).unwrap()
        }

        /// The getpubkey reply for an ed25519 key: the key, then zeros.
        fn ed25519_reply(key: &PrivateKey) -> Report {
            let mut r = [0u8; 64];
            r[..32].copy_from_slice(&key.public_key().key_data().ed25519().unwrap().0);
            r
        }

        fn ecc3() -> Slot {
            "ECC3".parse().unwrap()
        }

        #[test]
        fn ecc_keys_become_seeds_and_scalars() {
            let key = ed25519();
            let KeypairData::Ed25519(pair) = key.key_data() else {
                unreachable!()
            };
            assert_eq!(
                slot_secret(&key, ecc3()).unwrap(),
                SlotSecret::Ecc(EccKeyType::Ed25519, Zeroizing::new(pair.private.to_bytes()))
            );
            let algorithm = Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP256,
            };
            let key = PrivateKey::random(&mut OsRng, algorithm).unwrap();
            let KeypairData::Ecdsa(EcdsaKeypair::NistP256 { private, .. }) = key.key_data() else {
                unreachable!()
            };
            let SlotSecret::Ecc(EccKeyType::NistP256, scalar) = slot_secret(&key, ecc3()).unwrap()
            else {
                panic!("expected a P-256 scalar");
            };
            assert_eq!(&scalar[..], private.as_slice());
        }

        #[test]
        fn keys_are_refused_for_the_wrong_kind_of_slot() {
            let err = slot_secret(&ed25519(), "RSA1".parse().unwrap()).unwrap_err();
            assert!(err.to_string().contains("ECC1 to ECC16"), "{err}");
            let algorithm = Algorithm::Ecdsa {
                curve: EcdsaCurve::NistP384,
            };
            let p384 = PrivateKey::random(&mut OsRng, algorithm).unwrap();
            let err = slot_secret(&p384, ecc3()).unwrap_err();
            assert!(
                err.to_string()
                    .contains("cannot hold ecdsa-sha2-nistp384 keys"),
                "{err}"
            );
        }

        #[test]
        fn rsa_keys_become_their_primes() {
            let pair =
                onlykey_agent::ssh_key::private::RsaKeypair::random(&mut OsRng, 2048).unwrap();
            let key = PrivateKey::new(KeypairData::Rsa(pair.clone()), "").unwrap();
            let err = slot_secret(&key, ecc3()).unwrap_err();
            assert!(err.to_string().contains("RSA1 to RSA4"), "{err}");
            let SlotSecret::Rsa(primes) = slot_secret(&key, "RSA2".parse().unwrap()).unwrap()
            else {
                panic!("expected RSA primes");
            };
            assert_eq!(primes.len(), 256);
            let pad = |m: &onlykey_agent::ssh_key::Mpint| {
                let bytes = m.as_positive_bytes().unwrap();
                let mut out = vec![0u8; 128 - bytes.len()];
                out.extend_from_slice(bytes);
                out
            };
            assert_eq!(primes[..128], pad(&pair.private.p)[..]);
            assert_eq!(primes[128..], pad(&pair.private.q)[..]);
        }

        /// Scripted answers, recording what was asked.
        #[derive(Default)]
        struct Answers {
            replace: Option<bool>,
            unchecked: Option<bool>,
            asked: Vec<String>,
        }

        impl ImportUi for Answers {
            fn replace(&mut self, existing: &str) -> Result<bool> {
                self.asked.push(format!("replace {existing}"));
                Ok(self.replace.expect("unexpected replace question"))
            }

            fn write_unchecked(&mut self) -> Result<bool> {
                self.asked.push("unchecked".into());
                Ok(self.unchecked.expect("unexpected unchecked question"))
            }

            fn enter_config_mode(&mut self) {
                self.asked.push("config mode".into());
            }
        }

        fn wait() -> ConfigWait {
            ConfigWait {
                poll: Duration::from_millis(1),
                limit: Duration::from_millis(200),
                settle: Duration::ZERO,
                epoch: || 7,
            }
        }

        fn status(s: &str) -> [Step; 2] {
            [
                Step::ExpectWrite(onlykey_agent::protocol::settime_report(7)),
                Step::Reply(text(s)),
            ]
        }

        fn write_steps(seed: &[u8]) -> Vec<Step> {
            vec![
                Step::ExpectWrite(
                    encode_report(Opcode::SetPriv, Some(103), Some(0x41), seed).unwrap(),
                ),
                Step::Reply(text("Successfully set ECC Key")),
            ]
        }

        #[test]
        fn an_empty_slot_is_written_in_config_mode_and_labelled() {
            let key = ed25519();
            let secret = slot_secret(&key, ecc3()).unwrap();
            let SlotSecret::Ecc(_, seed) = &secret else {
                unreachable!()
            };
            let mut steps = vec![
                Step::ExpectWrite(getpubkey_report(103, 0, &[0; 32])),
                Step::Reply(text("Error no ECC Private Key set in this slot")),
            ];
            // Still unlocked, then locked, then unlocked in config mode.
            steps.extend(status("UNLOCKEDv3.1.0-prodc"));
            steps.extend(status("INITIALIZED"));
            steps.extend(status("UNLOCKEDv3.1.0-prodc"));
            let mut write = write_steps(&seed[..]);
            // A status request queued while the token was locked is answered
            // once it unlocks, ahead of the write's reply.
            write.insert(1, Step::Reply(text("UNLOCKEDv3.1.0-prodc")));
            steps.extend(write);
            steps.push(Step::ExpectWrite(
                encode_report(Opcode::SetSlot, Some(31), Some(1), b"deploy").unwrap(),
            ));
            steps.push(Step::Reply(text("Successfully set Label")));
            let mut ok = device(steps);
            let mut ui = Answers::default();
            let outcome = import_key(
                &mut ok,
                ecc3(),
                &key,
                &secret,
                Some("deploy"),
                &mut ui,
                &wait(),
            )
            .unwrap();
            ok.into_transport().assert_done();
            assert_eq!(ui.asked, ["config mode"]);
            assert!(outcome.written);
            let fingerprint = key.public_key().fingerprint(HashAlg::Sha256);
            assert_eq!(
                outcome.message,
                format!("Imported ssh-ed25519 key {fingerprint} into ECC3, labelled \"deploy\"")
            );
        }

        #[test]
        fn the_same_key_is_not_written_again() {
            let key = ed25519();
            let secret = slot_secret(&key, ecc3()).unwrap();
            let mut ok = device(vec![
                Step::ExpectWrite(getpubkey_report(103, 0, &[0; 32])),
                Step::Reply(ed25519_reply(&key)),
            ]);
            let mut ui = Answers::default();
            let outcome =
                import_key(&mut ok, ecc3(), &key, &secret, None, &mut ui, &wait()).unwrap();
            ok.into_transport().assert_done();
            assert!(ui.asked.is_empty());
            assert!(!outcome.written);
            assert!(
                outcome.message.starts_with("ECC3 already holds"),
                "{}",
                outcome.message
            );
        }

        #[test]
        fn a_different_key_is_kept_unless_replacing_is_agreed() {
            let key = ed25519();
            let other = ed25519();
            let secret = slot_secret(&key, ecc3()).unwrap();
            let mut ok = device(vec![
                Step::ExpectWrite(getpubkey_report(103, 0, &[0; 32])),
                Step::Reply(ed25519_reply(&other)),
            ]);
            let mut ui = Answers {
                replace: Some(false),
                ..Default::default()
            };
            let err =
                import_key(&mut ok, ecc3(), &key, &secret, None, &mut ui, &wait()).unwrap_err();
            ok.into_transport().assert_done();
            assert_eq!(err.to_string(), "left ECC3 as it was");
            let fingerprint = other.public_key().fingerprint(HashAlg::Sha256);
            assert_eq!(ui.asked, [format!("replace ed25519 {fingerprint}")]);
        }

        /// Config mode answers no public key request, so a silent slot means
        /// the token is in config mode already and the write is unchecked.
        #[test]
        fn a_token_already_in_config_mode_is_written_only_when_agreed() {
            let key = ed25519();
            let secret = slot_secret(&key, ecc3()).unwrap();
            let SlotSecret::Ecc(_, seed) = &secret else {
                unreachable!()
            };
            let mut steps = vec![Step::ExpectWrite(getpubkey_report(103, 0, &[0; 32]))];
            steps.extend(write_steps(&seed[..]));
            let mut ok = device(steps);
            let mut ui = Answers {
                unchecked: Some(true),
                ..Default::default()
            };
            let outcome =
                import_key(&mut ok, ecc3(), &key, &secret, None, &mut ui, &wait()).unwrap();
            ok.into_transport().assert_done();
            assert_eq!(ui.asked, ["unchecked"]);
            assert!(outcome.written);

            let mut ok = device(vec![Step::ExpectWrite(getpubkey_report(103, 0, &[0; 32]))]);
            let mut ui = Answers {
                unchecked: Some(false),
                ..Default::default()
            };
            let err =
                import_key(&mut ok, ecc3(), &key, &secret, None, &mut ui, &wait()).unwrap_err();
            ok.into_transport().assert_done();
            assert_eq!(err.to_string(), "left ECC3 as it was");
        }

        #[test]
        fn nothing_is_written_when_config_mode_never_comes() {
            let key = ed25519();
            let secret = slot_secret(&key, ecc3()).unwrap();
            let mut steps = vec![
                Step::ExpectWrite(getpubkey_report(103, 0, &[0; 32])),
                Step::Reply(text("Error no ECC Private Key set in this slot")),
            ];
            // An unlock without a lock before it is not config mode.
            for _ in 0..1000 {
                steps.extend(status("UNLOCKEDv3.1.0-prodc"));
            }
            let mut ok = device(steps);
            let mut ui = Answers::default();
            let err =
                import_key(&mut ok, ecc3(), &key, &secret, None, &mut ui, &wait()).unwrap_err();
            assert!(
                err.to_string().contains("did not enter config mode"),
                "{err}"
            );
        }

        #[test]
        fn a_key_file_is_read_and_its_slot_is_required() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("id_ed25519");
            let key = ed25519();
            std::fs::write(&path, key.to_openssh(Default::default()).unwrap()).unwrap();
            assert_eq!(read_private_key(&path).unwrap(), key);
            let pubkey = dir.path().join("id_ed25519.pub");
            std::fs::write(&pubkey, key.public_key().to_openssh().unwrap()).unwrap();
            let err = read_private_key(&pubkey).unwrap_err();
            assert!(
                err.to_string().contains("not an OpenSSH private key"),
                "{err}"
            );

            let cli =
                Cli::try_parse_from(["okagent", "import", "--slot", "ECC3", "-y", "key"]).unwrap();
            let Cmd::Import(args) = cli.command else {
                panic!("expected import");
            };
            assert_eq!(args.slot, ecc3());
            assert!(args.yes);
            assert!(Cli::try_parse_from(["okagent", "import", "key"]).is_err());
            assert!(Cli::try_parse_from(["okagent", "import", "--slot", "HMAC1", "key"]).is_err());
        }
    }
}

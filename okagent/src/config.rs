//! Optional TOML configuration: `$XDG_CONFIG_HOME/okagent/config.toml`, or
//! `%APPDATA%\okagent\config.toml` on Windows.
//!
//! ```toml
//! curve = "ed25519"            # default curve for identities below and on the command line
//! derivation = "v1"            # default key derivation, likewise: v1, or v2 (firmware v3.1.0+)
//! notify-command = "notify-send OnlyKey"
//! socket = "/run/user/1000/okagent/agent.sock"
//! log-file = "/home/ferris/.local/state/okagent.log"
//! fido-device = "/dev/hidraw5"  # optional, when several FIDO keys are attached
//! askpass = "/usr/libexec/openssh/ssh-askpass"  # asks for security key PINs
//! pin-cache = 300              # seconds to reuse a security key's PIN; 0 = ask every time
//! key-lifetime = 600           # default lifetime of keys added later; 0 = until removed
//! pageant = true               # Windows: `serve` also answers PuTTY and other Pageant clients
//!
//! [[identity]]
//! name = "ferris@example.com"
//!
//! [[identity]]
//! name = "git@github.com"
//! curve = "nistp256"
//!
//! [[identity]]
//! name = "ferris@new.example.com"
//! derivation = "v2"            # HKDF derivation: a different key than v1
//!
//! [[identity]]
//! name = "ferris@legacy.example.com"
//! slot = "ECC3"                # key stored in the token by the OnlyKey app
//!
//! [[identity]]
//! name = "ferris@old.example.com"
//! slot = "RSA1"                # RSA keys take no curve
//! ```

use onlykey_agent::identity::{Curve, Derivation, Identity, KeyKind, KeySpec, Slot};
use serde::Deserialize;
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Default, Clone, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub identity: Vec<IdentityEntry>,
    pub curve: Option<Curve>,
    pub derivation: Option<Derivation>,
    pub socket: Option<PathBuf>,
    pub notify_command: Option<String>,
    pub pubkey_file: Option<PathBuf>,
    pub log_file: Option<PathBuf>,
    /// FIDO security key path substring for `sk-` keys.
    pub fido_device: Option<String>,
    /// Program asked for security key PINs, as `SSH_ASKPASS` is.
    pub askpass: Option<String>,
    /// Seconds a security key's PIN token is reused; 0 asks every time.
    pub pin_cache: Option<u64>,
    /// Default lifetime in seconds for keys added later without their own
    /// `ssh-add -t`; 0 keeps them until removed.
    pub key_lifetime: Option<u32>,
    /// Whether `serve` also answers Pageant clients; Windows only, ignored
    /// elsewhere.
    pub pageant: Option<bool>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "kebab-case", deny_unknown_fields)]
pub struct IdentityEntry {
    pub name: String,
    pub curve: Option<Curve>,
    /// Stored slot (`ECC3`, `3` or `RSA1`); absent means a derived key.
    pub slot: Option<Slot>,
    /// Derivation scheme of a derived key.
    pub derivation: Option<Derivation>,
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error("cannot read {path}: {source}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error(
        "refusing {path}: {reason}; it names programs to run, so only you (or root) may be able to change it"
    )]
    Unsafe { path: PathBuf, reason: &'static str },
    #[error("cannot parse {path}: {source}")]
    Parse {
        path: PathBuf,
        source: toml::de::Error,
    },
    #[error("bad identity in config: {0}")]
    Identity(#[from] onlykey_agent::identity::IdentityError),
    #[error("identity {name:?}: `curve` does not apply to RSA slot {slot}")]
    CurveForRsa { name: String, slot: Slot },
    #[error("identity {name:?}: `derivation` does not apply to stored slot {slot}")]
    DerivationForSlot { name: String, slot: Slot },
}

impl Config {
    /// Load `path`, or the default location when `None`. A missing default
    /// file yields an empty config; a missing explicit file is an error.
    pub fn load(path: Option<&Path>) -> Result<Self, ConfigError> {
        let (path, explicit) = match path {
            Some(p) => (p.to_owned(), true),
            None => match default_path() {
                Some(p) => (p, false),
                None => return Ok(Config::default()),
            },
        };
        let mut file = match std::fs::File::open(&path) {
            Ok(file) => file,
            Err(e) if !explicit && e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Config::default());
            }
            Err(source) => return Err(ConfigError::Read { path, source }),
        };
        let meta = match file.metadata() {
            Ok(meta) => meta,
            Err(source) => return Err(ConfigError::Read { path, source }),
        };
        if let Err(reason) = check_owner(&meta) {
            return Err(ConfigError::Unsafe { path, reason });
        }
        let mut text = String::new();
        if let Err(source) = std::io::Read::read_to_string(&mut file, &mut text) {
            return Err(ConfigError::Read { path, source });
        }
        Self::parse(&text).map_err(|source| ConfigError::Parse { path, source })
    }

    pub fn parse(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }

    /// Entries from the config, applying `default_curve` and
    /// `default_derivation` where an entry gives none.
    pub fn entries(
        &self,
        default_curve: Curve,
        default_derivation: Derivation,
    ) -> Result<Vec<KeySpec>, ConfigError> {
        self.identity
            .iter()
            .map(|e| {
                let curve = e.curve.unwrap_or(default_curve);
                if let (Some(slot), Some(_)) = (e.slot, e.derivation) {
                    return Err(ConfigError::DerivationForSlot {
                        name: e.name.clone(),
                        slot,
                    });
                }
                let kind = match (e.slot, e.curve) {
                    (None, _) => {
                        KeyKind::Derived(curve, e.derivation.unwrap_or(default_derivation))
                    }
                    (Some(Slot::Ecc(slot)), _) => KeyKind::StoredEcc { slot, curve },
                    (Some(Slot::Rsa(slot)), None) => KeyKind::StoredRsa(slot),
                    (Some(slot @ Slot::Rsa(_)), Some(_)) => {
                        return Err(ConfigError::CurveForRsa {
                            name: e.name.clone(),
                            slot,
                        });
                    }
                };
                Ok(KeySpec {
                    identity: e.name.parse::<Identity>()?,
                    kind,
                })
            })
            .collect()
    }
}

/// `$XDG_CONFIG_HOME/okagent/config.toml`, falling back to `~/.config`.
#[cfg(unix)]
pub fn default_path() -> Option<PathBuf> {
    let base = match std::env::var_os("XDG_CONFIG_HOME") {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => PathBuf::from(std::env::var_os("HOME")?).join(".config"),
    };
    Some(base.join("okagent").join("config.toml"))
}

/// `%APPDATA%\okagent\config.toml`.
#[cfg(windows)]
pub fn default_path() -> Option<PathBuf> {
    let base = std::env::var_os("APPDATA").filter(|dir| !dir.is_empty())?;
    Some(PathBuf::from(base).join("okagent").join("config.toml"))
}

/// As ssh checks its config: the file must belong to this user or root and
/// not be writable by anyone else, since `askpass` and `notify-command` name
/// programs okagent runs.
#[cfg(unix)]
fn check_owner(meta: &std::fs::Metadata) -> Result<(), &'static str> {
    use std::os::unix::fs::MetadataExt;

    let uid = nix::unistd::getuid().as_raw();
    if meta.uid() != uid && meta.uid() != 0 {
        return Err("it is owned by another user");
    }
    if meta.mode() & 0o022 != 0 {
        return Err("other users can write to it");
    }
    Ok(())
}

/// Not checked on Windows: a file under `%APPDATA%` inherits an access list
/// that admits only the user, the administrators and the system.
#[cfg(windows)]
fn check_owner(_meta: &std::fs::Metadata) -> Result<(), &'static str> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_full_config() {
        let cfg = Config::parse(
            r#"
            curve = "nistp256"
            notify-command = "notify-send OnlyKey"
            socket = "/tmp/x.sock"
            log-file = "/tmp/okagent.log"
            askpass = "/usr/libexec/openssh/ssh-askpass"
            pin-cache = 300
            key-lifetime = 600
            [[identity]]
            name = "ferris@example.com"
            [[identity]]
            name = "git@github.com"
            curve = "ed25519"
            [[identity]]
            name = "ferris@legacy.example.com"
            slot = "ECC3"
            [[identity]]
            name = "ferris@other.example.com"
            curve = "ed25519"
            slot = 4
            [[identity]]
            name = "ferris@old.example.com"
            slot = "RSA1"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.curve, Some(Curve::NistP256));
        assert_eq!(cfg.notify_command.as_deref(), Some("notify-send OnlyKey"));
        assert_eq!(cfg.log_file.as_deref(), Some(Path::new("/tmp/okagent.log")));
        assert_eq!(
            cfg.askpass.as_deref(),
            Some("/usr/libexec/openssh/ssh-askpass")
        );
        assert_eq!(cfg.pin_cache, Some(300));
        assert_eq!(cfg.key_lifetime, Some(600));
        let entries = cfg
            .entries(cfg.curve.unwrap_or_default(), Derivation::V1)
            .unwrap();
        assert_eq!(entries.len(), 5);
        assert_eq!(
            entries[0].kind,
            KeyKind::Derived(Curve::NistP256, Derivation::V1)
        );
        assert_eq!(
            entries[1].kind,
            KeyKind::Derived(Curve::Ed25519, Derivation::V1)
        );
        assert_eq!(entries[1].identity.to_string(), "git@github.com");
        assert_eq!(
            entries[2].kind,
            KeyKind::StoredEcc {
                slot: "ECC3".parse().unwrap(),
                curve: Curve::NistP256
            }
        );
        assert_eq!(
            entries[3].kind,
            KeyKind::StoredEcc {
                slot: "ECC4".parse().unwrap(),
                curve: Curve::Ed25519
            }
        );
        assert_eq!(entries[4].kind, KeyKind::StoredRsa("RSA1".parse().unwrap()));
        assert_eq!(
            entries[4].label(),
            "<ssh://ferris@old.example.com|rsa|RSA1>"
        );

        let cfg =
            Config::parse("[[identity]]\nname = \"a@b\"\nslot = \"RSA2\"\ncurve = \"ed25519\"")
                .unwrap();
        assert!(matches!(
            cfg.entries(Curve::Ed25519, Derivation::V1),
            Err(ConfigError::CurveForRsa { .. })
        ));
    }

    #[test]
    fn parses_derivation() {
        let cfg = Config::parse(
            r#"
            derivation = "v2"
            [[identity]]
            name = "a@b"
            [[identity]]
            name = "c@d"
            derivation = "v1"
            curve = "nistp256"
            [[identity]]
            name = "e@f"
            slot = "ECC2"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.derivation, Some(Derivation::V2));
        let entries = cfg
            .entries(Curve::Ed25519, cfg.derivation.unwrap_or_default())
            .unwrap();
        assert_eq!(
            entries[0].kind,
            KeyKind::Derived(Curve::Ed25519, Derivation::V2)
        );
        assert_eq!(entries[0].label(), "<ssh://a@b|ed25519|v2>");
        assert_eq!(
            entries[1].kind,
            KeyKind::Derived(Curve::NistP256, Derivation::V1)
        );
        // The default derivation does not apply to a stored key.
        assert_eq!(
            entries[2].kind,
            KeyKind::StoredEcc {
                slot: "ECC2".parse().unwrap(),
                curve: Curve::Ed25519
            }
        );

        let cfg =
            Config::parse("[[identity]]\nname = \"a@b\"\nslot = \"ECC1\"\nderivation = \"v2\"")
                .unwrap();
        assert!(matches!(
            cfg.entries(Curve::Ed25519, Derivation::V1),
            Err(ConfigError::DerivationForSlot { .. })
        ));
        assert!(Config::parse("derivation = \"v3\"").is_err());
    }

    #[test]
    fn rejects_unknown_fields_and_bad_identities() {
        assert!(Config::parse("bogus = 1").is_err());
        let cfg = Config::parse("[[identity]]\nname = \"\"").unwrap();
        assert!(cfg.entries(Curve::Ed25519, Derivation::V1).is_err());
        for bad in ["\"ECC32\"", "\"RSA5\"", "0", "\"three\""] {
            let text = format!("[[identity]]\nname = \"a@b\"\nslot = {bad}");
            assert!(Config::parse(&text).is_err(), "{bad}");
        }
    }

    /// A config other users could change is refused, as ssh refuses its own.
    #[cfg(unix)]
    #[test]
    fn a_config_others_can_write_is_refused() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.toml");
        std::fs::write(&path, "askpass = \"/bin/true\"\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        assert!(matches!(
            Config::load(Some(&path)),
            Err(ConfigError::Unsafe { .. })
        ));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            Config::load(Some(&path)).unwrap().askpass.as_deref(),
            Some("/bin/true")
        );
    }

    #[test]
    fn missing_default_file_is_empty_config() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = Config::load(Some(&dir.path().join("missing.toml")));
        assert!(cfg.is_err());
        let empty = Config::parse("").unwrap();
        assert!(empty.identity.is_empty());
    }
}

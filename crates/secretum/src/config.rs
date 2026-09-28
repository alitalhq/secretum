//! Locations and the user preferences file `config.toml`.
//!
//! Nothing security-relevant lives here: write and privacy modes are in `vault.json` (MAC'd)
//! and `pins.toml`.

use std::path::PathBuf;
use std::time::Duration;

use secretum_core::day::DayStart;
use secretum_core::session::{self, UnlockPolicy};
use serde::Deserialize;

pub struct Paths {
    pub vault: PathBuf,
    pub config_dir: PathBuf,
}

impl Paths {
    pub fn resolve(vault: Option<PathBuf>, config_dir: Option<PathBuf>) -> Result<Self, String> {
        let dirs = directories::ProjectDirs::from("", "", "secretum");
        let default_vault = || dirs.as_ref().map(|d| d.data_dir().join("vault"));
        let default_config = || {
            dirs.as_ref().map(|d| {
                // On macOS data and config share "Application Support/secretum".
                if d.config_dir() == d.data_dir() {
                    d.config_dir().join("config")
                } else {
                    d.config_dir().to_path_buf()
                }
            })
        };
        let vault = vault
            .or_else(|| std::env::var_os("SECRETUM_VAULT").map(PathBuf::from))
            .or_else(default_vault)
            .ok_or("cannot determine a home directory; pass --vault")?;
        let config_dir = config_dir
            .or_else(|| std::env::var_os("SECRETUM_CONFIG").map(PathBuf::from))
            .or_else(default_config)
            .ok_or("cannot determine a config directory; pass --config")?;
        Ok(Self { vault, config_dir })
    }

    pub fn pins(&self) -> PathBuf {
        self.config_dir.join("pins.toml")
    }

    pub fn config_file(&self) -> PathBuf {
        self.config_dir.join("config.toml")
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default)]
pub struct Config {
    pub journal: Journal,
    pub security: Security,
}

#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct Journal {
    pub day_starts_at: String,
}

impl Default for Journal {
    fn default() -> Self {
        Self {
            day_starts_at: "04:00".into(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default)]
pub struct Security {
    pub unlock_policy: String,
    pub session_minutes: u64,
    pub idle_minutes: u64,
    pub lock_on_focus_lost: bool,
}

impl Default for Security {
    fn default() -> Self {
        Self {
            unlock_policy: "session".into(),
            session_minutes: 5,
            idle_minutes: 2,
            lock_on_focus_lost: false,
        }
    }
}

impl Config {
    /// Loads `config.toml`; a missing file means defaults. Problems are reported as warnings
    /// so an old or newer config never locks the user out.
    pub fn load(paths: &Paths) -> (Self, Vec<String>) {
        let mut warnings = Vec::new();
        let cfg = match std::fs::read_to_string(paths.config_file()) {
            Ok(text) => toml::from_str(&text).unwrap_or_else(|e| {
                warnings.push(format!("ignoring invalid config.toml: {e}"));
                Config::default()
            }),
            Err(_) => Config::default(),
        };
        if cfg.security.session_minutes > 15 {
            warnings.push("session_minutes is capped at 15".into());
        }
        (cfg, warnings)
    }

    pub fn day_start(&self) -> DayStart {
        self.journal.day_starts_at.parse().unwrap_or_default()
    }

    pub fn unlock_policy(&self) -> UnlockPolicy {
        match self.security.unlock_policy.as_str() {
            "per_entry" => UnlockPolicy::PerEntry,
            _ => UnlockPolicy::Session {
                ttl: Duration::from_secs(self.security.session_minutes.clamp(1, 15) * 60)
                    .min(session::MAX_TTL),
                idle: Duration::from_secs(self.security.idle_minutes.max(1) * 60),
            },
        }
    }
}

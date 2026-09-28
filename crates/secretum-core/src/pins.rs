//! `pins.toml`: the expected public-key fingerprint and security modes of each vault, stored
//! *outside* the (possibly synced) vault directory. Defends against a swapped public key
//! written by someone who can modify the synced folder.

use std::fs;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use serde::{Deserialize, Serialize};

use crate::error::Result;
use crate::format::vault_header::VaultHeader;
use crate::format::{PrivacyMode, WriteMode};
use crate::store::{FsStore, create_private_dir_all};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PinStatus {
    /// Fingerprint and modes match the pin.
    Match,
    /// This device has never pinned this vault (first use).
    Unpinned,
    /// The vault header disagrees with the pin: possible tampering.
    Mismatch { expected: String, found: String },
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct PinsFile {
    #[serde(default)]
    vault: Vec<Pin>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Pin {
    vault_id: String,
    fingerprint: String,
    write_mode: WriteMode,
    privacy_mode: PrivacyMode,
    pinned_at: String,
}

pub struct Pins {
    path: PathBuf,
    file: PinsFile,
}

const HEADER_COMMENT: &str = "\
# secretum uses this file to detect a modified vault (e.g. a swapped public key).
# Do NOT sync this file together with the vault directory.
";

impl Pins {
    pub fn load(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let file = match fs::read_to_string(&path) {
            Ok(text) => toml::from_str(&text)
                .map_err(|e| crate::Error::malformed(path.display().to_string(), e.to_string()))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => PinsFile::default(),
            Err(e) => return Err(e.into()),
        };
        Ok(Self { path, file })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn status(&self, header: &VaultHeader) -> PinStatus {
        let id = B64.encode(header.vault_id);
        let Some(pin) = self.file.vault.iter().find(|p| p.vault_id == id) else {
            return PinStatus::Unpinned;
        };
        let found = header.fingerprint_display();
        if pin.fingerprint != found
            || pin.write_mode != header.write_mode
            || pin.privacy_mode != header.privacy_mode
        {
            return PinStatus::Mismatch {
                expected: format!(
                    "{} ({}, {})",
                    pin.fingerprint,
                    pin.write_mode.as_str(),
                    pin.privacy_mode.as_str()
                ),
                found: format!(
                    "{found} ({}, {})",
                    header.write_mode.as_str(),
                    header.privacy_mode.as_str()
                ),
            };
        }
        PinStatus::Match
    }

    /// Records the header's current identity. Callers must only do this for a header whose MAC
    /// was verified with the password (see `UnlockedVault::pin`).
    pub(crate) fn pin(&mut self, header: &VaultHeader, now: &str) -> Result<()> {
        let id = B64.encode(header.vault_id);
        self.file.vault.retain(|p| p.vault_id != id);
        self.file.vault.push(Pin {
            vault_id: id,
            fingerprint: header.fingerprint_display(),
            write_mode: header.write_mode,
            privacy_mode: header.privacy_mode,
            pinned_at: now.to_owned(),
        });
        self.save()
    }

    fn save(&self) -> Result<()> {
        let dir = self.path.parent().unwrap_or(Path::new("."));
        create_private_dir_all(dir)?;
        let body = toml::to_string_pretty(&self.file)
            .map_err(|e| crate::Error::malformed("pins.toml", e.to_string()))?;
        let name = self
            .path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned());
        FsStore::new(dir).write_atomic(
            name.as_deref().unwrap_or("pins.toml"),
            format!("{HEADER_COMMENT}{body}").as_bytes(),
        )
    }
}

//! On-disk encodings.

pub mod segment;
pub mod vault_header;

use serde::{Deserialize, Serialize};

/// Current format version written by this build.
pub const FORMAT_VERSION: u16 = 1;

/// Whether dates are visible in file names without the password.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PrivacyMode {
    Standard,
    Hidden,
}

/// Whether writing requires the password.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WriteMode {
    Easy,
    Strict,
}

impl PrivacyMode {
    pub fn as_str(self) -> &'static str {
        match self {
            PrivacyMode::Standard => "standard",
            PrivacyMode::Hidden => "hidden",
        }
    }
}

impl WriteMode {
    pub fn as_str(self) -> &'static str {
        match self {
            WriteMode::Easy => "easy",
            WriteMode::Strict => "strict",
        }
    }
}

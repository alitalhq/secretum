use std::io;
use std::path::PathBuf;

pub type Result<T, E = Error> = std::result::Result<T, E>;

/// All errors surfaced by `secretum-core`.
///
/// Messages never contain secret material (passwords, key bytes, or entry text).
/// Cryptographic failures are intentionally coarse: we cannot and should not try to tell
/// "wrong password" apart from "tampered header".
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("wrong password, or the vault header has been modified")]
    BadPasswordOrTampered,

    #[error("invalid recovery phrase")]
    BadRecoveryPhrase,

    #[error("vault header failed its integrity check (possible tampering)")]
    HeaderMacMismatch,

    #[error(
        "the vault's public key does not match the pinned fingerprint \
         (expected {expected}, found {found}); refusing to write without the password"
    )]
    PinMismatch { expected: String, found: String },

    #[error("key derivation parameters are outside the allowed range")]
    KdfParamsOutOfRange,

    #[error("password is too weak: {0}")]
    WeakPassword(String),

    #[error("no vault found at {0}")]
    VaultNotFound(PathBuf),

    #[error("a vault already exists at {0}")]
    VaultExists(PathBuf),

    #[error("the vault is locked by another secretum process")]
    VaultBusy,

    #[error("unsupported format version {0}; please upgrade secretum")]
    UnsupportedVersion(u16),

    #[error("malformed file {path}: {reason}")]
    Malformed { path: String, reason: String },

    #[error("segment {0} belongs to a different vault")]
    ForeignVault(String),

    #[error("segment {0} was encrypted to a different public key (possible tampering)")]
    ForeignRecipient(String),

    #[error("segment {0} failed to decrypt (corrupted or tampered)")]
    Tampered(String),

    #[error("this operation needs the vault to be unlocked")]
    NeedsUnlock,

    #[error("entry is too large ({0} bytes)")]
    EntryTooLarge(usize),

    #[error("operating system random number generator failed")]
    Rng,

    #[error("I/O error: {0}")]
    Io(#[from] io::Error),
}

impl Error {
    pub(crate) fn malformed(path: impl Into<String>, reason: impl Into<String>) -> Self {
        Error::Malformed {
            path: path.into(),
            reason: reason.into(),
        }
    }
}

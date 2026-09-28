//! Core library for secretum, an encrypted terminal diary.
//!
//! Layering (lower layers never depend on higher ones):
//!
//! - [`crypto`]: primitives (Argon2id, HKDF, XChaCha20-Poly1305 wrapping, HPKE sealing, padding).
//! - [`format`]: on-disk encodings (`vault.json`, `.sdx` segment files).
//! - [`store`]: filesystem access (atomic writes, locking, layout).
//! - [`vault`], [`session`], [`pins`]: the vault lifecycle and its security policies.
//!

pub mod crypto;
pub mod day;
pub mod error;
pub mod format;
pub mod pins;
pub mod session;
pub mod store;
pub mod vault;

pub use day::Day;
pub use error::{Error, Result};

//! Cryptographic building blocks.
//!
//! Nothing in this module touches the filesystem.

pub mod kdf;
pub mod keys;
pub mod pad;
pub mod password;
pub mod recovery;
pub mod seal;
pub mod secret;
pub mod wrap;

use crate::error::{Error, Result};

/// Domain-separation labels. These strings are part of the file format and must never change,
/// even if the project is renamed.
pub mod label {
    pub const WRAP: &[u8] = b"secretum/v1/wrap";
    pub const RECOVERY_WRAP: &[u8] = b"secretum/v1/recovery-wrap";
    pub const HEADER_MAC: &[u8] = b"secretum/v1/header-mac";
    pub const HEADER: &[u8] = b"secretum/v1/header";
    pub const ATTEST: &[u8] = b"secretum/v1/attest";
    pub const FINGERPRINT: &[u8] = b"secretum/v1/fp";
    pub const SEGMENT: &[u8] = b"secretum/v1/segment";
}

/// Fills `buf` from the operating system CSPRNG.
pub fn fill_random(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|_| Error::Rng)
}

/// Returns `N` random bytes from the operating system CSPRNG.
pub fn random<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    fill_random(&mut out)?;
    Ok(out)
}

/// Uniform random integer in `0..bound` without modulo bias.
pub fn random_below(bound: u32) -> Result<u32> {
    assert!(bound > 0);
    // Rejection sampling: discard values from the incomplete final "bucket".
    let zone = u32::MAX - (u32::MAX % bound);
    loop {
        let v = u32::from_le_bytes(random::<4>()?);
        if v < zone {
            return Ok(v % bound);
        }
    }
}

/// Length-prefixed encoding used for every canonical MAC/AAD input: `u32_le(len) ‖ bytes`.
pub(crate) fn push_lp(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).expect("field longer than 4 GiB");
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
}

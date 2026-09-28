//! Key hierarchy helpers: HKDF sub-keys, HMAC, and public-key fingerprints.

use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

use super::label;
use super::secret::SecretKey32;
use crate::error::{Error, Result};

type HmacSha256 = Hmac<Sha256>;

pub const VAULT_ID_LEN: usize = 16;
pub const FINGERPRINT_LEN: usize = 16;

/// `HKDF-SHA256(ikm, salt = vault_id, info)` → 32 bytes.
pub fn hkdf32(ikm: &[u8], vault_id: &[u8; VAULT_ID_LEN], info: &[u8]) -> SecretKey32 {
    let hk = Hkdf::<Sha256>::new(Some(vault_id), ikm);
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    let key = SecretKey32::from_bytes(okm);
    zeroize::Zeroize::zeroize(&mut okm);
    key
}

pub fn hmac_sha256(key: &SecretKey32, data: &[u8]) -> [u8; 32] {
    let mut mac =
        <HmacSha256 as KeyInit>::new_from_slice(key.expose()).expect("HMAC accepts any key length");
    mac.update(data);
    mac.finalize().into_bytes().into()
}

/// Constant-time HMAC verification.
pub fn hmac_sha256_verify(key: &SecretKey32, data: &[u8], tag: &[u8]) -> Result<()> {
    let mut mac =
        <HmacSha256 as KeyInit>::new_from_slice(key.expose()).expect("HMAC accepts any key length");
    mac.update(data);
    mac.verify_slice(tag).map_err(|_| Error::HeaderMacMismatch)
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// `SHA-256("secretum/v1/fp" ‖ pk)[0..16]`
pub fn fingerprint(pk: &[u8; 32]) -> [u8; FINGERPRINT_LEN] {
    let mut h = Sha256::new();
    h.update(label::FINGERPRINT);
    h.update(pk);
    let digest: [u8; 32] = h.finalize().into();
    let mut out = [0u8; FINGERPRINT_LEN];
    out.copy_from_slice(&digest[..FINGERPRINT_LEN]);
    out
}

/// Human-readable fingerprint: the first 80 bits in RFC 4648 Base32, grouped by four,
/// e.g. `K7QM-3ZTA-P4WX-9H2D`.
pub fn fingerprint_display(fp: &[u8; FINGERPRINT_LEN]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut bits: u128 = 0;
    for &b in &fp[..10] {
        bits = (bits << 8) | u128::from(b);
    }
    let mut out = String::with_capacity(19);
    for i in 0..16 {
        if i > 0 && i % 4 == 0 {
            out.push('-');
        }
        let shift = 75 - 5 * i;
        out.push(ALPHABET[((bits >> shift) & 0x1f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fingerprint_display_shape() {
        let s = fingerprint_display(&fingerprint(&[7; 32]));
        assert_eq!(s.len(), 19);
        assert_eq!(s.matches('-').count(), 3);
        assert_eq!(fingerprint_display(&[0; 16]), "AAAA-AAAA-AAAA-AAAA");
        assert_eq!(fingerprint_display(&[0xff; 16]), "7777-7777-7777-7777");
    }

    #[test]
    fn hkdf_domain_separation() {
        let id = [9; VAULT_ID_LEN];
        let a = hkdf32(b"ikm", &id, label::WRAP);
        let b = hkdf32(b"ikm", &id, label::ATTEST);
        assert_ne!(a.expose(), b.expose());
    }

    #[test]
    fn hmac_roundtrip() {
        let k = SecretKey32::from_bytes([3; 32]);
        let tag = hmac_sha256(&k, b"data");
        assert!(hmac_sha256_verify(&k, b"data", &tag).is_ok());
        assert!(hmac_sha256_verify(&k, b"datA", &tag).is_err());
    }
}

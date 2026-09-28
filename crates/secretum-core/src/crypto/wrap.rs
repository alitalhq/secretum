//! Wrapping the vault secret key with XChaCha20-Poly1305.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{Key, XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use super::random;
use super::secret::SecretKey32;
use crate::error::{Error, Result};

pub const NONCE_LEN: usize = 24;
pub const WRAPPED_LEN: usize = 32 + 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Wrapped {
    pub nonce: [u8; NONCE_LEN],
    pub ct: Vec<u8>,
}

pub fn wrap(key: &SecretKey32, secret: &SecretKey32, aad: &[u8]) -> Result<Wrapped> {
    let cipher = XChaCha20Poly1305::new(&Key::from(*key.expose()));
    let nonce = random::<NONCE_LEN>()?;
    let ct = cipher
        .encrypt(
            &XNonce::from(nonce),
            Payload {
                msg: secret.expose(),
                aad,
            },
        )
        .map_err(|_| Error::Rng)?;
    Ok(Wrapped { nonce, ct })
}

/// Fails with [`Error::BadPasswordOrTampered`] on any authentication failure.
pub fn unwrap(key: &SecretKey32, wrapped: &Wrapped, aad: &[u8]) -> Result<SecretKey32> {
    if wrapped.ct.len() != WRAPPED_LEN {
        return Err(Error::BadPasswordOrTampered);
    }
    let cipher = XChaCha20Poly1305::new(&Key::from(*key.expose()));
    let pt = Zeroizing::new(
        cipher
            .decrypt(
                &XNonce::from(wrapped.nonce),
                Payload {
                    msg: &wrapped.ct,
                    aad,
                },
            )
            .map_err(|_| Error::BadPasswordOrTampered)?,
    );
    let mut out = [0u8; 32];
    out.copy_from_slice(&pt);
    let key = SecretKey32::from_bytes(out);
    zeroize::Zeroize::zeroize(&mut out);
    Ok(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_aad_binding() {
        let k = SecretKey32::from_bytes([1; 32]);
        let s = SecretKey32::from_bytes([2; 32]);
        let w = wrap(&k, &s, b"aad").unwrap();
        assert_eq!(unwrap(&k, &w, b"aad").unwrap().expose(), s.expose());
        assert!(unwrap(&k, &w, b"aaD").is_err());
        assert!(unwrap(&SecretKey32::from_bytes([9; 32]), &w, b"aad").is_err());
        let mut bad = w.clone();
        bad.ct[0] ^= 1;
        assert!(unwrap(&k, &bad, b"aad").is_err());
    }
}

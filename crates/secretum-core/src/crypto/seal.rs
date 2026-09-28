//! Sealing segments to the vault public key with HPKE (RFC 9180).
//!
//! Suite: DHKEM(X25519, HKDF-SHA256) / HKDF-SHA256 / ChaCha20Poly1305, Base mode.
//! One HPKE context seals two messages: the fixed-size `meta` (seq 0) and the padded `body`
//! (seq 1), so the two parts are cryptographically bound to each other.

use hpke::aead::ChaCha20Poly1305;
use hpke::kdf::HkdfSha256;
use hpke::kem::X25519HkdfSha256;
use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};
use zeroize::Zeroizing;

use super::label;
use super::secret::SecretKey32;
use crate::error::{Error, Result};

type Kem = X25519HkdfSha256;
type PublicKey = <Kem as hpke::Kem>::PublicKey;
type PrivateKey = <Kem as hpke::Kem>::PrivateKey;
type EncappedKey = <Kem as hpke::Kem>::EncappedKey;

pub const ENC_LEN: usize = 32;
pub const TAG_LEN: usize = 16;

/// Generates a fresh X25519 key pair: `(sk, pk)`.
pub fn generate_keypair() -> (SecretKey32, [u8; 32]) {
    let (sk, pk) = Kem::gen_keypair();
    (secret_to_bytes(&sk), public_to_bytes(&pk))
}

/// Recomputes `pk` from `sk`.
pub fn public_from_secret(sk: &SecretKey32) -> Result<[u8; 32]> {
    let sk = PrivateKey::from_bytes(sk.expose()).map_err(|_| Error::BadPasswordOrTampered)?;
    Ok(public_to_bytes(&Kem::sk_to_pk(&sk)))
}

fn secret_to_bytes(sk: &PrivateKey) -> SecretKey32 {
    let mut bytes = sk.to_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(bytes.as_slice());
    let key = SecretKey32::from_bytes(out);
    zeroize::Zeroize::zeroize(&mut out);
    zeroize::Zeroize::zeroize(bytes.as_mut_slice());
    key
}

fn public_to_bytes(pk: &PublicKey) -> [u8; 32] {
    let mut out = [0u8; 32];
    out.copy_from_slice(pk.to_bytes().as_slice());
    out
}

fn info(vault_id: &[u8]) -> Vec<u8> {
    [label::SEGMENT, vault_id].concat()
}

fn aad(header: &[u8], part: &[u8]) -> Vec<u8> {
    [header, part].concat()
}

pub struct Sealed {
    pub enc: [u8; ENC_LEN],
    pub meta_ct: Vec<u8>,
    pub body_ct: Vec<u8>,
}

pub fn seal(
    pk: &[u8; 32],
    vault_id: &[u8],
    header: &[u8],
    meta_pt: &[u8],
    body_pt: &[u8],
) -> Result<Sealed> {
    let pk = PublicKey::from_bytes(pk).map_err(|_| Error::BadPasswordOrTampered)?;
    let (enc, mut ctx) = hpke::setup_sender::<ChaCha20Poly1305, HkdfSha256, Kem>(
        &OpModeS::Base,
        &pk,
        &info(vault_id),
    )
    .map_err(|_| Error::Rng)?;
    let meta_ct = ctx
        .seal(meta_pt, &aad(header, b"meta"))
        .map_err(|_| Error::Rng)?;
    let body_ct = ctx
        .seal(body_pt, &aad(header, b"body"))
        .map_err(|_| Error::Rng)?;
    let mut enc_bytes = [0u8; ENC_LEN];
    enc_bytes.copy_from_slice(enc.to_bytes().as_slice());
    Ok(Sealed {
        enc: enc_bytes,
        meta_ct,
        body_ct,
    })
}

/// A receiver context. Must open `meta` before `body` (HPKE sequence numbers).
pub struct Opener {
    ctx: hpke::aead::AeadCtxR<ChaCha20Poly1305, HkdfSha256, Kem>,
}

impl Opener {
    pub fn new(sk: &SecretKey32, vault_id: &[u8], enc: &[u8; ENC_LEN]) -> Result<Self> {
        let sk = PrivateKey::from_bytes(sk.expose()).map_err(|_| Error::BadPasswordOrTampered)?;
        let enc = EncappedKey::from_bytes(enc).map_err(|_| Error::BadPasswordOrTampered)?;
        let ctx = hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, Kem>(
            &OpModeR::Base,
            &sk,
            &enc,
            &info(vault_id),
        )
        .map_err(|_| Error::BadPasswordOrTampered)?;
        Ok(Self { ctx })
    }

    pub fn open_meta(&mut self, header: &[u8], ct: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        self.ctx
            .open(ct, &aad(header, b"meta"))
            .ok()
            .map(Zeroizing::new)
    }

    pub fn open_body(&mut self, header: &[u8], ct: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        self.ctx
            .open(ct, &aad(header, b"body"))
            .ok()
            .map(Zeroizing::new)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seal_open_roundtrip_and_binding() {
        let (sk, pk) = generate_keypair();
        assert_eq!(public_from_secret(&sk).unwrap(), pk);
        let s = seal(&pk, b"vault-id", b"HEADER", b"meta!", b"body!").unwrap();

        let mut o = Opener::new(&sk, b"vault-id", &s.enc).unwrap();
        assert_eq!(&o.open_meta(b"HEADER", &s.meta_ct).unwrap()[..], b"meta!");
        assert_eq!(&o.open_body(b"HEADER", &s.body_ct).unwrap()[..], b"body!");

        // Wrong header (AAD) fails.
        let mut o = Opener::new(&sk, b"vault-id", &s.enc).unwrap();
        assert!(o.open_meta(b"HEADEr", &s.meta_ct).is_none());

        // Wrong vault id (HPKE info) fails.
        let mut o = Opener::new(&sk, b"other-id", &s.enc).unwrap();
        assert!(o.open_meta(b"HEADER", &s.meta_ct).is_none());

        // Body of one segment cannot be combined with another segment's meta.
        let s2 = seal(&pk, b"vault-id", b"HEADER", b"meta2", b"body2").unwrap();
        let mut o = Opener::new(&sk, b"vault-id", &s.enc).unwrap();
        assert!(o.open_meta(b"HEADER", &s.meta_ct).is_some());
        assert!(o.open_body(b"HEADER", &s2.body_ct).is_none());

        // Another key cannot open.
        let (sk2, _) = generate_keypair();
        let mut o = Opener::new(&sk2, b"vault-id", &s.enc).unwrap();
        assert!(o.open_meta(b"HEADER", &s.meta_ct).is_none());
    }
}

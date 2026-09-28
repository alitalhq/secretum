//! 24-word BIP-39 recovery phrase encoding a 256-bit secret `R`.

use std::fmt;

use zeroize::Zeroizing;

use super::random;
use super::secret::SecretKey32;
use crate::error::{Error, Result};

pub struct RecoveryPhrase {
    words: Zeroizing<Vec<String>>,
}

impl RecoveryPhrase {
    pub(crate) fn generate() -> Result<(Self, SecretKey32)> {
        let entropy = SecretKey32::from_bytes(random::<32>()?);
        Ok((Self::from_entropy(&entropy)?, entropy))
    }

    fn from_entropy(entropy: &SecretKey32) -> Result<Self> {
        let m = bip39::Mnemonic::from_entropy(entropy.expose()).map_err(|_| Error::Rng)?;
        Ok(Self {
            words: Zeroizing::new(m.words().map(str::to_owned).collect()),
        })
    }

    /// Parses user input (any whitespace, any case) and validates the checksum.
    pub fn parse(input: &str) -> Result<(Self, SecretKey32)> {
        let normalized = Zeroizing::new(
            input
                .split_whitespace()
                .map(str::to_lowercase)
                .collect::<Vec<_>>()
                .join(" "),
        );
        let m = bip39::Mnemonic::parse_in(bip39::Language::English, normalized.as_str())
            .map_err(|_| Error::BadRecoveryPhrase)?;
        let entropy = Zeroizing::new(m.to_entropy());
        let bytes: [u8; 32] = entropy
            .as_slice()
            .try_into()
            .map_err(|_| Error::BadRecoveryPhrase)?;
        let key = SecretKey32::from_bytes(bytes);
        Ok((Self::from_entropy(&key)?, key))
    }

    pub fn words(&self) -> &[String] {
        &self.words
    }
}

impl fmt::Debug for RecoveryPhrase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RecoveryPhrase([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_checksum() {
        let (phrase, r) = RecoveryPhrase::generate().unwrap();
        assert_eq!(phrase.words().len(), 24);
        let typed = phrase.words().join("   ").to_uppercase();
        let (_, r2) = RecoveryPhrase::parse(&typed).unwrap();
        assert_eq!(r.expose(), r2.expose());

        let mut words = phrase.words().to_vec();
        words.swap(0, 1);
        if words != phrase.words() {
            // Swapping two different words almost always breaks the checksum or changes R.
            match RecoveryPhrase::parse(&words.join(" ")) {
                Err(_) => {}
                Ok((_, r3)) => assert_ne!(r3.expose(), r.expose()),
            }
        }
    }
}

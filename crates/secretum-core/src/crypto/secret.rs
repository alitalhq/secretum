//! Types that hold secret material. They zeroize on drop and never print their contents.

use std::fmt;

use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// A 32-byte secret key (master key, wrapping key, X25519 secret, MAC key...).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretKey32([u8; 32]);

impl SecretKey32 {
    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for SecretKey32 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretKey32([REDACTED])")
    }
}

/// A user password, stored NFC-normalized so that the same visible characters
/// (ş, ı, ğ, é...) always produce the same bytes regardless of keyboard or terminal.
pub struct Password(Zeroizing<String>);

impl Password {
    pub fn new(raw: &str) -> Self {
        let mut normalized = String::with_capacity(raw.len() + 8);
        normalized.extend(raw.nfc());
        Self(Zeroizing::new(normalized))
    }

    /// Takes ownership of a buffer, normalizes it and wipes the original.
    pub fn from_string(mut raw: String) -> Self {
        let pw = Self::new(&raw);
        raw.zeroize();
        pw
    }

    pub fn expose(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn has_non_ascii(&self) -> bool {
        !self.0.is_ascii()
    }
}

impl fmt::Debug for Password {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Password([REDACTED])")
    }
}

/// Decrypted entry text. Zeroized on drop.
pub type SecretString = Zeroizing<String>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_is_redacted() {
        let pw = Password::new("çok-gizli-şifre");
        assert!(!format!("{pw:?}").contains("gizli"));
        let k = SecretKey32::from_bytes([0x41; 32]);
        assert!(!format!("{k:?}").contains("41"));
    }

    #[test]
    fn password_is_nfc_normalized() {
        // "ş" precomposed (U+015F) vs. "s" + combining cedilla (U+0073 U+0327).
        let precomposed = Password::new("\u{015F}ifre");
        let decomposed = Password::new("s\u{0327}ifre");
        assert_eq!(precomposed.expose(), decomposed.expose());
    }
}

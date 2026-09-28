//! Password policy and passphrase generation.

use super::random_below;
use super::secret::Password;
use crate::error::{Error, Result};

/// Minimum `zxcvbn` guess estimate (log10). ~3 years for a 1 000-GPU attacker at our KDF cost.
pub const MIN_GUESSES_LOG10: f64 = 14.0;

pub const MAX_PASSWORD_CHARS: usize = 256;

#[derive(Debug, Clone)]
pub struct Strength {
    pub guesses_log10: f64,
    pub acceptable: bool,
    /// Rough human description of the offline cracking time for a large attacker.
    pub crack_time: &'static str,
    pub feedback: Vec<String>,
}

pub fn estimate(pw: &Password) -> Strength {
    let entropy = zxcvbn::zxcvbn(pw.expose(), &["secretum", "diary", "journal", "günlük"]);
    let g = entropy.guesses_log10();
    let mut feedback = Vec::new();
    if let Some(fb) = entropy.feedback() {
        if let Some(w) = fb.warning() {
            feedback.push(w.to_string());
        }
        feedback.extend(fb.suggestions().iter().map(ToString::to_string));
    }
    Strength {
        guesses_log10: g,
        acceptable: g >= MIN_GUESSES_LOG10 && pw.expose().chars().count() <= MAX_PASSWORD_CHARS,
        crack_time: crack_time_label(g),
        feedback,
    }
}

/// Assumes ~10^6 guesses/second (1 000 GPUs at ~1 000 Argon2id/s each). A rough estimate.
fn crack_time_label(guesses_log10: f64) -> &'static str {
    let secs_log10 = guesses_log10 - 6.0;
    match secs_log10 {
        x if x < 2.0 => "seconds",
        x if x < 3.6 => "minutes",
        x if x < 4.9 => "hours",
        x if x < 6.5 => "days",
        x if x < 7.5 => "months",
        x if x < 9.5 => "years",
        x if x < 11.5 => "centuries",
        _ => "longer than the age of the universe",
    }
}

pub fn check_policy(pw: &Password) -> Result<()> {
    if pw.expose().chars().count() > MAX_PASSWORD_CHARS {
        return Err(Error::WeakPassword(format!(
            "longer than {MAX_PASSWORD_CHARS} characters"
        )));
    }
    let s = estimate(pw);
    if s.acceptable {
        Ok(())
    } else {
        let mut msg = format!("could be cracked in {}", s.crack_time);
        if let Some(first) = s.feedback.first() {
            msg.push_str(". ");
            msg.push_str(first);
        }
        Err(Error::WeakPassword(msg))
    }
}

/// Generates a random passphrase from the BIP-39 English list (11 bits/word).
/// Seven words ≈ 77 bits of entropy.
pub fn generate_passphrase(words: usize) -> Result<Password> {
    let list = bip39::Language::English.word_list();
    let mut out = String::new();
    for i in 0..words {
        if i > 0 {
            out.push('-');
        }
        out.push_str(list[random_below(list.len() as u32)? as usize]);
    }
    Ok(Password::from_string(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn weak_passwords_rejected() {
        for pw in [
            "password",
            "123456789",
            "qwerty123",
            "secretum2026",
            "Galatasaray1905",
        ] {
            assert!(
                check_policy(&Password::new(pw)).is_err(),
                "{pw} should be rejected"
            );
        }
    }

    #[test]
    fn generated_passphrase_is_accepted() {
        let pw = generate_passphrase(7).unwrap();
        assert_eq!(pw.expose().split('-').count(), 7);
        check_policy(&pw).unwrap();
    }
}

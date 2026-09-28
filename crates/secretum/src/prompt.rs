//! Terminal input for secrets. Passwords are read from the TTY, never from stdin or arguments.
//! Debug builds in insecure test mode may take them from environment variables so
//! the end-to-end tests can run non-interactively.

use std::io::{self, BufRead, IsTerminal, Write};

use secretum_core::crypto::kdf::insecure_test_mode;
use secretum_core::crypto::password;
use secretum_core::crypto::secret::Password;

fn test_input(var: &str) -> Option<String> {
    if insecure_test_mode() {
        std::env::var(var).ok()
    } else {
        None
    }
}

pub fn password(prompt: &str) -> io::Result<Password> {
    if let Some(pw) = test_input("SECRETUM_TEST_PASSWORD") {
        return Ok(Password::from_string(pw));
    }
    Ok(Password::from_string(rpassword::prompt_password(prompt)?))
}

/// Asks for a new password twice, enforcing the policy. An empty answer generates a
/// passphrase. `test_var` names the env variable used in insecure test mode.
pub fn new_password(test_var: &str) -> io::Result<Password> {
    if let Some(pw) = test_input(test_var) {
        return Ok(Password::from_string(pw));
    }
    loop {
        let pw = Password::from_string(rpassword::prompt_password(
            "New password (leave empty to generate a passphrase): ",
        )?);
        if pw.is_empty() {
            let generated = password::generate_passphrase(7).map_err(io::Error::other)?;
            eprintln!("\nYour passphrase (write it down, it will not be shown again):\n");
            eprintln!("    {}\n", generated.expose());
            if confirm("Use this passphrase?")? {
                return Ok(generated);
            }
            continue;
        }
        let strength = password::estimate(&pw);
        if !strength.acceptable {
            eprintln!(
                "✗ Too weak: a determined attacker could crack it in {}.",
                strength.crack_time
            );
            for tip in &strength.feedback {
                eprintln!("  · {tip}");
            }
            eprintln!("  Tip: 5–7 random words make a strong, memorable passphrase.\n");
            continue;
        }
        eprintln!("✓ Strength: cracking would take {}.", strength.crack_time);
        if pw.has_non_ascii() {
            eprintln!(
                "  Note: your password contains non-ASCII characters. Make sure you can type\n  \
                 them on every keyboard you will use."
            );
        }
        let again = Password::from_string(rpassword::prompt_password("Repeat password: ")?);
        if again.expose() != pw.expose() {
            eprintln!("✗ Passwords do not match.\n");
            continue;
        }
        return Ok(pw);
    }
}

pub fn recovery_phrase() -> io::Result<zeroize::Zeroizing<String>> {
    if let Some(words) = test_input("SECRETUM_TEST_RECOVERY") {
        return Ok(zeroize::Zeroizing::new(words));
    }
    Ok(zeroize::Zeroizing::new(rpassword::prompt_password(
        "Enter your 24 recovery words (input is hidden): ",
    )?))
}

pub fn confirm(question: &str) -> io::Result<bool> {
    if insecure_test_mode() && !io::stdin().is_terminal() {
        return Ok(true);
    }
    eprint!("{question} [y/N] ");
    io::stderr().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(matches!(line.trim().to_lowercase().as_str(), "y" | "yes"))
}

pub fn line(question: &str) -> io::Result<String> {
    eprint!("{question}");
    io::stderr().flush()?;
    let mut line = String::new();
    io::stdin().lock().read_line(&mut line)?;
    Ok(line.trim().to_owned())
}

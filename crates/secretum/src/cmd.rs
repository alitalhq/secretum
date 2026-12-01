//! CLI subcommands.

use std::collections::BTreeMap;
use std::fmt;
use std::io::{self, IsTerminal, Read};
use std::process::ExitCode;
use std::time::Duration;

use secretum_core::crypto::kdf::{self, insecure_test_mode};
use secretum_core::crypto::random_below;
use secretum_core::crypto::recovery::RecoveryPhrase;
use secretum_core::format::{PrivacyMode, WriteMode};
use secretum_core::pins::{PinStatus, Pins};
use secretum_core::vault::{
    Clock, CreateOptions, LockedVault, NewEntry, UnlockedVault, Verification,
};
use secretum_core::{Day, Error};
use zeroize::Zeroizing;

use crate::config::{Config, Paths};
use crate::{prompt, render};

pub struct Ctx {
    pub paths: Paths,
    pub cfg: Config,
}

#[derive(Debug)]
pub enum CliError {
    Core(Error),
    Usage(String),
    Cancelled,
    Io(io::Error),
}

impl fmt::Display for CliError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CliError::Core(e) => e.fmt(f),
            CliError::Usage(m) => f.write_str(m),
            CliError::Cancelled => f.write_str("cancelled"),
            CliError::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl From<Error> for CliError {
    fn from(e: Error) -> Self {
        CliError::Core(e)
    }
}

impl From<io::Error> for CliError {
    fn from(e: io::Error) -> Self {
        if e.kind() == io::ErrorKind::Interrupted {
            CliError::Cancelled
        } else {
            CliError::Io(e)
        }
    }
}

type CliResult = Result<ExitCode, CliError>;

const KDF_TARGET: Duration = Duration::from_millis(750);
const MAX_UNLOCK_ATTEMPTS: u32 = 3;
const MAX_BACKDATE_DAYS: u32 = 7;
const MAX_READ_RANGE: u32 = 31;

impl Ctx {
    fn clock(&self) -> Clock {
        Clock::now(self.cfg.day_start())
    }

    fn open(&self) -> Result<(LockedVault, Pins), CliError> {
        let pins = Pins::load(self.paths.pins())?;
        let vault = LockedVault::open(&self.paths.vault, &pins).map_err(|e| match e {
            Error::VaultNotFound(p) => CliError::Usage(format!(
                "no vault at {}. Create one with `secretum init`.",
                p.display()
            )),
            e => e.into(),
        })?;
        Ok((vault, pins))
    }
}

/// Asks for the password with increasing delays after failures. The delay only slows
/// someone at the keyboard; offline attackers are stopped by Argon2id, not by this.
fn unlock(v: &LockedVault, why: &str) -> Result<UnlockedVault, CliError> {
    for attempt in 0..MAX_UNLOCK_ATTEMPTS {
        let pw = prompt::password(&format!("🔒 Password to {why}: "))?;
        eprintln!("   deriving key…");
        match v.unlock(&pw) {
            Ok(keys) => return Ok(keys),
            Err(Error::BadPasswordOrTampered) if attempt + 1 < MAX_UNLOCK_ATTEMPTS => {
                eprintln!("✗ Wrong password (or the vault header was modified).");
                if !insecure_test_mode() {
                    std::thread::sleep(Duration::from_secs(1 << attempt));
                }
            }
            Err(e) => return Err(e.into()),
        }
    }
    Err(Error::BadPasswordOrTampered.into())
}

/// Makes sure the public key can be trusted before a password-free write.
fn keys_for_write(
    v: &mut LockedVault,
    pins: &mut Pins,
    clock: &Clock,
) -> Result<Option<UnlockedVault>, CliError> {
    match v.pin_status().clone() {
        PinStatus::Match if v.header().write_mode == WriteMode::Easy => Ok(None),
        PinStatus::Match => Ok(Some(unlock(v, "write (strict mode)")?)),
        PinStatus::Unpinned => {
            eprintln!(
                "This device has not seen this vault before. Enter the password once so secretum\n\
                 can verify the vault and remember its fingerprint ({}).",
                v.fingerprint()
            );
            let keys = unlock(v, "verify this vault")?;
            keys.pin(v, pins, clock)?;
            eprintln!("✓ Fingerprint pinned in {}", pins.path().display());
            Ok((v.header().write_mode == WriteMode::Strict).then_some(keys))
        }
        PinStatus::Mismatch { expected, found } => {
            eprintln!(
                "⚠ WARNING: the vault does not match what this device remembers.\n  \
                 expected: {expected}\n  found:    {found}\n\
                 Someone may have replaced the vault's key so they can read new entries.\n\
                 Nothing was written. If you changed the vault yourself (e.g. rekey on another\n\
                 device), unlocking with your password will verify it and update the pin."
            );
            if !prompt::confirm("Verify with your password now?")? {
                return Err(Error::PinMismatch { expected, found }.into());
            }
            let keys = unlock(v, "verify this vault")?;
            keys.pin(v, pins, clock)?;
            eprintln!("✓ Vault verified; pin updated.");
            Ok((v.header().write_mode == WriteMode::Strict).then_some(keys))
        }
    }
}

pub fn default_action(ctx: &Ctx) -> CliResult {
    if !ctx.paths.vault.join("vault.json").exists() {
        eprintln!(
            "Welcome to secretum. No vault yet at {}.\nCreate one with:  secretum init",
            ctx.paths.vault.display()
        );
        return Ok(ExitCode::SUCCESS);
    }
    let (vault, pins) = ctx.open()?;
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(CliError::Usage(
            "the editor needs a terminal; use `secretum write` to seal text from a pipe".into(),
        ));
    }
    let _ = vault.cleanup_temp_files();
    secretum_tui::run(secretum_tui::Options {
        vault,
        pins,
        policy: ctx.cfg.unlock_policy(),
        day_start: ctx.cfg.day_start(),
        lock_on_focus_lost: ctx.cfg.security.lock_on_focus_lost,
    })?;
    Ok(ExitCode::SUCCESS)
}

pub fn init(ctx: &Ctx, hidden: bool, strict: bool) -> CliResult {
    let vault_dir = &ctx.paths.vault;
    if vault_dir.join("vault.json").exists() {
        return Err(Error::VaultExists(vault_dir.clone()).into());
    }
    eprintln!(
        "Creating a secretum vault in {}\n\n\
         Your entries will be encrypted with a key that only your password can unlock.\n\
         IMPORTANT: if you forget your password AND lose your recovery words, your diary\n\
         is gone forever. Nobody, including the authors, can recover it.\n",
        vault_dir.display()
    );
    let privacy_mode = if hidden {
        PrivacyMode::Hidden
    } else {
        PrivacyMode::Standard
    };
    let write_mode = if strict {
        WriteMode::Strict
    } else {
        WriteMode::Easy
    };
    eprintln!(
        "Privacy: {} ({})\nWriting: {} ({})\n",
        privacy_mode.as_str(),
        if hidden {
            "dates are hidden too"
        } else {
            "dates visible, content encrypted"
        },
        write_mode.as_str(),
        if strict {
            "password needed to write"
        } else {
            "write without password"
        },
    );

    let pw = prompt::new_password("SECRETUM_TEST_PASSWORD")?;
    eprintln!("Measuring this computer's speed to tune the key derivation…");
    let kdf = kdf::calibrate(KDF_TARGET);
    let mut pins = Pins::load(ctx.paths.pins())?;
    let (vault, phrase) = LockedVault::create(
        vault_dir,
        &mut pins,
        &pw,
        CreateOptions {
            privacy_mode,
            write_mode,
            kdf,
        },
        &ctx.clock(),
    )?;
    drop(pw);

    show_recovery_phrase(&phrase)?;
    eprintln!(
        "\n✓ Vault created.\n  Fingerprint: {}\n  Compare this code when you open the vault on another device.\n\n\
         Next: run `secretum` to open your diary.",
        vault.fingerprint()
    );
    Ok(ExitCode::SUCCESS)
}

fn show_recovery_phrase(phrase: &RecoveryPhrase) -> Result<(), CliError> {
    let words = phrase.words();
    eprintln!(
        "\nRECOVERY WORDS. Write these 24 words on paper and keep them safe.\n\
         Do not take a screenshot or store them digitally. They will not be shown again.\n"
    );
    for row in 0..6 {
        let line: Vec<String> = (0..4)
            .map(|col| row + col * 6)
            .map(|i| format!("{:>2}. {:<10}", i + 1, words[i]))
            .collect();
        eprintln!("   {}", line.join("  "));
    }
    if insecure_test_mode() {
        return Ok(());
    }
    eprintln!();
    let mut asked = Vec::new();
    while asked.len() < 3 {
        let i = random_below(24).map_err(CliError::Core)? as usize;
        if !asked.contains(&i) {
            asked.push(i);
        }
    }
    asked.sort_unstable();
    prompt::line("Press Enter once you have written them down…")?;
    // Push the words out of the visible screen area before checking.
    eprint!("\x1b[2J\x1b[H");
    for i in asked {
        loop {
            let answer = prompt::line(&format!("Word #{}: ", i + 1))?;
            if answer.eq_ignore_ascii_case(&words[i]) {
                break;
            }
            eprintln!("✗ That is not word #{}. Check your paper.", i + 1);
        }
    }
    eprintln!("✓ Recovery words confirmed.");
    Ok(())
}

pub fn write(ctx: &Ctx, mood: Option<u8>, tags: Vec<String>, date: Option<String>) -> CliResult {
    let (mut v, mut pins) = ctx.open()?;
    let clock = ctx.clock();
    let day = match date {
        None => None,
        Some(s) => {
            let d: Day = s.parse().map_err(CliError::Usage)?;
            if d > clock.day || clock.day.0 - d.0 > MAX_BACKDATE_DAYS {
                return Err(CliError::Usage(format!(
                    "--date must be between {} and today",
                    Day(clock.day.0.saturating_sub(MAX_BACKDATE_DAYS))
                )));
            }
            Some(d)
        }
    };
    let keys = keys_for_write(&mut v, &mut pins, &clock)?;

    let stdin = io::stdin();
    if stdin.is_terminal() {
        eprintln!("Write your entry. Finish with Ctrl+D on an empty line (Ctrl+C cancels).");
    }
    let mut text = Zeroizing::new(String::new());
    stdin.lock().read_to_string(&mut text)?;
    if text.trim().is_empty() {
        return Err(CliError::Usage("nothing to write".into()));
    }
    let entry = NewEntry {
        text,
        mood,
        tags,
        day,
    };
    v.seal_entry(&entry, &clock, keys.as_ref())?;
    eprintln!("✓ Sealed. Only your password can open it.");
    Ok(ExitCode::SUCCESS)
}

fn parse_when(when: &str, today: Day) -> Result<Vec<Day>, CliError> {
    let one = |s: &str| -> Result<Day, CliError> {
        match s {
            "today" => Ok(today),
            "yesterday" => today
                .prev()
                .ok_or_else(|| CliError::Usage("no yesterday".into())),
            s => s.parse().map_err(CliError::Usage),
        }
    };
    let (from, to) = match when.split_once("..") {
        Some((a, b)) => (one(a)?, one(b)?),
        None => (one(when)?, one(when)?),
    };
    if from > to || to.0 - from.0 >= MAX_READ_RANGE {
        return Err(CliError::Usage(format!(
            "range must go forward and cover at most {MAX_READ_RANGE} days; use export for more"
        )));
    }
    Ok((from.0..=to.0).map(Day).collect())
}

pub fn read(ctx: &Ctx, when: &str, yes: bool) -> CliResult {
    let days = parse_when(when, ctx.clock().day)?;
    if !io::stdout().is_terminal() && !yes {
        return Err(CliError::Usage(
            "refusing to write decrypted text to a pipe or file; pass --yes if you really want to"
                .into(),
        ));
    }
    let (v, _) = ctx.open()?;
    // In standard mode, skip the password entirely when there is nothing to read.
    if let Ok(index) = v.list_days()
        && days.iter().all(|d| !index.contains_key(d))
    {
        eprintln!("No entries for {when}.");
        return Ok(ExitCode::SUCCESS);
    }
    let keys = unlock(&v, "read")?;
    let mut out = Zeroizing::new(String::new());
    let mut unverified = false;
    let mut problems = false;
    for day in days {
        let view = keys.read_day(&v, day)?;
        if view.segments.is_empty() && view.problems.is_empty() && when.contains("..") {
            continue;
        }
        unverified |= view
            .segments
            .iter()
            .any(|s| s.verification == Verification::Unverified);
        problems |= !view.problems.is_empty()
            || view
                .segments
                .iter()
                .any(|s| s.verification == Verification::BadAttestation);
        if !out.is_empty() {
            out.push('\n');
        }
        render::day_view(&view, &mut out);
    }
    drop(keys);
    print!("{}", out.as_str());
    if unverified {
        eprintln!(
            "\n✱ Unverified entries were written without the password. Open the day in\n  \
             `secretum` (Ctrl+T, Enter), select it with Tab and press o to sign it.\n  \
             Anything you did not write should be deleted with x in that same view."
        );
    }
    Ok(if problems {
        ExitCode::from(22)
    } else {
        ExitCode::SUCCESS
    })
}

pub fn list(ctx: &Ctx, month: Option<String>) -> CliResult {
    let (v, _) = ctx.open()?;
    let today = ctx.clock().day;
    let days: BTreeMap<Day, usize> = match v.list_days() {
        Ok(d) => d,
        Err(Error::NeedsUnlock) => {
            eprintln!("This vault hides dates; the password is needed to list them.");
            unlock(&v, "list days")?.list_days(&v)?
        }
        Err(e) => return Err(e.into()),
    };
    let filter = match month.as_deref() {
        None => None,
        Some(m) => {
            let (y, mo) = m
                .split_once('-')
                .and_then(|(y, mo)| Some((y.parse::<i32>().ok()?, mo.parse::<u8>().ok()?)))
                .filter(|(_, mo)| (1..=12).contains(mo))
                .ok_or_else(|| CliError::Usage(format!("invalid month {m:?}, expected YYYY-MM")))?;
            Some((y, mo))
        }
    };
    let mut current_month = None;
    let mut shown = 0;
    for (day, count) in &days {
        let (y, m, _) = day.ymd();
        if filter.is_some_and(|f| f != (y, m)) {
            continue;
        }
        if current_month != Some((y, m)) {
            println!(
                "{}{} {y}",
                if current_month.is_some() { "\n" } else { "" },
                render::month_name(m)
            );
            current_month = Some((y, m));
        }
        println!(
            "  {day}  {:<9}  {count} {}",
            render::long_date(*day).split(',').next().unwrap_or(""),
            if *count == 1 { "entry" } else { "entries" }
        );
        shown += 1;
    }
    if shown == 0 {
        println!("No entries yet.");
    }
    let streak = current_streak(&days, today);
    println!("\n{} days written · current streak: {streak}", days.len());
    Ok(ExitCode::SUCCESS)
}

/// Consecutive days with entries ending today, or yesterday if today is still empty.
fn current_streak(days: &BTreeMap<Day, usize>, today: Day) -> u32 {
    let mut d = if days.contains_key(&today) {
        Some(today)
    } else {
        today.prev()
    };
    let mut n = 0;
    while let Some(day) = d.filter(|x| days.contains_key(x)) {
        n += 1;
        d = day.prev();
    }
    n
}

pub fn passwd(ctx: &Ctx) -> CliResult {
    let (mut v, _) = ctx.open()?;
    let keys = unlock(&v, "unlock (current password)")?;
    let new_pw = prompt::new_password("SECRETUM_TEST_NEW_PASSWORD")?;
    eprintln!("Re-tuning key derivation for this computer…");
    keys.change_password(&mut v, &new_pw, kdf::calibrate(KDF_TARGET))?;
    eprintln!(
        "✓ Password changed. Your entries were not touched.\n\n\
         ⚠ Old copies of vault.json (backups, sync history) still open with the OLD password.\n  \
         If you changed it because it leaked, rotating the key (`secretum rekey`, not\n  \
         implemented yet: https://github.com/alitalhq/secretum/issues/17) is the real fix."
    );
    Ok(ExitCode::SUCCESS)
}

pub fn recover(ctx: &Ctx) -> CliResult {
    let (mut v, mut pins) = ctx.open()?;
    let words = prompt::recovery_phrase()?;
    let keys = v.unlock_with_recovery(&words)?;
    drop(words);
    eprintln!("✓ Recovery words accepted. Choose a new password.");
    let new_pw = prompt::new_password("SECRETUM_TEST_NEW_PASSWORD")?;
    eprintln!("Re-tuning key derivation for this computer…");
    keys.change_password(&mut v, &new_pw, kdf::calibrate(KDF_TARGET))?;
    keys.pin(&mut v, &mut pins, &ctx.clock())?;
    eprintln!("✓ New password set. Your recovery words stay the same.");
    Ok(ExitCode::SUCCESS)
}

pub fn verify(ctx: &Ctx) -> CliResult {
    let (v, _) = ctx.open()?;
    let (n, problems) = v.verify_structure()?;
    println!("vault.json      ok (format v{})", v.header().version);
    println!("fingerprint     {}", v.fingerprint());
    println!(
        "pin             {}",
        match v.pin_status() {
            PinStatus::Match => "ok".to_string(),
            PinStatus::Unpinned => "not pinned on this device".to_string(),
            PinStatus::Mismatch { expected, found } =>
                format!("MISMATCH (expected {expected}, found {found})"),
        }
    );
    println!("segments        {n} checked, {} problem(s)", problems.len());
    for (path, e) in &problems {
        println!("  ⚠ {path}: {e}");
    }
    if !problems.is_empty() {
        println!("\nNothing was deleted. Inspect or back up these files before removing them.");
    }
    let bad = !problems.is_empty() || matches!(v.pin_status(), PinStatus::Mismatch { .. });
    Ok(if bad {
        ExitCode::from(22)
    } else {
        ExitCode::SUCCESS
    })
}

pub fn fingerprint(ctx: &Ctx) -> CliResult {
    let (v, _) = ctx.open()?;
    println!("{}", v.fingerprint());
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_when_forms() {
        let today: Day = "2026-09-28".parse().unwrap();
        assert_eq!(parse_when("today", today).unwrap(), [today]);
        assert_eq!(
            parse_when("yesterday", today).unwrap(),
            [today.prev().unwrap()]
        );
        assert_eq!(
            parse_when("2026-09-01..2026-09-03", today).unwrap().len(),
            3
        );
        assert!(parse_when("2026-09-03..2026-09-01", today).is_err());
        assert!(parse_when("2026-01-01..2026-09-01", today).is_err());
        assert!(parse_when("bogus", today).is_err());
    }

    #[test]
    fn streak() {
        let d = |s: &str| s.parse::<Day>().unwrap();
        let days: BTreeMap<Day, usize> = ["2026-09-25", "2026-09-26", "2026-09-27"]
            .iter()
            .map(|s| (d(s), 1))
            .collect();
        assert_eq!(current_streak(&days, d("2026-09-28")), 3);
        assert_eq!(current_streak(&days, d("2026-09-27")), 3);
        assert_eq!(current_streak(&days, d("2026-09-30")), 0);
    }
}

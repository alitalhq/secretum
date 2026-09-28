//! Behavioural tests of the TUI state machine, rendered to ratatui's `TestBackend`.

use std::time::{Duration, Instant};

use ratatui::Terminal;
use ratatui::backend::TestBackend;
use ratatui::crossterm::event::{Event, KeyCode, KeyEvent, KeyModifiers};
use secretum_core::crypto::kdf::TEST_PARAMS;
use secretum_core::crypto::secret::Password;
use secretum_core::day::DayStart;
use secretum_core::format::{PrivacyMode, WriteMode};
use secretum_core::pins::Pins;
use secretum_core::session::UnlockPolicy;
use secretum_core::vault::{Clock, CreateOptions, LockedVault};

use crate::Options;
use crate::app::{App, Screen};

const PW: &str = "tidal-orbit-velvet-quarry-lantern-spruce";

struct Harness {
    _tmp: tempfile::TempDir,
    app: App,
}

fn harness(policy: UnlockPolicy, privacy_mode: PrivacyMode) -> Harness {
    let tmp = tempfile::tempdir().unwrap();
    let vault_dir = tmp.path().join("vault");
    let mut pins = Pins::load(tmp.path().join("pins.toml")).unwrap();
    let opts = CreateOptions {
        privacy_mode,
        write_mode: WriteMode::Easy,
        kdf: TEST_PARAMS,
    };
    let clock = Clock::now(DayStart::default());
    let (vault, _) =
        LockedVault::create(&vault_dir, &mut pins, &Password::new(PW), opts, &clock).unwrap();
    let app = App::new(Options {
        vault,
        pins,
        policy,
        day_start: DayStart::default(),
        lock_on_focus_lost: false,
    });
    Harness { _tmp: tmp, app }
}

fn key(app: &mut App, code: KeyCode) {
    app.on_event(Event::Key(KeyEvent::new(code, KeyModifiers::NONE)));
}

fn ctrl(app: &mut App, c: char) {
    app.on_event(Event::Key(KeyEvent::new(
        KeyCode::Char(c),
        KeyModifiers::CONTROL,
    )));
}

fn type_text(app: &mut App, text: &str) {
    for ch in text.chars() {
        key(app, KeyCode::Char(ch));
    }
}

fn enter_password(app: &mut App, pw: &str) {
    type_text(app, pw);
    key(app, KeyCode::Enter);
    let deadline = Instant::now() + Duration::from_secs(10);
    app.on_tick();
    while app.unlocking() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(5));
        app.on_tick();
    }
}

fn screen(app: &mut App) -> String {
    let mut t = Terminal::new(TestBackend::new(100, 30)).unwrap();
    t.draw(|f| crate::ui::draw(f, app)).unwrap();
    let buf = t.backend().buffer().clone();
    let mut out = String::new();
    for y in 0..buf.area.height {
        for x in 0..buf.area.width {
            out.push_str(buf[(x, y)].symbol());
        }
        out.push('\n');
    }
    out
}

fn seal(app: &mut App, text: &str) {
    type_text(app, text);
    ctrl(app, 's');
}

#[test]
fn seal_without_password_then_read_with_password() {
    let mut h = harness(UnlockPolicy::default(), PrivacyMode::Standard);
    let app = &mut h.app;
    seal(app, "Bugun sunumu bitirdim");
    let s = screen(app);
    assert!(s.contains("1 sealed today"), "{s}");
    assert!(s.contains("Sealed"), "{s}");
    assert!(
        !s.contains("sunumu"),
        "text must leave the screen after sealing:\n{s}"
    );

    ctrl(app, 'r');
    let s = screen(app);
    assert!(s.contains("Password:"), "{s}");
    enter_password(app, PW);
    let s = screen(app);
    assert!(matches!(app.screen, Screen::Reader(_)));
    assert!(s.contains("Bugun sunumu bitirdim"), "{s}");
    assert!(s.contains("🔓"), "{s}");
    assert!(s.contains("unverified"), "{s}");
}

#[test]
fn wrong_password_shows_error_and_keeps_locked() {
    let mut h = harness(UnlockPolicy::default(), PrivacyMode::Standard);
    let app = &mut h.app;
    seal(app, "hush-hush");
    ctrl(app, 'r');
    enter_password(app, "nope");
    let s = screen(app);
    assert!(s.contains("Wrong password"), "{s}");
    assert!(!s.contains("hush-hush"), "{s}");
    assert!(matches!(app.screen, Screen::Today));
}

#[test]
fn panic_lock_wipes_reader() {
    let mut h = harness(UnlockPolicy::default(), PrivacyMode::Standard);
    let app = &mut h.app;
    seal(app, "very private");
    ctrl(app, 'r');
    enter_password(app, PW);
    assert!(screen(app).contains("very private"));
    key(app, KeyCode::F(12));
    let s = screen(app);
    assert!(!s.contains("very private"), "{s}");
    assert!(s.contains("locked"), "{s}");
    // Reading again needs the password.
    ctrl(app, 'r');
    assert!(screen(app).contains("Password:"));
}

#[test]
fn session_reuses_password_until_it_expires() {
    let policy = UnlockPolicy::Session {
        ttl: Duration::from_millis(600),
        idle: Duration::from_millis(600),
    };
    let mut h = harness(policy, PrivacyMode::Standard);
    let app = &mut h.app;
    seal(app, "first");
    ctrl(app, 'r');
    enter_password(app, PW);
    assert!(matches!(app.screen, Screen::Reader(_)));
    // Back and open again: no password while the session is open.
    key(app, KeyCode::Esc);
    key(app, KeyCode::Enter);
    assert!(matches!(app.screen, Screen::Reader(_)), "{}", screen(app));
    assert!(app.modal.is_none());

    std::thread::sleep(Duration::from_millis(700));
    app.on_tick();
    let s = screen(app);
    assert!(matches!(app.screen, Screen::Calendar(_)), "{s}");
    assert!(!s.contains("first"), "{s}");
    assert!(s.contains("Session closed"), "{s}");
}

#[test]
fn per_entry_policy_asks_every_time() {
    let mut h = harness(UnlockPolicy::PerEntry, PrivacyMode::Standard);
    let app = &mut h.app;
    seal(app, "x");
    ctrl(app, 'r');
    enter_password(app, PW);
    assert!(matches!(app.screen, Screen::Reader(_)));
    key(app, KeyCode::Esc);
    key(app, KeyCode::Enter);
    assert!(app.modal.is_some(), "password must be asked again");
}

#[test]
fn hidden_mode_calendar_needs_password() {
    let mut h = harness(UnlockPolicy::default(), PrivacyMode::Hidden);
    let app = &mut h.app;
    seal(app, "hidden entry");
    ctrl(app, 't');
    assert!(app.modal.is_some(), "calendar should ask for the password");
    enter_password(app, PW);
    let s = screen(app);
    assert!(s.contains("●"), "{s}");
    key(app, KeyCode::F(12));
    ctrl(app, 't');
    assert!(app.modal.is_some());
}

#[test]
fn confirm_unverified_entry_in_reader() {
    let mut h = harness(UnlockPolicy::default(), PrivacyMode::Standard);
    let app = &mut h.app;
    seal(app, "mine");
    ctrl(app, 'r');
    enter_password(app, PW);
    key(app, KeyCode::Char('o'));
    let s = screen(app);
    assert!(s.contains("confirmed"), "{s}");
    assert!(s.contains("✓"), "{s}");
    assert!(!s.contains("unverified"), "{s}");
}

#[test]
fn quit_with_unsealed_text_asks_first() {
    let mut h = harness(UnlockPolicy::default(), PrivacyMode::Standard);
    let app = &mut h.app;
    type_text(app, "draft");
    ctrl(app, 'q');
    assert!(!app.should_quit());
    assert!(screen(app).contains("unsealed text"));
    key(app, KeyCode::Char('y'));
    assert!(app.should_quit());
}

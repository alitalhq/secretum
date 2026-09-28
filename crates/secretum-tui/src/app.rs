//! Application state and event handling.
//!
//! Invariant: `UnlockedVault` is stored only inside `self.session`. Decrypted text
//! (`DayView`) lives only in `Screen::Reader` and is dropped, and thereby zeroized, when the
//! reader closes or the session expires.

use std::collections::BTreeMap;
use std::sync::mpsc::{self, Receiver, TryRecvError};
use std::time::{Duration, Instant};

use ratatui::crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::style::{Color, Modifier, Style};
use ratatui_textarea::{Input, TextArea, WrapMode};
use secretum_core::crypto::secret::Password;
use secretum_core::day::{DayStart, days_in_month};
use secretum_core::format::{PrivacyMode, WriteMode};
use secretum_core::pins::{PinStatus, Pins};
use secretum_core::session::{Session, UnlockPolicy};
use secretum_core::vault::{Clock, DayView, LockedVault, NewEntry, UnlockedVault, Verification};
use secretum_core::{Day, Error};
use zeroize::{Zeroize, Zeroizing};

use crate::{Options, prompts};

const MAX_PASSWORD_CHARS: usize = 256;
const TOAST_TTL: Duration = Duration::from_secs(4);

pub enum Screen {
    Today,
    Calendar(CalendarState),
    Reader(ReaderState),
}

pub struct CalendarState {
    pub cursor: Day,
}

pub struct ReaderState {
    pub view: DayView,
    pub selected: usize,
    pub scroll: u16,
}

pub enum Modal {
    Password(PasswordPrompt),
    ConfirmQuit,
    ConfirmDelete,
    Help,
}

pub struct PasswordPrompt {
    pub buf: Zeroizing<String>,
    pub action: Action,
    pub error: Option<String>,
    pub attempts: u32,
    pub not_before: Instant,
}

impl PasswordPrompt {
    fn new(action: Action) -> Self {
        Self {
            buf: Zeroizing::new(String::with_capacity(MAX_PASSWORD_CHARS * 4)),
            action,
            error: None,
            attempts: 0,
            not_before: Instant::now(),
        }
    }
}

/// What to do once the vault is unlocked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    ReadDay(Day),
    Seal,
    RevealCalendar,
    Attest,
}

impl Action {
    pub fn title(self) -> String {
        match self {
            Action::ReadDay(d) => format!("Open {d}"),
            Action::Seal => "Seal (password needed to write)".into(),
            Action::RevealCalendar => "Show the calendar".into(),
            Action::Attest => "Confirm entry".into(),
        }
    }
}

struct UnlockJob {
    rx: Receiver<Result<UnlockedVault, Error>>,
    action: Action,
    attempts: u32,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ToastKind {
    Info,
    Success,
    Warning,
}

pub struct Toast {
    pub text: String,
    pub kind: ToastKind,
    at: Instant,
}

pub struct App {
    vault: LockedVault,
    pins: Pins,
    session: Session,
    session_was_open: bool,
    day_start: DayStart,
    lock_on_focus_lost: bool,
    pub screen: Screen,
    pub modal: Option<Modal>,
    pub editor: TextArea<'static>,
    pub mood: Option<u8>,
    pub toast: Option<Toast>,
    unlock_job: Option<UnlockJob>,
    /// Days with entries. Always known in standard mode; in hidden mode only while unlocked.
    index: Option<BTreeMap<Day, usize>>,
    pub today: Day,
    quit: bool,
}

impl App {
    pub fn new(opts: Options) -> Self {
        let today = Day::today(opts.day_start);
        let mut app = Self {
            index: opts.vault.list_days().ok(),
            vault: opts.vault,
            pins: opts.pins,
            session: Session::locked(opts.policy),
            session_was_open: false,
            day_start: opts.day_start,
            lock_on_focus_lost: opts.lock_on_focus_lost,
            screen: Screen::Today,
            modal: None,
            editor: new_editor(today),
            mood: None,
            toast: None,
            unlock_job: None,
            today,
            quit: false,
        };
        match app.vault.pin_status() {
            PinStatus::Match => {}
            PinStatus::Unpinned => app.info(
                ToastKind::Warning,
                "New device for this vault: sealing will ask for the password once.",
            ),
            PinStatus::Mismatch { .. } => app.info(
                ToastKind::Warning,
                "⚠ Vault key differs from the pinned one! Nothing is written without the password.",
            ),
        }
        app
    }

    pub fn should_quit(&self) -> bool {
        self.quit
    }

    // ----- read-only accessors for the UI -----

    pub fn vault(&self) -> &LockedVault {
        &self.vault
    }

    pub fn index(&self) -> Option<&BTreeMap<Day, usize>> {
        self.index.as_ref()
    }

    pub fn session_remaining(&self) -> Option<Duration> {
        self.session.remaining(Instant::now())
    }

    pub fn policy(&self) -> UnlockPolicy {
        self.session.policy()
    }

    pub fn unlocking(&self) -> bool {
        self.unlock_job.is_some()
    }

    pub fn streak(&self) -> u32 {
        let Some(idx) = &self.index else { return 0 };
        let mut d = if idx.contains_key(&self.today) {
            Some(self.today)
        } else {
            self.today.prev()
        };
        let mut n = 0;
        while let Some(day) = d.filter(|x| idx.contains_key(x)) {
            n += 1;
            d = day.prev();
        }
        n
    }

    fn info(&mut self, kind: ToastKind, text: impl Into<String>) {
        self.toast = Some(Toast {
            text: text.into(),
            kind,
            at: Instant::now(),
        });
    }

    fn clock(&self) -> Clock {
        Clock::now(self.day_start)
    }

    // ----- events -----

    pub fn on_tick(&mut self) {
        let now = Instant::now();
        if self
            .toast
            .as_ref()
            .is_some_and(|t| now.duration_since(t.at) > TOAST_TTL)
        {
            self.toast = None;
        }
        self.poll_unlock_job();
        let open = self.session.is_open(now);
        if self.session_was_open && !open {
            self.on_session_closed("🔒 Session closed. Your diary is locked again.");
        }
        self.session_was_open = open;
        let today = Day::today(self.day_start);
        if today != self.today {
            self.today = today;
        }
    }

    pub fn on_event(&mut self, event: Event) {
        self.session.touch(Instant::now());
        match event {
            Event::Key(key) if key.kind != KeyEventKind::Release => self.on_key(key),
            Event::Paste(text) => self.on_paste(text),
            Event::FocusLost if self.lock_on_focus_lost => self.panic_lock(),
            _ => {}
        }
    }

    fn on_paste(&mut self, mut text: String) {
        match (&mut self.modal, &self.screen) {
            (Some(Modal::Password(p)), _) => {
                let room = MAX_PASSWORD_CHARS.saturating_sub(p.buf.chars().count());
                p.buf
                    .extend(text.trim_end_matches(['\r', '\n']).chars().take(room));
            }
            (None, Screen::Today) => {
                self.editor.insert_str(&text);
            }
            _ => {}
        }
        text.zeroize();
    }

    fn on_key(&mut self, key: KeyEvent) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        // Global keys, valid everywhere.
        if key.code == KeyCode::F(12) {
            return self.panic_lock();
        }
        if ctrl
            && matches!(key.code, KeyCode::Char('q') | KeyCode::Char('c'))
            && self.modal.is_none()
        {
            return self.request_quit();
        }
        if let Some(modal) = self.modal.take() {
            return self.on_modal_key(modal, key);
        }
        match &self.screen {
            Screen::Today => self.on_today_key(key),
            Screen::Calendar(_) => self.on_calendar_key(key),
            Screen::Reader(_) => self.on_reader_key(key),
        }
    }

    fn request_quit(&mut self) {
        if self.editor.is_empty() {
            self.quit = true;
        } else {
            self.modal = Some(Modal::ConfirmQuit);
        }
    }

    /// F12: drop the keys and every decrypted view immediately.
    fn panic_lock(&mut self) {
        self.modal = None;
        self.unlock_job = None;
        self.session.lock();
        self.session_was_open = false;
        self.drop_secrets();
        self.screen = Screen::Today;
        self.info(ToastKind::Info, "🔒 Locked.");
    }

    fn on_session_closed(&mut self, msg: &str) {
        self.drop_secrets();
        if let Screen::Reader(r) = &self.screen {
            let cursor = r.view.day;
            self.screen = Screen::Calendar(CalendarState { cursor });
        }
        self.info(ToastKind::Info, msg);
    }

    fn drop_secrets(&mut self) {
        if let Screen::Reader(r) = &self.screen {
            self.screen = Screen::Calendar(CalendarState { cursor: r.view.day });
        }
        if self.vault.header().privacy_mode == PrivacyMode::Hidden {
            self.index = None;
        }
    }

    // ----- today / editor -----

    fn on_today_key(&mut self, key: KeyEvent) {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        match key.code {
            KeyCode::Char('s') if ctrl => self.seal(),
            KeyCode::Char('t') if ctrl => self.open_calendar(self.today),
            KeyCode::Char('r') if ctrl => self.open_day(self.today),
            KeyCode::Char('p') if ctrl => {
                self.mood = match self.mood {
                    None => Some(1),
                    Some(5) => None,
                    Some(m) => Some(m + 1),
                };
            }
            KeyCode::Char('z') if ctrl => {
                self.editor.undo();
            }
            KeyCode::Char('y') if ctrl => {
                self.editor.redo();
            }
            KeyCode::F(1) => self.modal = Some(Modal::Help),
            _ => {
                self.editor.input(Input::from(key));
            }
        }
    }

    fn seal(&mut self) {
        if self.editor.lines().iter().all(|l| l.trim().is_empty()) {
            return self.info(ToastKind::Info, "Nothing to seal yet.");
        }
        let needs_keys = self.vault.header().write_mode == WriteMode::Strict
            || *self.vault.pin_status() != PinStatus::Match;
        if needs_keys || self.session.is_open(Instant::now()) {
            // With an open session the entry is also attested (✓ verified).
            self.request(Action::Seal);
        } else if let Some(err) = self.do_seal(None) {
            self.info(ToastKind::Warning, err);
        } else {
            self.info(
                ToastKind::Success,
                "✓ Sealed. Only your password can open it.",
            );
        }
    }

    fn do_seal(&mut self, keys: Option<&UnlockedVault>) -> Option<String> {
        let entry = NewEntry {
            text: take_editor_text(&mut self.editor, self.today),
            mood: self.mood,
            tags: Vec::new(),
            day: None,
        };
        match self.vault.seal_entry(&entry, &self.clock(), keys) {
            Ok(_) => {
                self.mood = None;
                if let Ok(idx) = self.vault.list_days() {
                    self.index = Some(idx);
                } else if let Some(idx) = &mut self.index {
                    *idx.entry(self.today).or_insert(0) += 1;
                }
                None
            }
            Err(e) => {
                // Put the text back so nothing is lost.
                self.editor = new_editor(self.today);
                self.editor.insert_str(entry.text.as_str());
                Some(format!("✗ Could not seal: {e}"))
            }
        }
    }

    // ----- calendar -----

    fn open_calendar(&mut self, cursor: Day) {
        self.screen = Screen::Calendar(CalendarState { cursor });
        if self.index.is_none() && !self.session.is_open(Instant::now()) {
            self.request(Action::RevealCalendar);
        } else if self.index.is_none() {
            self.perform(Action::RevealCalendar);
        }
    }

    fn on_calendar_key(&mut self, key: KeyEvent) {
        let Screen::Calendar(cal) = &mut self.screen else {
            return;
        };
        let c = cal.cursor;
        let (y, m, d) = c.ymd();
        let new = match key.code {
            KeyCode::Left | KeyCode::Char('h') => c.prev(),
            KeyCode::Right | KeyCode::Char('l') => Some(c.next()),
            KeyCode::Up | KeyCode::Char('k') => c.0.checked_sub(7).map(Day),
            KeyCode::Down | KeyCode::Char('j') => Some(Day(c.0 + 7)),
            KeyCode::Char('[') => {
                let (py, pm) = if m == 1 { (y - 1, 12) } else { (y, m - 1) };
                Day::from_ymd(py, pm, d.min(days_in_month(py, pm)))
            }
            KeyCode::Char(']') => {
                let (ny, nm) = if m == 12 { (y + 1, 1) } else { (y, m + 1) };
                Day::from_ymd(ny, nm, d.min(days_in_month(ny, nm)))
            }
            KeyCode::Char('t') => Some(self.today),
            KeyCode::Enter => {
                self.open_day(c);
                return;
            }
            KeyCode::Char('u') if self.index.is_none() => {
                self.request(Action::RevealCalendar);
                return;
            }
            KeyCode::Esc | KeyCode::Char('q') => {
                self.screen = Screen::Today;
                return;
            }
            KeyCode::F(1) | KeyCode::Char('?') => {
                self.modal = Some(Modal::Help);
                return;
            }
            _ => None,
        };
        if let Some(day) = new {
            cal.cursor = day;
        }
    }

    fn open_day(&mut self, day: Day) {
        if let Some(idx) = &self.index
            && !idx.contains_key(&day)
        {
            return self.info(ToastKind::Info, format!("No entries on {day}."));
        }
        self.request(Action::ReadDay(day));
    }

    // ----- reader -----

    fn on_reader_key(&mut self, key: KeyEvent) {
        let Screen::Reader(r) = &mut self.screen else {
            return;
        };
        let count = r.view.segments.len();
        match key.code {
            KeyCode::Esc | KeyCode::Char('q') => {
                let cursor = r.view.day;
                self.screen = Screen::Calendar(CalendarState { cursor });
            }
            KeyCode::Down | KeyCode::Char('j') => r.scroll = r.scroll.saturating_add(1),
            KeyCode::Up | KeyCode::Char('k') => r.scroll = r.scroll.saturating_sub(1),
            KeyCode::PageDown | KeyCode::Char(' ') => r.scroll = r.scroll.saturating_add(10),
            KeyCode::PageUp => r.scroll = r.scroll.saturating_sub(10),
            KeyCode::Tab if count > 0 => r.selected = (r.selected + 1) % count,
            KeyCode::BackTab if count > 0 => r.selected = (r.selected + count - 1) % count,
            KeyCode::Left | KeyCode::Right => {
                let day = r.view.day;
                let target = self.index.as_ref().and_then(|idx| {
                    if key.code == KeyCode::Left {
                        idx.range(..day).next_back().map(|(d, _)| *d)
                    } else {
                        idx.range(day.next()..).next().map(|(d, _)| *d)
                    }
                });
                match target {
                    Some(d) => self.request(Action::ReadDay(d)),
                    None => self.info(ToastKind::Info, "No more written days in that direction."),
                }
            }
            KeyCode::Char('o') => {
                let unverified = r
                    .view
                    .segments
                    .get(r.selected)
                    .is_some_and(|s| s.verification == Verification::Unverified);
                if unverified {
                    self.request(Action::Attest);
                } else {
                    self.info(
                        ToastKind::Info,
                        "Select an ✱ unverified entry (Tab) to confirm it.",
                    );
                }
            }
            KeyCode::Char('x') if count > 0 => self.modal = Some(Modal::ConfirmDelete),
            KeyCode::F(1) | KeyCode::Char('?') => self.modal = Some(Modal::Help),
            _ => {}
        }
    }

    // ----- modals -----

    fn on_modal_key(&mut self, modal: Modal, key: KeyEvent) {
        match modal {
            Modal::Help => {} // any key closes
            Modal::ConfirmQuit => match key.code {
                KeyCode::Char('y') => self.quit = true,
                KeyCode::Char('s') => {
                    self.seal();
                    if self.editor.is_empty() && self.modal.is_none() {
                        self.quit = true;
                    }
                }
                _ => {}
            },
            Modal::ConfirmDelete => {
                if key.code == KeyCode::Char('y') {
                    self.delete_selected();
                }
            }
            Modal::Password(mut p) => {
                let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
                match key.code {
                    KeyCode::Esc => return,
                    KeyCode::Enter if Instant::now() < p.not_before => {
                        p.error = Some("Please wait a moment before trying again.".into());
                    }
                    KeyCode::Enter if !p.buf.is_empty() => return self.start_unlock(p),
                    KeyCode::Backspace => {
                        p.buf.pop();
                    }
                    KeyCode::Char('u') if ctrl => p.buf.zeroize(),
                    KeyCode::Char(ch) if !ctrl && p.buf.chars().count() < MAX_PASSWORD_CHARS => {
                        p.buf.push(ch);
                    }
                    _ => {}
                }
                self.modal = Some(Modal::Password(p));
            }
        }
    }

    fn delete_selected(&mut self) {
        let Screen::Reader(r) = &mut self.screen else {
            return;
        };
        let Some(seg) = r.view.segments.get(r.selected) else {
            return;
        };
        match self.vault.delete_segment(seg) {
            Ok(()) => {
                r.view.segments.remove(r.selected);
                r.selected = r.selected.saturating_sub(1);
                if let Ok(idx) = self.vault.list_days() {
                    self.index = Some(idx);
                }
                self.info(ToastKind::Success, "Entry deleted.");
            }
            Err(e) => self.info(ToastKind::Warning, format!("✗ Could not delete: {e}")),
        }
    }

    // ----- unlocking -----

    /// Performs `action` now if the session is open, otherwise asks for the password first.
    fn request(&mut self, action: Action) {
        if self.session.is_open(Instant::now()) {
            self.perform(action);
        } else {
            self.modal = Some(Modal::Password(PasswordPrompt::new(action)));
        }
    }

    fn start_unlock(&mut self, mut prompt: PasswordPrompt) {
        let pw = Password::new(&prompt.buf);
        prompt.buf.zeroize();
        let vault = self.vault.clone();
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(vault.unlock(&pw));
        });
        self.unlock_job = Some(UnlockJob {
            rx,
            action: prompt.action,
            attempts: prompt.attempts,
        });
    }

    fn poll_unlock_job(&mut self) {
        let Some(job) = &self.unlock_job else { return };
        let result = match job.rx.try_recv() {
            Ok(r) => r,
            Err(TryRecvError::Empty) => return,
            Err(TryRecvError::Disconnected) => Err(Error::BadPasswordOrTampered),
        };
        let Some(job) = self.unlock_job.take() else {
            return;
        };
        match result {
            Ok(keys) => {
                if *self.vault.pin_status() != PinStatus::Match {
                    let clock = self.clock();
                    match keys.pin(&mut self.vault, &mut self.pins, &clock) {
                        Ok(()) => self.info(
                            ToastKind::Success,
                            "✓ Vault verified and pinned on this device.",
                        ),
                        Err(e) => self.info(ToastKind::Warning, format!("Could not save pin: {e}")),
                    }
                }
                self.session.open(keys, Instant::now());
                self.session_was_open = true;
                self.perform(job.action);
            }
            Err(e) => {
                let mut p = PasswordPrompt::new(job.action);
                p.attempts = job.attempts + 1;
                // Growing delay: slows someone at the keyboard.
                p.not_before = Instant::now() + Duration::from_secs(1 << p.attempts.min(5));
                p.error = Some(match e {
                    Error::BadPasswordOrTampered => "Wrong password.".into(),
                    e => e.to_string(),
                });
                self.modal = Some(Modal::Password(p));
            }
        }
    }

    /// Runs an action that needs the keys. The keys are borrowed from the session only for the
    /// duration of this call; under the strict per-entry policy the session locks right after.
    fn perform(&mut self, action: Action) {
        let now = Instant::now();
        let Some(keys) = self.session.keys(now) else {
            return self.request(action);
        };
        let mut toast: Option<(ToastKind, String)> = None;
        match action {
            Action::ReadDay(day) => match keys.read_day(&self.vault, day) {
                Ok(view) => {
                    if !view.problems.is_empty() {
                        toast = Some((
                            ToastKind::Warning,
                            format!("⚠ {} file(s) could not be read.", view.problems.len()),
                        ));
                    }
                    let selected = view
                        .segments
                        .iter()
                        .position(|s| s.verification != Verification::Verified)
                        .unwrap_or(0);
                    self.screen = Screen::Reader(ReaderState {
                        view,
                        selected,
                        scroll: 0,
                    });
                }
                Err(e) => toast = Some((ToastKind::Warning, format!("✗ {e}"))),
            },
            Action::RevealCalendar => match keys.list_days(&self.vault) {
                Ok(idx) => self.index = Some(idx),
                Err(e) => toast = Some((ToastKind::Warning, format!("✗ {e}"))),
            },
            Action::Seal => {
                let clock = Clock::now(self.day_start);
                let entry = NewEntry {
                    text: take_editor_text(&mut self.editor, self.today),
                    mood: self.mood,
                    tags: Vec::new(),
                    day: None,
                };
                match self.vault.seal_entry(&entry, &clock, Some(keys)) {
                    Ok(_) => {
                        self.mood = None;
                        match self.vault.list_days() {
                            Ok(idx) => self.index = Some(idx),
                            Err(_) => {
                                if let Ok(idx) = keys.list_days(&self.vault) {
                                    self.index = Some(idx);
                                }
                            }
                        }
                        toast = Some((
                            ToastKind::Success,
                            "✓ Sealed and signed. Good night.".into(),
                        ));
                    }
                    Err(e) => {
                        self.editor.insert_str(entry.text.as_str());
                        toast = Some((ToastKind::Warning, format!("✗ Could not seal: {e}")));
                    }
                }
            }
            Action::Attest => {
                if let Screen::Reader(r) = &mut self.screen
                    && let Some(seg) = r.view.segments.get(r.selected)
                {
                    let clock = Clock::now(self.day_start);
                    toast = Some(match keys.attest(&self.vault, seg, &clock) {
                        Ok(()) => match keys.read_day(&self.vault, r.view.day) {
                            Ok(view) => {
                                r.view = view;
                                (ToastKind::Success, "✓ Entry confirmed.".into())
                            }
                            Err(e) => (ToastKind::Warning, format!("✗ {e}")),
                        },
                        Err(e) => (ToastKind::Warning, format!("✗ {e}")),
                    });
                }
            }
        }
        if self.session.policy() == UnlockPolicy::PerEntry {
            self.session.lock();
            self.session_was_open = false;
        }
        if let Some((kind, text)) = toast {
            self.info(kind, text);
        }
    }
}

pub fn new_editor(today: Day) -> TextArea<'static> {
    let mut t = TextArea::default();
    t.set_wrap_mode(WrapMode::WordOrGlyph);
    t.set_placeholder_text(prompts::for_day(today));
    t.set_placeholder_style(
        Style::default()
            .fg(Color::DarkGray)
            .add_modifier(Modifier::ITALIC),
    );
    t.set_cursor_line_style(Style::default());
    t.set_max_histories(200);
    t
}

/// Moves the editor's text out and wipes the editor's copies.
fn take_editor_text(editor: &mut TextArea<'static>, today: Day) -> Zeroizing<String> {
    let old = std::mem::replace(editor, new_editor(today));
    let mut lines = old.into_lines();
    let text = Zeroizing::new(lines.join("\n"));
    for l in &mut lines {
        l.zeroize();
    }
    text
}

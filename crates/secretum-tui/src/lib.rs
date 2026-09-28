//! Full-screen terminal interface for secretum.
//!
//! Architecture: The Elm Architecture. [`app::App`] holds all state and is updated by events;
//! [`ui`] renders it. Key derivation (Argon2id, ~0.7 s) runs on a worker thread so the UI never
//! freezes. Decrypted keys live only inside the app's [`secretum_core::session::Session`].

mod app;
mod prompts;
mod ui;

use std::io;
use std::time::Duration;

use ratatui::crossterm::event::{
    self, DisableBracketedPaste, DisableFocusChange, EnableBracketedPaste, EnableFocusChange,
};
use ratatui::crossterm::execute;
use secretum_core::day::DayStart;
use secretum_core::pins::Pins;
use secretum_core::session::UnlockPolicy;
use secretum_core::vault::LockedVault;

pub struct Options {
    pub vault: LockedVault,
    pub pins: Pins,
    pub policy: UnlockPolicy,
    pub day_start: DayStart,
    pub lock_on_focus_lost: bool,
}

const TICK: Duration = Duration::from_millis(250);

/// Runs the TUI until the user quits. The terminal is always restored, including on panic
/// (ratatui installs a restoring panic hook), and the alternate screen keeps decrypted text out
/// of the scrollback.
pub fn run(opts: Options) -> io::Result<()> {
    let mut terminal = ratatui::init();
    execute!(io::stdout(), EnableBracketedPaste, EnableFocusChange)?;
    let result = (|| {
        let mut app = app::App::new(opts);
        while !app.should_quit() {
            terminal.draw(|f| ui::draw(f, &mut app))?;
            if event::poll(TICK)? {
                app.on_event(event::read()?);
            }
            app.on_tick();
        }
        Ok(())
    })();
    let _ = execute!(io::stdout(), DisableBracketedPaste, DisableFocusChange);
    ratatui::restore();
    result
}

#[cfg(test)]
mod tests;

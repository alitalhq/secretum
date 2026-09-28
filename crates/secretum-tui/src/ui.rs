//! Rendering (the "view" half of TEA). Pure functions of `App` state.

use std::time::Duration;

use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style, Stylize};
use ratatui::text::{Line, Span, Text};
use ratatui::widgets::{Block, BorderType, Borders, Clear, Paragraph, Wrap};
use secretum_core::Day;
use secretum_core::day::days_in_month;
use secretum_core::format::{PrivacyMode, WriteMode};
use secretum_core::session::UnlockPolicy;
use secretum_core::vault::{DecryptedSegment, Verification};

use crate::app::{Action, App, Modal, ReaderState, Screen, ToastKind};

const ACCENT: Color = Color::Rgb(201, 162, 39);
const MUTED: Color = Color::DarkGray;
const WEEKDAYS: [&str; 7] = ["Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"];
const WEEKDAY_NAMES: [&str; 7] = [
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
    "Sunday",
];
const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];
const MOODS: [&str; 5] = ["😞", "🙁", "😐", "🙂", "😄"];
const MIN_WIDTH: u16 = 60;
const MIN_HEIGHT: u16 = 18;

fn long_date(day: Day) -> String {
    let (y, m, d) = day.ymd();
    format!(
        "{}, {d} {} {y}",
        WEEKDAY_NAMES[usize::from(day.weekday())],
        MONTHS[usize::from(m - 1)]
    )
}

pub fn draw(f: &mut Frame, app: &mut App) {
    let area = f.area();
    if area.width < MIN_WIDTH || area.height < MIN_HEIGHT {
        let msg = Paragraph::new(format!(
            "Window too small ({}×{}). Need {MIN_WIDTH}×{MIN_HEIGHT}.",
            area.width, area.height
        ))
        .alignment(Alignment::Center);
        f.render_widget(msg, area);
        return;
    }
    let [header, body, status, hints] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(5),
        Constraint::Length(1),
        Constraint::Length(1),
    ])
    .areas(area);

    draw_header(f, app, header);
    match &app.screen {
        Screen::Today => draw_today(f, app, body),
        Screen::Calendar(cal) => draw_calendar(f, app, cal.cursor, body),
        Screen::Reader(r) => draw_reader(f, r, body),
    }
    draw_status(f, app, status);
    draw_hints(f, app, hints);
    draw_modal(f, app, area);
}

fn draw_header(f: &mut Frame, app: &App, area: Rect) {
    let title = Span::styled(
        " secretum ",
        Style::default().fg(Color::Black).bg(ACCENT).bold(),
    );
    let date = Span::styled(
        format!("{} ", long_date(app.today)),
        Style::default().fg(MUTED),
    );
    let [l, r] = Layout::horizontal([Constraint::Min(10), Constraint::Length(date.width() as u16)])
        .areas(area);
    f.render_widget(Line::from(title), l);
    f.render_widget(Line::from(date), r);
}

fn draw_today(f: &mut Frame, app: &mut App, area: Rect) {
    let [info, editor, mood] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Min(3),
        Constraint::Length(1),
    ])
    .areas(area);

    let count = app.index().and_then(|i| i.get(&app.today)).copied();
    let sealed = match count {
        Some(0) | None if app.index().is_some() => "Nothing sealed today yet.".to_string(),
        Some(n) => format!("{n} sealed today 🔒"),
        None => "Dates are hidden in this vault.".to_string(),
    };
    let streak = app.streak();
    let streak = if streak > 0 {
        format!("🔥 {streak}-day streak ")
    } else {
        String::new()
    };
    let [l, r] = Layout::horizontal([
        Constraint::Min(10),
        Constraint::Length(streak.chars().count() as u16 + 1),
    ])
    .areas(info);
    f.render_widget(Line::from(format!(" {sealed}")).fg(MUTED), l);
    f.render_widget(Line::from(streak).fg(ACCENT), r);

    app.editor.set_block(
        Block::default()
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .border_style(Style::default().fg(MUTED))
            .title(" Today's page ")
            .title_bottom(
                Line::from(format!(" {} words ", word_count(app.editor.lines()))).right_aligned(),
            ),
    );
    f.render_widget(&app.editor, editor);

    let mut spans = vec![Span::raw(" Mood (^P): ").fg(MUTED)];
    for (i, emoji) in MOODS.iter().enumerate() {
        let n = i as u8 + 1;
        let style = if app.mood == Some(n) {
            Style::default().bg(ACCENT).fg(Color::Black)
        } else {
            Style::default().fg(MUTED)
        };
        spans.push(Span::styled(format!(" {n} {emoji} "), style));
    }
    f.render_widget(Line::from(spans), mood);
}

fn word_count(lines: &[String]) -> usize {
    lines.iter().map(|l| l.split_whitespace().count()).sum()
}

fn draw_calendar(f: &mut Frame, app: &App, cursor: Day, area: Rect) {
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(MUTED))
        .title(" Calendar ");
    let inner = block.inner(area);
    f.render_widget(block, area);

    let (y, m, _) = cursor.ymd();
    let first = Day::from_ymd(y, m, 1).unwrap_or(cursor);
    let mut lines = vec![
        Line::from(format!("◀ [  {} {y}  ] ▶", MONTHS[usize::from(m - 1)]))
            .bold()
            .centered(),
        Line::default(),
        Line::from(
            WEEKDAYS
                .iter()
                .map(|w| format!(" {w:>3} "))
                .collect::<String>(),
        )
        .fg(MUTED)
        .centered(),
    ];
    let index = app.index();
    let mut row: Vec<Span> = (0..first.weekday()).map(|_| Span::raw("     ")).collect();
    for d in 1..=days_in_month(y, m) {
        let day = Day(first.0 + u32::from(d) - 1);
        let written = index.is_some_and(|i| i.contains_key(&day));
        let mark = if written {
            "●"
        } else if index.is_none() {
            "?"
        } else {
            " "
        };
        let mut style = Style::default();
        if written {
            style = style.fg(ACCENT);
        }
        if day == app.today {
            style = style.add_modifier(Modifier::UNDERLINED | Modifier::BOLD);
        }
        if day == cursor {
            style = style.add_modifier(Modifier::REVERSED);
        }
        row.push(Span::styled(format!(" {d:>2}{mark} "), style));
        if day.weekday() == 6 {
            lines.push(Line::from(std::mem::take(&mut row)).centered());
        }
    }
    if !row.is_empty() {
        lines.push(Line::from(row).centered());
    }
    lines.push(Line::default());

    match index {
        Some(idx) => {
            let this_month = idx
                .keys()
                .filter(|d| d.ymd().0 == y && d.ymd().1 == m)
                .count();
            lines.push(
                Line::from(format!(
                    "This month: {this_month} days · Total: {} days · Streak: {}",
                    idx.len(),
                    app.streak()
                ))
                .fg(MUTED)
                .centered(),
            );
            let n = idx.get(&cursor).copied().unwrap_or(0);
            let sel = if n == 0 {
                format!("{cursor}: no entries")
            } else {
                format!("{cursor}: {n} sealed · Enter to open")
            };
            lines.push(Line::from(sel).centered());
            // "On this day" in earlier years (dates only; content still needs the password).
            let (_, cm, cd) = cursor.ymd();
            let past: Vec<String> = idx
                .keys()
                .filter(|d| {
                    let (py, pm, pd) = d.ymd();
                    pm == cm && pd == cd && py < y
                })
                .map(|d| d.ymd().0.to_string())
                .collect();
            if !past.is_empty() {
                lines.push(
                    Line::from(format!("On this day: {}", past.join(", ")))
                        .fg(ACCENT)
                        .centered(),
                );
            }
        }
        None => lines.push(
            Line::from(
                "🔒 This vault hides its dates. Press u and enter your password to show them.",
            )
            .fg(MUTED)
            .centered(),
        ),
    }
    f.render_widget(Paragraph::new(lines), inner);
}

fn draw_reader(f: &mut Frame, r: &ReaderState, area: Rect) {
    let n = r.view.segments.len();
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(ACCENT))
        .title(format!(" 🔓 {} ", long_date(r.view.day)))
        .title(
            Line::from(format!(
                " {n} {} ",
                if n == 1 { "entry" } else { "entries" }
            ))
            .right_aligned(),
        );
    let mut text = Text::default();
    for (i, seg) in r.view.segments.iter().enumerate() {
        if i > 0 {
            text.push_line(Line::default());
        }
        text.push_line(segment_header(seg, i == r.selected));
        for line in seg.text.lines() {
            text.push_line(Line::raw(line.to_owned()));
        }
        if seg.verification == Verification::Unverified && i == r.selected {
            text.push_line(
                Line::from(
                    "  Written without the password. o = it's mine, confirm · x = not mine, delete",
                )
                .fg(MUTED)
                .italic(),
            );
        }
    }
    for (path, e) in &r.view.problems {
        text.push_line(Line::default());
        text.push_line(Line::from(format!("⚠ {path}: {e}")).fg(Color::Red));
    }
    if n == 0 && r.view.problems.is_empty() {
        text.push_line(Line::from("(no entries)").fg(MUTED));
    }
    let p = Paragraph::new(text)
        .block(block)
        .wrap(Wrap { trim: false })
        .scroll((r.scroll, 0));
    f.render_widget(p, area);
}

fn segment_header(seg: &DecryptedSegment, selected: bool) -> Line<'static> {
    let secs = (seg.created_at + i64::from(seg.tz_offset_secs)).rem_euclid(86_400);
    let mut parts = vec![format!("{:02}:{:02}", secs / 3600, (secs % 3600) / 60)];
    if let Some(m) = seg.mood.filter(|m| (1..=5).contains(m)) {
        parts.push(MOODS[usize::from(m - 1)].to_string());
    }
    if !seg.tags.is_empty() {
        parts.push(
            seg.tags
                .iter()
                .map(|t| format!("#{t}"))
                .collect::<Vec<_>>()
                .join(" "),
        );
    }
    let (badge, color) = match seg.verification {
        Verification::Verified => ("✓", Color::Green),
        Verification::Unverified => ("✱ unverified", Color::Yellow),
        Verification::BadAttestation => ("⚠ INVALID SIGNATURE", Color::Red),
    };
    let marker = if selected { "▶ " } else { "─ " };
    Line::from(vec![
        Span::styled(marker, Style::default().fg(ACCENT)),
        Span::styled(format!("{} ", parts.join(" · ")), Style::default().bold()),
        Span::styled(badge, Style::default().fg(color)),
    ])
}

fn draw_status(f: &mut Frame, app: &App, area: Rect) {
    let lock = match (app.unlocking(), app.session_remaining()) {
        (true, _) => Span::styled(" ⠿ deriving key… ", Style::default().fg(ACCENT)),
        (false, Some(left)) if app.policy() != UnlockPolicy::PerEntry => {
            let style = if left < Duration::from_secs(30) {
                Style::default().fg(Color::Yellow)
            } else {
                Style::default().fg(Color::Green)
            };
            Span::styled(
                format!(" 🔓 {}:{:02} ", left.as_secs() / 60, left.as_secs() % 60),
                style,
            )
        }
        _ => Span::styled(" 🔒 locked ", Style::default().fg(MUTED)),
    };
    let h = app.vault().header();
    let mode = Span::styled(
        format!(
            " {} · {} ",
            if h.write_mode == WriteMode::Strict {
                "strict"
            } else {
                "easy"
            },
            if h.privacy_mode == PrivacyMode::Hidden {
                "hidden dates"
            } else {
                "standard"
            }
        ),
        Style::default().fg(MUTED),
    );
    let mut spans = vec![lock, mode];
    if let Some(t) = &app.toast {
        let color = match t.kind {
            ToastKind::Info => Color::Reset,
            ToastKind::Success => Color::Green,
            ToastKind::Warning => Color::Yellow,
        };
        spans.push(Span::styled(
            format!(" {}", t.text),
            Style::default().fg(color),
        ));
    }
    f.render_widget(Line::from(spans), area);
}

fn draw_hints(f: &mut Frame, app: &App, area: Rect) {
    let hints: &[(&str, &str)] = match &app.screen {
        Screen::Today => &[
            ("^S", "seal"),
            ("^T", "calendar"),
            ("^R", "read today"),
            ("^P", "mood"),
            ("F1", "help"),
            ("F12", "lock"),
            ("^Q", "quit"),
        ],
        Screen::Calendar(_) => &[
            ("←↑↓→", "move"),
            ("[ ]", "month"),
            ("t", "today"),
            ("Enter", "open"),
            ("Esc", "back"),
            ("F12", "lock"),
        ],
        Screen::Reader(_) => &[
            ("↑↓", "scroll"),
            ("Tab", "select"),
            ("←→", "day"),
            ("o", "confirm"),
            ("x", "delete"),
            ("Esc", "back"),
            ("F12", "lock"),
        ],
    };
    let mut spans = vec![Span::raw(" ")];
    for (k, v) in hints {
        spans.push(Span::styled(*k, Style::default().fg(ACCENT).bold()));
        spans.push(Span::styled(format!(" {v}  "), Style::default().fg(MUTED)));
    }
    f.render_widget(Line::from(spans), area);
}

fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let w = width.min(area.width.saturating_sub(4));
    let h = height.min(area.height.saturating_sub(2));
    Rect {
        x: area.x + (area.width - w) / 2,
        y: area.y + (area.height - h) / 2,
        width: w,
        height: h,
    }
}

fn modal_block(title: String) -> Block<'static> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(ACCENT))
        .title(title)
}

fn draw_modal(f: &mut Frame, app: &App, area: Rect) {
    let Some(modal) = &app.modal else {
        if app.unlocking() {
            let r = centered(area, 40, 3);
            f.render_widget(Clear, r);
            f.render_widget(
                Paragraph::new(" ⠿ Deriving key, one moment…").block(modal_block(" 🔒 ".into())),
                r,
            );
        }
        return;
    };
    match modal {
        Modal::Password(p) => {
            let r = centered(area, 56, 8);
            let mask: String = "•".repeat(p.buf.chars().count());
            let mut lines = vec![
                Line::default(),
                Line::from(vec![
                    Span::raw("  Password: "),
                    Span::styled(format!("{mask}▏"), Style::default().fg(ACCENT)),
                ]),
                Line::default(),
            ];
            lines.push(match &p.error {
                Some(e) => Line::from(format!("  {e}")).fg(Color::Red),
                None => Line::from(session_note(app, p.action)).fg(MUTED),
            });
            lines.push(Line::from("  Enter unlock · Esc cancel · ^U clear").fg(MUTED));
            f.render_widget(Clear, r);
            f.render_widget(
                Paragraph::new(lines).block(modal_block(format!(" 🔒 {} ", p.action.title()))),
                r,
            );
        }
        Modal::ConfirmQuit => {
            let r = centered(area, 50, 5);
            f.render_widget(Clear, r);
            f.render_widget(
                Paragraph::new(vec![
                    Line::from("  You have unsealed text."),
                    Line::from("  s = seal and quit · y = discard and quit · any other key = stay"),
                ])
                .wrap(Wrap { trim: false })
                .block(modal_block(" Quit? ".into())),
                r,
            );
        }
        Modal::ConfirmDelete => {
            let r = centered(area, 50, 5);
            f.render_widget(Clear, r);
            f.render_widget(
                Paragraph::new(vec![
                    Line::from("  Delete the selected entry permanently?"),
                    Line::from("  y = delete · any other key = cancel"),
                ])
                .block(modal_block(" Delete ".into())),
                r,
            );
        }
        Modal::Help => {
            let r = centered(area, 64, 20);
            let rows = [
                ("Ctrl+S", "Seal the page (no password needed in easy mode)"),
                ("Ctrl+T", "Calendar"),
                ("Ctrl+R", "Read today (password)"),
                ("Ctrl+P", "Cycle mood"),
                ("Ctrl+Z / Ctrl+Y", "Undo / redo"),
                ("F12", "Panic lock: close session, wipe the screen"),
                ("Ctrl+Q", "Quit"),
                ("", ""),
                ("Calendar", "arrows move · [ ] month · t today · Enter open"),
                (
                    "Reader",
                    "Tab select · o confirm · x delete · ←→ other days",
                ),
                ("", ""),
                (
                    "Session",
                    "After the password, reading stays open for a few",
                ),
                ("", "minutes, then locks itself (config: session_minutes)."),
            ];
            let lines: Vec<Line> = rows
                .iter()
                .map(|(k, v)| {
                    Line::from(vec![
                        Span::styled(format!("  {k:<16}"), Style::default().fg(ACCENT)),
                        Span::raw(*v),
                    ])
                })
                .collect();
            f.render_widget(Clear, r);
            f.render_widget(
                Paragraph::new(lines).block(modal_block(" Help · any key closes ".into())),
                r,
            );
        }
    }
}

fn session_note(app: &App, action: Action) -> String {
    match (app.policy(), action) {
        (UnlockPolicy::PerEntry, _) => "  Strict mode: the password is asked for every day.".into(),
        (UnlockPolicy::Session { ttl, .. }, _) => {
            format!(
                "  Stays unlocked for {} min, then locks itself.",
                ttl.as_secs() / 60
            )
        }
    }
}

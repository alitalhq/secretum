//! Plain-text rendering shared by the CLI commands.

use secretum_core::Day;
use secretum_core::vault::{DayView, DecryptedSegment, Verification};

const WEEKDAYS: [&str; 7] = [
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

pub fn long_date(day: Day) -> String {
    let (y, m, d) = day.ymd();
    format!(
        "{}, {d} {} {y}",
        WEEKDAYS[usize::from(day.weekday())],
        MONTHS[usize::from(m - 1)]
    )
}

pub fn month_name(m: u8) -> &'static str {
    MONTHS[usize::from(m.clamp(1, 12) - 1)]
}

/// Local wall-clock time the segment was written, `HH:MM`.
pub fn local_time(seg: &DecryptedSegment) -> String {
    let secs = (seg.created_at + i64::from(seg.tz_offset_secs)).rem_euclid(86_400);
    format!("{:02}:{:02}", secs / 3600, (secs % 3600) / 60)
}

pub fn verification_label(v: Verification) -> &'static str {
    match v {
        Verification::Verified => "✓ verified",
        Verification::Unverified => "✱ unverified (written without password)",
        Verification::BadAttestation => "⚠ INVALID SIGNATURE: possibly forged",
    }
}

pub fn day_view(view: &DayView, out: &mut String) {
    let n = view.segments.len();
    out.push_str(&format!(
        "═══ {} ═══  ({n} {})\n",
        long_date(view.day),
        if n == 1 { "entry" } else { "entries" }
    ));
    for seg in &view.segments {
        let mut meta = vec![local_time(seg)];
        if let Some(m) = seg.mood {
            meta.push(format!("mood {m}/5"));
        }
        if !seg.tags.is_empty() {
            meta.push(
                seg.tags
                    .iter()
                    .map(|t| format!("#{t}"))
                    .collect::<Vec<_>>()
                    .join(" "),
            );
        }
        out.push_str(&format!(
            "\n── {} ── {}\n",
            meta.join(" · "),
            verification_label(seg.verification)
        ));
        out.push_str(seg.text.trim_end());
        out.push('\n');
    }
    if n == 0 {
        out.push_str("\n(no entries)\n");
    }
    for (path, err) in &view.problems {
        out.push_str(&format!("\n⚠ could not read {path}: {err}\n"));
    }
}

//! "Question of the day" shown as a placeholder on an empty page. Local, no network.

use secretum_core::Day;

const PROMPTS: &[&str] = &[
    "What's on your mind tonight?",
    "What surprised you today?",
    "What are you grateful for today?",
    "What drained your energy, and what gave it back?",
    "What would you tell yourself from this morning?",
    "What did you avoid today, and why?",
    "Who made your day better?",
    "What is one small thing you want to remember?",
    "What are you worried about? Write it down and let it rest here.",
    "What did you learn today?",
    "How did your body feel today?",
    "What would make tomorrow a good day?",
];

pub fn for_day(day: Day) -> &'static str {
    PROMPTS[day.0 as usize % PROMPTS.len()]
}

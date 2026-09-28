//! Time-limited read session.
//!
//! The only place an [`UnlockedVault`] may live beyond a single call. The absolute lifetime
//! (`ttl`) is never extended by activity; `idle` closes it earlier.

use std::time::{Duration, Instant};

use crate::vault::UnlockedVault;

pub const DEFAULT_TTL: Duration = Duration::from_secs(5 * 60);
pub const MAX_TTL: Duration = Duration::from_secs(15 * 60);
pub const DEFAULT_IDLE: Duration = Duration::from_secs(2 * 60);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnlockPolicy {
    /// Password once, then valid for `ttl` (capped at [`MAX_TTL`]) or until `idle` passes
    /// without activity.
    Session { ttl: Duration, idle: Duration },
    /// Strict: ask again for every day. Implemented as a zero-length session.
    PerEntry,
}

impl Default for UnlockPolicy {
    fn default() -> Self {
        UnlockPolicy::Session {
            ttl: DEFAULT_TTL,
            idle: DEFAULT_IDLE,
        }
    }
}

pub struct Session {
    keys: Option<UnlockedVault>,
    opened_at: Instant,
    last_activity: Instant,
    policy: UnlockPolicy,
}

impl Session {
    pub fn locked(policy: UnlockPolicy) -> Self {
        let policy = match policy {
            UnlockPolicy::Session { ttl, idle } => UnlockPolicy::Session {
                ttl: ttl.min(MAX_TTL),
                idle: idle.min(ttl.min(MAX_TTL)),
            },
            p => p,
        };
        let now = Instant::now();
        Self {
            keys: None,
            opened_at: now,
            last_activity: now,
            policy,
        }
    }

    pub fn policy(&self) -> UnlockPolicy {
        self.policy
    }

    pub fn open(&mut self, keys: UnlockedVault, now: Instant) {
        self.keys = Some(keys);
        self.opened_at = now;
        self.last_activity = now;
    }

    /// Returns the keys if the session is still valid, locking it first if it has expired.
    /// Under [`UnlockPolicy::PerEntry`] the keys are handed out once and the session locks.
    pub fn keys(&mut self, now: Instant) -> Option<&UnlockedVault> {
        if self.expired(now) {
            self.lock();
        }
        self.keys.as_ref()
    }

    /// For `PerEntry`: take the keys for a single operation; the session is locked afterwards.
    pub fn take_keys(&mut self, now: Instant) -> Option<UnlockedVault> {
        if self.expired(now) {
            self.lock();
        }
        self.keys.take()
    }

    pub fn touch(&mut self, now: Instant) {
        if self.keys.is_some() {
            self.last_activity = now;
        }
    }

    pub fn is_open(&mut self, now: Instant) -> bool {
        self.keys(now).is_some()
    }

    /// Time left before the absolute or idle limit, whichever comes first.
    pub fn remaining(&self, now: Instant) -> Option<Duration> {
        self.keys.as_ref()?;
        let UnlockPolicy::Session { ttl, idle } = self.policy else {
            return Some(Duration::ZERO);
        };
        let abs = ttl.checked_sub(now.saturating_duration_since(self.opened_at))?;
        let idle_left = idle.checked_sub(now.saturating_duration_since(self.last_activity))?;
        Some(abs.min(idle_left))
    }

    fn expired(&self, now: Instant) -> bool {
        match self.policy {
            UnlockPolicy::PerEntry => false, // consumed via take_keys
            UnlockPolicy::Session { .. } => {
                self.keys.is_some() && self.remaining(now).is_none_or(|d| d.is_zero())
            }
        }
    }

    /// Drops the keys; `UnlockedVault` zeroizes on drop.
    pub fn lock(&mut self) {
        self.keys = None;
    }
}

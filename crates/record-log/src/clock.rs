//! The log's clock: what lines are stamped with and deadlines read against.

use std::sync::atomic::{AtomicU64, Ordering};

static AHEAD_MS: AtomicU64 = AtomicU64::new(0);

/// UNIX milliseconds.
#[must_use]
pub fn now_ms() -> u64 {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
    now + AHEAD_MS.load(Ordering::Relaxed)
}

/// For tests only (record-dev): moves this process's clock forward, so that
/// deadlines pass without waiting for them.
pub fn advance(ms: u64) {
    AHEAD_MS.fetch_add(ms, Ordering::Relaxed);
}

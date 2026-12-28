//! Deadlines and schedules that survive the wall clock jumping (N81).
//!
//! vaultd reads the wall clock, which NTP, an operator or a restored VM
//! snapshot can move either way. Moved forward, a deadline passes early:
//! safe (an op lapses, a backup runs early). Moved back, a deadline set
//! before the jump lies too far ahead, and a naive `deadline > now` would
//! keep a pending op or an attestation nonce alive, or hold off a backup,
//! the scrub or a witness recheck, for as long as the clock went back.
//! So a deadline further ahead than it could ever have been set counts as
//! passed, and a last run that lies in the future counts as due. Up to
//! [`SLACK`] of backward step (an ordinary NTP correction) changes
//! nothing.

/// Backward steps up to this are ignored (seconds).
pub const SLACK: u64 = 5 * 60;

/// Whether a deadline set at most `span` seconds ahead has passed: it is
/// at or before `now`, or further ahead than `span` (plus [`SLACK`]), so
/// the clock went back since it was set.
#[must_use]
pub const fn lapsed(deadline: u64, now: u64, span: u64) -> bool {
    deadline <= now || deadline > now.saturating_add(span).saturating_add(SLACK)
}

/// Whether a task run every `every` seconds, last at `last` (0: never),
/// is due: never run, `every` has gone by, or `last` lies in the future
/// (beyond [`SLACK`]), so the clock went back since.
#[must_use]
pub const fn due(last: u64, now: u64, every: u64) -> bool {
    last == 0 || last > now.saturating_add(SLACK) || now.saturating_sub(last) >= every
}

/// Whether something that happened at `at` is within `window` seconds
/// before `now`. A time in the future (beyond [`SLACK`]) is not.
#[must_use]
pub const fn within(at: u64, now: u64, window: u64) -> bool {
    at <= now.saturating_add(SLACK) && now.saturating_sub(at) <= window
}

#[cfg(test)]
mod tests {
    use super::*;

    const T: u64 = 1_800_000_000;
    const DAY: u64 = 86_400;

    #[test]
    fn a_deadline_lapses_when_reached_or_when_the_clock_went_back() {
        let d = T + DAY;
        assert!(!lapsed(d, T, DAY));
        assert!(!lapsed(d, T + DAY - 1, DAY));
        assert!(lapsed(d, T + DAY, DAY));
        assert!(lapsed(d, T + 10 * DAY, DAY));
        // An NTP correction of a few minutes back: still alive.
        assert!(!lapsed(d, T - SLACK, DAY));
        // The clock went back a week: the op can't still be valid.
        assert!(lapsed(d, T - 7 * DAY, DAY));
        assert!(lapsed(d, T - SLACK - 1, DAY));
    }

    #[test]
    fn a_task_is_due_when_its_time_comes_or_its_last_run_is_in_the_future() {
        assert!(due(0, T, DAY));
        assert!(!due(T, T + DAY - 1, DAY));
        assert!(due(T, T + DAY, DAY));
        assert!(!due(T, T - SLACK, DAY));
        assert!(due(T, T - SLACK - 1, DAY));
        assert!(due(T, T - 7 * DAY, DAY));
    }

    #[test]
    fn within_a_window_means_recent_and_not_in_the_future() {
        assert!(within(T, T, 60));
        assert!(within(T, T + 60, 60));
        assert!(!within(T, T + 61, 60));
        assert!(within(T, T - SLACK, 60));
        assert!(!within(T, T - SLACK - 1, 60));
        assert!(!within(T, T - DAY, 60));
    }
}

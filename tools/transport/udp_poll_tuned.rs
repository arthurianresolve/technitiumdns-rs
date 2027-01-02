//! Bound speculative UDP receives by both a single wait and a token bucket.
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_micros(192);
const CAPACITY: Duration = Duration::from_millis(6);
const REFILL_DIVISOR: u32 = 20;
const SINGLETONS_BEFORE_POLL: u8 = 4;

/// Limits speculative nonblocking polling after consecutive singleton receives.
pub(super) struct Budget {
    credit: Duration,
    last: Instant,
    consecutive: u8,
    until: Option<Instant>,
}

impl Budget {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            credit: CAPACITY,
            last: now,
            consecutive: 0,
            until: None,
        }
    }

    pub(super) fn after_reply(&mut self, now: Instant, count: usize) {
        self.consecutive = if count == 1 {
            self.consecutive.saturating_add(1)
        } else {
            0
        };
        self.until = None;
        if self.consecutive < SINGLETONS_BEFORE_POLL {
            return;
        }
        let refill = now.duration_since(self.last) / REFILL_DIVISOR;
        self.last = now;
        self.credit = CAPACITY.min(self.credit.saturating_add(refill));
        // Reserve the entire window, including any part unused on a hit.
        if self.credit >= WINDOW {
            self.credit -= WINDOW;
            self.until = Some(now + WINDOW);
        }
    }

    pub(super) fn active(&mut self, now: Instant) -> bool {
        if let Some(end) = self.until {
            if now < end {
                return true;
            }
            self.reset();
        }
        false
    }

    pub(super) fn reset(&mut self) {
        self.consecutive = 0;
        self.until = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_consecutive_singletons_start_a_bounded_window() {
        let start = Instant::now();
        let mut budget = Budget::new(start);
        budget.after_reply(start, 1);
        assert!(!budget.active(start));
        budget.after_reply(start, 1);
        assert!(!budget.active(start));
        budget.after_reply(start, 1);
        assert!(!budget.active(start));
        budget.after_reply(start, 1);
        assert!(budget.active(start + WINDOW - Duration::from_nanos(1)));
        assert!(!budget.active(start + WINDOW));
        budget.after_reply(start + WINDOW, 1);
        assert!(!budget.active(start + WINDOW));
        budget.after_reply(start + WINDOW, 1);
        budget.after_reply(start + WINDOW, 1);
        budget.after_reply(start + WINDOW, 2);
        assert!(!budget.active(start + WINDOW));
    }

    #[test]
    fn exhausted_budget_cannot_be_reset_by_an_idle_timeout() {
        let start = Instant::now();
        let mut budget = Budget::new(start);
        for _ in 0..CAPACITY.as_micros() / WINDOW.as_micros() {
            // Prime the streak, then reserve exactly one polling window.
            for _ in 0..SINGLETONS_BEFORE_POLL - 1 {
                budget.after_reply(start, 1);
            }
            budget.after_reply(start, 1);
            assert!(budget.active(start));
            // An idle timeout clears the streak but must not restore credit.
            budget.reset();
        }

        for _ in 0..SINGLETONS_BEFORE_POLL - 1 {
            budget.after_reply(start, 1);
        }
        budget.after_reply(start, 1);
        assert!(!budget.active(start));
        budget.reset();

        let next = start + WINDOW * REFILL_DIVISOR;
        for _ in 0..SINGLETONS_BEFORE_POLL - 1 {
            budget.after_reply(next, 1);
        }
        budget.after_reply(next, 1);
        assert!(budget.active(next));

        budget.reset();
        for _ in 0..SINGLETONS_BEFORE_POLL - 1 {
            budget.after_reply(next, 1);
        }
        budget.after_reply(next, 1);
        assert!(!budget.active(next));
    }
}

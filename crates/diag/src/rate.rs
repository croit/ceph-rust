// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH

//! Fixed-window limiter of one lab-only diagnostic log site: at most
//! [`Rate::LIMIT`] lines per [`Rate::WINDOW`], counted with the caller's own
//! clock so the rule is testable without sleeping.

use std::time::{Duration, Instant};

/// Time of the open window, its line budget and the lines it suppressed.
#[derive(Debug, Default)]
pub struct Rate {
    window: Option<Instant>,
    emitted: u32,
    suppressed: u32,
}

impl Rate {
    /// Lines one site may write per window.
    pub const LIMIT: u32 = 100;
    /// Length of the fixed window.
    pub const WINDOW: Duration = Duration::from_secs(1);

    /// A limiter that has not emitted yet.
    pub const fn new() -> Self {
        Self {
            window: None,
            emitted: 0,
            suppressed: 0,
        }
    }
    /// Whether a line may be written at `now`; `Some(n)` carries the lines this
    /// site suppressed since its last emitted line, `None` counts this one as
    /// suppressed.
    pub fn permit(&mut self, now: Instant) -> Option<u32> {
        match self.window {
            Some(start) if now.saturating_duration_since(start) < Self::WINDOW => {}
            _ => {
                self.window = Some(now);
                self.emitted = 0;
            }
        }
        if self.emitted < Self::LIMIT {
            self.emitted += 1;
            Some(std::mem::take(&mut self.suppressed))
        } else {
            self.suppressed = self.suppressed.saturating_add(1);
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_window_lets_the_budget_through_then_summarizes() {
        let mut rate = Rate::new();
        let start = Instant::now();
        for i in 0..Rate::LIMIT {
            assert_eq!(rate.permit(start), Some(0), "line {i} of the window");
        }
        assert_eq!(
            rate.permit(start + Duration::from_millis(500)),
            None,
            "the budget of this window is spent"
        );
        assert_eq!(rate.permit(start + Duration::from_millis(999)), None);
        // the next window reopens the budget and reports what it dropped
        assert_eq!(
            rate.permit(start + Rate::WINDOW),
            Some(2),
            "a new window reports the lines the last one suppressed"
        );
    }

    #[test]
    fn the_window_follows_the_callers_clock() {
        let mut rate = Rate::new();
        let start = Instant::now();
        assert_eq!(rate.permit(start), Some(0));
        assert_eq!(rate.permit(start + Rate::WINDOW), Some(0));
        assert_eq!(
            rate.permit(start + Rate::WINDOW + Rate::WINDOW / 2),
            Some(0)
        );
    }
}

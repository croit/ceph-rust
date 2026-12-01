// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! `WARNING TIMEOUT ingress wait` diagnostics: a message frame parked at its header sends no deadline (it waits as long
//! as its ingress pool needs), so a pool held by one slow or wedged core would stay silent. The control core's 1 s tick
//! reads the oldest waiter of each pool ([`ingress::PoolStat::head_wait`]) and names it once per period. Diagnostics
//! only: no timer acts and nothing about admission, ordering or wake-ups changes.
use std::time::Duration;

use ingress::HeadWait;

/// Longest a message frame may wait at its header for ingress pool space before the OSD names it. A repeat names the
/// same head again after one more period.
pub(crate) const INGRESS_WAIT_WARN: Duration = Duration::from_secs(30);

/// Ingress pool names in [`ingress::IngressCredits::pool_stats`] order: the two pools of `input_credits` (client frames
/// of the public messenger, peer frames of the cluster messenger).
pub(crate) const INGRESS_POOLS: [&str; 2] = ["client", "peer"];

/// The `WARNING TIMEOUT ingress wait exceeded 30s` line for the oldest waiting frame of one pool: `pool`, its head
/// waiter, the number of waiters and the pool's occupancy.
pub(crate) fn ingress_wait_line(
    pool: &str,
    head: HeadWait,
    waiters: u32,
    used: u64,
    limit: u64,
    now_ns: u64,
) -> String {
    format!(
        "WARNING TIMEOUT ingress wait exceeded {}s (pool {pool}, head waiter core {}, waiting {}s, {waiters} waiters, used {used}/{limit} bytes)",
        INGRESS_WAIT_WARN.as_secs(),
        head.core,
        now_ns.saturating_sub(head.since_ns) / 1_000_000_000,
    )
}

/// When the next line of one pool is due: the head waiter named last (core, wait start) and the time before which it
/// is not named again.
#[derive(Clone, Debug, Default)]
pub(crate) struct IngressWaitWarn {
    /// Head waiter named last, `None` while no frame waits.
    head: Option<(u32, u64)>,
    /// Earliest time the same head is named again ([`INGRESS_WAIT_WARN`] after its last line).
    next: Duration,
}

impl IngressWaitWarn {
    /// Is a line due for `head` at `now`? The first once the frame has waited [`INGRESS_WAIT_WARN`], then one per
    /// period while the same frame stays at the head; a different head starts its own period.
    pub(crate) fn due(&mut self, head: HeadWait, now: Duration) -> bool {
        if now.saturating_sub(Duration::from_nanos(head.since_ns)) < INGRESS_WAIT_WARN {
            return false;
        }
        let id = (head.core, head.since_ns);
        if self.head != Some(id) {
            self.head = Some(id);
        } else if now < self.next {
            return false;
        }
        self.next = now.saturating_add(INGRESS_WAIT_WARN);
        true
    }

    /// No frame waits on the pool: the next head waiter starts its own period.
    pub(crate) fn idle(&mut self) {
        self.head = None;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const T0: u64 = 1_000_000_000;

    fn head(since_ns: u64, core: u32) -> HeadWait {
        HeadWait { since_ns, core }
    }

    #[test]
    fn ingress_wait_line_names_pool_head_waiter_and_occupancy() {
        assert_eq!(
            ingress_wait_line("client", head(T0, 3), 2, 1000, 4096, T0 + 31_500_000_000),
            "WARNING TIMEOUT ingress wait exceeded 30s (pool client, head waiter core 3, waiting 31s, 2 waiters, used 1000/4096 bytes)"
        );
    }

    #[test]
    fn ingress_wait_warn_fires_at_the_threshold_then_once_per_period() {
        let mut w = IngressWaitWarn::default();
        let h = head(T0, 3);
        let at = |s: u64| Duration::from_nanos(T0 + s * 1_000_000_000);
        assert!(!w.due(h, at(29)), "below the threshold: no line");
        assert!(w.due(h, at(30)), "at the threshold: the line");
        assert!(!w.due(h, at(59)), "one line per period");
        assert!(w.due(h, at(60)), "the next period names the same head");
        assert!(!w.due(h, at(61)));
        // a new head starts its own period, even inside the old one
        let other = head(T0 + 40_000_000_000, 1);
        assert!(!w.due(other, at(61)));
        assert!(w.due(other, at(70)));
        // nobody waits: the next head starts over at once
        w.idle();
        assert!(w.due(h, at(71)));
    }
}

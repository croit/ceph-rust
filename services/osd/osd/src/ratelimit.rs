// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Rate limit of repeated operator messages (cluster log): one per key and verdict per [`CLOG_EVERY`]; a changed
//! verdict is said at once.

use std::collections::BTreeMap;
use std::time::Duration;

/// One cluster log line per key and verdict per this interval.
pub(crate) const CLOG_EVERY: Duration = Duration::from_secs(3600);

/// The last verdict said per key and when.
pub(crate) struct RateLimited<K, V> {
    said: BTreeMap<K, (Duration, V)>,
}

impl<K, V> Default for RateLimited<K, V> {
    fn default() -> Self {
        RateLimited {
            said: BTreeMap::new(),
        }
    }
}

impl<K: Ord, V: PartialEq> RateLimited<K, V> {
    /// Verdict `v` of `k` is to be said at `now` (another verdict, or the last one said [`CLOG_EVERY`] ago).
    pub(crate) fn due(&self, k: &K, v: &V, now: Duration) -> bool {
        !self
            .said
            .get(k)
            .is_some_and(|(t, old)| old == v && now.saturating_sub(*t) < CLOG_EVERY)
    }

    /// Verdict `v` of `k` was said at `now`.
    pub(crate) fn note(&mut self, k: K, v: V, now: Duration) {
        self.said.insert(k, (now, v));
    }

    /// Forget the keys `keep` refuses (their next verdict is said at once).
    pub(crate) fn retain(&mut self, mut keep: impl FnMut(&K) -> bool) {
        self.said.retain(|k, _| keep(k));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_verdict_is_said_once_per_interval_and_a_new_one_at_once() {
        let mut r = RateLimited::default();
        let t0 = Duration::from_secs(10);
        assert!(r.due(&1, &'a', t0));
        r.note(1, 'a', t0);
        assert!(!r.due(&1, &'a', t0 + CLOG_EVERY / 2));
        assert!(r.due(&1, &'b', t0 + Duration::from_secs(1)));
        assert!(r.due(&1, &'a', t0 + CLOG_EVERY));
        assert!(r.due(&2, &'a', t0));
        r.retain(|k| *k != 1);
        assert!(r.due(&1, &'a', t0));
        assert!(r.said.is_empty());
    }
}

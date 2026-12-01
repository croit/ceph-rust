// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! `recoverystate_perf` (spec ops-observability 2c): time per visit of a PG state bit, from the exact transitions of
//! the state machine.
//!
//! A visit is timed where it ends: [`Pg`](crate::Pg) keeps the timestamp each tracked bit was entered, and the owning
//! [`PgSet`](crate::PgSet) folds its bits into this table whenever it collects the PG (after every entry point), using
//! the timestamp of the event that caused the change. So a visit is `exit - enter` of the transition and not a
//! multiple of a sampling tick, and no clock is read for it: the event's own `now` is used.
//!
//! Per core, no lock and no atomic: the table lives on the owning core, the OSD sums the copies of all cores when it
//! exports the counters. A PG that disappears closes its open visits at its last event time.

use crate::types::Mono;
use pgwire::state as pgs;

/// Pseudo state bit: this OSD is a replica of the PG and the PG is active there (classic `ReplicaActive`).
pub const REPLICA_ACTIVE: u64 = 1 << 62;

/// The counters we can derive from state bits: classic's `recoverystate_perf` name and the bit. Classic's remaining
/// names are the peering-machine substates (`getinfo`, `waitremotebackfillreserved`, ...) and the machine levels
/// (`initial`, `started`, `start`, `primary`, `reset`), which have no state bit; bits without a classic counter
/// (`undersized`, `degraded`, `scrubbing`, `peered`, `premerge`, `forced_recovery`, `forced_backfill`,
/// `failed_repair`, `wait`) and the bits only the mon or mgr sets (`stale`, `laggy`) are not reported.
pub const RS: [(&str, u64); 23] = [
    ("peering_latency", pgs::PEERING),
    ("active_latency", pgs::ACTIVE),
    ("clean_latency", pgs::CLEAN),
    ("recovering_latency", pgs::RECOVERING),
    ("backfilling_latency", pgs::BACKFILLING),
    ("incomplete_latency", pgs::INCOMPLETE),
    ("down_latency", pgs::DOWN),
    ("replicaactive_latency", REPLICA_ACTIVE),
    ("activating_latency", pgs::ACTIVATING),
    ("recovery_wait_latency", pgs::RECOVERY_WAIT),
    ("recovery_toofull_latency", pgs::RECOVERY_TOOFULL),
    ("backfill_wait_latency", pgs::BACKFILL_WAIT),
    ("backfill_toofull_latency", pgs::BACKFILL_TOOFULL),
    ("remapped_latency", pgs::REMAPPED),
    ("recovery_unfound_latency", pgs::RECOVERY_UNFOUND),
    ("backfill_unfound_latency", pgs::BACKFILL_UNFOUND),
    ("snaptrim_latency", pgs::SNAPTRIM),
    ("snaptrim_wait_latency", pgs::SNAPTRIM_WAIT),
    ("snaptrim_error_latency", pgs::SNAPTRIM_ERROR),
    ("creating_latency", pgs::CREATING),
    ("deep_latency", pgs::DEEP),
    ("inconsistent_latency", pgs::INCONSISTENT),
    ("repair_latency", pgs::REPAIR),
];
pub const RS_N: usize = RS.len();

/// One state counter: completed visits, their summed ns, and the longest single visit (classic's per-sample
/// `max_inc`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VisitStat {
    pub sum_ns: u64,
    pub n: u64,
    pub max_ns: u64,
}

/// The `recoverystate_perf` table of one core.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RsPerf {
    rs: [VisitStat; RS_N],
}

impl RsPerf {
    /// `(classic counter name, counter)` in table order.
    pub fn iter(&self) -> impl Iterator<Item = (&'static str, &VisitStat)> {
        RS.iter().map(|(n, _)| *n).zip(self.rs.iter())
    }

    /// Add another core's table.
    pub fn merge(&mut self, o: &RsPerf) {
        for (a, b) in self.rs.iter_mut().zip(&o.rs) {
            a.sum_ns += b.sum_ns;
            a.n += b.n;
            a.max_ns = a.max_ns.max(b.max_ns);
        }
    }

    /// `self - b`: sums and counts restart, the longest visit is kept (a maximum cannot be differenced from a snapshot,
    /// like the `_min` gauges it survives `perf reset`).
    pub fn since(&self, b: &RsPerf) -> RsPerf {
        let mut o = *self;
        for (d, b) in o.rs.iter_mut().zip(&b.rs) {
            d.sum_ns = d.sum_ns.saturating_sub(b.sum_ns);
            d.n = d.n.saturating_sub(b.n);
        }
        o
    }

    /// A visit of table bit `i` ended after `dur` ns.
    fn exit(&mut self, i: usize, dur: u64) {
        let s = &mut self.rs[i];
        s.sum_ns = s.sum_ns.saturating_add(dur);
        s.n += 1;
        s.max_ns = s.max_ns.max(dur);
    }
}

impl std::ops::Index<usize> for RsPerf {
    type Output = VisitStat;
    fn index(&self, i: usize) -> &VisitStat {
        &self.rs[i]
    }
}

/// The open visits of one PG: its bits at the last fold and when each tracked bit was entered.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct RsTrack {
    bits: u64,
    /// Enter time of each table bit, valid while the bit is set in `bits`.
    since: [Mono; RS_N],
}

impl RsTrack {
    /// The PG's bits are `bits` at `now`: close the visits that ended, open the ones that started.
    pub(crate) fn fold(&mut self, rs: &mut RsPerf, bits: u64, now: Mono) {
        if bits == self.bits {
            return;
        }
        for (i, (_, bit)) in RS.iter().enumerate() {
            let (was, is) = (self.bits & bit != 0, bits & bit != 0);
            if was && !is {
                rs.exit(i, now.saturating_sub(self.since[i]));
            } else if is && !was {
                self.since[i] = now;
            }
        }
        self.bits = bits;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn i(name: &str) -> usize {
        RS.iter().position(|(n, _)| *n == name).unwrap()
    }

    /// A visit runs from the transition that entered the bit to the one that cleared it; the longest one is kept.
    #[test]
    fn visits_are_timed_by_their_transitions() {
        let (mut rs, mut t) = (RsPerf::default(), RsTrack::default());
        let (active, clean) = (pgs::ACTIVE, pgs::CLEAN);
        t.fold(&mut rs, pgs::PEERING, 0);
        t.fold(&mut rs, active, 10);
        t.fold(&mut rs, active | clean, 30);
        t.fold(&mut rs, active, 100);
        t.fold(&mut rs, 0, 110);
        let peering = rs[i("peering_latency")];
        assert_eq!((peering.n, peering.sum_ns, peering.max_ns), (1, 10, 10));
        let clean = rs[i("clean_latency")];
        assert_eq!((clean.n, clean.sum_ns, clean.max_ns), (1, 70, 70));
        // the visit that is still open is not counted yet
        let active_v = rs[i("active_latency")];
        assert_eq!((active_v.n, active_v.sum_ns), (1, 100));
        // unchanged bits cost nothing and do not move a visit
        t.fold(&mut rs, 0, 200);
        assert_eq!(rs[i("active_latency")], active_v);
    }

    /// A replica reports classic's `replicaactive`, not `active` (the OSD maps the bits, `Pg::rs_bits`).
    #[test]
    fn replica_active_is_its_own_state() {
        let (mut rs, mut t) = (RsPerf::default(), RsTrack::default());
        t.fold(&mut rs, REPLICA_ACTIVE, 0);
        t.fold(&mut rs, 0, 2_000_000_000);
        assert_eq!(rs[i("replicaactive_latency")].n, 1);
        assert_eq!(rs[i("replicaactive_latency")].sum_ns, 2_000_000_000);
        assert_eq!(rs[i("active_latency")].n, 0);
    }

    /// A maximum cannot be differenced: `since` restarts sums and counts but keeps the longest visit.
    #[test]
    fn since_restarts_sums_and_keeps_the_longest_visit() {
        let mut a = RsPerf::default();
        a.exit(0, 10);
        a.exit(0, 30);
        let b = a;
        a.exit(0, 20);
        let d = a.since(&b);
        assert_eq!((d[0].n, d[0].sum_ns, d[0].max_ns), (1, 20, 30));
        a.merge(&b);
        assert_eq!((a[0].n, a[0].sum_ns, a[0].max_ns), (5, 100, 30));
    }
}

// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Observers behind the secondary perf loggers (scrub counters, `bluestore.*` latencies) and the `os_alerts` of
//! osd_stat (spec ops-observability 2c, 3a). All state is per core; the control core sums the cumulative copies every
//! core ships with its 1 s stats ([`crate::perf::OpPerf`]). The `recoverystate_perf` state timings are not sampled here:
//! they come from the exact state transitions of the peering state machine (`peering::rsperf`).
use crate::backend::Backend;
use crate::osd::Osd;
use crate::perf::{Avg, OpPerf};
use denc::types::SpgT;
use pgwire::state as st;
use std::collections::{BTreeMap, VecDeque};

/// Scrub outcome counters of one core (primary PGs of replicated pools; the counter names are replicated-only).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct ScrubPerf {
    pub started: u64,
    pub ok: u64,
    pub failed: u64,
    pub ok_elapsed: Avg,
    pub failed_elapsed: Avg,
}

impl ScrubPerf {
    pub(crate) fn since(&self, b: &ScrubPerf) -> ScrubPerf {
        use crate::perf::sub_avg;
        ScrubPerf {
            started: self.started.saturating_sub(b.started),
            ok: self.ok.saturating_sub(b.ok),
            failed: self.failed.saturating_sub(b.failed),
            ok_elapsed: sub_avg(self.ok_elapsed, b.ok_elapsed),
            failed_elapsed: sub_avg(self.failed_elapsed, b.failed_elapsed),
        }
    }

    pub(crate) fn merge(&mut self, o: &ScrubPerf) {
        self.started += o.started;
        self.ok += o.ok;
        self.failed += o.failed;
        self.ok_elapsed.sum_ns += o.ok_elapsed.sum_ns;
        self.ok_elapsed.n += o.ok_elapsed.n;
        self.failed_elapsed.sum_ns += o.failed_elapsed.sum_ns;
        self.failed_elapsed.n += o.failed_elapsed.n;
    }
}

/// Events inside a sliding window, stored as per-second buckets so the count is exact up to one-second granularity
/// (the alert text is "in the last N s") and memory is bounded by the window lifetime — at most one bucket per
/// populated second — instead of by a fixed event cap. A threshold above any fixed cap can therefore still fire.
#[derive(Debug, Default)]
pub(crate) struct Window {
    /// `(second start ns, events in that second)`, ordered oldest -> newest.
    buckets: VecDeque<(u64, u32)>,
}

impl Window {
    /// One second: the bucket granularity of the window.
    const BUCKET_NS: u64 = 1_000_000_000;

    /// Record an event at `now` (ns) and drop buckets whose whole second fell out of a `life_ns` window ending at
    /// `now`. `life_ns` is the window length current at the time of the event (a later, longer lifetime counts the
    /// remaining buckets; buckets already pruned under a shorter lifetime are gone, as with any expiry window).
    pub(crate) fn push(&mut self, now: u64, life_ns: u64) {
        let sec = now - now % Self::BUCKET_NS;
        match self.buckets.back_mut() {
            Some((s, n)) if *s == sec => *n += 1,
            _ => self.buckets.push_back((sec, 1)),
        }
        self.prune(now, life_ns);
    }

    /// Exact number of events inside the `life_ns` window ending at `now` (second granularity).
    pub(crate) fn count(&self, now: u64, life_ns: u64) -> u64 {
        let cutoff = now.saturating_sub(life_ns);
        self.buckets
            .iter()
            .filter(|(s, _)| s.saturating_add(Self::BUCKET_NS) > cutoff)
            .map(|(_, n)| u64::from(*n))
            .sum()
    }

    /// Drop buckets whose whole second is at or before `now - life_ns` (keeps memory bounded by the lifetime).
    fn prune(&mut self, now: u64, life_ns: u64) {
        let cutoff = now.saturating_sub(life_ns);
        while let Some((s, _)) = self.buckets.front() {
            if s.saturating_add(Self::BUCKET_NS) <= cutoff {
                self.buckets.pop_front();
            } else {
                break;
            }
        }
    }
}

#[derive(Debug, Clone)]
struct PgSeen {
    /// Scrub running: start (ns) and the scrub stamps seen when it started (a finished scrub moves them).
    scrub: Option<(u64, (denc::types::UTime, denc::types::UTime))>,
}

/// Samples PG scrub outcomes once per tick (the state timings come from the exact transitions, `peering::rsperf`).
/// Granularity = the tick (1 s).
#[derive(Debug, Default)]
pub(crate) struct PgObs {
    seen: BTreeMap<SpgT, PgSeen>,
    /// Last seen `Pg::shards_repaired` per PG (the PG counts since its instance started).
    repaired: BTreeMap<SpgT, u64>,
    /// Last seen `Pg::dups_rewrites` (`(trims, records)`): PG-log full dup-list rewrites.
    dups: BTreeMap<SpgT, (u64, u64)>,
    /// Last seen snap trim engine counters of the PG (`opexec::Counters`: committed steps, errors, clones deleted by
    /// committed steps, queued snap ids the pre-slot batch purged).
    trim: BTreeMap<SpgT, TrimCum>,
    /// Last seen backoff / drop counters of the PG's op engine (`opexec::Counters`).
    eng: BTreeMap<SpgT, EngCum>,
    /// Last seen recovery / backfill pushes and write-held waits of the PG (`peering::PgCounters`).
    rec: BTreeMap<SpgT, RecCum>,
}

/// Cumulative snap trim engine counters of one PG (`opexec::Counters`).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct TrimCum {
    pub committed: u64,
    pub errors: u64,
    pub clones_removed: u64,
    pub purged_empty: u64,
}

/// Cumulative backoff / drop counters of one PG's op engine (`opexec::Counters`): the liveness suite's backoff coverage
/// and the client ops dropped without a reply, per [`opexec::DropReason`].
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct EngCum {
    pub backoff_block_sent: u64,
    pub backoff_unblock_sent: u64,
    pub backoff_ack_rcvd: u64,
    pub backoff_ack_unknown: u64,
    pub backoff_covered_drop: u64,
    pub dropped_noreply: [u64; opexec::DropReason::COUNT],
}

impl EngCum {
    pub(crate) fn of(c: &opexec::Counters) -> EngCum {
        EngCum {
            backoff_block_sent: c.backoff_block_sent,
            backoff_unblock_sent: c.backoff_unblock_sent,
            backoff_ack_rcvd: c.backoff_ack_rcvd,
            backoff_ack_unknown: c.backoff_ack_unknown,
            backoff_covered_drop: c.backoff_covered_drop,
            dropped_noreply: c.dropped_noreply,
        }
    }
}

/// Cumulative recovery / backfill counters of one PG (`peering::PgCounters`).
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct RecCum {
    pub pushes: u64,
    pub bf_pushes: u64,
    pub waiting_for_write: u64,
}

/// One counter sample's delta: a counter of a PG instance or its op engine counts from 0 when the instance is
/// re-created, so a value below the last sample is a new incarnation and all of it is new work (never a negative delta
/// against the old incarnation's baseline).
fn delta(cum: u64, last: u64) -> u64 {
    if cum < last { cum } else { cum - last }
}

impl PgObs {
    /// Damaged objects a PG repaired since the last sample.
    fn repaired(&mut self, p: &mut OpPerf, spg: SpgT, cum: u64) {
        let last = self.repaired.insert(spg, cum).unwrap_or(0);
        p.shards_repaired += delta(cum, last);
    }

    /// PG log trims a PG rewrote the full dup list for since the last sample.
    fn dups_rewrites(&mut self, p: &mut OpPerf, spg: SpgT, cum: (u64, u64)) {
        let last = self.dups.insert(spg, cum).unwrap_or_default();
        p.pglog_dups_rewrites += delta(cum.0, last.0);
        p.pglog_dups_records += delta(cum.1, last.1);
    }

    /// One PG sampled: `bits` = state bits (+ pseudo bits), `stamps` = (last_scrub, last_deep_scrub) stamps, `lead` =
    /// we are its primary.
    fn sample(
        &mut self,
        p: &mut OpPerf,
        now: u64,
        spg: SpgT,
        bits: u64,
        lead: bool,
        stamps: (denc::types::UTime, denc::types::UTime),
    ) {
        let scrubbing = lead && bits & st::SCRUBBING != 0;
        let Some(s) = self.seen.get_mut(&spg) else {
            if scrubbing {
                p.scrub.started += 1;
            }
            self.seen.insert(
                spg,
                PgSeen {
                    scrub: scrubbing.then_some((now, stamps)),
                },
            );
            return;
        };
        match (s.scrub, scrubbing) {
            (None, true) => {
                p.scrub.started += 1;
                s.scrub = Some((now, stamps));
            }
            (Some((t0, at_start)), false) => {
                // a finished scrub moved the stamps; an aborted / failed one did not
                let el = now.saturating_sub(t0);
                if stamps != at_start {
                    p.scrub.ok += 1;
                    p.scrub.ok_elapsed.add(el);
                } else {
                    p.scrub.failed += 1;
                    p.scrub.failed_elapsed.add(el);
                }
                s.scrub = None;
            }
            _ => {}
        }
    }

    /// Snap trim engine counters a PG's engine added since the last sample (OSD perf counters `snaptrim_steps`,
    /// `snaptrim_errors`, `snaptrim_clones_removed`, `snaptrim_snaps_purged_empty`): the engine counts from its creation,
    /// the observer takes the delta so a re-created engine never makes the OSD counter go back.
    fn trim_perf(&mut self, p: &mut OpPerf, spg: SpgT, cum: TrimCum) {
        let last = self.trim.insert(spg, cum).unwrap_or_default();
        p.snaptrim_steps += delta(cum.committed, last.committed);
        p.snaptrim_errors += delta(cum.errors, last.errors);
        p.snaptrim_clones_removed += delta(cum.clones_removed, last.clones_removed);
        p.snaptrim_snaps_purged_empty += delta(cum.purged_empty, last.purged_empty);
    }

    /// Backoff / drop counters a PG's engine added since the last sample (OSD perf counters `backoff_*` and the
    /// `client_ops_dropped_noreply_*` family): the engine counts from its creation, the observer takes the delta so a
    /// re-created engine (a new interval that peers us out and back in) never makes an OSD counter go back.
    fn eng_perf(&mut self, p: &mut OpPerf, spg: SpgT, cum: EngCum) {
        let last = self.eng.insert(spg, cum).unwrap_or_default();
        p.backoff_block_sent += delta(cum.backoff_block_sent, last.backoff_block_sent);
        p.backoff_unblock_sent += delta(cum.backoff_unblock_sent, last.backoff_unblock_sent);
        p.backoff_ack_rcvd += delta(cum.backoff_ack_rcvd, last.backoff_ack_rcvd);
        p.backoff_ack_unknown += delta(cum.backoff_ack_unknown, last.backoff_ack_unknown);
        p.backoff_covered_drop += delta(cum.backoff_covered_drop, last.backoff_covered_drop);
        for r in opexec::DropReason::ALL {
            let i = r.index();
            p.dropped_noreply[i] += delta(cum.dropped_noreply[i], last.dropped_noreply[i]);
        }
    }

    /// Recovery / backfill counters a PG added since the last sample (OSD perf counters `recovery_pushes`,
    /// `backfill_pushes`, `recovery_waiting_for_write`). A re-created PG instance counts from 0 again.
    fn rec_perf(&mut self, p: &mut OpPerf, spg: SpgT, cum: RecCum) {
        let last = self.rec.insert(spg, cum).unwrap_or_default();
        p.recovery_pushes += delta(cum.pushes, last.pushes);
        p.backfill_pushes += delta(cum.bf_pushes, last.bf_pushes);
        p.recovery_waiting_for_write += delta(cum.waiting_for_write, last.waiting_for_write);
    }

    /// A PG's op engine is going away (`pg_engine_sync` drops it when the PG is no longer a primary here): collect what
    /// it did since the last sample and drop the baseline, so the total neither loses a final incarnation's work nor
    /// measures a re-created engine against it.
    fn eng_retire(&mut self, p: &mut OpPerf, spg: SpgT, trim: TrimCum, cum: EngCum) {
        self.trim_perf(p, spg, trim);
        self.eng_perf(p, spg, cum);
        self.trim.remove(&spg);
        self.eng.remove(&spg);
    }

    /// PGs that vanished since the last sample leave the observer (their state visits are closed by the set that
    /// owned them, `Pg::close_rs`).
    fn forget_gone(&mut self, live: &std::collections::BTreeSet<SpgT>) {
        self.seen.retain(|k, _| live.contains(k));
        self.repaired.retain(|k, _| live.contains(k));
        self.dups.retain(|k, _| live.contains(k));
        self.trim.retain(|k, _| live.contains(k));
        self.eng.retain(|k, _| live.contains(k));
        self.rec.retain(|k, _| live.contains(k));
    }
}

impl<B: Backend> Osd<B> {
    /// Per tick: feed the PG state observer of this core (state visits, scrub outcomes, repaired shards, PG-log dup
    /// rewrites and the snap trim engine counters).
    pub(crate) fn pg_observe(&mut self, states: &[(SpgT, String)]) {
        let now = self.mnow().as_nanos() as u64;
        let mut obs = std::mem::take(&mut self.perf.obs);
        let mut live = std::collections::BTreeSet::new();
        for (spg, s) in states {
            let Some(pg) = self.pg.set.pg(*spg) else {
                continue;
            };
            live.insert(*spg);
            let lead = pg.is_primary();
            let raw = st::parse_state(s).unwrap_or(0);
            // The scrub counters below have replicated-only names; repaired-shard counts still belong in the
            // OSD-wide observers.
            let bits = if pg.is_ec_pool() {
                raw & !st::SCRUBBING
            } else {
                raw
            };
            let h = &pg.info().history;
            obs.sample(
                &mut self.perf.op,
                now,
                *spg,
                bits,
                lead,
                (h.last_scrub_stamp, h.last_deep_scrub_stamp),
            );
            obs.repaired(&mut self.perf.op, *spg, pg.shards_repaired());
            obs.dups_rewrites(&mut self.perf.op, *spg, pg.dups_rewrites());
            let trim = self
                .pg
                .eng
                .get(spg)
                .map_or(TrimCum::default(), |e| TrimCum {
                    committed: e.c.trim_committed,
                    errors: e.c.trim_errors,
                    clones_removed: e.c.trim_clones_removed,
                    purged_empty: e.c.trim_purged_empty,
                });
            obs.trim_perf(&mut self.perf.op, *spg, trim);
            let eng = self
                .pg
                .eng
                .get(spg)
                .map_or(EngCum::default(), |e| EngCum::of(&e.c));
            obs.eng_perf(&mut self.perf.op, *spg, eng);
            obs.rec_perf(
                &mut self.perf.op,
                *spg,
                RecCum {
                    pushes: pg.counters().recovery_pushes,
                    bf_pushes: pg.counters().backfill_pushes,
                    waiting_for_write: pg.counters().recovery_waiting_for_write,
                },
            );
        }
        obs.forget_gone(&live);
        self.perf.obs = obs;
    }

    /// A PG's op engine is dropped (`pg_engine_sync`): collect its counters' last delta and forget the baselines before
    /// the engine is gone (a lost primary does not lose the work of its last second). `c` is the engine's final counter
    /// set, read after its teardown (the teardown's UNBLOCKs and drops are part of it).
    pub(crate) fn perf_retire_engine(&mut self, spg: SpgT, c: &opexec::Counters) {
        let trim = TrimCum {
            committed: c.trim_committed,
            errors: c.trim_errors,
            clones_removed: c.trim_clones_removed,
            purged_empty: c.trim_purged_empty,
        };
        let mut obs = std::mem::take(&mut self.perf.obs);
        obs.eng_retire(&mut self.perf.op, spg, trim, EngCum::of(c));
        self.perf.obs = obs;
    }

    /// `os_alerts` of this OSD: code -> text, the keys the mon turns into health checks (`OBJECT_STORE_WARN` family).
    /// Only conditions we can prove; empty = healthy.
    pub(crate) fn os_alerts(&self) -> BTreeMap<String, String> {
        let mut a = BTreeMap::new();
        let pending = B::wal_tail_loss_count(&self.pg.store)
            + self
                .cl
                .stats
                .iter()
                .enumerate()
                .filter(|(core, _)| *core != self.core_id())
                .filter_map(|(_, stats)| stats.as_ref())
                .map(|stats| stats.wal_tail_loss_pending)
                .sum::<usize>();
        if pending != 0 {
            a.insert(
                "OSD_WAL_TAIL_LOSS".into(),
                format!("{pending} PG entries awaiting WAL tail loss repair or acknowledgement (wal tail loss status)"),
            );
        }
        // classic BLUESTORE_DISK_SIZE_MISMATCH: the device is smaller than what mkfs recorded
        if let Some(m) = self.store.as_ref().and_then(|s| {
            use crate::meta::MetaStore as _;
            s.size_mismatch()
        }) {
            a.insert(
                self.store_id.health_code("DISK_SIZE_MISMATCH"),
                format!(
                    "device size mismatch detected, size at mkfs ({}) > device size ({}), \
                     please stop using this OSD as it might cause data loss",
                    m.0, m.1
                ),
            );
        }
        // own code: erasure pools CRUSH maps onto this OSD that it does not serve (kill switch off, unsupported profile or
        // mode): classic primaries of mixed acting sets stall or run degraded because of it (adr 0039)
        let idle = self.pg_passive_pools();
        if !idle.is_empty() {
            let l: Vec<String> = idle.iter().map(u64::to_string).collect();
            a.insert(
                "FLASHSTORE_EC_POOL_NOT_SERVED".to_owned(),
                format!(
                    "mapped into erasure pool(s) {} that this OSD does not serve (see `ceph tell osd.N status`: ec_pools)",
                    l.join(",")
                ),
            );
        }
        // own code: dedup linked pools that can place data on OSDs without the link feature (classic guard, spec
        // dedup-linking.md 10)
        if !self.pg.dguard_alert.is_empty() {
            a.insert(
                crate::dedupguard::ALERT.to_owned(),
                self.pg.dguard_alert.clone(),
            );
        }
        // own code: tracker 74943, classic ISA OSDs older than the fix in acting sets of ISA pools with several k/m shapes
        if !self.pg.isa_alert.is_empty() {
            a.insert(
                "FLASHSTORE_EC_ISA_DECODE_CACHE".to_owned(),
                self.pg.isa_alert.clone(),
            );
        }
        // own code: merge sources that cannot move to their target's core for lack of store room (adr 0031 am. 4), and
        // sources whose merge completed without them (stranded, am. 5: the merged PG is incomplete here and backfilled
        // by its peers; the copy is deleted once that is done)
        let d = &self.cl.mig.deferred;
        if !d.is_empty() {
            let (strand, wait): (Vec<_>, Vec<_>) = d.values().partition(|x| x.stranded);
            let l = |v: &[&crate::mig::Deferred]| {
                v.iter()
                    .map(|x| x.pgid.to_string())
                    .collect::<Vec<_>>()
                    .join(",")
            };
            let mut msg = Vec::new();
            if !wait.is_empty() {
                msg.push(format!(
                    "{} PG move(s) for merges deferred, no store room at the target's core: {} \
                     (merge waits; free space or add capacity)",
                    wait.len(),
                    l(&wait)
                ));
            }
            if !strand.is_empty() {
                msg.push(format!(
                    "{} merge source(s) stranded on the wrong core: {} (the merged PG backfills from its peers, \
                     the stale copy is deleted after that)",
                    strand.len(),
                    l(&strand)
                ));
            }
            a.insert("FLASHSTORE_PG_MOVE_DEFERRED".to_owned(), msg.join("; "));
        }
        let p = self.op_perf_all();
        // classic BLUESTORE_SLOW_OP_ALERT: durable commits slower than bluestore_log_op_age, and (separately counted,
        // with its own threshold) scrub store ops slower than bluestore_log_scrub_op_age
        let life = self.conf.u64("bluestore_slow_ops_warn_lifetime", 86400);
        let mut slow = Vec::new();
        let thr = self.conf.u64("bluestore_slow_ops_warn_threshold", 1);
        if thr > 0 && p.slow_store_win >= thr {
            slow.push(format!(
                "{} slow store commit(s) (>= {} s)",
                p.slow_store_win,
                self.conf.f64("bluestore_log_op_age", 5.0)
            ));
        }
        let thr = self.conf.u64("bluestore_slow_scrub_ops_warn_threshold", 1);
        if thr > 0 && p.slow_scrub_win >= thr {
            slow.push(format!(
                "{} slow scrub op(s) (>= {} s)",
                p.slow_scrub_win,
                self.conf.f64("bluestore_log_scrub_op_age", 5.0)
            ));
        }
        if !slow.is_empty() {
            a.insert(
                self.store_id.health_code("SLOW_OP_ALERT"),
                format!("observed {} in the last {} s", slow.join(" and "), life),
            );
        }
        // own code (adr 0785): device commands (read, write, deallocate, write zeroes; both storage tiers) that took
        // flashstore_slow_io_ms or longer. NVMe healthy latency is us-ms; 1 s is a pathological IO. The classic
        // BLUESTORE_SLOW_OP_ALERT above times the durable commit (an op), this one the device command.
        let thr = self.conf.u64("bluestore_slow_ops_warn_threshold", 1);
        if thr > 0 && p.slow_io_win >= thr {
            a.insert(
                "FLASHSTORE_SLOW_IO".to_owned(),
                format!(
                    "{} slow device command(s) (>= {} ms) in the last {} s",
                    p.slow_io_win,
                    self.conf.u64("flashstore_slow_io_ms", 1000),
                    life
                ),
            );
        }
        // no classic equivalent (classic BLUESTORE_SPURIOUS_READ_ERRORS means "failed once, retry succeeded": we do not
        // retry): client reads failed with EIO
        if self.conf.bool("flashstore_warn_on_read_errors", true) && p.eio_win > 0 {
            a.insert(
                "FLASHSTORE_READ_ERRORS".to_owned(),
                format!(
                    "{} client read(s) failed with EIO in the last {} s (device or checksum error)",
                    p.eio_win,
                    self.conf.u64("flashstore_read_errors_warn_lifetime", 86400)
                ),
            );
        }
        // own code: PGs stopped by the past-interval bounds check (peering.md 3.8). Recomputed per stat report, never
        // sticky: the entry disappears when no PG is stopped any more.
        let mut stopped = self.pg.set.bounds_stopped();
        for s in self.cl.stats.iter().flatten() {
            stopped.extend(s.pg_bounds_stopped.iter().copied());
        }
        stopped.sort_unstable();
        stopped.dedup();
        if let Some(text) = past_interval_alert(&stopped) {
            a.insert("FLASHSTORE_PG_PAST_INTERVALS".to_owned(), text);
        }
        a
    }
}

/// `FLASHSTORE_PG_PAST_INTERVALS` text: every stopped PG of this OSD with its required and stored range (peering.md 3.8).
pub(crate) fn past_interval_alert(stopped: &[peering::BoundsStoppedPg]) -> Option<String> {
    let l: Vec<String> = stopped
        .iter()
        .map(|s| {
            let (rs, re) = s.required;
            let (ps, pe) = s.past;
            format!("{} required [{rs},{re}) past [{ps},{pe})", s.spg)
        })
        .collect();
    (!l.is_empty()).then(|| {
        format!(
            "{} PG(s) stopped, past interval bounds implausible: {}",
            l.len(),
            l.join("; ")
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use denc::types::UTime;

    fn spg(n: u32) -> SpgT {
        SpgT {
            pgid: denc::types::PgT { pool: 1, seed: n },
            shard: denc::types::ShardId::NO_SHARD,
        }
    }

    /// adr 0037 am. 5 (osd perf counters): the per-PG sampler must not measure a recreated counter against the old
    /// incarnation's baseline. A PG whose engine is re-created counts its work from 0: the OSD total is the sum of the
    /// incarnations, never a smaller number and never negative.
    #[test]
    fn trim_counters_survive_engine_recreation() {
        let (mut o, mut p) = (PgObs::default(), OpPerf::default());
        let g = spg(0);
        let cum = |c: u64| TrimCum {
            committed: c,
            ..TrimCum::default()
        };
        o.trim_perf(&mut p, g, cum(5));
        assert_eq!(p.snaptrim_steps, 5);
        // the engine is re-created (counters from 0) and does 2 steps: a drop below the baseline is the new incarnation
        o.trim_perf(&mut p, g, cum(2));
        assert_eq!(
            p.snaptrim_steps, 7,
            "5 + 2, no subtraction of the old baseline"
        );
        // an engine torn down between two samples: its last delta is collected and its baseline dropped, so the
        // re-created engine's work is added on top (`perf_retire_engine`)
        let (mut o, mut p) = (PgObs::default(), OpPerf::default());
        o.trim_perf(&mut p, g, cum(3));
        o.eng_retire(&mut p, g, cum(5), EngCum::default());
        assert_eq!(
            p.snaptrim_steps, 5,
            "the torn-down engine's last delta counts"
        );
        o.trim_perf(&mut p, g, cum(4));
        assert_eq!(p.snaptrim_steps, 9, "both incarnations add up: 3+2 then 4");
    }

    /// The backoff / drop counters of a re-created engine add up like the trim counters: the liveness suite reads a
    /// monotonic per-OSD number, never one that goes back when a PG is peer-ed out and in again.
    #[test]
    fn backoff_and_drop_counters_survive_engine_recreation() {
        let (mut o, mut p) = (PgObs::default(), OpPerf::default());
        let g = spg(0);
        let cum = |n: u64| EngCum {
            backoff_block_sent: n,
            backoff_covered_drop: n,
            dropped_noreply: {
                let mut d = [0; opexec::DropReason::COUNT];
                d[opexec::DropReason::Stale.index()] = n;
                d
            },
            ..EngCum::default()
        };
        o.eng_perf(&mut p, g, cum(5));
        assert_eq!((p.backoff_block_sent, p.backoff_covered_drop), (5, 5));
        assert_eq!(
            p.dropped_noreply[opexec::DropReason::Stale.index()],
            5,
            "the stale-epoch reason"
        );
        // the engine is re-created (counters from 0): the OSD total keeps growing
        o.eng_perf(&mut p, g, cum(2));
        assert_eq!(p.backoff_block_sent, 7, "5 + 2, no subtraction");
        assert_eq!(p.dropped_noreply[opexec::DropReason::Stale.index()], 7);
        // an engine torn down between two samples: its last delta counts and the new incarnation starts clean
        let (mut o, mut p) = (PgObs::default(), OpPerf::default());
        o.eng_perf(&mut p, g, cum(3));
        o.eng_retire(&mut p, g, TrimCum::default(), cum(5));
        assert_eq!(
            p.backoff_block_sent, 5,
            "the last delta of the torn-down engine"
        );
        o.eng_perf(&mut p, g, cum(4));
        assert_eq!(p.backoff_block_sent, 9);
        // each reason has its own row
        let c = EngCum {
            dropped_noreply: {
                let mut d = [0; opexec::DropReason::COUNT];
                d[opexec::DropReason::NotPrimary.index()] = 2;
                d
            },
            ..EngCum::default()
        };
        let (mut o, mut p) = (PgObs::default(), OpPerf::default());
        o.eng_perf(&mut p, g, c);
        assert_eq!(p.dropped_noreply[opexec::DropReason::NotPrimary.index()], 2);
        assert_eq!(
            p.dropped_noreply[opexec::DropReason::NotInActingSet.index()],
            0
        );
    }

    /// Recovery / backfill pushes of a PG are summed like the trim counters (a re-created PG instance counts from 0).
    #[test]
    fn recovery_pushes_survive_pg_recreation() {
        let (mut o, mut p) = (PgObs::default(), OpPerf::default());
        let g = spg(0);
        let cum = |n: u64| RecCum {
            pushes: n,
            bf_pushes: 2 * n,
            waiting_for_write: 3 * n,
        };
        o.rec_perf(&mut p, g, cum(4));
        assert_eq!(
            (
                p.recovery_pushes,
                p.backfill_pushes,
                p.recovery_waiting_for_write
            ),
            (4, 8, 12)
        );
        o.rec_perf(&mut p, g, cum(1));
        assert_eq!(
            (
                p.recovery_pushes,
                p.backfill_pushes,
                p.recovery_waiting_for_write
            ),
            (5, 10, 15),
            "1/2/3 of the new incarnation add up"
        );
    }

    #[test]
    fn scrub_outcomes_follow_the_scrubbing_bit() {
        let (mut o, mut p) = (PgObs::default(), OpPerf::default());
        let z = (UTime::default(), UTime::default());
        let s = |sec: u64| sec * 1_000_000_000;
        let [act, clean, scrub] = [st::ACTIVE, st::CLEAN, st::SCRUBBING];
        o.sample(&mut p, s(0), spg(0), act | clean, true, z);
        o.sample(&mut p, s(10), spg(0), act | clean | scrub, true, z);
        assert_eq!(p.scrub.started, 1);
        // scrub ends with moved stamps = success
        let moved = (UTime::new(10, 0), UTime::default());
        o.sample(&mut p, s(14), spg(0), act | clean, true, moved);
        assert_eq!((p.scrub.ok, p.scrub.failed), (1, 0));
        assert_eq!(
            p.scrub.ok_elapsed,
            Avg {
                sum_ns: s(4),
                n: 1,
                max_ns: s(4)
            }
        );
        // second scrub ends without moved stamps = failed / aborted
        o.sample(&mut p, s(20), spg(0), act | clean | scrub, true, moved);
        o.sample(&mut p, s(21), spg(0), act | clean, true, moved);
        assert_eq!((p.scrub.started, p.scrub.ok, p.scrub.failed), (2, 1, 1));
        // a replica never feeds the replicated-only scrub counters
        o.sample(&mut p, s(30), spg(1), scrub, false, z);
        assert_eq!(p.scrub.started, 2);
        // gone PGs leave the observer (their state visits are closed by the set)
        let live = std::collections::BTreeSet::new();
        o.forget_gone(&live);
        assert!(o.seen.is_empty());
    }

    #[test]
    fn window_counts_inside_lifetime_and_is_bounded() {
        let mut w = Window::default();
        let s = 1_000_000_000;
        w.push(10, 50 * s);
        w.push(100, 50 * s);
        // both events land in second 0
        assert_eq!(w.count(5 * s, 50 * s), 2);
        assert_eq!(w.count(105 * s, 50 * s), 0, "second 0 aged out");
        assert_eq!(w.count(105 * s, 500 * s), 2);
    }

    /// A threshold above the old fixed cap (256) can fire: the window reports the true count, not a capped one.
    #[test]
    fn window_counts_every_event_without_a_fixed_cap() {
        let mut w = Window::default();
        let s = 1_000_000_000;
        let life = 86_400 * s; // the default lifetime
        // 10_000 slow commits spread over 100 seconds (100/s), far above any threshold an operator might set
        for i in 0..10_000u64 {
            let now = (i / 100) * s + (i % 100) * 10_000_000;
            w.push(now, life);
        }
        assert_eq!(w.count(100 * s, life), 10_000, "no 256 cap");
        // buckets are per second: only the 100 populated seconds exist, not 10_000 entries
        assert_eq!(w.buckets.len(), 100);
    }

    /// Events expire out of the window: the count drops as `now` advances, and the buckets are pruned.
    #[test]
    fn window_expires_events_as_time_advances() {
        let mut w = Window::default();
        let s = 1_000_000_000;
        let life = 60 * s;
        for i in 0..120u64 {
            w.push(i * s, life); // one event per second for two minutes
        }
        assert_eq!(w.count(120 * s, life), 60, "only the last minute is inside");
        // a new event prunes the out-of-window seconds
        w.push(130 * s, life);
        assert_eq!(w.count(130 * s, life), 51);
        assert_eq!(w.buckets.len(), 51, "expired buckets are dropped");
    }
}

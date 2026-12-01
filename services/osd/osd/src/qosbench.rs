// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Boot capacity bench of the op QoS (spec op-qos.md 3.3, adr 0752-op-qos-behaviour): at the end of init, with the mclock
//! scheduler and no capacity set yet, the OSD measures its 4 KiB write IOPS and stores the result as
//! `osd_mclock_max_capacity_iops_ssd` of `osd.N` in the mon config db (the cost floor of every scheduler class), or
//! raises a cluster warning when the result lies outside the accepted band.
//!
//! Data path: the store's bench path ([`crate::meta::MetaWrite::BenchPut`]): scratch objects `bench.<slot>` of the
//! meta collection, never a PG collection, removed at the end and at every mount (a crash leaves no garbage). The
//! writes are queued meta writes, one at a time (each one durable before the next is queued), which a fresh and a used
//! store take alike; the core serves everything else between them (adr 0756 step 5).

use crate::backend::Backend;
use crate::meta::MetaWrite;
use crate::osd::Osd;

/// A running boot capacity bench: `n` blocks, `i` queued so far, `x` the xorshift state of the block data.
pub(crate) struct CapBench {
    count: u64,
    n: u64,
    i: u64,
    x: u64,
    cur: f64,
    t0: std::time::Instant,
}

/// Bytes the bench writes, in [`BLOCK`] writes (spec op-qos.md 3.3 rule 2).
pub(crate) const COUNT: u64 = 12_288_000;
const BLOCK: u64 = 4096;
/// The capacity option of the all-flash media and its accepted band.
pub(crate) const KEY: &str = "osd_mclock_max_capacity_iops_ssd";
const LOW: &str = "osd_mclock_iops_capacity_low_threshold_ssd";
const HIGH: &str = "osd_mclock_iops_capacity_threshold_ssd";
/// Classic's function name, the prefix of its log lines.
const WHO: &str = "maybe_override_max_osd_capacity_for_qos";

impl<B: Backend> Osd<B> {
    /// Effective numeric value of a schema option (configured, else the pinned default).
    fn num(&self, key: &str) -> f64 {
        crate::schema::current(&self.conf, key)
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(0.0)
    }

    /// The last step of init (spec op-qos.md 3.3 rules 7, 13): start the bench when it is due; its end stores or
    /// reports the result and starts the boot (boot completes after it, as with classic). `false` = no bench runs.
    pub(crate) fn qos_capacity_bench(&mut self) -> bool {
        let Some(cur) = self.qos_bench_due() else {
            return false;
        };
        self.capacity_bench_start(COUNT, cur)
    }

    /// Is the bench due (spec op-qos.md 3.3 rules 1, 8, 13)? `Some(current capacity)` (0 when forced), `None` = not.
    pub(crate) fn qos_bench_due(&mut self) -> Option<f64> {
        let (mclock, _) = self.conf.op_queue(crate::osd::op_queue_coin());
        if !mclock || self.conf.bool("osd_mclock_skip_benchmark", false) {
            return None;
        }
        if self
            .conf
            .bool("osd_mclock_force_run_benchmark_on_init", false)
        {
            return Some(0.0);
        }
        let cur = self.num(KEY);
        let default = crate::schema::effective_default(KEY)
            .and_then(|v| v.parse::<f64>().ok())
            .unwrap_or(peering::qos::DEFAULT_IOPS);
        if cur != default {
            self.logl(
                1,
                format!(
                    "{WHO} default_iops: {default:.2} cur_iops: {cur:.2}. Skip OSD benchmark test."
                ),
            );
            return None;
        }
        Some(cur)
    }

    /// Start writing `count` bytes in 4 KiB blocks of pseudo-random data through the store's bench path; the end
    /// ([`Self::capacity_bench_done`]) takes the 4 KiB write IOPS of the write phase (cleanup not timed). `false` = the
    /// precheck refused the run (logged, no result).
    pub(crate) fn capacity_bench_start(&mut self, count: u64, cur: f64) -> bool {
        let refused = self.bench_limits_err(count, BLOCK).or_else(|| {
            self.store
                .is_none()
                .then(|| "ObjectStore not found!".into())
        });
        if let Some(e) = refused {
            self.logl(0, format!("{WHO} osd bench err: -5 osd bench errstr: {e}"));
            return false;
        }
        self.logl(
            0,
            format!(
                "OSD Bench Test Params: count: {count} Bytes block size: 4 KiB number of objects: {} object size: 4 KiB",
                crate::meta::BENCH_SLOTS
            ),
        );
        self.cap_bench = Some(CapBench {
            count,
            n: count.div_ceil(BLOCK),
            i: 0,
            // xorshift64: incompressible bytes like classic's random blocks, without a rng dependency
            x: 0x9E37_79B9_7F4A_7C15u64 ^ u64::from(self.id.whoami.unsigned_abs()),
            cur,
            t0: std::time::Instant::now(),
        });
        self.capacity_bench_step();
        true
    }

    /// Queue the next block (its ack queues the one after), after the last one the cleanup.
    fn capacity_bench_step(&mut self) {
        let Some(b) = self.cap_bench.as_mut() else {
            return;
        };
        if b.i == b.n {
            let el = b.t0.elapsed().as_secs_f64().max(1e-9);
            self.meta_write("bench cleanup", MetaWrite::BenchCleanup, None, move |o| {
                o.capacity_bench_done(el)
            });
            return;
        }
        let mut buf = vec![0u8; BLOCK as usize];
        for w in buf.as_chunks_mut::<8>().0 {
            b.x ^= b.x << 13;
            b.x ^= b.x >> 7;
            b.x ^= b.x << 17;
            *w = b.x.to_le_bytes();
        }
        let slot = b.i % crate::meta::BENCH_SLOTS;
        b.i += 1;
        self.meta_write("bench write", MetaWrite::BenchPut(slot, buf), None, |o| {
            o.capacity_bench_step()
        });
    }

    /// The bench's scratch objects are gone: log and store the result (`el` = seconds of the write phase), boot.
    fn capacity_bench_done(&mut self, el: f64) {
        let Some(b) = self.cap_bench.take() else {
            return;
        };
        self.logl(0, format!("perform_write_test: Test took {el:.2} secs."));
        self.logl(0, "cleanup: Clean-up done.");
        let bw = b.count as f64 / el;
        let iops = bw / BLOCK as f64;
        self.logl(
            0,
            format!(
                "run_test: osd bench result - bandwidth: {}/s iops: {iops:.2} elapsed_sec: {el:.2}",
                crate::tellx::byte_text(bw as u64)
            ),
        );
        self.qos_capacity_result(iops, b.cur);
        // init ends here: the boot starts now (unless a shutdown came first)
        if self.state == crate::osd::State::Initializing {
            self.start_boot();
        }
    }

    /// A bench result (spec op-qos.md 3.3 rules 3, 4, 12): inside the band it goes to the mon config db for `osd.N`
    /// (the mon's config push makes it effective; a refused command sets it at the default level in memory,
    /// [`Self::qos_capacity_set_reply`]); outside, a cluster warning and the capacity stays at `cur`.
    pub(crate) fn qos_capacity_result(&mut self, iops: f64, cur: f64) {
        let (lo, hi) = (self.num(LOW), self.num(HIGH));
        if iops < lo || iops > hi {
            let m = format!(
                "OSD bench result of {iops:.6} IOPS is not within the threshold limit range of {lo:.6} IOPS and {hi:.6} IOPS for osd.{}. IOPS capacity is unchanged at {cur:.6} IOPS. The recommendation is to establish the osd's IOPS capacity using other benchmark tools (e.g. Fio) and then override osd_mclock_max_capacity_iops_[hdd|ssd].",
                self.id.whoami
            );
            self.logl(0, format!("log_channel(cluster) log [WRN] : {m}"));
            self.clog(messages::clog::WARN, &m);
            return;
        }
        let v = format!("{iops:.6}");
        let c = format!(
            r#"{{"prefix":"config set","who":"osd.{}","name":"{KEY}","value":"{v}"}}"#,
            self.id.whoami
        );
        let tid = self.mc.send_command(&c, Vec::new());
        self.logl(0, format!("mon_cmd_set_config Set {KEY} = {v}"));
        self.qos_capacity_tid = Some((tid, v));
    }

    /// The mon's answer to the capacity `config set`: refused = the value applies at the default level in memory
    /// (effective until restart, not persisted; spec op-qos.md 3.3 rule 12). `false` = not that command.
    pub(crate) fn qos_capacity_set_reply(&mut self, tid: u64, r: i32) -> bool {
        let Some((t, v)) = self.qos_capacity_tid.take() else {
            return false;
        };
        if t != tid {
            self.qos_capacity_tid = Some((t, v));
            return false;
        }
        if r != 0 {
            self.logl(
                0,
                format!("mon refused {KEY} = {v} ({r}): applied in memory only"),
            );
            if let Err(e) = self.conf.set(crate::config::Level::Default, KEY, &v) {
                self.logl(0, format!("WARNING {KEY} = {v}: {e}"));
            }
            self.conf_changed();
            self.publish_conf();
        }
        true
    }
}

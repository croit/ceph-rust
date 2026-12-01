// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Aggregate listing admission. One scattered request is active per OSD; its
//! synchronous work through reply construction is charged to a duty-cycle budget.
//! No idle credit accumulates. Small per-part examined/returned limits bound bursts
//! and deferred transport work, including filtered and pruning-only requests.
use crate::backend::Backend;
use crate::osd::Osd;
use crate::tell::{Out, ReplyTo};
use serde_json::{Value, json};
use std::collections::VecDeque;
use std::time::{Duration, Instant};

const MAX_PENDING: usize = 128;
const MAX_QUEUED_BYTES: usize = 1024 * 1024;

#[derive(Debug)]
struct Job {
    cmd: Value,
    to: ReplyTo,
    bytes: usize,
}

#[derive(Debug)]
struct Active {
    seq: u64,
    at: Duration,
    real: Option<Instant>,
    work: Duration,
    worker_max: Duration,
    worker_total: Duration,
    duty: u32,
}

/// The control core owns this state; worker parts execute only for its active job.
#[derive(Debug, Default)]
pub(crate) struct ListingThrottle {
    queue: VecDeque<Job>,
    bytes: usize,
    active: Option<Active>,
    eligible: Duration,
    seq: u64,
    completed: u64,
    rejected: u64,
    work_ns: u64,
}

fn reply_link(to: &ReplyTo) -> Option<u64> {
    match to {
        ReplyTo::Tell { link, .. }
        | ReplyTo::Legacy { link, .. }
        | ReplyTo::DedupList { link, .. } => Some(*link),
        ReplyTo::Listing { to, .. } => reply_link(to),
        ReplyTo::Asok(_) | ReplyTo::Internal => None,
    }
}

impl ListingThrottle {
    fn enqueue(&mut self, cmd: Value, to: ReplyTo) -> Result<(), ReplyTo> {
        let bytes = cmd.to_string().len();
        if self.queue.len() >= MAX_PENDING || bytes > MAX_QUEUED_BYTES.saturating_sub(self.bytes) {
            self.rejected += 1;
            return Err(to);
        }
        self.bytes += bytes;
        self.queue.push_back(Job { cmd, to, bytes });
        Ok(())
    }

    fn start(&mut self, now: Duration, duty: u32) -> Option<(Job, u64)> {
        if self.active.is_some() || duty < 100 && now < self.eligible {
            return None;
        }
        let job = self.queue.pop_front()?;
        self.bytes -= job.bytes;
        self.seq += 1;
        self.active = Some(Active {
            seq: self.seq,
            at: now,
            real: Some(Instant::now()),
            work: Duration::ZERO,
            worker_max: Duration::ZERO,
            worker_total: Duration::ZERO,
            duty,
        });
        Some((job, self.seq))
    }

    /// `elapsed` is control-core work; the busiest core determines the duty period.
    fn finish(&mut self, seq: u64, now: Duration, elapsed: Duration) {
        // A finish that is not the active job's (stale or duplicate) charges nothing.
        let Some(a) = self.active.take_if(|a| a.seq == seq) else {
            return;
        };
        let busiest = elapsed.max(a.worker_max);
        self.eligible = now.max(a.at.saturating_add(busiest.mul_f64(100.0 / a.duty as f64)));
        self.work_ns = self
            .work_ns
            .saturating_add((elapsed + a.worker_total).as_nanos().min(u64::MAX as u128) as u64);
        self.completed += 1;
    }

    pub(crate) fn deadline(&self) -> Option<Duration> {
        (self.active.is_none() && !self.queue.is_empty()).then_some(self.eligible)
    }

    pub(crate) fn forget_link(&mut self, link: u64) {
        self.queue.retain(|j| reply_link(&j.to) != Some(link));
        self.bytes = self.queue.iter().map(|j| j.bytes).sum();
        // An active scatter must finish and be charged even if the requester left.
    }

    pub(crate) fn status(&self, now: Duration) -> Value {
        json!({"queued":self.queue.len(),"queued_bytes":self.bytes,"active":self.active.is_some(),
            "completed_total":self.completed,"rejected_total":self.rejected,"work_ns_total":self.work_ns,
            "next_eligible_in_ms":self.eligible.saturating_sub(now).as_secs_f64()*1000.0})
    }
}

impl<B: Backend> Osd<B> {
    /// Queue both wire and administrative listing behind the same OSD-wide gate.
    pub(crate) fn listing_enqueue(&mut self, cmd: Value, to: ReplyTo) {
        if self.drain_until.is_some() || self.state == crate::osd::State::Stopping || self.pg.dead {
            return self.finish_cmd(to, (-108, "OSD shutting down".into(), Out::default()));
        }
        if let Err(to) = self.listing.enqueue(cmd, to) {
            self.finish_cmd(to, (-16, "dedup listing queue full".into(), Out::default()));
        }
        self.listing_poll();
    }

    /// One request at most per timer turn; there is no sleep or polling loop.
    pub(crate) fn listing_poll(&mut self) {
        if self.listing.queue.is_empty() {
            return;
        }
        let duty = self
            .conf
            .u64("flashstore_dedup_list_duty_pct", 10)
            .clamp(1, 100) as u32;
        let Some((mut job, seq)) = self.listing.start(self.now, duty) else {
            return;
        };
        let to = ReplyTo::Listing {
            seq,
            to: Box::new(job.to),
        };
        let wire = matches!(&to, ReplyTo::Listing { to, .. } if matches!(to.as_ref(), ReplyTo::DedupList { .. }));
        if self.drain_until.is_some() || self.pg.dead {
            return self.finish_cmd(to, (-108, "OSD shutting down".into(), Out::default()));
        }
        if wire && !self.conf.bool("flashstore_dedup_list", false) {
            return self.finish_cmd(to, (-95, "dedup listing disabled".into(), Out::default()));
        }
        if wire
            && !self.map.as_ref().is_some_and(|m| {
                job.cmd["pool"]
                    .as_i64()
                    .is_some_and(|p| m.pool(p).is_some())
            })
        {
            return self.finish_cmd(
                to,
                (
                    -2,
                    "dedup listing no longer available".into(),
                    Out::default(),
                ),
            );
        }
        // Validate before capping: an invalid admin request must not become valid.
        if let Err((r, s)) = crate::tellx::dedup_list_req(&job.cmd) {
            return self.finish_cmd(to, (r, s, Out::default()));
        }
        let cap = self
            .conf
            .u64("flashstore_dedup_list_max_entries", 64)
            .clamp(1, i32::MAX as u64);
        let max = job.cmd["max"].as_u64().unwrap_or(1000).min(cap);
        job.cmd["max"] = max.into();
        job.cmd["max_examined"] = cap.into();
        job.cmd["_listing_governed"] = true.into();
        let scan = self.conf.u64("flashstore_dedup_list_slice_ms", 5).max(1) as f64 / 1000.0;
        let requested = job.cmd["max_duration"].as_f64().unwrap_or(1.0);
        job.cmd["max_duration"] = if requested > 0.0 {
            requested.min(scan)
        } else {
            scan
        }
        .into();
        if let Some(res) = self.scatter(&job.cmd, &to) {
            self.finish_cmd(to, res);
        } else {
            self.listing_pause();
        }
    }

    /// A wrapper's original reply is completely built/queued before accounting.
    pub(crate) fn listing_finish(&mut self, seq: u64) {
        let Some(a) = self.listing.active.as_ref() else {
            return;
        };
        let elapsed = a.work + a.real.as_ref().map_or(Duration::ZERO, Instant::elapsed);
        self.listing.finish(seq, self.now, elapsed);
    }

    pub(crate) fn listing_pause(&mut self) {
        if let Some(a) = self.listing.active.as_mut()
            && let Some(real) = a.real.take()
        {
            a.work += real.elapsed();
        }
    }

    pub(crate) fn listing_resume(&mut self) {
        if let Some(a) = self.listing.active.as_mut() {
            a.real = Some(Instant::now());
        }
    }

    pub(crate) fn listing_part_work(&mut self, ns: u64) {
        if let Some(a) = self.listing.active.as_mut() {
            let work = Duration::from_nanos(ns);
            a.worker_max = a.worker_max.max(work);
            a.worker_total += work;
        }
    }

    pub(crate) fn listing_abort_queued(&mut self) {
        let jobs = std::mem::take(&mut self.listing.queue);
        self.listing.bytes = 0;
        for j in jobs {
            self.finish_cmd(j.to, (-108, "OSD shutting down".into(), Out::default()));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn job(t: &mut ListingThrottle, tok: u64) {
        t.enqueue(json!({"pool":1}), ReplyTo::Asok(tok)).unwrap();
    }
    #[test]
    fn duty_is_aggregate_and_idle_does_not_accumulate_burst_credit() {
        let mut t = ListingThrottle::default();
        for i in 0..20 {
            job(&mut t, i);
        }
        let (_, id) = t.start(Duration::ZERO, 10).unwrap();
        assert!(
            t.start(Duration::ZERO, 10).is_none(),
            "only one active scatter"
        );
        t.finish(id, Duration::ZERO, Duration::from_millis(1));
        assert_eq!(t.deadline(), Some(Duration::from_millis(10)));
        assert!(t.start(Duration::from_millis(9), 10).is_none());
        let (_, id) = t.start(Duration::from_secs(1), 10).unwrap();
        t.finish(id, Duration::from_secs(1), Duration::from_millis(1));
        assert!(t.start(Duration::from_millis(1009), 10).is_none());
        assert!(t.start(Duration::from_millis(1010), 10).is_some());
    }
    #[test]
    fn pending_count_and_bytes_are_bounded_and_disconnect_releases_queued_work() {
        let mut t = ListingThrottle::default();
        for _ in 0..MAX_PENDING {
            t.enqueue(
                json!({}),
                ReplyTo::DedupList {
                    link: 7,
                    tid: 1,
                    now_ns: 0,
                },
            )
            .unwrap();
        }
        assert!(t.enqueue(json!({}), ReplyTo::Asok(1)).is_err());
        t.forget_link(7);
        assert_eq!((t.queue.len(), t.bytes), (0, 0));
        assert!(
            t.enqueue(
                json!({"after":"x".repeat(MAX_QUEUED_BYTES)}),
                ReplyTo::Asok(1)
            )
            .is_err()
        );
        job(&mut t, 1);
        let (_, id) = t.start(Duration::ZERO, 100).unwrap();
        t.finish(id, Duration::ZERO, Duration::from_millis(1));
        job(&mut t, 2);
        assert!(t.start(Duration::from_millis(1), 100).is_some());
    }

    #[test]
    fn worker_wait_is_not_charged_as_work_or_accumulated_as_credit() {
        let mut t = ListingThrottle::default();
        job(&mut t, 1);
        job(&mut t, 2);
        job(&mut t, 3);
        let (_, id) = t.start(Duration::ZERO, 10).unwrap();
        t.finish(id, Duration::from_secs(5), Duration::from_millis(1));
        let (_, id) = t.start(Duration::from_secs(5), 10).unwrap();
        t.finish(id, Duration::from_secs(5), Duration::from_millis(1));
        assert!(t.start(Duration::from_millis(5009), 10).is_none());
        assert!(t.start(Duration::from_millis(5010), 10).is_some());
    }

    #[test]
    fn stale_finish_leaves_the_active_job_running() {
        let mut t = ListingThrottle::default();
        job(&mut t, 1);
        job(&mut t, 2);
        let (_, id) = t.start(Duration::ZERO, 100).unwrap();
        t.finish(id + 1, Duration::ZERO, Duration::from_millis(1));
        assert!(
            t.active.is_some(),
            "a stale finish must not end the active job"
        );
        assert_eq!(t.completed, 0);
        t.finish(id, Duration::ZERO, Duration::from_millis(1));
        assert_eq!(t.completed, 1);
        t.finish(id, Duration::ZERO, Duration::from_millis(1));
        assert_eq!(t.completed, 1, "a duplicate finish charges nothing");
    }

    #[test]
    fn parallel_core_work_is_budgeted_by_the_busiest_core() {
        let mut t = ListingThrottle::default();
        job(&mut t, 1);
        job(&mut t, 2);
        let (_, id) = t.start(Duration::ZERO, 10).unwrap();
        let a = t.active.as_mut().unwrap();
        a.worker_max = Duration::from_millis(3);
        a.worker_total = Duration::from_millis(5);
        t.finish(id, Duration::from_millis(3), Duration::from_millis(1));
        assert_eq!(t.work_ns, 6_000_000);
        assert_eq!(t.deadline(), Some(Duration::from_millis(30)));
    }
}

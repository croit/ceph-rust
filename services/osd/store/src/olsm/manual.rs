// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
//! Owner-local state and status of an asynchronous native omap compaction.

use super::job::MergeOut;
use super::manifest::{KeySpan, Manifest, ManualTopScan};
use super::run::RunMeta;
use std::collections::BTreeSet;
use std::ops::AddAssign;
use std::sync::Arc;
use std::time::Instant;

/// Result of submitting a job to the owning store handle.
#[derive(Debug, PartialEq, Eq)]
pub enum ManualCompactStart {
    Started(Vec<ManualCompactStatus>),
    AlreadyRunning(Vec<ManualCompactStatus>),
    Noop,
    Unsupported,
    InvalidRange,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ManualCompactPhase {
    Flushing,
    Selecting,
    Compacting,
    Publishing,
    Completed,
    Failed,
}

impl ManualCompactPhase {
    pub fn is_active(self) -> bool {
        !matches!(self, Self::Completed | Self::Failed)
    }
}

/// Published work. Byte counts are chunk payload bytes of merge inputs and outputs,
/// including descriptors retained as prefix residuals on the output side.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ManualCompactCounters {
    pub flushes: u64,
    pub merges: u64,
    pub input_runs: u64,
    pub output_runs: u64,
    pub input_bytes: u64,
    pub output_bytes: u64,
}

impl AddAssign for ManualCompactCounters {
    fn add_assign(&mut self, other: Self) {
        self.flushes += other.flushes;
        self.merges += other.merges;
        self.input_runs += other.input_runs;
        self.output_runs += other.output_runs;
        self.input_bytes += other.input_bytes;
        self.output_bytes += other.output_bytes;
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ManualCompactStatus {
    pub job_id: u64,
    pub shard: u32,
    pub phase: ManualCompactPhase,
    pub elapsed_ns: u64,
    pub counters: ManualCompactCounters,
    pub error: Option<String>,
}

#[derive(Debug)]
pub(crate) struct ManualCompaction {
    status: ManualCompactStatus,
    started: Instant,
    spans: Arc<[KeySpan]>,
    /// Initial installed runs and any outputs reserved by a merge already in progress at acceptance.
    frontier: u64,
    scan_after: Option<u64>,
    pending: Arc<BTreeSet<u64>>,
    /// While a candidate cannot fit, try another seed before declaring the frontier blocked.
    budget_after: Option<u64>,
    pub(crate) top_scan: Option<ManualTopScan>,
    /// Newest generation required at acceptance. A generation is always flushed as a whole.
    pub(crate) flush_lsn: Option<u64>,
    durable_lsn: u64,
    /// Give automatic maintenance one turn between manual picks.
    pub(crate) background_turn: bool,
    /// Tighten retries of an oversized manual manifest without changing automatic policy.
    pub(crate) input_limit: usize,
}

impl ManualCompaction {
    pub(crate) fn new(
        job_id: u64,
        shard: u32,
        spans: Arc<[KeySpan]>,
        frontier: u64,
        flush_lsn: Option<u64>,
    ) -> Self {
        Self {
            status: ManualCompactStatus {
                job_id,
                shard,
                phase: if flush_lsn.is_some() {
                    ManualCompactPhase::Flushing
                } else {
                    ManualCompactPhase::Selecting
                },
                elapsed_ns: 0,
                counters: ManualCompactCounters::default(),
                error: None,
            },
            started: Instant::now(),
            spans,
            frontier,
            scan_after: (frontier != 0).then_some(0),
            pending: Arc::default(),
            budget_after: None,
            top_scan: None,
            flush_lsn,
            durable_lsn: 0,
            background_turn: true,
            input_limit: usize::MAX,
        }
    }

    fn elapsed_ns(&self) -> u64 {
        self.started
            .elapsed()
            .as_nanos()
            .try_into()
            .unwrap_or(u64::MAX)
    }

    pub(crate) fn is_active(&self) -> bool {
        self.status.phase.is_active()
    }

    pub(crate) fn status(&self) -> ManualCompactStatus {
        let mut status = self.status.clone();
        if status.phase.is_active() {
            status.elapsed_ns = self.elapsed_ns();
        }
        status
    }

    fn finish(&mut self, phase: ManualCompactPhase, error: Option<String>) {
        self.status.phase = phase;
        self.status.elapsed_ns = self.elapsed_ns();
        self.status.error = error;
        Arc::make_mut(&mut self.pending).clear();
        self.top_scan = None;
        self.flush_lsn = None;
    }

    pub(crate) fn fail(&mut self, error: String) {
        if self.is_active() {
            self.finish(ManualCompactPhase::Failed, Some(error));
        }
    }

    /// Allow a pre-existing merge to reconcile before the scan. While the scan is in
    /// progress, the driver reserves the merge slot so installed runs cannot disappear.
    pub(crate) fn scan(&mut self, man: &Manifest) -> bool {
        const RUNS_PER_POLL: usize = 32;
        let Some(after) = self.scan_after else {
            return true;
        };
        let mut runs = man.runs_by_id(after, self.frontier);
        for run in runs.by_ref().take(RUNS_PER_POLL) {
            self.scan_after = Some(run.id);
            if overlaps(&self.spans, run) {
                Arc::make_mut(&mut self.pending).insert(run.id);
            }
        }
        if runs.next().is_none() {
            self.scan_after = None;
        }
        self.scan_after.is_none()
    }

    pub(crate) fn advance(&mut self, durable_lsn: u64) {
        let phase = if self.flush_lsn.is_some() {
            ManualCompactPhase::Flushing
        } else if self.scan_after.is_some() {
            ManualCompactPhase::Selecting
        } else if !self.pending.is_empty() {
            ManualCompactPhase::Compacting
        } else if self.durable_lsn > durable_lsn {
            ManualCompactPhase::Publishing
        } else {
            ManualCompactPhase::Completed
        };
        if phase == ManualCompactPhase::Completed {
            self.finish(phase, None);
        } else {
            self.status.phase = phase;
        }
    }

    pub(crate) fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }

    pub(crate) fn next_seed(&self) -> Option<u64> {
        use std::ops::Bound::{Excluded, Unbounded};
        self.pending
            .range((Unbounded, self.budget_after.map_or(Unbounded, Excluded)))
            .next_back()
            .copied()
    }

    pub(crate) fn skip_budget(&mut self, seed: u64) {
        self.budget_after = Some(seed);
    }

    pub(crate) fn refused(&mut self, input_limit: usize) {
        self.input_limit = self.input_limit.min(input_limit);
        self.budget_after = None;
    }

    /// Once the boundary is flushed, keep ordinary picks from mixing its
    /// tracked runs with fresh writes. Unrelated automatic work can still run.
    pub(crate) fn reservation(&self) -> Option<Arc<BTreeSet<u64>>> {
        (self.is_active() && self.flush_lsn.is_none()).then(|| self.pending.clone())
    }

    pub(crate) fn flushed(&mut self, run: &RunMeta, lsn: u64, manual: bool) {
        let Some(boundary) = self.flush_lsn else {
            return;
        };
        if run.lsn_lo > boundary {
            return;
        }
        let selected = overlaps(&self.spans, run);
        if selected {
            Arc::make_mut(&mut self.pending).insert(run.id);
            self.budget_after = None;
        }
        if selected || manual {
            self.status.counters.flushes += 1;
            self.durable_lsn = self.durable_lsn.max(lsn);
        }
        if run.lsn_hi >= boundary {
            self.flush_lsn = None;
        }
    }

    pub(crate) fn merged(
        &mut self,
        inputs: &[Arc<RunMeta>],
        out: &MergeOut,
        bottom: bool,
        lsn: u64,
        manual: bool,
    ) {
        // Any new merge could make a previously oversized lower closure fit.
        self.budget_after = None;
        if self.scan_after.is_some() {
            // The merge had already reserved its output IDs when the job started. The
            // scan picks up its current descendants, including same-ID prefix residuals.
            if inputs.iter().any(|r| overlaps(&self.spans, r)) {
                self.durable_lsn = self.durable_lsn.max(lsn);
            }
            return;
        }
        let mut tracked = false;
        for r in inputs {
            if Arc::make_mut(&mut self.pending).remove(&r.id) {
                tracked = true;
                if out
                    .residuals
                    .iter()
                    .any(|s| s.id == r.id && overlaps(&self.spans, s))
                {
                    Arc::make_mut(&mut self.pending).insert(r.id);
                }
            }
        }
        if !tracked && !manual {
            return;
        }
        if tracked && !bottom {
            Arc::make_mut(&mut self.pending).extend(
                out.runs
                    .iter()
                    .filter(|r| overlaps(&self.spans, r))
                    .map(|r| r.id),
            );
        }
        self.durable_lsn = self.durable_lsn.max(lsn);
        if !manual {
            return; // Track pressure-GC descendants and durability, but do not credit its work.
        }
        let c = &mut self.status.counters;
        c.merges += 1;
        c.input_runs += inputs.len() as u64;
        c.output_runs += (out.runs.len() + out.residuals.len()) as u64;
        c.input_bytes += inputs.iter().map(|r| r.data_bytes()).sum::<u64>();
        c.output_bytes += out
            .runs
            .iter()
            .chain(&out.residuals)
            .map(RunMeta::data_bytes)
            .sum::<u64>();
    }
}

fn overlaps(spans: &[KeySpan], run: &RunMeta) -> bool {
    spans.iter().any(|s| s.overlaps_run(run))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pressure_gc_reconciles_pending_without_crediting_manual_counters() {
        let mut job = ManualCompaction::new(1, 0, Arc::from([KeySpan::whole()]), 0, None);
        let mut run = RunMeta::default();
        run.id = 7;
        let run = Arc::new(run);
        Arc::make_mut(&mut job.pending).insert(run.id);
        job.merged(&[run], &MergeOut::default(), true, 42, false);
        assert!(job.pending.is_empty());
        assert_eq!(job.durable_lsn, 42);
        assert_eq!(job.status.counters, ManualCompactCounters::default());
        job.advance(41);
        assert!(job.is_active());
        job.advance(42);
        assert_eq!(job.status.phase, ManualCompactPhase::Completed);
    }
}

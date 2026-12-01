// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Deferred, best-effort write-time dedup records (doc/spec/dedup-collection.md 13, adr 0593 am. 5).
//!
//! The transaction caches an eligible write's physical runs at submit using their staging CRCs. Candidates hold only
//! an eviction receipt and identity, never a second payload or a cache pin. Idle job slices read by reference through
//! the store's cache-only path; loss of any run drops the candidate without data IO. Client reads promote these same
//! cache entries normally. The final record uses the scrub's identity-checked `TOp::DedupRecord`.

use crate::dedup::{Hasher, now_ns};
use crate::{StoreAdapter, gh, pg_coll};
use denc::types::SpgT;
use peering::store::{DedupCand, DedupWriteCfg, WriteRecCounters};
use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use store::dev::{BlockDev, Clock};
use store::obj::dedup::DigestAlg;
use store::obj::{DataVersion, OTxn, ObjError, TOp};

/// Default bytes hashed per call of the job (about 19 us of SHA-256 at 1.75 GB/s).
/// A client completion that arrives during hashing waits at most one slice.
pub const SLICE: usize = 32 << 10;
/// Candidates queued at most (the budget bounds their bytes; this bounds the entries of small objects).
pub const QUEUE_MAX: usize = 8192;
/// Stop copying for 100 ms after a candidate loses its cached data before hashing finishes.
pub const EVICTION_BACKOFF_NS: u64 = 100_000_000;
/// A candidate whose store loads refuse it this often is dropped.
const LATER_MAX: u8 = 16;

#[derive(Debug)]
struct Entry {
    spg: SpgT,
    interval: u32,
    cand: DedupCand,
    /// The object's data state (onode id, tracking generation, data version) when the write was durable: the record is
    /// staged only against this state (`TOp::DedupRecord { expect }`, checked atomically by the store at staging). A later
    /// write, a delete and recreate (new onode id) or a tracking switch (new generation) makes the candidate stale.
    ident: DataVersion,
    later: u8,
    receipt: Arc<store::obj::WriteReceipt>,
}

#[derive(Debug)]
struct Job {
    e: Entry,
    pos: usize,
    hasher: Hasher,
}

/// Deferred-record state of one core.
#[derive(Debug)]
pub(crate) struct Wrec {
    on: Cell<bool>,
    last_evicted: Cell<Option<u64>>,
    budget: Cell<u64>,
    slice: Cell<usize>,
    unhashed: Arc<AtomicU64>,
    q: RefCell<VecDeque<Entry>>,
    job: RefCell<Option<Job>>,
    c: RefCell<WriteRecCounters>,
}

impl Wrec {
    pub(crate) fn pending(&self) -> bool {
        self.job.borrow().is_some() || !self.q.borrow().is_empty()
    }

    pub(crate) fn set_cap(&self, bytes: u64) {
        self.budget.set(bytes);
    }

    pub(crate) fn set_slice(&self, bytes: usize) {
        self.slice.set(bytes.next_multiple_of(store::BLK));
    }
}

impl Default for Wrec {
    fn default() -> Self {
        Wrec {
            on: Cell::new(true),
            last_evicted: Cell::new(None),
            budget: Cell::new(0),
            slice: Cell::new(SLICE),
            unhashed: Default::default(),
            q: Default::default(),
            job: Default::default(),
            c: Default::default(),
        }
    }
}

/// What the object's store state says about a candidate.
enum Check {
    /// Still the version and data state the copy was taken from.
    Same,
    Stale,
    /// A store load refused the look; it is run again.
    Later,
    Error,
}

/// Why a candidate ended.
enum End {
    Recorded,
    Evicted,
    Stale,
    Primary,
    RetryExhausted,
    Error,
    /// All zero and zero objects are not collected.
    Zero,
}

impl<D: BlockDev, C: Clock> StoreAdapter<D, C> {
    /// This core's counters of the deferred records, with the gauges.
    pub fn wrec_counters(&self) -> WriteRecCounters {
        let w = &self.wrec;
        let mut c = *w.c.borrow();
        c.depth = (w.q.borrow().len() + usize::from(w.job.borrow().is_some())) as u64;
        let (used, peak, copied) = self.st.borrow().write_cache_usage();
        c.budget_used = used;
        c.budget_peak = peak;
        c.copied_bytes = copied;
        c.budget = self.st.borrow().write_cache_budget();
        c.unhashed_bytes = w.unhashed.load(Relaxed);
        c
    }

    pub(crate) fn wrec_cfg(&self, spg: SpgT) -> Option<DedupWriteCfg> {
        (self.wrec.on.get()
            && self.wrec.budget.get() > 0
            && self.reformat_engines(spg.pgid.pool).collect_csum)
            .then(|| DedupWriteCfg {
                min: self.dd_min.get(),
                max: opwire::dedup_link::DEDUP_MAX_OBJECT,
            })
    }

    pub(crate) fn wrec_admit(&self, bytes: &[u8]) -> Option<peering::store::DedupTicket> {
        let w = &self.wrec;
        let len = bytes.len() as u64;
        if len > peering::store::DEDUP_COPY_MAX.min(w.budget.get() / 8) {
            let mut c = w.c.borrow_mut();
            c.offered += 1;
            c.dropped_too_large += 1;
            None
        } else if w.last_evicted.get().is_some_and(|last| {
            self.st.borrow_mut().clk.now().saturating_sub(last) < EVICTION_BACKOFF_NS
        })
            // Stop copying once the hasher falls half a queue behind; leave headroom for durable handoffs of
            // already admitted writes. Count the active job too, so starting a slice does not reopen admission.
            || w.q.borrow().len() + usize::from(w.job.borrow().is_some()) >= QUEUE_MAX / 2
            || w.unhashed.load(Relaxed) + len > self.st.borrow().write_cache_budget() / 2
        {
            let mut c = w.c.borrow_mut();
            c.offered += 1;
            c.dropped_busy += 1;
            None
        } else {
            Some(peering::store::DedupTicket::reserve(len, &w.unhashed))
        }
    }

    pub(crate) fn wrec_push(&self, spg: SpgT, interval: u32, cand: DedupCand) {
        let w = &self.wrec;
        let mut c = w.c.borrow_mut();
        c.offered += 1;
        if !w.on.get() {
            c.dropped_off += 1;
            return;
        }
        if w.q.borrow().len() >= QUEUE_MAX {
            c.dropped_queue += 1;
            return;
        }
        c.queued += 1;
        drop(c);
        // The receipt carries the state captured by this write's staging, with no metadata read-back.
        let receipt = self
            .st
            .borrow_mut()
            .write_receipt(&pg_coll(spg), cand.data.id);
        let Some(receipt) = receipt else {
            self.wrec_end(End::Evicted);
            return;
        };
        let ident = receipt.identity();
        w.q.borrow_mut().push_back(Entry {
            receipt,
            spg,
            interval,
            cand,
            ident,
            later: 0,
        });
    }

    pub(crate) fn wrec_set(&self, on: bool) {
        self.wrec.on.set(on);
        if !on {
            let n = self.wrec.q.borrow().len() + usize::from(self.wrec.job.borrow().is_some());
            self.wrec.q.borrow_mut().clear();
            self.wrec.job.borrow_mut().take();
            self.wrec.c.borrow_mut().dropped_off += n as u64;
        }
    }

    /// One slice of the job; see [`peering::PgStoreOps::dedup_write_run`].
    pub(crate) fn wrec_run(&self, busy: bool, live: &dyn Fn(SpgT, u32) -> bool) -> bool {
        let w = &self.wrec;
        if busy || !w.on.get() || self.failed.borrow().is_some() || self.st.borrow().loads_pending()
        {
            return false;
        }
        let mut slot = w.job.borrow_mut();
        let job = match slot.take() {
            Some(j) => j,
            None => {
                let Some(e) = w.q.borrow_mut().pop_front() else {
                    return false;
                };
                if !live(e.spg, e.interval) {
                    self.wrec_end(End::Primary);
                    return true;
                }
                match self.wrec_check(&e) {
                    Check::Same => {}
                    Check::Stale => {
                        self.wrec_end(End::Stale);
                        return true;
                    }
                    Check::Later => return self.wrec_later(e),
                    Check::Error => {
                        self.wrec_end(End::Error);
                        return true;
                    }
                }
                let zero = !self.dd_zero.get();
                Job {
                    hasher: Hasher::new(zero, e.cand.ev),
                    e,
                    pos: 0,
                }
            }
        };
        let mut job = job;
        if !job.e.receipt.resident() {
            self.wrec_end(End::Evicted);
            return true;
        }
        let len = job.e.cand.data.len as usize;
        if job.pos < len {
            let n = w.slice.get().min(len - job.pos);
            let data = {
                let mut st = self.st.borrow_mut();
                let old = st.begin_nonblock();
                let result = st.read_written(
                    &pg_coll(job.e.spg),
                    &gh(job.e.spg, &job.e.cand.soid),
                    job.pos as u64,
                    n as u64,
                );
                st.end_nonblock(old);
                result
            };
            let data = match data {
                Ok(d) => d,
                Err(ObjError::WouldBlock) => {
                    job.e.later += 1;
                    if job.e.later > LATER_MAX {
                        self.wrec_end(End::RetryExhausted);
                        return true;
                    }
                    *slot = Some(job);
                    return false;
                }
                Err(ObjError::NoEnt) => {
                    self.wrec_end(End::Evicted);
                    return true;
                }
                Err(_) => {
                    self.wrec_end(End::Error);
                    return true;
                }
            };
            let t0 = std::time::Instant::now();
            for (bytes, _) in &data.parts {
                job.hasher.update(bytes);
            }
            let ns = t0.elapsed().as_nanos() as u64;
            job.pos += n;
            job.e.cand.data.hashed(n as u64);
            let mut c = w.c.borrow_mut();
            c.hashed_bytes += n as u64;
            c.hash_ns += ns;
            *slot = Some(job);
            return true;
        }
        // hashed: the record is bound to the object's data state now, if it still is the version of the copy
        if !live(job.e.spg, job.e.interval) {
            self.wrec_end(End::Primary);
            return true;
        }
        match self.wrec_finish(&job) {
            Ok(end) => self.wrec_end(end),
            Err(()) => {
                // a refused load: the hashed job waits for the next call
                job.e.later += 1;
                if job.e.later > LATER_MAX {
                    self.wrec_end(End::RetryExhausted);
                    return true;
                }
                *slot = Some(job);
                return false;
            }
        }
        true
    }

    fn wrec_later(&self, mut e: Entry) -> bool {
        e.later += 1;
        if e.later > LATER_MAX {
            self.wrec_end(End::RetryExhausted);
            return true;
        }
        self.wrec.q.borrow_mut().push_front(e);
        false
    }

    fn wrec_end(&self, end: End) {
        let mut c = self.wrec.c.borrow_mut();
        match end {
            End::Recorded => c.recorded += 1,
            End::Evicted => {
                c.dropped_evicted += 1;
                self.wrec
                    .last_evicted
                    .set(Some(self.st.borrow_mut().clk.now()));
            }
            End::Stale => c.dropped_stale += 1,
            End::RetryExhausted => c.dropped_retry_exhausted += 1,
            End::Error => c.dropped_error += 1,
            End::Primary => c.dropped_primary += 1,
            End::Zero => c.dropped_zero += 1,
        }
    }

    /// Is the object still the version the candidate's copy was taken from: a head of the size, `oi.version` and no link.
    fn wrec_check(&self, e: &Entry) -> Check {
        let (c, g) = (pg_coll(e.spg), gh(e.spg, &e.cand.soid));
        let mut st = self.st.borrow_mut();
        let old = st.begin_nonblock();
        let result = (|| {
            let size = match st.stat(&c, &g) {
                Ok(Some(s)) => s.size,
                Ok(None) | Err(ObjError::NoEnt) => return Check::Stale,
                Err(ObjError::WouldBlock) => return Check::Later,
                Err(_) => return Check::Error,
            };
            let attrs = match st.getattrs(&c, &g) {
                Ok(a) => a,
                Err(ObjError::WouldBlock) => return Check::Later,
                Err(_) => return Check::Error,
            };
            match st.data_version(&c, &g) {
                Ok(Some(v)) if v.tracking && v == e.ident => {}
                Err(ObjError::WouldBlock) => return Check::Later,
                Err(_) => return Check::Error,
                _ => return Check::Stale,
            }
            let oi = attrs
                .get(b"_".as_slice())
                .and_then(|b| denc::from_slice::<replwire::ObjectInfo>(b).ok());
            match oi {
                Some(oi)
                    if oi.version == e.cand.ev
                        && oi.size == size
                        && size == e.cand.data.len
                        && !oi.is_whiteout()
                        && !attrs.contains_key(opwire::dedup_link::LINK_ATTR)
                        && self.reformat_engines(e.spg.pgid.pool).collect_csum =>
                {
                    Check::Same
                }
                _ => Check::Stale,
            }
        })();
        st.end_nonblock(old);
        result
    }

    /// Stage the record of a hashed job. `Err` = a store load refused a look: again later.
    fn wrec_finish(&self, job: &Job) -> Result<End, ()> {
        let e = &job.e;
        match self.wrec_check(e) {
            Check::Same => {}
            Check::Stale => return Ok(End::Stale),
            Check::Later => return Err(()),
            Check::Error => return Ok(End::Error),
        }
        let (c, g) = (pg_coll(e.spg), gh(e.spg, &e.cand.soid));
        let mut st = self.st.borrow_mut();
        if job.hasher.is_zero() {
            return Ok(End::Zero);
        }
        let mut t = OTxn::internal();
        t.push(TOp::DedupRecord {
            cid: c,
            oid: g,
            alg: DigestAlg::CURRENT,
            ev: (e.cand.ev.epoch, e.cand.ev.version),
            digest: job.hasher.clone().finish(),
            ts_ns: now_ns(),
            expect: e.ident,
        });
        let tok = self.take_tok();
        match st.try_local(&t, tok) {
            Ok(true) => Ok(End::Recorded),
            Ok(false) | Err(ObjError::WouldBlock) => Err(()),
            Err(_) => Ok(End::Error),
        }
    }
}

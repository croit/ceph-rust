// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Background walker over store index records of this core's store shards (dedup linking: the UNREF drain,
//! unrefdrain.rs, and the pending resolver, pendresolve.rs). A pass takes the records up in key order, at most `depth`
//! at once (one OSD client call each, clientop.rs); a record whose attempt fails stays for a later pass, paced by
//! [`Pacing`] over the consecutive failures. A pass starts at boot, `new_after` after the store staged new records (its
//! `added` counter moved), at the retry time, and on a new map while a retry waits. Between passes nothing runs: one
//! counter read per store poll. A kind ([`Walk`]) supplies the scan, the per-record start and the answer handling.

use crate::backend::Backend;
use crate::osd::Osd;
use denc::types::OsdReqId;
use peering::store::{PendRec, UnrefRec, UnrefScanErr};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

/// Retry pacing: the n-th consecutive retry waits `step * min(n, max)`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Pacing {
    pub(crate) step: Duration,
    pub(crate) max: u32,
}

impl Pacing {
    pub(crate) fn after(&self, n: u32) -> Duration {
        self.step * n.min(self.max)
    }
}

/// A record or a record in progress, identified by its store key.
pub(crate) trait Keyed {
    fn key(&self) -> &[u8];
}

impl Keyed for UnrefRec {
    fn key(&self) -> &[u8] {
        &self.key
    }
}

impl Keyed for PendRec {
    fn key(&self) -> &[u8] {
        &self.key
    }
}

/// The walk state of one core and kind; `T` = a record in progress.
pub(crate) struct Walker<T> {
    depth: usize,
    pace: Pacing,
    new_after: Duration,
    /// The store's `added` counter when the current pass started.
    seen: u64,
    /// A pass is running; `cursor` = the last record key it took up.
    scan: bool,
    cursor: Option<Vec<u8>>,
    /// Records in progress by id, and their keys (a pass skips them).
    live: BTreeMap<u64, T>,
    keys: BTreeSet<Vec<u8>>,
    next: u64,
    /// A new pass at this time.
    due: Option<Duration>,
    fails: u32,
}

impl<T: Keyed> Walker<T> {
    /// At most `depth` records in progress; retries paced by `pace`; new records looked at `new_after` after the store
    /// staged them. The first pass runs at once (boot: records of an earlier run).
    pub(crate) fn new(depth: usize, pace: Pacing, new_after: Duration) -> Walker<T> {
        Walker {
            depth,
            pace,
            new_after,
            seen: 0,
            scan: true,
            cursor: None,
            live: BTreeMap::new(),
            keys: BTreeSet::new(),
            next: 0,
            due: None,
            fails: 0,
        }
    }

    /// Timer for the next pass.
    pub(crate) fn next_due(&self) -> Option<Duration> {
        self.due
    }

    #[cfg(test)]
    pub(crate) fn is_idle(&self) -> bool {
        !self.scan && self.live.is_empty() && self.due.is_none()
    }

    /// Store poll: `(a new pass started, records are to be taken up)`.
    fn poll(&mut self, added: u64, now: Duration) -> (bool, bool) {
        if added != self.seen {
            self.seen = added;
            self.at(now + self.new_after);
        }
        let new = self.due.is_some_and(|t| t <= now);
        if new {
            self.due = None;
            self.scan = true;
            self.cursor = None;
        }
        (new, self.scan && self.live.len() < self.depth)
    }

    /// A new map: a waiting pass runs now (a pool may be gone, a primary back).
    pub(crate) fn after_map(&mut self, now: Duration) {
        if self.due.is_some() {
            self.due = Some(now);
        }
    }

    /// A new pass at `now` at the latest.
    pub(crate) fn at(&mut self, t: Duration) {
        self.due = Some(self.due.map_or(t, |d| d.min(t)));
    }

    pub(crate) fn start(&mut self, it: T) -> u64 {
        self.next += 1;
        self.keys.insert(it.key().to_vec());
        self.live.insert(self.next, it);
        self.next
    }

    pub(crate) fn get(&self, id: u64) -> Option<&T> {
        self.live.get(&id)
    }

    pub(crate) fn get_mut(&mut self, id: u64) -> Option<&mut T> {
        self.live.get_mut(&id)
    }

    /// Record `id` is no longer in progress.
    pub(crate) fn end(&mut self, id: u64) -> Option<T> {
        let it = self.live.remove(&id)?;
        self.keys.remove(it.key());
        Some(it)
    }

    /// An attempt succeeded: the retry pause starts over.
    pub(crate) fn ok(&mut self) {
        self.fails = 0;
    }

    /// An attempt failed (or the store was busy): a new pass after the retry pause.
    pub(crate) fn later(&mut self, now: Duration) {
        self.fails = self.fails.saturating_add(1);
        self.at(now + self.pace.after(self.fails));
    }

    /// Room for records of the running pass (0: none running, or `depth` in progress).
    fn room(&self) -> usize {
        if self.scan {
            self.depth.saturating_sub(self.live.len())
        } else {
            0
        }
    }

    /// A scan of `want` records returned `recs`: the cursor moves past them; fewer = the pass ends. The records not in
    /// progress already are returned.
    fn took<R: Keyed>(&mut self, recs: Vec<R>, want: usize) -> Vec<R> {
        if let Some(l) = recs.last() {
            self.cursor = Some(l.key().to_vec());
        }
        if recs.len() < want {
            self.scan = false;
            self.cursor = None;
        }
        recs.into_iter()
            .filter(|r| !self.keys.contains(r.key()))
            .collect()
    }
}

/// One kind of walk: its records, its state on the core and its per-record start.
pub(crate) trait Walk<B: Backend> {
    /// Name in log lines.
    const NAME: &'static str;
    type Rec: Keyed;
    type Item: Keyed;
    fn state(o: &mut Osd<B>) -> &mut Walker<Self::Item>;
    /// The walk runs at all (configuration).
    fn enabled(_o: &Osd<B>) -> bool {
        true
    }
    /// The store's count of records staged since mount.
    fn added(o: &Osd<B>) -> u64;
    /// Up to `max` records after key `after`, never waiting for a tree page.
    fn scan(o: &Osd<B>, after: Option<&[u8]>, max: usize) -> Result<Vec<Self::Rec>, UnrefScanErr>;
    /// A new pass starts.
    fn on_pass(_o: &mut Osd<B>) {}
    /// Take up record `rec` (not in progress already).
    fn start(o: &mut Osd<B>, map: &osdmap::OsdMap, rec: Self::Rec);
}

impl<B: Backend> Osd<B> {
    /// Driver hook (every store poll pass): run walk `W` when a pass is due or new records were staged. Cheap when
    /// idle (one counter read). True = it did something.
    pub(crate) fn walk_poll<W: Walk<B>>(&mut self, now: Duration) -> bool {
        if self.pg.dead || self.map.is_none() || !W::enabled(self) {
            return false;
        }
        let added = W::added(self);
        let (new, pump) = W::state(self).poll(added, now);
        if new {
            W::on_pass(self);
        }
        if !pump {
            return false;
        }
        self.set_now(now);
        self.walk_pump::<W>();
        true
    }

    /// Take up records of the running pass until `depth` are in progress or the records end.
    fn walk_pump<W: Walk<B>>(&mut self) {
        let Some(map) = self.map.clone() else {
            return;
        };
        loop {
            let want = W::state(self).room();
            if want == 0 {
                break;
            }
            let after = W::state(self).cursor.clone();
            let recs = match W::scan(self, after.as_deref(), want) {
                Ok(r) => r,
                Err(e) => {
                    if let UnrefScanErr::Failed(m) = e {
                        self.logl(1, format!("dedup {}: store scan failed: {m}", W::NAME));
                    }
                    W::state(self).scan = false;
                    self.walk_later::<W>();
                    break;
                }
            };
            for rec in W::state(self).took(recs, want) {
                W::start(self, &map, rec);
            }
        }
    }

    /// Walk `W` retries after its pause.
    pub(crate) fn walk_later<W: Walk<B>>(&mut self) {
        let now = self.now;
        W::state(self).later(now);
    }

    /// A fresh reqid of an OSD-level write (`osd.N`, this boot's nonce; unique per core and boot over every walk): a
    /// resend of the same call is answered from the target PG's log.
    pub(crate) fn walk_reqid(&mut self) -> OsdReqId {
        self.pg.walk_reqs += 1;
        OsdReqId::osd(
            i64::from(self.id.whoami),
            ((self.cl.spec.id as u64) << 48) | self.pg.walk_reqs,
            self.cfg.nonce as i32,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct K(Vec<u8>);
    impl Keyed for K {
        fn key(&self) -> &[u8] {
            &self.0
        }
    }

    const P: Pacing = Pacing {
        step: Duration::from_millis(100),
        max: 3,
    };

    #[test]
    fn pacing_grows_with_failures_up_to_its_cap() {
        assert_eq!(P.after(0), Duration::ZERO);
        assert_eq!(P.after(2), Duration::from_millis(200));
        assert_eq!(P.after(9), Duration::from_millis(300));
    }

    #[test]
    fn a_pass_takes_records_up_to_its_depth_and_skips_those_in_progress() {
        let t = Duration::from_secs(1);
        let mut w: Walker<K> = Walker::new(2, P, Duration::ZERO);
        // boot pass
        assert_eq!(w.poll(0, t), (false, true));
        assert_eq!(w.room(), 2);
        let recs = w.took(vec![K(vec![1]), K(vec![2])], 2);
        assert_eq!(recs.len(), 2);
        let a = w.start(K(vec![1]));
        w.start(K(vec![2]));
        assert_eq!(w.room(), 0);
        assert_eq!(w.cursor.as_deref(), Some(&[2u8][..]));
        w.end(a);
        // fewer than asked: the pass ends; a record in progress is not taken up again
        assert!(w.took(vec![K(vec![2])], 2).is_empty());
        assert!(!w.scan && w.cursor.is_none());
        // a failure: the next pass after the pause, a new map brings it forward
        w.later(t);
        assert_eq!(w.next_due(), Some(t + Duration::from_millis(100)));
        w.after_map(t);
        assert_eq!(w.poll(0, t), (true, true));
        // new records: a pass after `new_after`
        let mut w: Walker<K> = Walker::new(2, P, Duration::from_secs(1));
        w.scan = false;
        assert_eq!(w.poll(5, t), (false, false));
        assert_eq!(w.next_due(), Some(t + Duration::from_secs(1)));
        assert_eq!(w.poll(5, t + Duration::from_secs(1)), (true, true));
    }
}

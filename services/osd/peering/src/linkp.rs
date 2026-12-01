// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Rule P of EC source linking (adr 0777-ec-dedup-source-linking 5): the PG frees a link's old data in the txn that
//! makes it unneeded. The candidate set L holds the objects that may be linked over data a rollback could still read;
//! [`Pg::lp_pass`] runs at the end of every txn (`Pg::flush`) whose crt differs from the last pass or after a join, and
//! punches every member whose newest entry is at or below crt and that is neither missing nor beyond `last_backfill`.
//! Optimized EC pools only (replicated links are punched by CONVERT itself).

use crate::pg::Pg;
use crate::store::StoreOp;
use denc::types::{Eversion, Hobject};
use std::collections::{BTreeSet, HashMap};

/// Candidate set L of one PG (in memory; rebuilt at load from the entries above the persisted crt).
#[derive(Debug, Default)]
pub(crate) struct LinkCands {
    /// member -> its key in `due`
    at: HashMap<Hobject, Eversion, foldhash::fast::RandomState>,
    /// members by the version their check is due at (crt reaching it); a check finding a newer entry re-queues
    due: BTreeSet<(Eversion, Hobject)>,
    /// crt of the last pass
    crt: Eversion,
    /// a member joined since the last pass
    kick: bool,
}

impl LinkCands {
    /// `h` joins L, checked once crt reaches `v` (a member keeps the lower key).
    pub(crate) fn join(&mut self, h: Hobject, v: Eversion) {
        self.kick = true;
        match self.at.get_mut(&h) {
            Some(k) if *k <= v => {}
            Some(k) => {
                self.due.remove(&(*k, h.clone()));
                *k = v;
                self.due.insert((v, h));
            }
            None => {
                self.at.insert(h.clone(), v);
                self.due.insert((v, h));
            }
        }
    }

    #[cfg(test)]
    pub(crate) fn contains(&self, h: &Hobject) -> bool {
        self.at.contains_key(h)
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.at.len()
    }

    /// PG split: the members go to the part `part(h)` names (`n` parts); every part keeps this crt.
    pub(crate) fn split(self, n: usize, part: impl Fn(&Hobject) -> usize) -> Vec<LinkCands> {
        let mut out: Vec<LinkCands> = (0..n)
            .map(|_| LinkCands {
                crt: self.crt,
                ..Default::default()
            })
            .collect();
        for (v, h) in self.due {
            let p = &mut out[part(&h)];
            p.at.insert(h.clone(), v);
            p.due.insert((v, h));
        }
        out
    }

    /// PG merge: the members of a source join.
    pub(crate) fn absorb(&mut self, o: LinkCands) {
        for (v, h) in o.due {
            self.join(h, v);
        }
    }
}

impl Pg {
    /// Every object with an entry above crt joins L (PG load, PG merge): any of them may hold a link that a rollback
    /// could still need the data under.
    pub(crate) fn lp_join_above_crt(&mut self) {
        if !self.ec_opt() {
            return;
        }
        let crt = self.log.log.can_rollback_to;
        let es = self.log.entries();
        for e in es.range(es.partition_point(|e| e.version <= crt)..) {
            if e.op != pgwire::LogOp::ERROR {
                self.lp.join(e.soid.clone(), e.version);
            }
        }
    }

    /// Objects a rewind / divergent rollback left live at an older state: they may be linked again.
    pub(crate) fn lp_join_live(&mut self, live: Vec<Hobject>) {
        if !self.ec_opt() {
            return;
        }
        for h in live {
            let v = self.log.newest_for(&h).unwrap_or_default();
            self.lp.join(h, v);
        }
    }

    /// Rule P at the end of a txn: when crt moved since the last pass or a member joined, punch every due member whose
    /// newest entry is at or below crt and that is neither missing nor beyond `last_backfill`, and drop it from L
    /// (`StoreOp::LinkPunch` is conditional on the staged link attr). A member with a newer entry is re-queued at it;
    /// a missing one or one beyond `last_backfill` stays for the next pass.
    pub(crate) fn lp_pass(&mut self) {
        let crt = self.log.log.can_rollback_to;
        let l = &mut self.lp;
        let run = l.kick || crt != l.crt;
        (l.crt, l.kick) = (crt, false);
        if !run {
            return;
        }
        let mut keep = Vec::new();
        while l.due.first().is_some_and(|(k, _)| *k <= crt) {
            let (k, h) = l.due.pop_first().expect("first");
            match self.log.newest_for(&h) {
                Some(n) if n > crt => {
                    l.at.insert(h.clone(), n);
                    l.due.insert((n, h));
                }
                _ if self.missing.contains(&h) || h > self.info.last_backfill => keep.push((k, h)),
                _ => {
                    l.at.remove(&h);
                    self.txn.push(StoreOp::LinkPunch(h));
                }
            }
        }
        l.due.extend(keep);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::map::MapHandle;
    use crate::map::synth::SynthMap;
    use crate::pg::Pending;
    use crate::types::Config;
    use denc::types::{PgT, ShardId, SnapId, SpgT};
    use pgwire::{LogEntry, LogOp, PgInfo, PgLog};
    use std::sync::Arc;

    const POOL: u64 = 1;

    fn ev(v: u64) -> Eversion {
        Eversion::new(5, v)
    }
    fn obj(name: &str, hash: u32) -> Hobject {
        Hobject::new(name.as_bytes(), SnapId::NOSNAP, hash, POOL as i64, b"")
    }
    fn map(pg_num: u32) -> MapHandle {
        let mut m = SynthMap::new(5).with_pool(POOL, 3, 2, pg_num);
        let p = m.pools.get_mut(&POOL).unwrap();
        p.is_erasure = true;
        p.ec_optimizations = true;
        p.ec = Some(Arc::new(pgwire::EcPoolInfo {
            k: 2,
            m: 1,
            stripe_width: 8192,
            chunk_size: 4096,
            supported: true,
            optimized: true,
            chunk_mapping: vec![0, 1, 2],
            ..Default::default()
        }));
        std::rc::Rc::new(m)
    }
    fn spg(seed: u32) -> SpgT {
        SpgT {
            pgid: PgT::new(POOL, seed),
            shard: ShardId(2),
        }
    }
    fn pg() -> Pg {
        let mut info = PgInfo::new(spg(0));
        info.last_backfill = Hobject::MAX();
        let pg = Pg::blank(Arc::new(Config::new(0)), spg(0), map(1), info);
        assert!(pg.ec_opt());
        pg
    }
    fn append(pg: &mut Pg, o: &Hobject, v: u64) {
        pg.log.append_keep(LogEntry::new(
            LogOp::MODIFY,
            o.clone(),
            ev(v),
            Eversion::default(),
        ));
    }
    fn punches(pg: &mut Pg) -> Vec<Hobject> {
        pg.lp_pass();
        std::mem::take(&mut pg.txn)
            .into_iter()
            .filter_map(|o| match o {
                StoreOp::LinkPunch(h) => Some(h),
                _ => None,
            })
            .collect()
    }

    /// A member is punched once, by the first pass whose crt reaches its newest entry; a newer entry re-queues it.
    #[test]
    fn punch_once_when_crt_passes_newest_entry() {
        let mut pg = pg();
        let h = obj("h", 0);
        append(&mut pg, &h, 1);
        append(&mut pg, &h, 2);
        pg.lp.join(h.clone(), ev(1));
        pg.log.log.can_rollback_to = ev(1);
        assert!(punches(&mut pg).is_empty(), "entry v2 still above crt");
        assert!(pg.lp.contains(&h));
        pg.log.log.can_rollback_to = ev(2);
        assert_eq!(punches(&mut pg), vec![h.clone()]);
        assert!(!pg.lp.contains(&h));
        pg.log.log.can_rollback_to = ev(3);
        assert!(punches(&mut pg).is_empty());
    }

    /// Missing objects and objects beyond `last_backfill` stay in L unpunched until a later pass finds them present.
    #[test]
    fn missing_and_beyond_backfill_are_kept() {
        let mut pg = pg();
        let (a, b) = (obj("a", 1), obj("b", 2));
        append(&mut pg, &a, 1);
        append(&mut pg, &b, 2);
        pg.lp.join(a.clone(), ev(1));
        pg.lp.join(b.clone(), ev(2));
        pg.missing.add(a.clone(), ev(1), Eversion::default(), false);
        pg.info.last_backfill = Hobject::MIN();
        pg.log.log.can_rollback_to = ev(2);
        assert!(punches(&mut pg).is_empty());
        assert_eq!(pg.lp.len(), 2);
        // nothing changed: no pass
        assert!(punches(&mut pg).is_empty());
        pg.missing.rm(&a);
        pg.info.last_backfill = Hobject::MAX();
        pg.log.log.can_rollback_to = ev(3);
        let got = punches(&mut pg);
        assert!(
            got.len() == 2 && got.contains(&a) && got.contains(&b),
            "{got:?}"
        );
        assert_eq!(pg.lp.len(), 0);
    }

    /// A join (rewind) runs the pass even when crt did not move; a lower key replaces a higher one.
    #[test]
    fn join_runs_the_pass_at_unchanged_crt() {
        let mut pg = pg();
        let h = obj("h", 0);
        append(&mut pg, &h, 1);
        pg.lp.join(h.clone(), ev(4));
        pg.log.log.can_rollback_to = ev(2);
        assert!(punches(&mut pg).is_empty(), "key v4 not due");
        pg.lp_join_live(vec![h.clone()]);
        assert_eq!(punches(&mut pg), vec![h]);
    }

    /// PG load: every object with an entry above the persisted crt is a candidate; entries at or below it are not.
    #[test]
    fn load_rebuilds_from_entries_above_crt() {
        let (a, b) = (obj("a", 1), obj("b", 2));
        let mut log = PgLog::default();
        for (o, v) in [(&a, 1), (&b, 2)] {
            log.log.push_back(LogEntry::new(
                LogOp::MODIFY,
                o.clone(),
                ev(v),
                Eversion::default(),
            ));
        }
        log.head = ev(2);
        log.can_rollback_to = ev(1);
        log.rollback_info_trimmed_to = ev(1);
        let mut info = PgInfo::new(spg(0));
        info.last_update = ev(2);
        let p = crate::store::PersistedPg {
            info,
            log,
            missing: Default::default(),
            past_intervals: Default::default(),
            epoch: 5,
            // the fixture's `num_bytes` is the default 0, not a count of the logged objects: the state an upgrade leaves
            // behind (flagged on load, recounted by the next scrub); nothing here reads stats
            bytes_counted: false,
        };
        let mut pg = Pg::load(Arc::new(Config::new(0)), spg(0), p, map(1), 0);
        assert!(!pg.lp.contains(&a) && pg.lp.contains(&b));
        assert!(pg.txn.is_empty(), "nothing due at load");
        pg.log.log.can_rollback_to = ev(2);
        assert_eq!(punches(&mut pg), vec![b]);
    }

    /// PG split: each child takes the parent's members of its objects.
    #[test]
    fn split_hands_members_to_children() {
        let mut pg = pg();
        pg.pool.pg_num = 2;
        let (a, b) = (obj("a", 0), obj("b", 1));
        append(&mut pg, &a, 1);
        append(&mut pg, &b, 2);
        pg.lp.join(a.clone(), ev(1));
        pg.lp.join(b.clone(), ev(2));
        let kids = pg.split_self(1, 2);
        assert_eq!(kids.len(), 1);
        assert!(pg.lp.contains(&a) && !pg.lp.contains(&b));
        assert!(kids[0].lp.contains(&b) && !kids[0].lp.contains(&a));
    }

    /// A dedup candidate staged for a txn becomes ready when that txn commits (`Pg::on_commit` looks up the candidate
    /// map only while it holds a token; adr 0756 step 10 / dedup-collection 13).
    #[test]
    fn a_staged_dedup_candidate_becomes_ready_at_its_commit() {
        let m = SynthMap::new(5)
            .with_pool(POOL, 3, 2, 1)
            .with_osd(0, 1)
            .into_handle();
        let s = SpgT {
            pgid: PgT::new(POOL, 0),
            shard: ShardId::NO_SHARD,
        };
        let mut info = PgInfo::new(s);
        info.last_backfill = Hobject::MAX();
        let mut pg = Pg::blank(Arc::new(Config::new(0)), s, m, info);
        let store = crate::store::MemStore::new();
        let h = obj("cand", 0);
        pg.stage_dedup_cand(crate::store::DedupCand {
            soid: h,
            ev: ev(1),
            data: crate::store::DedupTicket::new(4096),
        });
        let token = pg.flush(Pending::Plain).expect("the candidate's txn");
        assert!(
            pg.take_dedup_cands().is_empty(),
            "a candidate waits for its txn to be durable"
        );
        pg.on_commit(1_000, token, &store);
        let ready = pg.take_dedup_cands();
        assert_eq!(ready.len(), 1, "the commit releases its candidate");
        assert_eq!(
            ready[0].0, pg.last_peering_reset,
            "in the interval it was made in"
        );
    }
}

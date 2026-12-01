// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Dedup linking classic OSD guard, last line (adr 0774-dedup-linking, doc/spec/dedup-linking.md 10): a PG of a linked
//! pool whose up or acting set contains an OSD without the link feature bit is fully passive here: forgotten in memory
//! (disk untouched), no state change, no store write, no message in or out, no ops; reloaded from the store on the
//! first map that no longer holds it, once the PG had a new interval since it went passive (reloaded in the same
//! interval it would rejoin peers mid-peering with another `last_peering_reset`: stamps they discard). A classic OSD never becomes primary of such a PG with this OSD's help (it stays
//! inactive while croit-flashstore-osd members are needed).
//!
//! Linked: the pool has a tier mapping (user or tier side, handed in by the OSD on every map and config change), or
//! this OSD's copy of the PG holds links (store `link_objs` > 0: sticky while links remain after a mapping is unset).
//! Feature test (`messages::link_feature_mask`): the link bit; an EC PG whose copy holds links needs the EC link bit
//! (adr 0777-ec-dedup-source-linking 11). An EC PG without links keeps the link-bit test: CONVERT gating (every up,
//! acting and backfill shard OSD has the EC link bit, fenced by interval) keeps a member without it from creating one.

use super::*;
use pgwire::NONE_OSD;

/// A PG the guard holds (forgotten here, kept on disk).
pub(super) struct GuardPark {
    /// Stored epoch it reloads from (`min_pg_epoch` keeps the maps from here on).
    pub(super) epoch: u32,
    /// Newest map checked for an interval change since it went passive (first: the PG's own map).
    last: MapHandle,
    /// The PG had a new interval since it went passive.
    fresh: bool,
}

impl GuardPark {
    /// A PG parked at stored epoch `epoch` with the map `last` its interval check counts from (`fresh` is computed by
    /// the next guard pass).
    pub(super) fn at(epoch: u32, last: MapHandle) -> Self {
        Self {
            epoch,
            last,
            fresh: false,
        }
    }
}

impl PgSet {
    /// Pools with a dedup tier mapping (user pools and their tier pools), from the OSD on every map and config change.
    /// A change is applied at once: PGs held now are forgotten, PGs no longer held are reloaded.
    pub fn set_dedup_linked(
        &mut self,
        now: Mono,
        pools: BTreeSet<u64>,
        store: &impl PgStoreOps,
    ) -> Vec<Action> {
        if self.dedup_linked == pools {
            return vec![];
        }
        self.dedup_linked = pools;
        if self.cur.is_none() {
            return vec![];
        }
        self.guard_pass(now, store, true);
        self.advance_all(now, store);
        self.act_all(now, store);
        self.finish_at(now, store)
    }

    /// Does the guard hold PG `pgid` passive in the current map? Linked pool (mapping, or links in this OSD's copy) and
    /// an OSD of its up or acting set without the PG's link feature (module doc) in `osd_xinfo`. Cheap when nothing is
    /// linked (every inbound and outbound PG message asks).
    pub fn guard_holds(&self, pgid: PgT) -> bool {
        if self.dedup_linked.is_empty() && self.guard_sticky.is_empty() {
            return false;
        }
        if !self.dedup_linked.contains(&pgid.pool) && !self.guard_sticky.contains(&pgid) {
            return false;
        }
        let Some(cur) = self.cur.as_ref() else {
            return false;
        };
        let ec_links =
            self.guard_sticky.contains(&pgid) && cur.pool(pgid.pool).is_some_and(|p| p.is_erasure);
        let mask = messages::link_feature_mask(ec_links);
        let m = cur.pg_mapping(pgid);
        m.up.iter()
            .chain(&m.acting)
            .any(|o| *o >= 0 && *o != NONE_OSD && cur.osd_features(*o) & mask != mask)
    }

    /// PGs the guard holds passive on this core (forgotten, kept on disk).
    pub fn guard_parked(&self) -> impl Iterator<Item = SpgT> + '_ {
        self.guard_parked.keys().copied()
    }

    /// An outbound message names a PG the guard holds (choke point next to `spg_violation`).
    pub(super) fn guard_send(&self, body: &Body) -> bool {
        if self.dedup_linked.is_empty() && self.guard_sticky.is_empty() {
            return false;
        }
        body_spgs(body).iter().any(|s| self.guard_holds(s.pgid))
    }

    /// Re-evaluate the guard on the current map: forget every loaded PG it holds; with `reload` also refresh the sticky
    /// set (links in the store) and reload the parked PGs it no longer holds (they advance from their stored epoch
    /// through the kept maps: `min_pg_epoch` counts them, so no interval is skipped).
    pub(super) fn guard_pass(&mut self, now: Mono, store: &impl PgStoreOps, reload: bool) {
        if self.cur.is_none() {
            return;
        }
        if reload {
            // nothing to read while the store never held a link
            self.guard_sticky = if store.may_hold_links() {
                self.pgs
                    .keys()
                    .chain(self.guard_parked.keys())
                    .filter(|s| store.link_objs(**s) > 0)
                    .map(|s| s.pgid)
                    .collect()
            } else {
                BTreeSet::new()
            };
        }
        // nothing linked, nothing sticky, nothing parked: no PG to hold or release
        if self.dedup_linked.is_empty()
            && self.guard_sticky.is_empty()
            && self.guard_parked.is_empty()
        {
            return;
        }
        let hold: Vec<SpgT> = self
            .pgs
            .keys()
            .filter(|s| self.guard_holds(s.pgid))
            .copied()
            .collect();
        for spg in hold {
            let Some(p) = self.pgs.get(&spg) else {
                continue;
            };
            let epoch = if p.persisted_epoch > 0 {
                p.persisted_epoch.min(p.map_epoch())
            } else {
                p.map_epoch()
            };
            let last = p.map_handle();
            // Main's held-message queue may own residency leases: release them before forgetting its PG.
            if let Some(p) = self.pgs.get_mut(&spg) {
                p.release_leases(store);
            }
            self.forget_pg(spg);
            self.guard_parked.insert(
                spg,
                GuardPark {
                    epoch,
                    last,
                    fresh: false,
                },
            );
            self.notices.push(format!(
                "pg {spg}: dedup linked pool with an OSD without the link feature in its up/acting set: passive \
                 (no peering, no recovery, no ops) until it leaves (doc/spec/dedup-linking.md 10)"
            ));
        }
        // interval changes since each PG went passive (every map from its last checked one on: the maps are kept)
        let cur = self.cur.clone();
        let mut parked = std::mem::take(&mut self.guard_parked);
        for (spg, g) in parked.iter_mut() {
            if !g.fresh {
                g.fresh = self.interval_since(spg.pgid, &g.last);
            }
            if let Some(c) = &cur {
                g.last = c.clone();
            }
        }
        self.guard_parked = parked;
        // a queued release load the guard holds again is dropped: its parked entry stays and reloads the PG later
        let held: Vec<SpgT> = self
            .loading
            .iter()
            .filter(|(s, l)| l.why == LoadWhy::GuardRelease && self.guard_holds(s.pgid))
            .map(|(s, _)| *s)
            .collect();
        for spg in held {
            self.abandon_load(spg, store);
        }
        if !reload {
            return;
        }
        let free: Vec<SpgT> = self
            .guard_parked
            .iter()
            .filter(|(s, g)| g.fresh && !self.guard_holds(s.pgid))
            .map(|(s, _)| *s)
            .collect();
        for spg in free {
            if !self.owns(spg) || self.detached.contains(&spg) || self.pgs.contains_key(&spg) {
                // nothing to serve again here: a copy that moved away, or a PG another path loaded
                self.guard_parked.remove(&spg);
                continue;
            }
            // queued as store work (adr 0756 step 13): the PG stays parked until the load completes on the store
            // wake, and is served again then
            self.load_runtime(now, spg, LoadWhy::GuardRelease, store);
        }
    }

    /// A new interval of `pgid` in the kept maps after `from`.
    fn interval_since(&self, pgid: PgT, from: &MapHandle) -> bool {
        let mut prev = from.clone();
        for m in self.maps.range(from.epoch() + 1..).map(|(_, m)| m) {
            let (a, b) = (prev.pg_mapping(pgid), m.pg_mapping(pgid));
            if pgwire::is_new_interval_maps(pgid, &*prev, &**m, &a, &b) {
                return true;
            }
            prev = m.clone();
        }
        false
    }

    /// Boot load: a stored PG the guard holds is parked instead of loaded (`sticky`: its copy holds links). Interval
    /// changes count from its stored epoch on (the restart of this OSD is one).
    pub(super) fn guard_park_at_load(&mut self, spg: SpgT, epoch: u32, sticky: bool) -> bool {
        if sticky {
            self.guard_sticky.insert(spg.pgid);
        }
        if !self.guard_holds(spg.pgid) {
            return false;
        }
        let Some(last) = self.start_map(spg, epoch) else {
            return false;
        };
        self.guard_parked.insert(
            spg,
            GuardPark {
                epoch,
                last,
                fresh: false,
            },
        );
        self.notices.push(format!(
            "pg {spg}: dedup linked pool with an OSD without the link feature in its up/acting set: not loaded, \
             passive until it leaves (doc/spec/dedup-linking.md 10)"
        ));
        true
    }
}

#[cfg(all(test, feature = "test-knobs"))]
mod tests {
    use super::*;
    use crate::{MemStore, synth::SynthMap};
    use denc::types::ShardId;

    #[test]
    fn going_passive_releases_held_message_residency() {
        let spg = SpgT {
            pgid: PgT::new(1, 0),
            shard: ShardId::NO_SHARD,
        };
        let mut map = SynthMap::new(5)
            .with_pool(1, 2, 2, 1)
            .with_osd(0, 1)
            .with_osd(1, 1);
        map.up_override.insert(spg.pgid, vec![0, 1]);
        map.features.insert(0, messages::FEATUREMASK_OSD_DEDUP_LINK);
        let map = map.into_handle();
        let mut set = PgSet::new(Config::new(0));
        set.cur = Some(map.clone());
        set.dedup_linked.insert(1);
        let store = MemStore::new();
        let mut pg = Pg::blank(set.cfg.clone(), spg, map, pgwire::PgInfo::new(spg));
        let lease = pg.lease_open(&store);
        assert_ne!(lease, 0);
        set.pgs.insert(spg, pg);
        assert_eq!(store.leases.borrow().len(), 1);
        set.guard_pass(0, &store, true);
        assert!(set.guard_parked.contains_key(&spg));
        assert!(set.pg(spg).is_none());
        assert!(store.leases.borrow().is_empty());
    }

    #[test]
    fn ec_pg_needs_the_ec_link_bit_only_while_it_holds_links() {
        let pgid = PgT::new(1, 0);
        let mut map = SynthMap::new(5)
            .with_pool(1, 2, 2, 1)
            .with_osd(0, 1)
            .with_osd(1, 1);
        map.pools.get_mut(&1).unwrap().is_erasure = true;
        map.up_override.insert(pgid, vec![0, 1]);
        // osd.0 has both features, osd.1 only the link feature (EC linking off there)
        map.features.insert(
            0,
            messages::link_feature_mask(true) | messages::link_feature_mask(false),
        );
        map.features.insert(1, messages::link_feature_mask(false));
        let mut set = PgSet::new(Config::new(0));
        set.cur = Some(map.into_handle());
        set.dedup_linked.insert(1);
        assert!(
            !set.guard_holds(pgid),
            "tier mapping, no links: the link bit suffices"
        );
        set.guard_sticky.insert(pgid);
        assert!(set.guard_holds(pgid), "links: osd.1 lacks the EC link bit");
    }
}

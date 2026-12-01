// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! PG load from the store, EC primary instance creation, multi-core adopt/detach.

use super::*;
use crate::store::StoreReadError;

impl PgSet {
    /// Install a new instance before it advances maps or starts peering.
    pub(super) fn install_pg(&mut self, mut pg: Pg) {
        let spg = pg.spg;
        // An intermediate old-map replay chunk can still lose to a live instance.
        if self.adv_limit == u32::MAX
            && let Some(saved) = self.unloaded_push_acks.remove(&spg)
        {
            pg.write_tid = saved.write_tid;
            pg.push_acks = saved.acks;
            // Replay can start earlier than the unloaded PG's stamp. The stored epoch is a lower bound on reloads.
            pg.push_acks
                .retire_before(pg.persisted_epoch.min(pg.last_peering_reset));
        }
        self.pgs.insert(spg, pg);
    }

    fn mark_wal_tail_loss(&self, pg: &mut Pg, store: &impl PgStoreOps) {
        let redundant = self
            .cur
            .as_ref()
            .and_then(|map| map.pool(pg.spg.pgid.pool))
            .is_some_and(|pool| pool.is_erasure || pool.size >= 2);
        if redundant && store.wal_tail_loss_pending(pg.spg) {
            pg.mark_wal_tail_loss();
        }
    }

    /// Load every PG from the store; each restarts at the map of its persisted epoch and is
    /// advanced through all later maps (an "OSD down -> up" inside the range starts a new interval).
    pub fn load_pgs(&mut self, now: Mono, store: &impl PgStoreOps) -> Vec<Action> {
        self.load_pgs_with(now, store, BTreeMap::new())
    }

    /// Activate boot candidates already decoded on this core. Failed candidates stay unloaded;
    /// successful candidates move into the PG set without a second log read.
    pub fn load_pgs_with(
        &mut self,
        now: Mono,
        store: &impl PgStoreOps,
        mut loaded: BTreeMap<SpgT, Option<crate::store::PersistedPg>>,
    ) -> Vec<Action> {
        self.loaded = true;
        for spg in store.list_pgs() {
            // a stored PG (any state) = this OSD holds data of the pool: never decline it (adr 0039 am. 1 point 7)
            self.held_pools.insert(spg.pgid.pool);
            if self.detached.contains(&spg) {
                continue;
            }
            let Some(p) = loaded.remove(&spg).unwrap_or_else(|| store.load_pg(spg)) else {
                continue;
            };
            // multi-core: this store's shard is where the PG lives, whatever its hash says
            if let (Some(sh), Some(o)) = (store.shard_of_pg(spg.pgid), self.cfg.owner)
                && o.default_shard(spg.pgid.pool, spg.pgid.seed) != sh
            {
                self.place.insert(spg.pgid, sh);
            }
            if !self.owns(spg) {
                continue;
            }
            if self.is_passive(spg.pgid.pool) {
                self.note_passive(spg.pgid.pool);
                continue;
            }
            if self.guard_park_at_load(spg, p.epoch, store.link_objs(spg) > 0) {
                continue;
            }
            let Some(m) = self.start_map(spg, p.epoch) else {
                continue;
            };
            let mut pg = Pg::load(self.cfg.clone(), spg, p, m, now);
            self.mark_wal_tail_loss(&mut pg, store);
            // leftovers of a crash (recovery or copy staging): removed with the first interval
            pg.temps.extend(store.list_temps(spg));
            self.install_pg(pg);
        }
        self.advance_all(now, store);
        self.act_all(now, store);
        self.finish_at(now, store)
    }

    /// EC: this OSD became the acting primary of a PG at a shard position it holds no instance for (a remap moved it, e.g.
    /// OSDs were added to the rule's root) while an instance of an OLD position exists. Classic creates the new instance from the
    /// old one's notify (sent to itself); the old instance never leads (`Pg::is_primary`), so create it here from the old
    /// instance's history and past intervals.
    pub(super) fn create_ec_primary_instances(&mut self, now: Mono, store: &impl PgStoreOps) {
        let Some(cur) = self.cur.clone() else {
            return;
        };
        let me = self.cfg.whoami;
        let mut seen: BTreeSet<PgT> = BTreeSet::new();
        let mut make: Vec<(SpgT, PgHistory, PastIntervals, MapHandle)> = Vec::new();
        for (spg, pg) in self.pgs.iter() {
            if spg.shard == ShardId::NO_SHARD || pg.is_deleting() || !seen.insert(spg.pgid) {
                continue;
            }
            if self.is_passive(spg.pgid.pool) || !self.cfg.ec_primary {
                continue;
            }
            let m = cur.pg_mapping(spg.pgid);
            if m.acting_primary != me {
                continue;
            }
            let Some(i) = m.acting.iter().position(|o| *o == me) else {
                continue;
            };
            let new = SpgT {
                pgid: spg.pgid,
                shard: ShardId(i as i8),
            };
            if !self.pgs.contains_key(&new) && self.owns(new) {
                make.push((
                    new,
                    pg.info().history.clone(),
                    pg.past_intervals().clone(),
                    pg.map_handle(),
                ));
            }
        }
        let made = !make.is_empty();
        for (spg, h, past, map) in make {
            self.trace.push(format!(
                "create {spg} as the new primary position from an old instance"
            ));
            let pg = Pg::create(self.cfg.clone(), spg, map, h, past, now);
            self.install_pg(pg);
        }
        if made {
            self.advance_all(now, store);
        }
    }

    /// Stop hosting `spg` here; its store copy stays (it moves to another core, adr 0031). Like a merge source: pending
    /// writes are queued, in-flight work is aborted (`SubWritesAborted`, unanswered writes), reservations go back.
    pub fn detach(&mut self, now: Mono, spg: SpgT, store: &impl PgStoreOps) -> Vec<Action> {
        if let Some(pg) = self.pgs.get_mut(&spg) {
            pg.quiesce_for_merge(store);
        }
        self.collect(spg, now, store);
        // a load queued for it never hosts a PG that left this core
        self.abandon_load(spg, store);
        self.detached.insert(spg);
        self.forget_pg(spg);
        self.finish_at(now, store)
    }

    /// Messages for PG `pgid` (every instance) waiting here for a map or for the PG, oldest first per queue: the PG
    /// leaves this core, they go with it (adr 0031 am. 8). Messages addressing several PGs and creates waiting for an
    /// old-map replay stay.
    pub fn take_waiting(&mut self, pgid: PgT) -> Vec<Inbound> {
        let (lo, hi) = (
            SpgT {
                pgid,
                shard: ShardId(i8::MIN),
            },
            SpgT {
                pgid,
                shard: ShardId(i8::MAX),
            },
        );
        let keys: Vec<SpgT> = self.waiting_pg.range(lo..=hi).map(|(k, _)| *k).collect();
        let mut out = Vec::new();
        for k in keys {
            out.extend(self.waiting_pg.remove(&k).unwrap_or_default());
        }
        for q in self.waiting_map.values_mut() {
            out.extend(q.extract_if(.., |m| matches!(*body_spgs(&m.body), [s] if s.pgid == pgid)));
        }
        self.waiting_map.retain(|_, q| !q.is_empty());
        self.parked_at_check();
        out
    }

    /// Fence a stored instance from loading or creation while it is stranded or moving between cores.
    pub fn keep_unloaded(&mut self, spg: SpgT, store: &impl PgStoreOps) {
        self.abandon_load(spg, store);
        self.detached.insert(spg);
    }

    /// Transfer every unloaded shard's classic ACK FIFO and TID high-water mark at a successful handoff.
    pub fn take_unloaded_push_acks(&mut self, pgid: PgT) -> Vec<(SpgT, UnloadedPushAcks)> {
        let mut acks = Vec::new();
        while let Some((&spg, _)) = self.unloaded_push_acks.range(pgid_range(pgid)).next() {
            acks.push((spg, self.unloaded_push_acks.remove(&spg).unwrap()));
        }
        acks
    }

    /// Make the transferred state available to replies and to the PG's next install.
    pub fn restore_unloaded_push_acks(&mut self, acks: Vec<(SpgT, UnloadedPushAcks)>) {
        self.unloaded_push_acks.extend(acks);
    }

    /// The stored unloaded copy was deleted. Allow a later incarnation of this PG to be created from peer state.
    /// Call only after removal succeeds; an extant stranded copy must still prevent an empty second instance.
    pub fn removed_unloaded(&mut self, spg: SpgT, store: &impl PgStoreOps) {
        self.abandon_load(spg, store);
        self.detached.remove(&spg);
    }

    /// A successful migration removed every source instance and switched routing to its destination. Retire all
    /// source fences only after that switch: earlier messages must still be unable to create a second empty copy.
    pub fn moved_unloaded(&mut self, pgid: PgT, store: &impl PgStoreOps) {
        let lo = SpgT {
            pgid,
            shard: ShardId(i8::MIN),
        };
        let hi = SpgT {
            pgid,
            shard: ShardId(i8::MAX),
        };
        let gone: Vec<SpgT> = self.detached.range(lo..=hi).copied().collect();
        for spg in gone {
            self.abandon_load(spg, store);
            self.detached.remove(&spg);
        }
    }

    /// The boot found no PG to load (empty store, no usable map): later pool switches load what appears in the store.
    pub fn note_loaded(&mut self) {
        self.loaded = true;
    }

    /// Start hosting a PG that was just put into this core's store (migration): load it like at boot and advance it
    /// to the current map.
    pub fn adopt(&mut self, now: Mono, spg: SpgT, store: &impl PgStoreOps) -> Vec<Action> {
        if self.boot_input_dropped() {
            return vec![];
        }
        self.detached.remove(&spg);
        if self.pgs.contains_key(&spg) || self.loading.contains_key(&spg) {
            return vec![];
        }
        if self.load_runtime(now, spg, LoadWhy::Adopt, store) {
            self.advance_all(now, store);
            self.act_all(now, store);
        }
        self.finish_at(now, store)
    }

    // ---- runtime PG loads as queued store work (adr 0756 step 13, form R) ------------------------------------------

    /// Any runtime PG load, or the scan of a pool served at runtime, waiting for the store?
    pub fn loads_waiting(&self) -> bool {
        !self.loading.is_empty() || self.rescan_pgs
    }

    /// Start or continue the runtime load of stored PG `spg` as queued store work (adr 0756 step 13): the reads run in
    /// the store's non-blocking mode under the load's residency lease, so a cold metadata page submits its load and
    /// answers [`StoreReadError::Later`]; the PG stays in [`Self::loading`] and every message for it waits in
    /// `waiting_pg` until [`Self::retry_loads`] runs the load again after the store wake. `true` = it is hosted now.
    pub(super) fn load_runtime(
        &mut self,
        now: Mono,
        spg: SpgT,
        why: LoadWhy,
        store: &impl PgStoreOps,
    ) -> bool {
        if self.boot_input_dropped() {
            return false;
        }
        let lease = match self.loading.get(&spg) {
            Some(l) => l.lease,
            None => {
                let lease = store.lease_open(spg);
                self.loading.insert(spg, PgLoad { why, lease });
                lease
            }
        };
        let r = store.reads_later(lease, || {
            let p = store.load_pg_later(spg)?;
            let temps = store.list_temps_later(spg)?;
            Ok::<_, StoreReadError>((p, temps))
        });
        let (p, temps) = match r {
            Ok(v) => v,
            // its loads are submitted: nothing of this run is kept, the store wake runs it again
            Err(StoreReadError::Later) => return false,
            // the store reported the failed read and stops the OSD (same as the blocking form): nothing is served
            Err(_) => {
                self.abandon_load(spg, store);
                self.reraise_waiting(spg);
                return false;
            }
        };
        self.abandon_load(spg, store);
        let Some(p) = p else {
            self.reraise_waiting(spg);
            return false;
        };
        let Some(m) = self.start_map(spg, p.epoch) else {
            self.reraise_waiting(spg);
            return false;
        };
        let mut pg = Pg::load(self.cfg.clone(), spg, p, m, now);
        self.mark_wal_tail_loss(&mut pg, store);
        // leftovers of a crash (recovery or copy staging): removed with the first interval
        pg.temps.extend(temps);
        let (epoch, last) = (pg.persisted_epoch, pg.map_handle());
        if self.guard_holds(spg.pgid) {
            // the guard took the PG while its load ran: it is parked like a boot load under the guard (adr 0774), never
            // served, and the guard reloads it from this epoch when it releases it again
            let epoch = if epoch > 0 {
                epoch.min(pg.map_epoch())
            } else {
                pg.map_epoch()
            };
            self.guard_parked
                .insert(spg, guard::GuardPark::at(epoch, last));
            self.reraise_waiting(spg);
            return false;
        }
        self.install_pg(pg);
        if why == LoadWhy::GuardRelease {
            self.guard_parked.remove(&spg);
            self.notices.push(format!(
                "pg {spg}: dedup classic guard released (no OSD without the link feature in its up/acting set): \
                 serving again"
            ));
        }
        true
    }

    /// Drop the queued runtime load of `spg` (completed, cancelled, failed) and release its residency lease.
    pub(super) fn abandon_load(&mut self, spg: SpgT, store: &impl PgStoreOps) {
        if let Some(l) = self.loading.remove(&spg)
            && l.lease != 0
        {
            store.lease_release(l.lease);
        }
    }

    /// The runtime load of `spg` ended without hosting a PG here (nothing stored, no usable map, the guard parked it,
    /// the store failed): its parked messages are routed again in arrival order, like the messages of a removed PG
    /// ([`Action::PgRemoved`]), so the absent-PG handling answers or creates from them (or counts a drop) instead of
    /// leaving them parked forever.
    fn reraise_waiting(&mut self, spg: SpgT) {
        if let Some(q) = self.waiting_pg.remove(&spg) {
            self.loopq.extend(q.into_iter().map(|m| (None, m)));
        }
    }

    /// A store wake: the PG scan of a pool that became served and the runtime PG loads that waited run again (adr 0756
    /// step 13). No timer, no retry bound: each run gets the loads the last one submitted.
    pub fn retry_loads(&mut self, now: Mono, store: &impl PgStoreOps) -> Vec<Action> {
        // the pool scan first: the PGs it loads advance with the ones already queued
        let mut loaded = if self.rescan_pgs {
            self.pool_scan(now, store)
        } else {
            false
        };
        let keys: Vec<SpgT> = self.loading.keys().copied().collect();
        for spg in keys {
            let why = self.loading[&spg].why;
            // the PG left this core, or the pool became passive again while the load waited
            if !self.owns(spg) || self.pgs.contains_key(&spg) || self.is_passive(spg.pgid.pool) {
                self.abandon_load(spg, store);
                continue;
            }
            loaded |= self.load_runtime(now, spg, why, store);
        }
        if loaded {
            self.advance_all(now, store);
            self.act_all(now, store);
        }
        self.finish_at(now, store)
    }

    /// Load the PGs of the pools that became served at runtime (adr 0756 step 13): the store's PG listing is queued
    /// store work too, so a cold collection index answers [`StoreReadError::Later`] and the scan runs again after the
    /// next store wake ([`Self::rescan_pgs`] stays set). Each candidate's load is queued like any other runtime load.
    pub(super) fn pool_scan(&mut self, now: Mono, store: &impl PgStoreOps) -> bool {
        if !self.loaded {
            self.rescan_pgs = false;
            return false;
        }
        let list = match store.reads_later(0, || store.list_pgs_later()) {
            Ok(l) => l,
            Err(StoreReadError::Later) => return false,
            Err(_) => {
                // the store reported the failed listing and stops the OSD
                self.rescan_pgs = false;
                return false;
            }
        };
        self.rescan_pgs = false;
        let mut loaded = false;
        for spg in list {
            if self.pgs.contains_key(&spg)
                || self.loading.contains_key(&spg)
                || self.detached.contains(&spg)
                || !self.owns(spg)
                || !self
                    .pool_state(spg.pgid.pool)
                    .is_some_and(|(ec, serves)| ec && serves)
            {
                continue;
            }
            loaded |= self.load_runtime(now, spg, LoadWhy::PoolServed, store);
        }
        loaded
    }
}

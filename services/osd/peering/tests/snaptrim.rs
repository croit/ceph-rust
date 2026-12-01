// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Snap trimming end to end on the deterministic simulator: real PGs (primary + replicas on `MemStore`), real op
//! engine (`opexec`) as the trimmer driver, client writes with snap contexts that create clones. Checks: clones and
//! mapper entries disappear on every replica, purged_snaps is reported and shared, gates (NOSNAPTRIM, degraded),
//! recovery of a replica that missed trims, empty PGs, whiteout heads, queue pruning, EC primaries (adr 0037 am. 2).
mod common;
#[macro_use]
#[path = "../../opexec/tests/common/env_noop.rs"]
mod env_noop;
use common::*;
use denc::types::*;
use opexec::{ClientReq, Engine, Env, Limits, ObjView};
use opwire::{MOSDOp, OsdOp};
use peering::snaps::{Ivs, iv_from_pairs};
use peering::{Action, MemStore, PgSet, PgStoreOps, TrimPoll, WriteEntry, WriteErr, WriteReq};
use pgwire::LogOp;
use replwire::txn::{Transaction, TxnOp};
use std::collections::{BTreeMap, BTreeSet};

thread_local! {
    /// Fault injection: the mapper index reads as unreadable (per test thread).
    static MAPPER_UNREADABLE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Fault injection: every write submit is refused with this errno (`WriteErr::TooBig`, 0 = off).
    static SUBMIT_TOO_BIG: std::cell::Cell<i32> = const { std::cell::Cell::new(0) };
    /// Trim steps the engine submits while [`TRIM_RECORDING`] is on (the QoS cost tests).
    static TRIM_WRITES: std::cell::RefCell<Vec<WriteReq>> = const { std::cell::RefCell::new(Vec::new()) };
    static TRIM_RECORDING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Hold the step completions: `Drv::pump` leaves the `acked_full` entries unfed, so a test feeds them one at a time
    /// (the trim pipeline tests).
    static HOLD_COMPLETIONS: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Trim-slot asks of the harness: how often `Pg::trim_poll` answered `Wait` (the PG asked for, or waits on, the
    /// Trim slot) and, at the first ask, the PG's `purged_snaps` (the pre-slot batch purges the empty snaps before it).
    static TRIM_SLOT_ASKS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
    static TRIM_PURGED_AT_FIRST_ASK: std::cell::RefCell<Option<Ivs>> =
        const { std::cell::RefCell::new(None) };
}

/// The op engine's view of one PG of the simulator.
struct SimEnv<'a> {
    set: &'a mut PgSet,
    store: &'a MemStore,
    spg: SpgT,
    now: u64,
    acts: Vec<Action>,
}

impl SimEnv<'_> {
    fn call<R>(&mut self, f: impl FnOnce(&mut peering::Pg) -> R) -> Option<R> {
        let (r, a) = self.set.with_pg(self.now, self.spg, self.store, f)?;
        self.acts.extend(a);
        Some(r)
    }
}

macro_rules! delegate_view {
    ($($f:ident($($a:ident: $t:ty),*) -> $r:ty;)*) => {
        $(fn $f(&self, spg: SpgT $(, $a: $t)*) -> $r { self.store.$f(spg $(, $a)*) })*
    };
}

impl ObjView for SimEnv<'_> {
    delegate_view! {
        ov_stat(soid: &Hobject) -> Result<Option<u64>, i32>;
        ov_read(soid: &Hobject, off: u64, len: u64) -> Result<Vec<u8>, i32>;
        ov_getattr(soid: &Hobject, name: &[u8]) -> Result<Option<Vec<u8>>, i32>;
        ov_getattrs(soid: &Hobject) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, i32>;
        ov_omap_header(soid: &Hobject) -> Result<Vec<u8>, i32>;
        ov_omap_range(soid: &Hobject, after: Option<&[u8]>, prefix: &[u8], max: usize, max_bytes: usize) -> Result<(Vec<opexec::view::Kv>, bool), i32>;
        ov_omap_get(soid: &Hobject, keys: &[&[u8]]) -> Result<BTreeMap<Vec<u8>, Vec<u8>>, i32>;
        ov_list(begin: &Hobject, max: usize) -> Result<(Vec<Hobject>, Hobject), i32>;
    }
}

impl Env for SimEnv<'_> {
    env_noop!(
        interval_since,
        dedup_record_del,
        dedup_master,
        link_warn,
        admission_ready,
        blocklisted,
        cls_map,
        copy_stripe_width,
        dup_op_returns,
        ec_pool,
        ec_caps,
        ec_wait,
        ec_read_on,
        ec_link_peers,
        eio_clear,
        gate_in,
        list_ran,
        list_turn,
        local_damage,
        locate,
        marked_full_epoch,
        require_osd_release,
        is_unfound,
        kick_recovery,
        note_io,
        obj_cache,
        op_stale,
        pg_blocked,
        pool_caps_info,
        pool_caps_info_of,
        pool_eio,
        failsafe_full,
        pool_full,
        pool_snapc,
        probe_meta,
        run_start,
        scrub_ls,
        send_first,
        settle,
        start_object_recovery,
        trim_note,
        warm,
        warm_data,
        warm_log,
        warm_rm,
        whoami,
        write_room,
    );
    fn spg(&self) -> SpgT {
        self.spg
    }
    fn epoch(&self) -> u32 {
        self.set.epoch()
    }
    fn wall(&self) -> Time {
        Time::new(1_700_000_000, 0)
    }
    fn mono(&self) -> u64 {
        self.now
    }
    fn is_active(&self) -> bool {
        self.set
            .pg(self.spg)
            .is_some_and(|p| p.is_primary() && p.is_active())
    }
    fn is_readable(&self) -> bool {
        self.set
            .pg(self.spg)
            .is_some_and(|p| p.is_readable(self.now))
    }
    fn next_version(&self) -> Eversion {
        self.set
            .pg(self.spg)
            .map_or_else(Default::default, |p| p.next_version())
    }
    fn last_update(&self) -> Eversion {
        self.set
            .pg(self.spg)
            .map_or_else(Default::default, |p| p.info().last_update)
    }
    fn last_user_version(&self) -> u64 {
        self.set
            .pg(self.spg)
            .map_or(0, |p| p.info().last_user_version)
    }
    fn find_reqid(&self, r: &OsdReqId) -> Option<(Eversion, u64, i32)> {
        self.set.pg(self.spg).and_then(|p| p.log().find_reqid(r))
    }
    fn is_missing(&self, soid: &Hobject) -> bool {
        self.set
            .pg(self.spg)
            .is_some_and(|p| p.missing().contains(soid))
    }
    fn missing_range(&self, from: &Hobject, to: &Hobject, max: usize) -> Vec<(Hobject, bool)> {
        self.set.pg(self.spg).map_or_else(Vec::new, |p| {
            p.missing()
                .wire()
                .missing
                .range(from.clone()..to.clone())
                .take(max)
                .map(|(o, i)| (o.clone(), i.is_delete()))
                .collect()
        })
    }
    fn write_degraded(&self, head: &Hobject) -> bool {
        self.set.pg(self.spg).is_some_and(|p| p.obj_degraded(head))
    }
    fn submit_write(&mut self, w: WriteReq) -> Result<u64, WriteErr> {
        let e = SUBMIT_TOO_BIG.with(|c| c.get());
        if e != 0 {
            return Err(WriteErr::TooBig(e));
        }
        if TRIM_RECORDING.with(|c| c.get()) {
            TRIM_WRITES.with(|v| v.borrow_mut().push(w.clone()));
        }
        let (tid, a) = self.set.submit_write(self.now, self.spg, w, self.store)?;
        self.acts.extend(a);
        Ok(tid)
    }
    fn pg_num(&self) -> u32 {
        self.set
            .current_map()
            .and_then(|m| m.pool(self.spg.pgid.pool))
            .map_or(1, |p| p.pg_num)
    }
    fn removed_snaps(&self) -> opexec::snap::RemovedSnaps<'_> {
        opexec::snap::RemovedSnaps::of(
            None,
            self.set
                .current_map()
                .and_then(|m| m.removed_snaps_queue_ref(self.spg.pgid.pool)),
        )
    }
    fn trim_poll(&mut self, in_flight: bool) -> peering::TrimPoll {
        let (a, purged) = self
            .call(|p| (p.trim_poll(in_flight), p.info().purged_snaps.clone()))
            .unwrap_or((peering::TrimPoll::No, Ivs::new()));
        if a == peering::TrimPoll::Wait {
            TRIM_SLOT_ASKS.with(|c| c.set(c.get() + 1));
            TRIM_PURGED_AT_FIRST_ASK.with(|p| {
                let mut p = p.borrow_mut();
                if p.is_none() {
                    *p = Some(purged);
                }
            });
        }
        a
    }
    fn trim_seek(&mut self) -> peering::TrimSeek {
        let store = self.store;
        self.call(|p| p.trim_seek_batch(store))
            .unwrap_or(peering::TrimSeek::Go { purged: 0 })
    }
    fn trim_admit(&mut self, cost: u64) -> peering::qos::Admit {
        self.set.qos_admit_trim(cost, self.now)
    }
    fn trim_cfg(&self) -> opexec::trim::TrimCfg {
        let c = self.set.cfg_ref();
        opexec::trim::TrimCfg {
            max_concurrent: c.snap_trim_concurrent,
            sleep_ns: c.snap_trim_sleep_ns,
        }
    }
    fn snap_mapper_next(
        &mut self,
        snap: u64,
        max: usize,
    ) -> Result<Vec<Hobject>, peering::StoreReadError> {
        if MAPPER_UNREADABLE.with(|c| c.get()) {
            return Err(peering::StoreReadError::Io);
        }
        // the PG's form R read (adr 0756 step 9): refused, the round waits for the store wake
        let store = self.store;
        self.call(|p| p.snapmap_next_read(store, snap, max))
            .unwrap_or(Ok(Vec::new()))
    }
    fn trim_snap_done(&mut self, snap: u64) {
        self.call(|p| p.trim_snap_done(snap));
    }
    fn trim_stop(&mut self, error: bool) {
        self.call(|p| p.trim_stop(error));
    }
    fn trim_counted(&mut self, n: i64) {
        self.call(|p| p.trim_counted(n));
    }
    fn trim_unmap(&mut self, clone: &Hobject) {
        let c = clone.clone();
        self.call(|p| p.snap_unmap(c));
    }
}

/// One engine on the primary of PG `spg` and the plumbing that feeds it.
struct Drv {
    eng: Engine,
    spg: SpgT,
    /// Completions of `Sim::acked_full` already fed.
    fed: usize,
    fed_failed: usize,
    osd: i32,
    tid: u64,
}

impl Drv {
    fn new(s: &Sim, spg: SpgT) -> Drv {
        let osd = s.primary_of(spg.pgid);
        Drv {
            eng: Engine::new(spg, Limits::default(), opexec::clsx::ClassPolicy::default()),
            spg,
            fed: 0,
            fed_failed: 0,
            osd,
            tid: 0,
        }
    }

    fn with_env(&mut self, s: &mut Sim, f: impl FnOnce(&mut Engine, &mut SimEnv)) {
        let (osd, spg) = (self.osd, self.spg);
        let eng = &mut self.eng;
        s.call(osd, |set, now, store| {
            let mut env = SimEnv {
                set,
                store,
                spg,
                now,
                acts: Vec::new(),
            };
            f(eng, &mut env);
            env.acts
        });
    }

    /// End the harness loop iteration: the real core advances its QoS clock once per pass (`Osd::poll_store_inner`),
    /// so a class charged in an earlier iteration stops counting as backlogged (adr 0752 weight phase).
    fn end_iteration(&mut self, s: &mut Sim) {
        let osd = self.osd;
        s.call(osd, |set, _, _| {
            set.qos_iteration();
            Vec::new()
        });
    }

    /// Feed completions + kicks to the engine; true if anything happened. With [`HOLD_COMPLETIONS`] the completions stay
    /// pending for [`Self::one_completion`].
    fn pump(&mut self, s: &mut Sim) -> bool {
        let mut any = false;
        let (osd, spg) = (self.osd, self.spg);
        if HOLD_COMPLETIONS.with(|c| c.get()) {
            if s.trim_kicks.remove(&(osd, spg)) {
                self.with_env(s, |e, env| e.trim_kick(env));
            }
            let now = s.now;
            if self.eng.next_deadline().is_some_and(|d| d <= now) {
                self.with_env(s, |e, env| e.tick(env, now));
                any = true;
            }
            let _ = self.eng.take_out();
            self.end_iteration(s);
            return any;
        }
        let done: Vec<u64> = s.acked_full[self.fed..]
            .iter()
            .filter(|x| x.0 == osd && x.2 == spg)
            .map(|x| x.3)
            .collect();
        self.fed = s.acked_full.len();
        let failed: Vec<u64> = s.failed_full[self.fed_failed..]
            .iter()
            .filter(|x| x.0 == osd && x.2 == spg)
            .map(|x| x.3)
            .collect();
        self.fed_failed = s.failed_full.len();
        for (tid, res) in done
            .into_iter()
            .map(|t| (t, 0))
            .chain(failed.into_iter().map(|t| (t, -11)))
        {
            self.with_env(s, |e, env| {
                e.on_write_done(env, tid, Eversion::default(), res)
            });
            any = true;
        }
        if s.trim_kicks.remove(&(osd, spg)) {
            self.with_env(s, |e, env| e.trim_kick(env));
            any = true;
        }
        let now = s.now;
        if self.eng.next_deadline().is_some_and(|d| d <= now) {
            self.with_env(s, |e, env| e.tick(env, now));
            any = true;
        }
        let _ = self.eng.take_out();
        self.end_iteration(s);
        any
    }

    /// Feed exactly one pending step completion (with [`HOLD_COMPLETIONS`]); false when none is pending.
    fn one_completion(&mut self, s: &mut Sim) -> bool {
        let (osd, spg) = (self.osd, self.spg);
        let Some(pos) = s.acked_full[self.fed..]
            .iter()
            .position(|x| x.0 == osd && x.2 == spg)
        else {
            return false;
        };
        let tid = s.acked_full[self.fed + pos].3;
        self.fed += pos + 1;
        self.with_env(s, |e, env| {
            e.on_write_done(env, tid, Eversion::default(), 0)
        });
        true
    }

    /// Run the simulator in small steps, pumping the engine, until `pred`.
    fn until(&mut self, s: &mut Sim, timeout: u64, why: &str, pred: impl Fn(&Sim) -> bool) {
        let end = s.now + timeout;
        while s.now < end {
            if pred(s) {
                return;
            }
            s.run_for(MS);
            self.pump(s);
        }
        if !pred(s) {
            panic!("timeout: {why}\n{}", s.dump());
        }
    }

    fn settle(&mut self, s: &mut Sim, dur: u64) {
        let end = s.now + dur;
        while s.now < end {
            s.run_for(MS);
            self.pump(s);
        }
    }

    /// A client write with a snap context.
    fn write(&mut self, s: &mut Sim, name: &str, off: u64, data: &[u8], seq: u64, snaps: &[u64]) {
        let h = hobj(1, name);
        let mut op = MOSDOp {
            pgid: self.spg,
            hash: h.hash,
            osdmap_epoch: s.epoch(),
            flags: opwire::flag::ONDISK | opwire::flag::KNOWN_REDIR | opwire::flag::WRITE,
            oloc: ObjectLocator {
                pool: 1,
                key: vec![],
                nspace: vec![],
                hash: -1,
            },
            oid: name.as_bytes().to_vec(),
            ops: vec![OsdOp::write(off, data.to_vec())],
            mtime: UTime::new(1_700_000_001, 5),
            ..Default::default()
        };
        op.snap_seq = seq;
        op.snaps = snaps.into();
        let req = ClientReq {
            placement_read: None,
            conn: 1,
            caps: None,
            tid: {
                self.tid += 1;
                self.tid
            },
            op: Box::new(op),
            who: EntityName::client(7),
            addr: EntityAddr::default(),
            peer_addr: EntityAddr::default(),
            features: 0x3f17_ffff_fffd_ffff,
        };
        self.with_env(s, |e, env| e.on_op(env, req));
        self.settle(s, 20 * MS);
    }

    fn delete(&mut self, s: &mut Sim, name: &str, seq: u64, snaps: &[u64]) {
        let h = hobj(1, name);
        let mut op = MOSDOp {
            pgid: self.spg,
            hash: h.hash,
            osdmap_epoch: s.epoch(),
            flags: opwire::flag::ONDISK | opwire::flag::KNOWN_REDIR | opwire::flag::WRITE,
            oloc: ObjectLocator {
                pool: 1,
                key: vec![],
                nspace: vec![],
                hash: -1,
            },
            oid: name.as_bytes().to_vec(),
            ops: vec![OsdOp::delete()],
            mtime: UTime::new(1_700_000_001, 5),
            ..Default::default()
        };
        op.snap_seq = seq;
        op.snaps = snaps.into();
        let req = ClientReq {
            placement_read: None,
            conn: 1,
            caps: None,
            tid: {
                self.tid += 1;
                self.tid
            },
            op: Box::new(op),
            who: EntityName::client(7),
            addr: EntityAddr::default(),
            peer_addr: EntityAddr::default(),
            features: 0x3f17_ffff_fffd_ffff,
        };
        self.with_env(s, |e, env| e.on_op(env, req));
        self.settle(s, 20 * MS);
    }
}

fn queue_snaps(s: &mut Sim, pool: u64, pairs: &[(u64, u64)]) {
    let q: Ivs = iv_from_pairs(pairs);
    s.new_epoch(|m| {
        if q.is_empty() {
            m.removed_queue.remove(&pool);
        } else {
            m.removed_queue.insert(pool, q.clone());
        }
    });
}

fn clones_on(s: &Sim, osd: i32, spg_: SpgT) -> BTreeSet<Hobject> {
    s.nodes[&osd]
        .store
        .objects(spg_)
        .into_keys()
        .filter(peering::snaps::is_clone)
        .collect()
}

fn mapped_on(s: &Sim, osd: i32, spg_: SpgT) -> BTreeSet<Hobject> {
    s.nodes[&osd].store.pgs[&spg_]
        .snapmap
        .all()
        .into_iter()
        .map(|x| x.0)
        .collect()
}

/// Every replica: mapper entries == clone objects, and the same set everywhere.
fn assert_mapper_consistent(s: &Sim, osds: &[i32], spg_: SpgT) {
    let first = clones_on(s, osds[0], spg_);
    for o in osds {
        let c = clones_on(s, *o, spg_);
        assert_eq!(
            c,
            mapped_on(s, *o, spg_),
            "osd.{o}: mapper != clone objects"
        );
        assert_eq!(c, first, "osd.{o}: clones differ from osd.{}", osds[0]);
    }
}

fn purged_of(s: &Sim, osd: i32, spg_: SpgT) -> Ivs {
    s.pg(osd, spg_).unwrap().info().purged_snaps.clone()
}

fn setup(seed: u64, pg_num: u32) -> (Sim, Drv, SpgT) {
    let mut s = cluster(seed, &[0, 1, 2], 1, 3, 2, pg_num);
    s.run_until(30_000 * MS, "clean", |s| s.pool_clean(1));
    let spg0 = spg(1, 0);
    let d = Drv::new(&s, spg0);
    (s, d, spg0)
}

/// Object `name` of PG 1.0 (hash picks seed 0 with pg_num 1).
fn make_snapshots(s: &mut Sim, d: &mut Drv, name: &str) {
    d.write(s, name, 0, &[1; 64], 0, &[]);
    // snapshot 2, overwrite -> clone 2 ; snapshot 4, overwrite -> clone 4
    d.write(s, name, 0, &[2; 8], 2, &[2]);
    d.write(s, name, 0, &[3; 8], 4, &[4, 2]);
}

#[test]
fn trim_removes_clones_and_mapper_on_every_replica() {
    let (mut s, mut d, spg0) = setup(21, 1);
    for n in ["a", "b", "c"] {
        make_snapshots(&mut s, &mut d, n);
    }
    d.settle(&mut s, 50 * MS);
    assert_eq!(clones_on(&s, 0, spg0).len(), 6);
    assert_mapper_consistent(&s, &[0, 1, 2], spg0);
    let before = s.nodes[&d.osd].store.objects(spg0).len();
    // remove snap 2 at the mon
    queue_snaps(&mut s, 1, &[(2, 1)]);
    d.until(&mut s, 5_000 * MS, "snap 2 purged", |s| {
        peering::snaps::iv_contains(&purged_of(s, s.primary_of(spg0.pgid), spg0), 2)
    });
    d.settle(&mut s, 200 * MS);
    assert_eq!(
        clones_on(&s, 0, spg0).len(),
        3,
        "the three clones of snap 2 are gone"
    );
    assert_mapper_consistent(&s, &[0, 1, 2], spg0);
    assert_eq!(s.nodes[&d.osd].store.objects(spg0).len(), before - 3);
    // purged set shared with the replicas and reported to the mgr
    for o in 0..3 {
        assert_eq!(purged_of(&s, o, spg0), iv_from_pairs(&[(2, 1)]), "osd.{o}");
    }
    let st = &s.pgstats[&spg0].1;
    assert_eq!(st.purged_snaps, iv_from_pairs(&[(2, 1)]));
    assert_eq!(st.snaptrimq_len, 0);
    assert!(st.objects_trimmed >= 0);
    // heads untouched and their SnapSet follows
    let objs = s.nodes[&d.osd].store.objects(spg0);
    let head = objs.get(&hobj(1, "a")).unwrap();
    let ss: replwire::SnapSet = denc::from_slice(&head.xattrs[b"snapset".as_slice()]).unwrap();
    assert_eq!(ss.clones, vec![SnapId(4)]);
    assert_eq!(ss.seq, 4);
    // snap 4 too
    queue_snaps(&mut s, 1, &[(2, 1), (4, 1)]);
    d.until(&mut s, 5_000 * MS, "snap 4 purged", |s| {
        peering::snaps::iv_contains(&purged_of(s, s.primary_of(spg0.pgid), spg0), 4)
    });
    d.settle(&mut s, 200 * MS);
    assert!(clones_on(&s, 1, spg0).is_empty());
    assert_mapper_consistent(&s, &[0, 1, 2], spg0);
    // the mon prunes: the PGs drop the ids from purged_snaps again (activate / advmap rule), replicas follow
    queue_snaps(&mut s, 1, &[]);
    d.settle(&mut s, 300 * MS);
    for o in 0..3 {
        assert!(
            purged_of(&s, o, spg0).is_empty(),
            "osd.{o} keeps pruned ids"
        );
    }
    s.assert_persisted_consistent();
}

/// adr 0756 step 9: a trim round's SnapMapper read is form R. Cold, the round keeps its work item (the snap is not
/// purged, nothing trimmed) and the PG joins the store-wait set; the store wake runs the round again and it trims.
#[test]
fn a_cold_mapper_read_in_a_trim_round_waits_and_resumes() {
    let (mut s, mut d, spg0) = setup(44, 1);
    make_snapshots(&mut s, &mut d, "a");
    d.settle(&mut s, 50 * MS);
    let prim = s.primary_of(spg0.pgid);
    assert_eq!(clones_on(&s, prim, spg0).len(), 2);
    // the mapper read of the round needs store loads that do not complete
    s.nodes[&prim].store.read_waits.set(u32::MAX);
    queue_snaps(&mut s, 1, &[(2, 1)]);
    d.until(
        &mut s,
        30_000 * MS,
        "the round waits for its store load",
        |s| s.nodes[&prim].set.repops_waiting(),
    );
    d.settle(&mut s, 500 * MS);
    assert!(
        !peering::snaps::iv_contains(&purged_of(&s, prim, spg0), 2),
        "a refused mapper read is never 'no clone left'"
    );
    assert_eq!(
        clones_on(&s, prim, spg0).len(),
        2,
        "nothing trimmed while the read waits"
    );
    assert_eq!(
        s.nodes[&prim].store.leases.borrow().values().next(),
        Some(&spg0),
        "the waiting round holds one residency lease for what its refused read loaded"
    );
    // the loads complete: the round runs again and the trim goes through on every replica
    s.nodes[&prim].store.read_waits.set(0);
    d.until(&mut s, 30_000 * MS, "snap 2 purged", |s| {
        peering::snaps::iv_contains(&purged_of(s, s.primary_of(spg0.pgid), spg0), 2)
    });
    d.settle(&mut s, 200 * MS);
    assert_eq!(clones_on(&s, prim, spg0).len(), 1);
    assert_mapper_consistent(&s, &[0, 1, 2], spg0);
    assert!(!s.nodes[&prim].set.repops_waiting(), "the wait ended");
    assert!(
        s.nodes[&prim].store.leases.borrow().is_empty(),
        "the round released its lease at completion"
    );
}

/// adr 0756 am. 10: the trimmer's mapper read is leased. The store evicts every page the round loaded between wakes
/// unless its residency lease pins it, so an unleased round re-runs cold at every wake and never purges the snap. The
/// leased round gets one load further per wake: it finishes after at most two refusals.
#[test]
fn a_trim_round_mapper_read_survives_eviction_between_wakes() {
    let (mut s, mut d, spg0) = setup(46, 1);
    make_snapshots(&mut s, &mut d, "a");
    d.settle(&mut s, 50 * MS);
    let prim = s.primary_of(spg0.pgid);
    assert_eq!(clones_on(&s, prim, spg0).len(), 2);
    // one cold mapper page, and the store drops what a run loaded unless a lease pins it
    s.nodes[&prim].store.read_waits.set(1);
    s.nodes[&prim].store.evict_unpinned.set(true);
    queue_snaps(&mut s, 1, &[(2, 1)]);
    d.until(&mut s, 5_000 * MS, "snap 2 purged under eviction", |s| {
        peering::snaps::iv_contains(&purged_of(s, s.primary_of(spg0.pgid), spg0), 2)
    });
    d.settle(&mut s, 200 * MS);
    assert_eq!(clones_on(&s, prim, spg0).len(), 1);
    assert_mapper_consistent(&s, &[0, 1, 2], spg0);
    assert!(!s.nodes[&prim].set.repops_waiting(), "the wait ended");
    assert!(
        s.nodes[&prim].store.leases.borrow().is_empty(),
        "the round released its lease at completion"
    );
    assert_eq!(
        s.nodes[&prim].store.scrub_refusals.get(),
        2,
        "the leased round advances on every wake: one unleased load, one in its lease"
    );
}

#[test]
fn shared_clone_is_shrunk_then_deleted() {
    let (mut s, mut d, spg0) = setup(22, 1);
    d.write(&mut s, "x", 0, &[1; 32], 0, &[]);
    // one clone serving snaps 3 and 2 (both taken before the next write)
    d.write(&mut s, "x", 0, &[2; 8], 3, &[3, 2]);
    d.settle(&mut s, 50 * MS);
    let c = clones_on(&s, 0, spg0);
    assert_eq!(c.len(), 1);
    // remove snap 3 only: the clone shrinks to [2], mapper follows
    queue_snaps(&mut s, 1, &[(3, 1)]);
    d.until(&mut s, 5_000 * MS, "snap 3 purged", |s| {
        peering::snaps::iv_contains(&purged_of(s, s.primary_of(spg0.pgid), spg0), 3)
    });
    d.settle(&mut s, 100 * MS);
    for o in 0..3 {
        assert_eq!(clones_on(&s, o, spg0), c);
        let cl = c.iter().next().unwrap();
        assert_eq!(
            s.nodes[&o].store.snapmap_get_checked(spg0, cl).unwrap(),
            Some(vec![2]),
            "osd.{o}"
        );
    }
    // now snap 2: the clone dies
    queue_snaps(&mut s, 1, &[(2, 2)]);
    d.until(&mut s, 5_000 * MS, "snap 2 purged", |s| {
        peering::snaps::iv_contains(&purged_of(s, s.primary_of(spg0.pgid), spg0), 2)
    });
    d.settle(&mut s, 100 * MS);
    assert!(clones_on(&s, 2, spg0).is_empty());
    assert_mapper_consistent(&s, &[0, 1, 2], spg0);
}

#[test]
fn one_pass_retires_all_queued_snaps_of_a_clone() {
    let (mut s, mut d, spg0) = setup(23, 1);
    d.write(&mut s, "y", 0, &[1; 32], 0, &[]);
    d.write(&mut s, "y", 0, &[2; 8], 3, &[3, 2]);
    d.settle(&mut s, 50 * MS);
    let steps_before = d.eng.c.trim_steps;
    queue_snaps(&mut s, 1, &[(2, 2)]);
    d.until(&mut s, 5_000 * MS, "both purged", |s| {
        let p = purged_of(s, s.primary_of(spg0.pgid), spg0);
        p == iv_from_pairs(&[(2, 2)])
    });
    // one step removed the clone for both ids; the scan of the second id found nothing
    assert_eq!(d.eng.c.trim_steps - steps_before, 1);
    assert!(clones_on(&s, 0, spg0).is_empty());
}

#[test]
fn whiteout_head_dies_with_its_last_clone() {
    let (mut s, mut d, spg0) = setup(24, 1);
    d.write(&mut s, "w", 0, &[1; 16], 0, &[]);
    d.write(&mut s, "w", 0, &[2; 4], 2, &[2]);
    // delete with clones: whiteout head stays
    d.delete(&mut s, "w", 2, &[2]);
    d.settle(&mut s, 50 * MS);
    assert!(s.nodes[&0].store.objects(spg0).contains_key(&hobj(1, "w")));
    queue_snaps(&mut s, 1, &[(2, 1)]);
    d.until(&mut s, 5_000 * MS, "purged", |s| {
        peering::snaps::iv_contains(&purged_of(s, s.primary_of(spg0.pgid), spg0), 2)
    });
    d.settle(&mut s, 100 * MS);
    for o in 0..3 {
        assert!(
            s.nodes[&o].store.objects(spg0).is_empty(),
            "osd.{o}: whiteout head and clone are gone"
        );
    }
    assert_mapper_consistent(&s, &[0, 1, 2], spg0);
}

#[test]
fn empty_pgs_purge_too() {
    let (mut s, mut d0, _) = setup(25, 2);
    let (spg0, spg1) = (spg(1, 0), spg(1, 1));
    let mut d1 = Drv::new(&s, spg1);
    // only PG 0 gets an object (name chosen by hash): find a name that lands in pg 0
    let mut name = String::new();
    for i in 0..50 {
        let n = format!("o{i}");
        if s.named_seed(1, &n) == 0 {
            name = n;
            break;
        }
    }
    d0.write(&mut s, &name, 0, &[1; 8], 0, &[]);
    d0.write(&mut s, &name, 0, &[2; 8], 2, &[2]);
    queue_snaps(&mut s, 1, &[(2, 1)]);
    let end = s.now + 5_000 * MS;
    while s.now < end {
        s.run_for(MS);
        d0.pump(&mut s);
        d1.pump(&mut s);
        let both = [spg0, spg1]
            .iter()
            .all(|g| peering::snaps::iv_contains(&purged_of(&s, s.primary_of(g.pgid), *g), 2));
        if both {
            break;
        }
    }
    for g in [spg0, spg1] {
        let p = s.primary_of(g.pgid);
        assert!(
            peering::snaps::iv_contains(&purged_of(&s, p, g), 2),
            "{g}: empty PG must report the snap purged\n{}",
            s.dump()
        );
        assert_eq!(s.pgstats[&g].1.purged_snaps, iv_from_pairs(&[(2, 1)]));
    }
}

#[test]
fn nosnaptrim_and_unclean_pgs_do_not_trim() {
    let (mut s, mut d, spg0) = setup(26, 1);
    make_snapshots(&mut s, &mut d, "n");
    d.settle(&mut s, 50 * MS);
    // NOSNAPTRIM
    s.new_epoch(|m| {
        m.nosnaptrim = true;
        m.removed_queue.insert(1, iv_from_pairs(&[(2, 1)]));
    });
    d.settle(&mut s, 500 * MS);
    assert_eq!(
        clones_on(&s, 0, spg0).len(),
        2,
        "NOSNAPTRIM: nothing trimmed"
    );
    assert_eq!(s.pgstats[&spg0].1.snaptrimq_len, 1);
    s.new_epoch(|m| m.nosnaptrim = false);
    d.until(&mut s, 5_000 * MS, "trimmed after unset", |s| {
        peering::snaps::iv_contains(&purged_of(s, s.primary_of(spg0.pgid), spg0), 2)
    });
    // degraded PG: replica down -> no trimming until clean again
    let prim = s.primary_of(spg0.pgid);
    let victim = (0..3).find(|o| *o != prim).unwrap();
    s.mark_down(victim);
    s.kill(victim);
    s.run_for(200 * MS);
    queue_snaps(&mut s, 1, &[(2, 1), (4, 1)]);
    d.settle(&mut s, 2_000 * MS);
    assert!(
        !peering::snaps::iv_contains(&purged_of(&s, prim, spg0), 4),
        "degraded PG must not trim"
    );
    assert_eq!(clones_on(&s, prim, spg0).len(), 1);
    // the replica comes back, recovers (clone delete via recovery / log), PG goes clean, trimming runs
    s.restart(victim);
    s.mark_up(victim);
    d.until(&mut s, 60_000 * MS, "snap 4 purged after recovery", |s| {
        peering::snaps::iv_contains(&purged_of(s, s.primary_of(spg0.pgid), spg0), 4)
    });
    d.settle(&mut s, 1_000 * MS);
    assert_mapper_consistent(&s, &[0, 1, 2], spg0);
    assert!(clones_on(&s, victim, spg0).is_empty());
}

#[test]
fn replica_that_missed_trims_converges_through_recovery() {
    let (mut s, mut d, spg0) = setup(27, 1);
    for n in ["p", "q"] {
        make_snapshots(&mut s, &mut d, n);
    }
    d.settle(&mut s, 50 * MS);
    let prim = s.primary_of(spg0.pgid);
    let victim = (0..3).find(|o| *o != prim).unwrap();
    // trim while the replica is down but the PG stays active (size 3 min 2) ... the PG is degraded: trimming waits;
    // so mark it OUT-less: kill then bring back quickly after the removal is queued
    queue_snaps(&mut s, 1, &[(2, 1)]);
    d.until(&mut s, 5_000 * MS, "purged", |s| {
        peering::snaps::iv_contains(&purged_of(s, s.primary_of(spg0.pgid), spg0), 2)
    });
    d.settle(&mut s, 100 * MS);
    // now a replica restarts: it must come back with the same clone set and mapper
    s.kill(victim);
    s.restart(victim);
    d.settle(&mut s, 3_000 * MS);
    assert_mapper_consistent(&s, &[0, 1, 2], spg0);
    s.assert_persisted_consistent();
}

#[test]
fn split_children_inherit_mapper_entries_and_trim() {
    let (mut s, mut d, spg0) = setup(28, 1);
    // clones for a spread of names
    for i in 0..12 {
        make_snapshots(&mut s, &mut d, &format!("s{i}"));
    }
    d.settle(&mut s, 100 * MS);
    assert_eq!(clones_on(&s, 0, spg0).len(), 24);
    s.set_pg_num(1, 2);
    s.set_pgp_num(1, 2);
    s.run_until(60_000 * MS, "clean after split", |s| s.pool_clean(1));
    let spg1 = spg(1, 1);
    for g in [spg0, spg1] {
        assert_mapper_consistent(&s, &[0, 1, 2], g);
    }
    assert_eq!(
        clones_on(&s, 0, spg0).len() + clones_on(&s, 0, spg1).len(),
        24,
        "every clone is in exactly one child"
    );
    assert!(!clones_on(&s, 0, spg1).is_empty() && !clones_on(&s, 0, spg0).is_empty());
    // both children trim (engines on their primaries)
    let mut d0 = Drv::new(&s, spg0);
    let mut d1 = Drv::new(&s, spg1);
    queue_snaps(&mut s, 1, &[(2, 1), (4, 1)]);
    let end = s.now + 20_000 * MS;
    while s.now < end {
        s.run_for(MS);
        d0.pump(&mut s);
        d1.pump(&mut s);
        let all = [spg0, spg1]
            .iter()
            .all(|g| iv_from_pairs(&[(2, 1), (4, 1)]) == purged_of(&s, s.primary_of(g.pgid), *g));
        if all {
            break;
        }
    }
    s.run_for(200 * MS);
    for g in [spg0, spg1] {
        assert!(clones_on(&s, 0, g).is_empty(), "{g}");
        assert_mapper_consistent(&s, &[0, 1, 2], g);
    }
}

#[test]
fn broken_snapset_sets_snaptrim_error_without_spinning() {
    use pgwire::state as pgs;
    let (mut s, mut d, spg0) = setup(29, 1);
    make_snapshots(&mut s, &mut d, "e");
    d.settle(&mut s, 50 * MS);
    // damage the primary's head SnapSet: drop clone_snaps (classic: "No clone_snaps in snapset")
    let prim = d.osd;
    {
        let st = &mut s.nodes.get_mut(&prim).unwrap().store;
        let pg = st.pgs.get_mut(&spg0).unwrap();
        let o = pg.objects.get_mut(&hobj(1, "e")).unwrap();
        let mut ss: replwire::SnapSet = denc::from_slice(&o.xattrs[b"snapset".as_slice()]).unwrap();
        ss.clone_snaps.clear();
        o.xattrs
            .insert(b"snapset".to_vec(), denc::to_vec(&ss).unwrap());
    }
    queue_snaps(&mut s, 1, &[(2, 1)]);
    d.settle(&mut s, 2_000 * MS);
    let p = s.pg(prim, spg0).unwrap();
    assert!(
        p.state_bits() & pgs::SNAPTRIM_ERROR != 0,
        "{}",
        p.state_string()
    );
    assert_eq!(p.state_bits() & (pgs::SNAPTRIM | pgs::SNAPTRIM_WAIT), 0);
    let errs = d.eng.c.trim_errors;
    assert_eq!(
        errs, 1,
        "one failed attempt, no busy retry within the epoch"
    );
    assert!(!peering::snaps::iv_contains(&purged_of(&s, prim, spg0), 2));
    // PG stays active+clean: client io unaffected
    assert!(p.is_clean());
    // next map epoch: it tries again (still broken -> second error), still no spin
    s.new_epoch(|_| {});
    d.settle(&mut s, 1_000 * MS);
    assert_eq!(d.eng.c.trim_errors, 2);
}

/// A step the store can never apply (oversized trim transaction) is a SNAPTRIM_ERROR, not a silent retry each
/// second for ever: one error per map epoch, nothing purged.
#[test]
fn refused_trim_transaction_sets_snaptrim_error_without_spinning() {
    use pgwire::state as pgs;
    let (mut s, mut d, spg0) = setup(37, 1);
    make_snapshots(&mut s, &mut d, "t");
    d.settle(&mut s, 50 * MS);
    let prim = d.osd;
    SUBMIT_TOO_BIG.with(|c| c.set(opwire::errno::EMSGSIZE));
    queue_snaps(&mut s, 1, &[(2, 1)]);
    d.settle(&mut s, 5_000 * MS);
    SUBMIT_TOO_BIG.with(|c| c.set(0));
    let p = s.pg(prim, spg0).unwrap();
    assert!(
        p.state_bits() & pgs::SNAPTRIM_ERROR != 0,
        "{}",
        p.state_string()
    );
    assert_eq!(p.state_bits() & (pgs::SNAPTRIM | pgs::SNAPTRIM_WAIT), 0);
    assert_eq!(
        d.eng.c.trim_errors, 1,
        "one error, no retry within the epoch"
    );
    assert!(!peering::snaps::iv_contains(&purged_of(&s, prim, spg0), 2));
    assert!(!clones_on(&s, prim, spg0).is_empty(), "clones untouched");
}

/// An unreadable mapper index is NOT an empty one: the snap must not be recorded as purged (clones may remain).
#[test]
fn unreadable_mapper_sets_snaptrim_error_and_never_purges() {
    use pgwire::state as pgs;
    let (mut s, mut d, spg0) = setup(33, 1);
    make_snapshots(&mut s, &mut d, "u");
    d.settle(&mut s, 50 * MS);
    let prim = d.osd;
    MAPPER_UNREADABLE.with(|c| c.set(true));
    queue_snaps(&mut s, 1, &[(2, 1)]);
    d.settle(&mut s, 2_000 * MS);
    let p = s.pg(prim, spg0).unwrap();
    assert!(
        p.state_bits() & pgs::SNAPTRIM_ERROR != 0,
        "{}",
        p.state_string()
    );
    assert!(!peering::snaps::iv_contains(&purged_of(&s, prim, spg0), 2));
    assert!(d.eng.c.trim_errors >= 1);
    assert!(!clones_on(&s, prim, spg0).is_empty(), "clones untouched");
    // index readable again: the next epoch trims for real and purges
    MAPPER_UNREADABLE.with(|c| c.set(false));
    s.new_epoch(|_| {});
    d.until(&mut s, 5_000 * MS, "purged once readable", |s| {
        peering::snaps::iv_contains(&purged_of(s, s.primary_of(spg0.pgid), spg0), 2)
    });
}

#[test]
fn stale_mapper_entry_is_dropped_and_the_snap_purges() {
    let (mut s, mut d, spg0) = setup(30, 1);
    make_snapshots(&mut s, &mut d, "z");
    d.settle(&mut s, 50 * MS);
    let prim = d.osd;
    // a mapping for a clone object that does not exist and is not in the SnapSet
    let ghost = {
        let mut h = hobj(1, "ghost");
        h.snap = SnapId(2);
        h
    };
    s.nodes.get_mut(&prim).unwrap().store.submit(
        spg0,
        &peering::StoreTxn {
            ops: vec![peering::StoreOp::SnapMap(vec![
                peering::snaps::MapOp::Set {
                    clone: ghost.clone(),
                    snaps: vec![2],
                },
            ])],
        },
    );
    queue_snaps(&mut s, 1, &[(2, 1)]);
    d.until(&mut s, 5_000 * MS, "purged despite the stale entry", |s| {
        peering::snaps::iv_contains(&purged_of(s, s.primary_of(spg0.pgid), spg0), 2)
    });
    assert!(
        s.nodes[&prim]
            .store
            .snapmap_get_checked(spg0, &ghost)
            .unwrap()
            .is_none()
    );
    assert_eq!(d.eng.c.trim_errors, 0);
}

#[test]
fn pacing_sleep_separates_rounds_of_one_clone() {
    let (mut s, mut d, spg0) = setup(31, 1);
    for n in ["p1", "p2", "p3"] {
        d.write(&mut s, n, 0, &[1; 16], 0, &[]);
        d.write(&mut s, n, 0, &[2; 4], 2, &[2]);
    }
    d.settle(&mut s, 50 * MS);
    let prim = d.osd;
    s.call(prim, |set, _, _| {
        set.set_snap_trim(2, 1, 50 * MS); // one clone per round, 50 ms between rounds
        vec![]
    });
    let t0 = s.now;
    queue_snaps(&mut s, 1, &[(2, 1)]);
    d.until(&mut s, 10_000 * MS, "purged", |s| {
        peering::snaps::iv_contains(&purged_of(s, s.primary_of(spg0.pgid), spg0), 2)
    });
    assert!(
        s.now - t0 >= 100 * MS,
        "3 rounds of 1 step need 2 sleeps of 50 ms, took {} ms",
        (s.now - t0) / MS
    );
    assert_eq!(d.eng.c.trim_steps, 3);
    assert!(clones_on(&s, 0, spg0).is_empty());
}

/// `scrub_purged_snaps` (spec osd-tell-gaps.md 2): a purged snap whose clone is still mapped is a stray; the active
/// primary queues it for another trim run, which removes the clone and leaves `purged_snaps` as it was.
#[test]
fn purged_snaps_scrub_requeues_strays() {
    let (mut s, mut d, spg0) = setup(41, 1);
    make_snapshots(&mut s, &mut d, "a");
    d.settle(&mut s, 50 * MS);
    let prim = s.primary_of(spg0.pgid);
    let scrub = |s: &mut Sim, osd: i32| {
        let now = s.now;
        let n = s.nodes.get_mut(&osd).unwrap();
        n.set.purged_snaps_start();
        let mut steps = 0;
        loop {
            let n = s.nodes.get_mut(&osd).unwrap();
            let (done, acts) = n.set.purged_snaps_step(now, &n.store);
            s.dispatch(osd, acts);
            steps += 1;
            assert!(steps < 100, "the walk ends");
            if let Some(f) = done {
                return f;
            }
        }
    };
    // nothing purged: nothing to find
    assert_eq!(scrub(&mut s, prim), peering::PurgedScrub::default());
    // snap 2 is queued, trimming is off, and the primary wrongly records snap 2 as purged: its clone is a stray
    s.new_epoch(|m| {
        m.nosnaptrim = true;
        m.removed_queue.insert(1, iv_from_pairs(&[(2, 1)]));
    });
    d.settle(&mut s, 100 * MS);
    let now = s.now;
    let n = s.nodes.get_mut(&prim).unwrap();
    let _ = n.set.with_pg(now, spg0, &n.store, |p| p.trim_snap_done(2));
    let clones = clones_on(&s, prim, spg0).len();
    assert_eq!(clones, 2);
    let f = scrub(&mut s, prim);
    assert_eq!((f.strays, f.retrimmed, f.read_errors), (1, 1, 0), "{f:?}");
    // the queue holds it across map advances, and the trimmer runs once trimming is allowed
    s.new_epoch(|m| m.nosnaptrim = false);
    d.until(&mut s, 5_000 * MS, "stray clone trimmed", |s| {
        clones_on(s, s.primary_of(spg0.pgid), spg0).len() == 1
    });
    d.settle(&mut s, 200 * MS);
    assert_mapper_consistent(&s, &[0, 1, 2], spg0);
    assert!(peering::snaps::iv_contains(&purged_of(&s, prim, spg0), 2));
    assert_eq!(s.pgstats[&spg0].1.snaptrimq_len, 0);
    assert_eq!(scrub(&mut s, prim), peering::PurgedScrub::default());
    // an unreadable mapper is counted, never reported as clean
    s.nodes.get_mut(&prim).unwrap().store.snapmap_error = true;
    let f = scrub(&mut s, prim);
    assert_eq!((f.strays, f.read_errors), (0, 1), "{f:?}");
}

/// Drive this core's `scrub_purged_snaps` walk to its end, dispatching the trim kicks it queues.
fn purged_walk(s: &mut Sim, osd: i32) -> peering::PurgedScrub {
    let n = s.nodes.get_mut(&osd).unwrap();
    n.set.purged_snaps_start();
    for _ in 0..1_000 {
        let now = s.now;
        let n = s.nodes.get_mut(&osd).unwrap();
        let (done, acts) = n.set.purged_snaps_step(now, &n.store);
        s.dispatch(osd, acts);
        if let Some(f) = done {
            return f;
        }
    }
    panic!("the purged-snaps walk did not end");
}

/// adr 0756 step 10: the `scrub_purged_snaps` walk reads the mapper in form R. Cold, its step answers Later: nothing is
/// derived, the walk keeps the PG, its cursor and its place, one lease pins the re-run and the PG joins the store-wait
/// set. Once the loads complete the walk ends with the warm path's findings.
#[test]
fn a_cold_purged_walk_waits_and_completes_like_the_warm_walk() {
    let (mut s, mut d, spg0) = setup(42, 1);
    make_snapshots(&mut s, &mut d, "a");
    d.settle(&mut s, 50 * MS);
    let prim = s.primary_of(spg0.pgid);
    // snap 2 is purged with its clone still mapped and trimming off: the walk finds a stray
    s.new_epoch(|m| {
        m.nosnaptrim = true;
        m.removed_queue.insert(1, iv_from_pairs(&[(2, 1)]));
    });
    d.settle(&mut s, 100 * MS);
    let now = s.now;
    let n = s.nodes.get_mut(&prim).unwrap();
    let _ = n.set.with_pg(now, spg0, &n.store, |p| p.trim_snap_done(2));
    let clones = clones_on(&s, prim, spg0).len();
    assert_eq!(clones, 2, "snap 2 and 4 are mapped");
    // warm: the walk finds the stray
    let warm = purged_walk(&mut s, prim);
    assert_eq!((warm.strays, warm.read_errors), (1, 0), "{warm:?}");
    // cold: every mapper read is refused
    s.nodes
        .get_mut(&prim)
        .unwrap()
        .store
        .read_waits
        .set(u32::MAX);
    let now = s.now;
    let n = s.nodes.get_mut(&prim).unwrap();
    n.set.purged_snaps_start();
    let (done, acts) = n.set.purged_snaps_step(now, &n.store);
    s.dispatch(prim, acts);
    let n = s.nodes.get_mut(&prim).unwrap();
    assert!(done.is_none(), "the walk waits for its mapper load");
    assert!(
        n.set.purged_snaps_wait().is_some(),
        "the refused step keeps the walk and its cursor"
    );
    assert!(n.set.repops_waiting(), "the PG is in the store-wait set");
    assert_eq!(
        n.store.leases.borrow().len(),
        1,
        "one residency lease pins the walk's re-run"
    );
    assert_eq!(
        clones_on(&s, prim, spg0).len(),
        clones,
        "a refused step changed nothing"
    );
    // the loads complete: the walk ends with the warm path's findings and drops its lease
    s.nodes.get_mut(&prim).unwrap().store.read_waits.set(0);
    let cold = purged_walk(&mut s, prim);
    assert_eq!(
        (cold.strays, cold.read_errors),
        (warm.strays, warm.read_errors),
        "cold and warm walk agree: {cold:?} vs {warm:?}"
    );
    assert!(
        s.nodes[&prim].store.leases.borrow().is_empty(),
        "the lease ends with the wait"
    );
    assert!(!s.nodes[&prim].set.repops_waiting());
}

/// A refused purged-snaps step holds the walk's wait and its residency lease. The mon then prunes the PG's only purged
/// snap (an unchanged-placement advmap empties `info.purged_snaps` through `snap_recompute`), so the resumed step has
/// nothing to scan and ends the walk on its empty-set exit: that exit is the walk's end, so it must also end the wait
/// and release the lease — no wait, no lease, and the PG out of the store-wait set.
#[test]
fn an_emptied_purged_set_ends_the_walks_wait() {
    let (mut s, mut d, spg0) = setup(43, 1);
    make_snapshots(&mut s, &mut d, "a");
    d.settle(&mut s, 50 * MS);
    let prim = s.primary_of(spg0.pgid);
    // snap 2 purged with its clone still mapped, trimming off
    s.new_epoch(|m| {
        m.nosnaptrim = true;
        m.removed_queue.insert(1, iv_from_pairs(&[(2, 1)]));
    });
    d.settle(&mut s, 100 * MS);
    let now = s.now;
    let n = s.nodes.get_mut(&prim).unwrap();
    let _ = n.set.with_pg(now, spg0, &n.store, |p| p.trim_snap_done(2));
    assert_eq!(purged_of(&s, prim, spg0), iv_from_pairs(&[(2, 1)]));
    assert_eq!(clones_on(&s, prim, spg0).len(), 2, "snap 2 is still mapped");
    // cold: the walk's mapper scan is refused, it keeps its wait and its lease
    s.nodes
        .get_mut(&prim)
        .unwrap()
        .store
        .read_waits
        .set(u32::MAX);
    let now = s.now;
    let n = s.nodes.get_mut(&prim).unwrap();
    n.set.purged_snaps_start();
    let (done, acts) = n.set.purged_snaps_step(now, &n.store);
    s.dispatch(prim, acts);
    assert!(done.is_none(), "the walk waits for its mapper load");
    assert!(
        s.nodes[&prim].set.repops_waiting(),
        "the PG is in the store-wait set"
    );
    assert_eq!(
        s.nodes[&prim].store.leases.borrow().len(),
        1,
        "the walk holds its lease"
    );
    // the mon prunes the queue: same placement, so the advmap only empties the PG's purged set
    queue_snaps(&mut s, 1, &[]);
    d.settle(&mut s, 100 * MS);
    assert!(
        purged_of(&s, prim, spg0).is_empty(),
        "the advmap emptied purged_snaps"
    );
    assert_eq!(
        clones_on(&s, prim, spg0).len(),
        2,
        "placement unchanged, nothing moved"
    );
    // the store answers again: the resumed step has nothing to scan and ends the walk
    s.nodes.get_mut(&prim).unwrap().store.read_waits.set(0);
    let now = s.now;
    let n = s.nodes.get_mut(&prim).unwrap();
    let (done, acts) = n.set.purged_snaps_step(now, &n.store);
    s.dispatch(prim, acts);
    let f = done.expect("the walk is over: its only PG has nothing left to scan");
    assert_eq!(f, peering::PurgedScrub::default());
    assert!(
        s.nodes[&prim].store.leases.borrow().is_empty(),
        "the walk's end releases its lease"
    );
    // `PgSet` keeps a PG in `repop_wait` iff `Pg::store_wait()` (its purged wait included)
    assert!(
        !s.nodes[&prim].set.repops_waiting(),
        "no purged wait is left behind: the PG is out of the store-wait set"
    );
}

/// spec 7.3 (CS-XXXX): a finished snap leaves Trimming — the OSD-wide trim slot is released and re-reserved per snap
/// instead of being held for the whole queue, observed through the slot pool count.
#[test]
fn trim_slot_is_released_after_every_snap() {
    let mut s = cluster(50, &[0, 1, 2], 1, 3, 2, 1);
    let spg0 = spg(1, 0);
    let prim = s.primary_of(spg0.pgid);
    // two empty snaps (no clones): each trims in zero steps
    queue_snaps(&mut s, 1, &[(2, 1), (4, 1)]);
    s.run_for(500 * MS);
    let now = s.now;
    let n = s.nodes.get_mut(&prim).unwrap();
    // first snap: reserve (slot held), trim, release
    assert_eq!(
        n.set
            .with_pg(now, spg0, &n.store, |p| p.trim_poll(false))
            .unwrap()
            .0,
        TrimPoll::Wait
    );
    assert_eq!(n.set.trimming_pgs(), 1, "slot held while a snap trims");
    assert_eq!(
        n.set
            .with_pg(now, spg0, &n.store, |p| p.trim_poll(false))
            .unwrap()
            .0,
        TrimPoll::Go(2)
    );
    n.set
        .with_pg(now, spg0, &n.store, |p| p.trim_snap_done(2))
        .unwrap();
    assert_eq!(n.set.trimming_pgs(), 0, "slot released after the snap");
    // the next snap re-reserves through the normal path
    assert_eq!(
        n.set
            .with_pg(now, spg0, &n.store, |p| p.trim_poll(false))
            .unwrap()
            .0,
        TrimPoll::Wait
    );
    assert_eq!(n.set.trimming_pgs(), 1, "the next snap re-reserved");
    assert_eq!(
        n.set
            .with_pg(now, spg0, &n.store, |p| p.trim_poll(false))
            .unwrap()
            .0,
        TrimPoll::Go(4)
    );
    n.set
        .with_pg(now, spg0, &n.store, |p| p.trim_snap_done(4))
        .unwrap();
    assert_eq!(
        n.set.trimming_pgs(),
        0,
        "slot released when the queue drains"
    );
}

/// CS-XXXX (adr 0037): a due scheduled scrub interleaves between the snaps of a long trim queue — it finishes while
/// snaps are still queued — instead of waiting for the whole queue to drain; trimming then finishes every snap.
#[test]
fn due_scrub_interleaves_between_snaps_of_a_long_queue() {
    let mut s = cluster_cfg(51, &[0, 1, 2], 1, 3, 2, 1, |c| {
        c.scrub.min_interval = 0.5;
        c.scrub.deep_interval = 3600.0;
        c.scrub.randomize_ratio = 0.0;
        c.scrub.deep_interval_cv = 0.0;
        c.scrub.backoff_ratio = 0.0;
        c.scrub.retry_trimming = 0;
    });
    s.run_until(30_000 * MS, "clean", |s| s.pool_clean(1));
    let spg0 = spg(1, 0);
    let mut d = Drv::new(&s, spg0);
    for n in ["a", "b", "c"] {
        make_snapshots(&mut s, &mut d, n);
    }
    d.settle(&mut s, 50 * MS);
    // slow the trimmer so the due scrub gets a window between snaps
    let prim = d.osd;
    s.call(prim, |set, _, _| {
        set.set_snap_trim(2, 1, 100 * MS);
        vec![]
    });
    queue_snaps(&mut s, 1, &[(2, 50)]);
    let mut interleaved = false;
    let end = s.now + 60_000 * MS;
    while s.now < end {
        s.run_for(MS);
        d.pump(&mut s);
        let p = s.pg(prim, spg0).unwrap();
        if p.scrub_counts().0 >= 1 && p.snap_trimq_len() > 0 {
            interleaved = true;
        }
        if p.snap_trimq_len() == 0 {
            break;
        }
    }
    s.run_for(500 * MS);
    assert!(
        interleaved,
        "the due scrub must finish before the queue drains\n{}",
        s.dump()
    );
    assert_eq!(purged_of(&s, prim, spg0), iv_from_pairs(&[(2, 50)]));
    assert!(
        s.pg(prim, spg0).unwrap().scrub_counts().0 >= 1,
        "the scrub completed"
    );
}

// ------------------------------------------------------------------ erasure-coded pools

/// An EC pool (isa k=2 m=1, 4096 B chunks, overwrites) on 3 OSDs, one PG, the EC primary role on (adr 0049).
fn ec_setup(seed: u64) -> Sim {
    let mut s = Sim::new(seed);
    for o in 0..3 {
        s.add_osd_cfg(o, |c| {
            c.ec_enable = ec::EcEnable::All;
            c.ec_primary = true;
        });
    }
    s.run_for(50 * MS);
    s.create_pool_ec(1, 2, 1, 4096, true, 1);
    s.run_until(60_000 * MS, "ec pool clean", |s| s.pool_clean(1));
    s
}

/// `(osd, its PG instance)` of the acting shards of pool 1 PG 0.
fn ec_shards(s: &Sim) -> Vec<(i32, SpgT)> {
    s.acting_of(PgT::new(1, 0))
        .into_iter()
        .filter(|o| *o != pgwire::NONE_OSD)
        .map(|o| (o, s.spg_on(o, 1, 0)))
        .collect()
}

/// One raw PG write on the EC primary: a log entry plus its transaction, accepted and acked by every shard (tests that
/// build the op layer's shapes themselves; the EC path plans the shard transactions).
fn ec_write(
    s: &mut Sim,
    lead: SpgT,
    op: LogOp,
    soid: &Hobject,
    v: Eversion,
    snaps: &[u64],
    t: Transaction<'_>,
) {
    let req = WriteReq {
        entries: vec![WriteEntry {
            op,
            soid: soid.clone(),
            user_version: v.version,
            mtime: UTime::default(),
            snaps: peering::snaps::encode_snaps(snaps),
            return_code: 0,
            op_returns: Vec::new(),
            prior: None,
        }],
        txn_data: t.encode_v9().unwrap().into(),
        ..Default::default()
    };
    let tid = s.submit_raw(1, 0, req).expect("accepted");
    s.wait_writes(&[tid], lead);
    s.run_for(60 * MS);
}

/// Head `name` with data plus a clone of snap 5, made in the op layer's make_writeable order: the clone first (its CLONE
/// entry feeds the SnapMapper), then the head's SnapSet.
fn ec_make_snapshot(s: &mut Sim, lead: SpgT, name: &str) -> (Hobject, Hobject) {
    let prim = s.primary_of(lead.pgid);
    let data = vec![7u8; 8192]; // one stripe: k=2 x 4096
    let tid = s.write_obj(1, 0, name, &data).expect("accepted");
    s.wait_writes(&[tid], lead);
    s.run_for(60 * MS);
    let head = hobj(1, name);
    let mut clone = head.clone();
    clone.snap = SnapId(5);
    let v = s.pg(prim, lead).expect("pg").next_version();
    let mut t = Transaction::new();
    let cx = t.coll(&CollT::Pg(lead));
    let src = t.obj(&Ghobject::head(head.clone(), lead.shard));
    let dst = t.obj(&Ghobject::head(clone.clone(), lead.shard));
    t.push(
        cx,
        TxnOp::Clone {
            oid: src,
            dest_oid: dst,
        },
    );
    ec_write(s, lead, LogOp::CLONE, &clone, v, &[5], t);
    let mut ss = replwire::SnapSet {
        seq: 5,
        clones: vec![SnapId(5)],
        ..Default::default()
    };
    ss.clone_size.insert(SnapId(5), data.len() as u64);
    ss.clone_snaps.insert(SnapId(5), vec![SnapId(5)]);
    ss.clone_overlap
        .insert(SnapId(5), [(0u64, data.len() as u64)].into());
    let v = s.pg(prim, lead).expect("pg").next_version();
    let oi = replwire::ObjectInfo {
        soid: head.clone(),
        version: v,
        size: data.len() as u64,
        user_version: v.version,
        ..Default::default()
    };
    let (ob, sb) = (denc::to_vec(&oi).unwrap(), denc::to_vec(&ss).unwrap());
    let mut t = Transaction::new();
    let cx = t.coll(&CollT::Pg(lead));
    let hx = t.obj(&Ghobject::head(head.clone(), lead.shard));
    t.push(
        cx,
        TxnOp::SetAttr {
            oid: hx,
            name: b"_",
            value: &ob,
        },
    );
    t.push(
        cx,
        TxnOp::SetAttr {
            oid: hx,
            name: b"snapset",
            value: &sb,
        },
    );
    ec_write(s, lead, LogOp::MODIFY, &head, v, &[], t);
    (head, clone)
}

/// The head's stored SnapSet on one shard.
fn ec_snapset(s: &Sim, osd: i32, spg_: SpgT, head: &Hobject) -> replwire::SnapSet {
    let objs = s.nodes[&osd].store.objects(spg_);
    let o = objs.get(head).unwrap_or_else(|| {
        panic!(
            "osd.{osd}: head {} is gone",
            String::from_utf8_lossy(&head.oid)
        )
    });
    denc::from_slice(&o.xattrs[b"snapset".as_slice()]).expect("snapset decodes")
}

/// adr 0037 decision 7 (`am. 2`): an EC primary trims like a replicated one. The trim step is a generic logged write that
/// the EC path (`Pg::ec_submit_write`) plans per shard, so the clones, the head SnapSets and the SnapMapper must agree on
/// every shard, `purged_snaps` is shared with the shards, and the mgr-facing `pg_stat` reports it.
#[test]
fn ec_primary_trims_a_clone_on_every_shard() {
    let mut s = ec_setup(61);
    let lead = s.lead_spg(1, 0);
    let prim = s.primary_of(lead.pgid);
    // two heads with a clone each: one trim run removes both clones (max_concurrent = 2)
    let (head_e, clone_e) = ec_make_snapshot(&mut s, lead, "e");
    let (head_f, clone_f) = ec_make_snapshot(&mut s, lead, "f");
    let clones = BTreeSet::from([clone_e.clone(), clone_f.clone()]);
    let shards = ec_shards(&s);
    assert_eq!(shards.len(), 3, "k=2 m=1");
    assert!(
        s.pg(prim, lead).is_some_and(|p| p.is_ec_pool()),
        "the PG is led as an EC primary"
    );
    for (osd, spg_) in &shards {
        assert_eq!(
            clones_on(&s, *osd, *spg_),
            clones,
            "osd.{osd}: both clones are on every shard"
        );
        assert_eq!(
            mapped_on(&s, *osd, *spg_),
            clones,
            "osd.{osd}: the CLONE entries mapped the clones"
        );
    }
    let mut d = Drv::new(&s, lead);
    // sibling gates: the EC trimmer charges the same per submitted step (adr 0752 am. 6) and runs the same pre-slot
    // batch, so snap 3 (no clone at all) is purged without a Trim-slot request before snap 5's one slot (adr 0037 am. 3)
    let min_cost = s.nodes[&prim].set.qos().cfg().min_cost;
    let before = be_cost(&s, prim);
    record_trim_steps();
    clear_trim_slot_asks();
    queue_snaps(&mut s, 1, &[(3, 1), (5, 1)]);
    d.until(&mut s, 10_000 * MS, "snap 5 purged", |s| {
        peering::snaps::iv_contains(&purged_of(s, prim, lead), 5)
    });
    d.settle(&mut s, 200 * MS);
    assert_eq!(d.eng.c.trim_errors, 0, "no trim error");
    assert_eq!(d.eng.c.trim_steps, 2, "one step per clone");
    assert_eq!(
        purged_at_first_slot_ask(),
        Some(iv_from_pairs(&[(3, 1)])),
        "the empty snap was purged before the slot request"
    );
    assert_eq!(trim_slot_asks(), 1, "one slot for the snap with clones");
    let steps = recorded_trim_steps();
    assert_eq!(steps.len(), 2, "two steps were submitted");
    let want: u64 = steps.iter().map(|w| step_bytes(w).max(min_cost)).sum();
    assert_eq!(
        be_cost(&s, prim) - before,
        want,
        "the EC primary is charged its submitted steps ({want} B)"
    );
    let mut ois: Vec<(i32, Vec<u8>)> = Vec::new();
    for head in [&head_e, &head_f] {
        for (osd, spg_) in &shards {
            let ss = ec_snapset(&s, *osd, *spg_, head);
            assert_eq!(ss.seq, 5, "osd.{osd}: snapset seq never changes");
            assert!(ss.clones.is_empty(), "osd.{osd}");
            assert!(ss.clone_snaps.is_empty() && ss.clone_size.is_empty());
            assert!(ss.clone_overlap.is_empty());
        }
    }
    for (osd, spg_) in &shards {
        assert!(
            clones_on(&s, *osd, *spg_).is_empty(),
            "osd.{osd}: the clones are gone"
        );
        assert!(
            mapped_on(&s, *osd, *spg_).is_empty(),
            "osd.{osd}: the mapper entries are gone"
        );
        assert_eq!(
            purged_of(&s, *osd, *spg_),
            iv_from_pairs(&[(3, 1), (5, 1)]),
            "osd.{osd}: purged_snaps reached the shard"
        );
        let objs = s.nodes[osd].store.objects(*spg_);
        ois.push((*osd, objs[&head_e].xattrs[b"_".as_slice()].clone()));
    }
    // the step's head object_info is the same on every shard (one logical object, one version)
    for (osd, oi) in &ois[1..] {
        assert_eq!(
            oi, &ois[0].1,
            "osd.{osd}: head object_info differs from osd.{}",
            ois[0].0
        );
    }
    // the mgr-facing stat of the primary
    let st = &s.pgstats[&lead].1;
    assert_eq!(st.purged_snaps, iv_from_pairs(&[(3, 1), (5, 1)]));
    assert_eq!(st.snaptrimq_len, 0);
    assert!(st.objects_trimmed >= 2, "{}", st.objects_trimmed);
    // the trim's DELETE entry carries the clone's OLD mapping: a classic shard re-adds it on rollback (ec.md 8.1)
    for (name, clone) in [("e", &clone_e), ("f", &clone_f)] {
        let e = s
            .pg(prim, lead)
            .and_then(|p| p.log().entry_for(clone))
            .unwrap_or_else(|| panic!("{name}: the trim's DELETE entry is in the log"));
        assert_eq!(e.op, LogOp::DELETE, "{name}");
        let recs = ec::moddesc::parse(&e.mod_desc.bl).expect("mod desc parses");
        assert_eq!(
            recs.first(),
            Some(&ec::moddesc::ModOp::UpdateSnaps(vec![5])),
            "{name}: the old mapping of the clone travels for the shard rollback"
        );
    }
    // the mon prunes: the advmap rule drops the id from purged_snaps on the primary and the shards
    queue_snaps(&mut s, 1, &[]);
    d.settle(&mut s, 300 * MS);
    for (osd, spg_) in &shards {
        assert!(
            purged_of(&s, *osd, *spg_).is_empty(),
            "osd.{osd} keeps a pruned id"
        );
    }
    s.assert_ec_persisted_consistent();
}

/// A trim step the EC side cannot plan (here: the head SnapSet lost the clone's `clone_snaps`) is a SNAPTRIM_ERROR with
/// no panic, one attempt per epoch, nothing purged and every shard untouched: a failed EC step never leaves shards
/// behind the others.
#[test]
fn ec_trim_error_is_clean_and_touches_no_shard() {
    use pgwire::state as pgs;
    let mut s = ec_setup(62);
    let lead = s.lead_spg(1, 0);
    let prim = s.primary_of(lead.pgid);
    let (head, clone) = ec_make_snapshot(&mut s, lead, "e");
    let sp = s.spg_on(prim, 1, 0);
    // damage the primary shard's head SnapSet (classic: "No clone_snaps in snapset")
    {
        let pg = s
            .nodes
            .get_mut(&prim)
            .unwrap()
            .store
            .pgs
            .get_mut(&sp)
            .unwrap();
        let o = pg.objects.get_mut(&head).unwrap();
        let mut ss: replwire::SnapSet = denc::from_slice(&o.xattrs[b"snapset".as_slice()]).unwrap();
        ss.clone_snaps.clear();
        o.xattrs
            .insert(b"snapset".to_vec(), denc::to_vec(&ss).unwrap());
    }
    let before: Vec<_> = ec_shards(&s)
        .into_iter()
        .map(|(osd, spg_)| {
            (
                osd,
                spg_,
                clones_on(&s, osd, spg_),
                mapped_on(&s, osd, spg_),
            )
        })
        .collect();
    let mut d = Drv::new(&s, lead);
    queue_snaps(&mut s, 1, &[(5, 1)]);
    d.settle(&mut s, 2_000 * MS);
    let p = s.pg(prim, lead).expect("pg");
    assert!(
        p.state_bits() & pgs::SNAPTRIM_ERROR != 0,
        "{}",
        p.state_string()
    );
    assert_eq!(p.state_bits() & (pgs::SNAPTRIM | pgs::SNAPTRIM_WAIT), 0);
    assert_eq!(d.eng.c.trim_errors, 1, "one attempt, no busy retry");
    assert!(!peering::snaps::iv_contains(&purged_of(&s, prim, lead), 5));
    for (osd, spg_, clones, mapped) in before {
        assert_eq!(clones_on(&s, osd, spg_), clones, "osd.{osd}: clones");
        assert_eq!(mapped_on(&s, osd, spg_), mapped, "osd.{osd}: mapper");
    }
    assert_eq!(
        clones_on(&s, prim, sp),
        BTreeSet::from([clone]),
        "the clone survives"
    );
}

// ------------------------------------------------------------------ QoS cost of a trim step (adr 0752 am. 6)

/// Best-effort class cost charged on `osd` so far (a snap trim step is best effort at `osd_snap_trim_priority`).
fn be_cost(s: &Sim, osd: i32) -> u64 {
    s.nodes[&osd].set.qos().stats[peering::qos::Class::BestEffort as usize].cost
}

/// `avg_object_size` of the PG as classic's round cost reads it (`Pg::avg_object_size`, from the PG stats).
fn avg_object_size(s: &Sim, osd: i32, spg_: SpgT) -> u64 {
    let st = &s.pg(osd, spg_).expect("pg").info().stats.stats.sum;
    ((st.num_bytes.max(0) as u64) / (st.num_objects.max(1) as u64)).max(1)
}

/// The bytes one trim step writes: its encoded transaction plus its two log entries (clone and head), the model the
/// charge has to follow (adr 0752 am. 6; versions are the smallest, their varints are a few bytes).
fn step_bytes(w: &WriteReq) -> u64 {
    let txn = w.txn_data.len() as u64 + w.txn_refs.iter().map(|b| b.len() as u64).sum::<u64>();
    let entries: u64 = w
        .entries
        .iter()
        .map(|we| {
            let mut e = pgwire::LogEntry::new(
                we.op,
                we.soid.clone(),
                Eversion::default(),
                Eversion::default(),
            );
            e.user_version = we.user_version;
            e.mtime = we.mtime;
            e.snaps = we.snaps.clone();
            e.return_code = we.return_code;
            e.op_returns = we.op_returns.clone();
            denc::to_vec(&e).expect("a log entry encodes").len() as u64
        })
        .sum();
    txn + entries
}

/// Start recording the trim steps the engine submits.
fn record_trim_steps() {
    TRIM_WRITES.with(|v| v.borrow_mut().clear());
    TRIM_RECORDING.with(|c| c.set(true));
}

/// Stop recording and answer the steps submitted since [`record_trim_steps`].
fn recorded_trim_steps() -> Vec<WriteReq> {
    TRIM_RECORDING.with(|c| c.set(false));
    TRIM_WRITES.with(|v| std::mem::take(&mut *v.borrow_mut()))
}

/// `size`-byte object `name` with a clone of snap 2: a 4 MiB object makes the classic round cost `avg x 2` MiB-sized.
fn big_snapshot(s: &mut Sim, d: &mut Drv, name: &str, size: usize) {
    d.write(s, name, 0, &vec![1u8; size], 0, &[]);
    d.write(s, name, 0, &vec![2u8; size], 2, &[2]);
}

/// A snap with no clone in this PG costs nothing: the round used to be charged `avg_object_size x max_concurrent`
/// before the mapper read answered (adr 0752 am. 6).
#[test]
fn an_empty_snap_charges_no_trim_cost() {
    let (mut s, mut d, spg0) = setup(71, 1);
    let prim = d.osd;
    let min_cost = s.nodes[&prim].set.qos().cfg().min_cost;
    assert!(min_cost > 0, "the store's mclock floor is configured");
    let before = be_cost(&s, prim);
    record_trim_steps();
    queue_snaps(&mut s, 1, &[(2, 1)]);
    d.until(&mut s, 5_000 * MS, "snap 2 purged", |s| {
        peering::snaps::iv_contains(&purged_of(s, prim, spg0), 2)
    });
    d.settle(&mut s, 200 * MS);
    assert!(recorded_trim_steps().is_empty(), "no step was submitted");
    assert_eq!(
        be_cost(&s, prim) - before,
        0,
        "an empty snap was charged (floor {min_cost} B)"
    );
}

/// One submitted step is charged its own write (transaction + two log entries), floored at the store's `min_cost`:
/// the metadata of one 4 MiB object's clone is thousands of times smaller than the object, so the old round charge
/// (`avg_object_size x 2`) is what the charge must not be.
#[test]
fn one_trim_step_is_charged_its_own_write() {
    let (mut s, mut d, spg0) = setup(72, 1);
    let prim = d.osd;
    big_snapshot(&mut s, &mut d, "a", 4 << 20);
    d.settle(&mut s, 50 * MS);
    let avg = avg_object_size(&s, prim, spg0);
    let min_cost = s.nodes[&prim].set.qos().cfg().min_cost;
    assert!(avg >= 1 << 20, "a 4 MiB object pool: avg {avg}");
    let before = be_cost(&s, prim);
    record_trim_steps();
    queue_snaps(&mut s, 1, &[(2, 1)]);
    d.until(&mut s, 10_000 * MS, "snap 2 purged", |s| {
        peering::snaps::iv_contains(&purged_of(s, prim, spg0), 2)
    });
    d.settle(&mut s, 200 * MS);
    let steps = recorded_trim_steps();
    assert_eq!(steps.len(), 1, "one step removed the clone");
    let written = step_bytes(&steps[0]);
    let want = written.max(min_cost);
    let charged = be_cost(&s, prim) - before;
    assert_eq!(
        charged, want,
        "charged {charged} B for a step writing {written} B (floor {min_cost} B)"
    );
    assert_eq!(
        want, min_cost,
        "one step's metadata ({written} B) is below the floor"
    );
    assert!(
        want * 100 < avg,
        "the charge {want} B must be far below the average object size {avg} B (classic billed avg x 2)"
    );
    assert!(want < avg * 2, "not avg x max_concurrent");
}

/// A round with two clones is charged the sum of its two step costs, not `avg_object_size x 2`.
#[test]
fn a_round_is_charged_the_sum_of_its_step_costs() {
    let (mut s, mut d, spg0) = setup(73, 1);
    let prim = d.osd;
    big_snapshot(&mut s, &mut d, "a", 4 << 20);
    big_snapshot(&mut s, &mut d, "b", 4 << 20);
    d.settle(&mut s, 50 * MS);
    let avg = avg_object_size(&s, prim, spg0);
    let min_cost = s.nodes[&prim].set.qos().cfg().min_cost;
    let before = be_cost(&s, prim);
    record_trim_steps();
    queue_snaps(&mut s, 1, &[(2, 1)]);
    d.until(&mut s, 10_000 * MS, "snap 2 purged", |s| {
        peering::snaps::iv_contains(&purged_of(s, prim, spg0), 2)
    });
    d.settle(&mut s, 200 * MS);
    let steps = recorded_trim_steps();
    assert_eq!(steps.len(), 2, "one step per clone");
    let want: u64 = steps.iter().map(|w| step_bytes(w).max(min_cost)).sum();
    let charged = be_cost(&s, prim) - before;
    assert_eq!(
        charged, want,
        "charged {charged} B for the sum of its steps {want} B"
    );
    assert_eq!(
        want,
        2 * min_cost,
        "both steps are at the floor {min_cost} B"
    );
    assert!(
        want < avg * 2,
        "the round charge {want} B stays below avg x 2 = {} B",
        avg * 2
    );
}

/// A step that fails planning is not charged: nothing was submitted, so the round costs nothing (the PG stops with
/// SNAPTRIM_ERROR until the next map epoch, as before).
#[test]
fn a_step_that_fails_planning_is_not_charged() {
    use pgwire::state as pgs;
    let (mut s, mut d, spg0) = setup(74, 1);
    make_snapshots(&mut s, &mut d, "e");
    d.settle(&mut s, 50 * MS);
    let prim = d.osd;
    // damage the primary's head SnapSet: the step cannot be planned ("No clone_snaps in snapset")
    {
        let st = &mut s.nodes.get_mut(&prim).unwrap().store;
        let pg = st.pgs.get_mut(&spg0).unwrap();
        let o = pg.objects.get_mut(&hobj(1, "e")).unwrap();
        let mut ss: replwire::SnapSet = denc::from_slice(&o.xattrs[b"snapset".as_slice()]).unwrap();
        ss.clone_snaps.clear();
        o.xattrs
            .insert(b"snapset".to_vec(), denc::to_vec(&ss).unwrap());
    }
    let before = be_cost(&s, prim);
    record_trim_steps();
    queue_snaps(&mut s, 1, &[(2, 1)]);
    d.settle(&mut s, 2_000 * MS);
    assert!(
        recorded_trim_steps().is_empty(),
        "the failed step was not submitted"
    );
    let p = s.pg(prim, spg0).unwrap();
    assert!(
        p.state_bits() & pgs::SNAPTRIM_ERROR != 0,
        "{}",
        p.state_string()
    );
    assert_eq!(d.eng.c.trim_errors, 1, "one failed attempt");
    assert_eq!(
        be_cost(&s, prim) - before,
        0,
        "a step that never reached the store was charged"
    );
}

/// With the store's `min_cost` floor below the step's bytes, the charge is exactly the step's own write: the model is
/// what the charge follows, the floor only lifts very small steps.
#[test]
fn a_step_above_the_floor_is_charged_its_own_bytes() {
    let (mut s, mut d, spg0) = setup(75, 1);
    let prim = d.osd;
    big_snapshot(&mut s, &mut d, "a", 4 << 20);
    d.settle(&mut s, 50 * MS);
    // a floor of one byte: the charge is the model's number itself
    s.call(prim, |set, _, _| {
        let mut c = set.qos().cfg().clone();
        c.min_cost = 1;
        set.set_qos(c);
        vec![]
    });
    assert_eq!(s.nodes[&prim].set.qos().cfg().min_cost, 1);
    let avg = avg_object_size(&s, prim, spg0);
    let before = be_cost(&s, prim);
    record_trim_steps();
    queue_snaps(&mut s, 1, &[(2, 1)]);
    d.until(&mut s, 10_000 * MS, "snap 2 purged", |s| {
        peering::snaps::iv_contains(&purged_of(s, prim, spg0), 2)
    });
    d.settle(&mut s, 200 * MS);
    let steps = recorded_trim_steps();
    assert_eq!(steps.len(), 1);
    let written = step_bytes(&steps[0]);
    let charged = be_cost(&s, prim) - before;
    assert_eq!(charged, written, "above the floor the charge is the step");
    // pinned: the clone's DELETE + the head's MODIFY entry and their transaction
    assert_eq!(written, 1093, "the step's own write is {written} B");
    assert!(
        written * 1000 < avg,
        "still far below the {avg} B average object"
    );
}

// ------------------------------------------------------------------ empty snaps purge in one pass (adr 0037 am. 3)

/// Trim-slot asks since [`clear_trim_slot_asks`]: each one is a `Pg::trim_poll` answer `Wait` (the PG asked for, or
/// waits on, the OSD-wide Trim slot).
fn trim_slot_asks() -> u64 {
    TRIM_SLOT_ASKS.with(|c| c.get())
}

/// The PG's `purged_snaps` at its first Trim-slot ask since [`clear_trim_slot_asks`].
fn purged_at_first_slot_ask() -> Option<Ivs> {
    TRIM_PURGED_AT_FIRST_ASK.with(|p| p.borrow().clone())
}

fn clear_trim_slot_asks() {
    TRIM_SLOT_ASKS.with(|c| c.set(0));
    TRIM_PURGED_AT_FIRST_ASK.with(|p| *p.borrow_mut() = None);
}

/// MOSDPGInfo2 messages (type 132: activation ack / `share_pg_info`) the primary sent to its peers so far.
fn info2_sent(s: &Sim, prim: i32) -> u64 {
    (0..3)
        .filter(|o| *o != prim)
        .map(|o| s.sent.get(&(prim, o, 132)).copied().unwrap_or(0))
        .sum()
}

/// 50 queued snaps with no clone in this PG: one pre-slot pass purges all of them — no Trim-slot request, no QoS charge
/// (adr 0037 am. 3, spec 7.3). The purged interval is shared with the replicas and reported to the mgr.
#[test]
fn empty_snaps_are_purged_in_one_pass_without_a_slot() {
    let (mut s, mut d, spg0) = setup(81, 1);
    let prim = d.osd;
    // clones of snaps 2 and 4 exist in this PG but are not queued
    make_snapshots(&mut s, &mut d, "a");
    d.settle(&mut s, 50 * MS);
    let cost_before = be_cost(&s, prim);
    let shares_before = info2_sent(&s, prim);
    clear_trim_slot_asks();
    queue_snaps(&mut s, 1, &[(10, 50)]);
    d.until(&mut s, 5_000 * MS, "the 50 empty snaps are purged", |s| {
        purged_of(s, prim, spg0) == iv_from_pairs(&[(10, 50)])
    });
    d.settle(&mut s, 200 * MS);
    assert_eq!(purged_of(&s, prim, spg0), iv_from_pairs(&[(10, 50)]));
    assert_eq!(
        info2_sent(&s, prim) - shares_before,
        2,
        "one share_pg_info for the batch: one MOSDPGInfo2 per peer"
    );
    assert_eq!(
        trim_slot_asks(),
        0,
        "snaps without a clone in the PG need no Trim slot"
    );
    assert_eq!(be_cost(&s, prim) - cost_before, 0, "no QoS charge");
    assert_eq!(
        s.pg(prim, spg0).unwrap().snap_trimq_len(),
        0,
        "the queue is drained"
    );
    for o in 0..3 {
        assert_eq!(
            purged_of(&s, o, spg0),
            iv_from_pairs(&[(10, 50)]),
            "osd.{o}: purged_snaps shared"
        );
    }
    assert_eq!(
        s.pgstats[&spg0].1.purged_snaps,
        iv_from_pairs(&[(10, 50)]),
        "pg_stat reports the empty purges too"
    );
    s.assert_persisted_consistent();
}

/// A snap with a clone above a run of empty snaps: the empty ones are purged in the same pre-slot pass, before the snap
/// with clones asks for its (single) trim slot; that snap then trims through the normal path.
#[test]
fn empty_snaps_purge_before_the_slot_of_the_next_snap_with_clones() {
    let (mut s, mut d, spg0) = setup(82, 1);
    let prim = d.osd;
    d.write(&mut s, "a", 0, &[1; 64], 0, &[]);
    d.write(&mut s, "a", 0, &[2; 8], 100, &[100]);
    d.settle(&mut s, 50 * MS);
    assert_eq!(clones_on(&s, prim, spg0).len(), 1, "one clone of snap 100");
    clear_trim_slot_asks();
    queue_snaps(&mut s, 1, &[(10, 50), (100, 1)]);
    d.until(&mut s, 10_000 * MS, "snap 100 trimmed", |s| {
        purged_of(s, prim, spg0) == iv_from_pairs(&[(10, 50), (100, 1)])
    });
    d.settle(&mut s, 200 * MS);
    assert_eq!(
        purged_at_first_slot_ask(),
        Some(iv_from_pairs(&[(10, 50)])),
        "the empty snaps were purged before the slot request"
    );
    assert_eq!(trim_slot_asks(), 1, "one slot for the one snap with clones");
    assert!(clones_on(&s, prim, spg0).is_empty());
    s.assert_persisted_consistent();
}

/// An unreadable mapper at the pre-slot seek: SNAPTRIM_ERROR with no purge and no trim — a failed read is never "no
/// clone above" (an early purge would make the mon prune snaps that still have clones).
#[test]
fn an_unreadable_seek_sets_snaptrim_error_and_purges_nothing() {
    use pgwire::state as pgs;
    let (mut s, mut d, spg0) = setup(83, 1);
    let prim = d.osd;
    // one object, one clone of snap 2; snap 10..60 are empty in this PG
    d.write(&mut s, "a", 0, &[1; 64], 0, &[]);
    d.write(&mut s, "a", 0, &[2; 8], 2, &[2]);
    d.settle(&mut s, 50 * MS);
    let clones = clones_on(&s, prim, spg0);
    assert_eq!(clones.len(), 1);
    s.nodes.get_mut(&prim).unwrap().store.snapmap_error = true;
    clear_trim_slot_asks();
    queue_snaps(&mut s, 1, &[(10, 50), (2, 1)]);
    d.settle(&mut s, 2_000 * MS);
    let p = s.pg(prim, spg0).expect("pg");
    assert!(
        p.state_bits() & pgs::SNAPTRIM_ERROR != 0,
        "{}",
        p.state_string()
    );
    assert_eq!(p.state_bits() & (pgs::SNAPTRIM | pgs::SNAPTRIM_WAIT), 0);
    assert_eq!(d.eng.c.trim_errors, 1, "one attempt, no busy retry");
    assert_eq!(trim_slot_asks(), 0, "no slot was requested");
    assert!(
        purged_of(&s, prim, spg0).is_empty(),
        "an unreadable index purges nothing"
    );
    assert_eq!(clones_on(&s, prim, spg0), clones, "no clone was trimmed");
    // the index is readable again: the next map epoch runs the batch and the trim
    s.nodes.get_mut(&prim).unwrap().store.snapmap_error = false;
    s.new_epoch(|_| {});
    d.until(&mut s, 10_000 * MS, "purged once readable", |s| {
        purged_of(s, s.primary_of(spg0.pgid), spg0) == iv_from_pairs(&[(2, 1), (10, 50)])
    });
    d.settle(&mut s, 200 * MS);
    assert!(clones_on(&s, prim, spg0).is_empty());
    s.assert_persisted_consistent();
}

// ------------------------------------------------------------------ steps flow continuously (adr 0037 am. 5)

/// Set the trimmer tunables of the primary: OSD-wide slots, steps in flight per PG, pacing sleep.
fn trim_cfg(s: &mut Sim, prim: i32, slots: usize, concurrent: usize, sleep_ns: u64) {
    s.call(prim, |set, _, _| {
        set.set_snap_trim(slots, concurrent, sleep_ns);
        vec![]
    });
}

/// `n` objects `c00`..`cNN`, each with one clone of snap 2: one trim step per clone.
fn n_clones(s: &mut Sim, d: &mut Drv, n: usize) -> Vec<Hobject> {
    let mut out = Vec::new();
    for i in 0..n {
        let name = format!("c{i:02}");
        d.write(s, &name, 0, &[1; 64], 0, &[]);
        d.write(s, &name, 0, &[2; 8], 2, &[2]);
        let mut h = hobj(1, &name);
        h.snap = SnapId(2);
        out.push(h);
    }
    out
}

/// Steps are in flight up to `max_concurrent` and the next one is submitted the moment one commits: the pipeline never
/// drops to depth 0 at a round end. Eight clones fill it before any commit; with a ninth clone the first commit's refill
/// is that ninth clone, while the other seven are still in flight.
#[test]
fn the_pipeline_keeps_max_concurrent_steps_in_flight() {
    let (mut s, mut d, spg0) = setup(91, 1);
    let prim = d.osd;
    trim_cfg(&mut s, prim, 2, 8, 0);
    let clones = n_clones(&mut s, &mut d, 9);
    d.settle(&mut s, 50 * MS);
    let before = d.eng.c.trim_steps;
    HOLD_COMPLETIONS.with(|c| c.set(true));
    queue_snaps(&mut s, 1, &[(2, 1)]);
    d.settle(&mut s, 100 * MS);
    assert_eq!(
        d.eng.c.trim_steps - before,
        8,
        "eight steps in flight, none committed"
    );
    assert!(
        !peering::snaps::iv_contains(&purged_of(&s, prim, spg0), 2),
        "not purged while steps are in flight"
    );
    // the first commit refills exactly one slot, at once, and with the next clone
    record_trim_steps();
    assert!(d.one_completion(&mut s), "a step committed");
    let fresh = recorded_trim_steps();
    assert_eq!(fresh.len(), 1, "one refill for the committed step");
    assert_eq!(
        d.eng.c.trim_steps - before,
        9,
        "the ninth step is submitted before the other seven commit"
    );
    assert_eq!(
        fresh[0].entries[0].soid, clones[8],
        "the refill is the next clone"
    );
    assert!(
        !peering::snaps::iv_contains(&purged_of(&s, prim, spg0), 2),
        "seven steps still in flight: not purged"
    );
    // the rest drains through the pipeline
    HOLD_COMPLETIONS.with(|c| c.set(false));
    d.until(&mut s, 10_000 * MS, "snap 2 purged", |s| {
        peering::snaps::iv_contains(&purged_of(s, prim, spg0), 2)
    });
    d.settle(&mut s, 200 * MS);
    assert_eq!(d.eng.c.trim_steps - before, 9, "one step per clone");
    assert!(clones_on(&s, prim, spg0).is_empty());
    assert_eq!(d.eng.c.trim_errors, 0);
}

/// The snap is declared done only when the mapper has no clone of it left besides the in-flight ones AND nothing is in
/// flight: seven of eight commits leave it unpurged, the last one purges it.
#[test]
fn the_snap_is_purged_only_after_its_last_commit() {
    let (mut s, mut d, spg0) = setup(92, 1);
    let prim = d.osd;
    trim_cfg(&mut s, prim, 2, 8, 0);
    n_clones(&mut s, &mut d, 8);
    d.settle(&mut s, 50 * MS);
    HOLD_COMPLETIONS.with(|c| c.set(true));
    queue_snaps(&mut s, 1, &[(2, 1)]);
    d.settle(&mut s, 100 * MS);
    assert_eq!(d.eng.c.trim_steps, 8, "eight steps in flight");
    for i in 0..7 {
        assert!(d.one_completion(&mut s), "commit {i}");
        d.settle(&mut s, 20 * MS);
        assert!(
            !peering::snaps::iv_contains(&purged_of(&s, prim, spg0), 2),
            "purged with steps in flight (after commit {i})"
        );
    }
    assert!(d.one_completion(&mut s), "the last commit");
    d.settle(&mut s, 50 * MS);
    assert!(
        peering::snaps::iv_contains(&purged_of(&s, prim, spg0), 2),
        "purged once nothing is in flight"
    );
    assert!(clones_on(&s, prim, spg0).is_empty());
    HOLD_COMPLETIONS.with(|c| c.set(false));
}

/// `osd_snap_trim_sleep` paces each refill: after a commit the slot stays empty for the sleep, then refills (with the
/// other step still in flight, which the round barrier used to wait for).
#[test]
fn a_refill_waits_the_pacing_sleep() {
    let (mut s, mut d, spg0) = setup(93, 1);
    let prim = d.osd;
    trim_cfg(&mut s, prim, 2, 2, 50 * MS);
    n_clones(&mut s, &mut d, 3);
    d.settle(&mut s, 50 * MS);
    let before = d.eng.c.trim_steps;
    HOLD_COMPLETIONS.with(|c| c.set(true));
    queue_snaps(&mut s, 1, &[(2, 1)]);
    d.settle(&mut s, 100 * MS);
    assert_eq!(d.eng.c.trim_steps - before, 2, "depth 2 in flight");
    assert!(d.one_completion(&mut s));
    assert!(d.one_completion(&mut s), "both steps committed");
    d.settle(&mut s, 40 * MS);
    assert_eq!(
        d.eng.c.trim_steps - before,
        2,
        "no refill inside the pacing sleep"
    );
    d.settle(&mut s, 20 * MS);
    assert_eq!(
        d.eng.c.trim_steps - before,
        3,
        "the refill comes after the sleep, not from the second commit's round"
    );
    HOLD_COMPLETIONS.with(|c| c.set(false));
    d.until(&mut s, 10_000 * MS, "snap 2 purged", |s| {
        peering::snaps::iv_contains(&purged_of(s, prim, spg0), 2)
    });
    assert!(clones_on(&s, prim, spg0).is_empty());
}

/// A step error stops refilling at once: the in-flight steps drain, nothing new is submitted, then SNAPTRIM_ERROR ends
/// the run.
#[test]
fn a_step_error_stops_refills_until_the_in_flight_steps_finish() {
    use pgwire::state as pgs;
    let (mut s, mut d, spg0) = setup(94, 1);
    let prim = d.osd;
    trim_cfg(&mut s, prim, 2, 8, 0);
    n_clones(&mut s, &mut d, 10);
    d.settle(&mut s, 50 * MS);
    // the ninth clone in mapper order cannot be planned: drop its head's clone_snaps
    {
        let st = &mut s.nodes.get_mut(&prim).unwrap().store;
        let pg = st.pgs.get_mut(&spg0).unwrap();
        let o = pg.objects.get_mut(&hobj(1, "c08")).unwrap();
        let mut ss: replwire::SnapSet = denc::from_slice(&o.xattrs[b"snapset".as_slice()]).unwrap();
        ss.clone_snaps.clear();
        o.xattrs
            .insert(b"snapset".to_vec(), denc::to_vec(&ss).unwrap());
    }
    let before = d.eng.c.trim_steps;
    HOLD_COMPLETIONS.with(|c| c.set(true));
    queue_snaps(&mut s, 1, &[(2, 1)]);
    d.settle(&mut s, 100 * MS);
    assert_eq!(d.eng.c.trim_steps - before, 8, "eight steps in flight");
    assert_eq!(d.eng.c.trim_errors, 0);
    // the first commit refills and meets the broken clone
    assert!(d.one_completion(&mut s));
    assert_eq!(d.eng.c.trim_errors, 1, "the refill's step failed");
    assert_eq!(
        d.eng.c.trim_steps - before,
        8,
        "the failed step submitted nothing"
    );
    let p = s.pg(prim, spg0).unwrap();
    assert_eq!(
        p.state_bits() & pgs::SNAPTRIM_ERROR,
        0,
        "seven steps still in flight: the error is reported after they drain"
    );
    // drain: nothing new is submitted, then the run ends with SNAPTRIM_ERROR
    HOLD_COMPLETIONS.with(|c| c.set(false));
    d.settle(&mut s, 500 * MS);
    assert_eq!(d.eng.c.trim_steps - before, 8, "no refill after the error");
    let p = s.pg(prim, spg0).unwrap();
    assert!(
        p.state_bits() & pgs::SNAPTRIM_ERROR != 0,
        "{}",
        p.state_string()
    );
    assert_eq!(p.state_bits() & (pgs::SNAPTRIM | pgs::SNAPTRIM_WAIT), 0);
    assert!(!peering::snaps::iv_contains(&purged_of(&s, prim, spg0), 2));
    // the broken clone and the tail stay
    assert!(!clones_on(&s, prim, spg0).is_empty());
}

/// `n` objects of PG `seed` (pool 1), each with one clone of snap 2, written through `d` (the engine of that PG).
fn clones_in_pg(s: &mut Sim, d: &mut Drv, seed: u32, n: usize) -> Vec<Hobject> {
    let mut out = Vec::new();
    let mut i = 0;
    while out.len() < n {
        let name = format!("p{seed}o{i}");
        i += 1;
        if s.named_seed(1, &name) != seed {
            continue;
        }
        d.write(s, &name, 0, &[1; 64], 0, &[]);
        d.write(s, &name, 0, &[2; 8], 2, &[2]);
        let mut h = hobj(1, &name);
        h.snap = SnapId(2);
        out.push(h);
    }
    out
}

/// The Trim slot is one OSD-wide budget (`osd_max_trimming_pgs`): a PG whose refill is refused for a store load keeps it
/// while its steps are in flight. Releasing it there lets a second PG start its own depth, past the bound.
#[test]
fn a_refill_store_wait_keeps_the_only_trim_slot() {
    // one OSD, two PGs of pool 1: they compete for the single Trim slot
    let mut s = cluster(101, &[0], 1, 1, 1, 2);
    s.run_until(30_000 * MS, "clean", |s| s.pool_clean(1));
    let (g0, g1) = (spg(1, 0), spg(1, 1));
    let mut d0 = Drv::new(&s, g0);
    let mut d1 = Drv::new(&s, g1);
    trim_cfg(&mut s, 0, 1, 4, 0); // one slot OSD-wide, 4 steps in flight per PG
    clones_in_pg(&mut s, &mut d0, 0, 4);
    clones_in_pg(&mut s, &mut d1, 1, 4);
    assert_eq!(clones_on(&s, 0, g0).len(), 4);
    assert_eq!(clones_on(&s, 0, g1).len(), 4);
    HOLD_COMPLETIONS.with(|c| c.set(true));
    queue_snaps(&mut s, 1, &[(2, 1)]);
    // PG 0 asks first: it holds the only slot with all four steps in flight
    for _ in 0..5_000 {
        if d0.eng.c.trim_steps == 4 {
            break;
        }
        s.run_for(MS);
        d0.pump(&mut s);
    }
    assert_eq!(d0.eng.c.trim_steps, 4, "pg 0 fills its depth");
    // PG 1 asks for the slot and waits
    d1.settle(&mut s, 20 * MS);
    assert_eq!(d1.eng.c.trim_steps, 0, "pg 1 waits for the slot");
    assert_eq!(s.nodes[&0].set.trimming_pgs(), 1, "one slot, PG 0");
    // the next refill of PG 0 is refused for a store load, with three of its steps still in flight
    s.nodes.get_mut(&0).unwrap().store.read_waits.set(1);
    assert!(d0.one_completion(&mut s), "one step committed");
    assert_eq!(
        d0.eng.c.trim_steps, 4,
        "the refused refill submitted nothing"
    );
    // PG 1 must not get the slot while PG 0's steps are in flight
    d1.settle(&mut s, 500 * MS);
    assert_eq!(
        d1.eng.c.trim_steps, 0,
        "pg 1 trimmed while pg 0 still had three steps in flight"
    );
    assert_eq!(
        s.nodes[&0].set.trimming_pgs(),
        1,
        "pg 0 kept the only Trim slot"
    );
    // drained: the slot is released and both snaps complete
    HOLD_COMPLETIONS.with(|c| c.set(false));
    let end = s.now + 10_000 * MS;
    while s.now < end {
        s.run_for(MS);
        d0.pump(&mut s);
        d1.pump(&mut s);
        if peering::snaps::iv_contains(&purged_of(&s, 0, g0), 2)
            && peering::snaps::iv_contains(&purged_of(&s, 0, g1), 2)
        {
            break;
        }
    }
    for g in [g0, g1] {
        assert!(
            peering::snaps::iv_contains(&purged_of(&s, 0, g), 2),
            "{g}: snap 2 purged\n{}",
            s.dump()
        );
        assert!(clones_on(&s, 0, g).is_empty(), "{g}");
    }
    assert_eq!(s.nodes[&0].set.trimming_pgs(), 0, "slot released");
}

/// A closed trim gate does not release the OSD-wide Trim slot while steps are in flight: PG 1 waits for it until PG 0's
/// steps have drained (PG 0's gate is closed with a scrub request, PG 1's stays open).
#[test]
fn a_closed_trim_gate_keeps_the_only_trim_slot() {
    let mut s = cluster(102, &[0], 1, 1, 1, 2);
    s.run_until(30_000 * MS, "clean", |s| s.pool_clean(1));
    let (g0, g1) = (spg(1, 0), spg(1, 1));
    let mut d0 = Drv::new(&s, g0);
    let mut d1 = Drv::new(&s, g1);
    trim_cfg(&mut s, 0, 1, 4, 0); // one slot OSD-wide, 4 steps in flight per PG
    clones_in_pg(&mut s, &mut d0, 0, 4);
    clones_in_pg(&mut s, &mut d1, 1, 4);
    HOLD_COMPLETIONS.with(|c| c.set(true));
    queue_snaps(&mut s, 1, &[(2, 1)]);
    // PG 0 holds the only slot with four steps in flight; PG 1 waits
    for _ in 0..5_000 {
        if d0.eng.c.trim_steps == 4 {
            break;
        }
        s.run_for(MS);
        d0.pump(&mut s);
    }
    assert_eq!(d0.eng.c.trim_steps, 4, "pg 0 fills its depth");
    d1.settle(&mut s, 20 * MS);
    assert_eq!(d1.eng.c.trim_steps, 0, "pg 1 waits for the slot");
    assert_eq!(s.nodes[&0].set.trimming_pgs(), 1, "one slot, PG 0");
    // PG 0's gate closes (a scrub is requested) while three steps are still in flight
    s.call(0, |set, now, store| {
        set.request_scrub(now, g0, false, false, store)
    });
    assert!(d0.one_completion(&mut s), "one step committed");
    assert_eq!(d0.eng.c.trim_steps, 4, "the closed gate refuses the refill");
    // PG 1 must not get the slot while PG 0's steps are in flight
    d1.settle(&mut s, 500 * MS);
    assert_eq!(
        d1.eng.c.trim_steps, 0,
        "pg 1 trimmed while pg 0 still had three steps in flight"
    );
    assert_eq!(
        s.nodes[&0].set.trimming_pgs(),
        1,
        "pg 0 kept the only Trim slot"
    );
    // drained: with nothing in flight the closed gate stops the run and PG 1 trims
    HOLD_COMPLETIONS.with(|c| c.set(false));
    let end = s.now + 10_000 * MS;
    while s.now < end {
        s.run_for(MS);
        d0.pump(&mut s);
        d1.pump(&mut s);
        if peering::snaps::iv_contains(&purged_of(&s, 0, g1), 2) {
            break;
        }
    }
    assert!(
        peering::snaps::iv_contains(&purged_of(&s, 0, g1), 2),
        "pg 1 trims once the slot is free\n{}",
        s.dump()
    );
    assert!(clones_on(&s, 0, g1).is_empty(), "pg 1's clones are gone");
    assert_eq!(s.nodes[&0].set.trimming_pgs(), 0, "slot released");
}

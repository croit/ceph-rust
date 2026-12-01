// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Rule P on an optimized EC shard (adr 0777-ec-dedup-source-linking 5) against a model of the optimized primary: a
//! CONVERT entry (SETATTRS `_` + `dedup_link` absent, no data op) leaves the shard data in place while the entry can
//! roll back; the txn that moves crt past it punches the object (MemStore: data zeroed, size kept), once. Covered:
//! primary-capable and nonprimary shard advance, merge_log crt jump, a rolled-back unlink that restores the link,
//! PG reload.
use bytes::Bytes;
use denc::types::{Eversion, Ghobject, Hobject, PgShard, PgT, ShardId, SnapId, SpgT};
use ec::moddesc::ModDescBuilder;
use ecwire::*;
use peering::synth::SynthMap;
use peering::{Action, Body, Config, Inbound, MemStore, PgSet, St, StoreOp};
use pgwire::{
    LogEntry, LogOp, MOSDPGInfo2, MOSDPGLog, ObjectModDesc, PastIntervals, PeeringMsg, PgHistory,
    PgInfo, PgLog,
};
use replwire::txn::*;

// k=2 m=2, C=4K: shard 0 raw 0 (PC), shard 1 raw 1 (NONPRIMARY), shards 2, 3 parity (PC)
const PRIM: i32 = 1;
const ME: i32 = 3;
const POOL: u64 = 7;
const S: u64 = 8192;
const LIVE: u64 = u64::MAX;
const LINK: &[u8] = denc::dedup::LINK_ATTR;

fn ev(v: u64) -> Eversion {
    Eversion::new(5, v)
}
fn obj(name: &str) -> Hobject {
    Hobject::new(
        name.as_bytes(),
        SnapId::NOSNAP,
        0x1234_5678,
        POOL as i64,
        b"",
    )
}

fn opt_map(epoch: u32, me_shard: usize) -> peering::MapHandle {
    let mut acting = vec![PRIM, 2, 4, 0];
    let mut it = if epoch >= 6 { vec![4, 2] } else { vec![2, 4] }.into_iter();
    for (i, slot) in acting.iter_mut().enumerate().skip(1) {
        *slot = if i == me_shard {
            ME
        } else {
            it.next().unwrap()
        };
    }
    let mut m = SynthMap::new(epoch);
    for o in [1, 2, 3, 4] {
        m = m.with_osd(o, 1);
        // the classic guard holds a PG with links when a member lacks the EC link bit
        m.features.insert(o, messages::link_feature_mask(true));
    }
    m = m.with_pool(POOL, 4, 3, 16);
    let p = m.pools.get_mut(&POOL).unwrap();
    p.is_erasure = true;
    p.ec_k = 2;
    p.ec_optimizations = true;
    p.ec = Some(std::sync::Arc::new(pgwire::EcPoolInfo {
        k: 2,
        m: 2,
        stripe_width: S as u32,
        chunk_size: 4096,
        overwrites: true,
        supported: true,
        chunk_mapping: vec![0, 1, 2, 3],
        optimized: true,
        nonprimary: vec![1],
        plugin: "isa".into(),
        technique: "reed_sol_van".into(),
        profile: Default::default(),
        ..Default::default()
    }));
    for seed in 0..16 {
        m.up_override.insert(PgT::new(POOL, seed), acting.clone());
    }
    m.into_handle()
}

fn cfg() -> Config {
    let mut cfg = Config::new(ME);
    cfg.ec_enable = ec::EcEnable::All;
    cfg.ec_enable_optimized = ec::EcEnable::All;
    cfg
}

struct H {
    set: PgSet,
    store: MemStore,
    /// every persisted txn, in order
    txns: Vec<Vec<StoreOp>>,
    now: u64,
    tid: u64,
    shard: i8,
}

impl H {
    fn new(me_shard: usize) -> H {
        let mut h = H {
            set: PgSet::new(cfg()),
            store: MemStore::new(),
            txns: vec![],
            now: 1_000_000,
            tid: 100,
            shard: me_shard as i8,
        };
        let a = h.set.handle_map(h.now, opt_map(5, me_shard), &h.store);
        h.run(a);
        h
    }
    /// A restarted OSD: a new PG set over the same store.
    fn restart(&mut self) {
        self.set = PgSet::new(cfg());
        let a = self
            .set
            .handle_map(self.now, opt_map(5, self.shard as usize), &self.store);
        self.run(a);
        let a = self.set.load_pgs(self.now, &self.store);
        self.run(a);
    }
    fn spg(&self) -> SpgT {
        SpgT {
            pgid: PgT::new(POOL, 3),
            shard: ShardId(self.shard),
        }
    }
    fn run(&mut self, acts: Vec<Action>) {
        let mut q: std::collections::VecDeque<Action> = acts.into();
        while let Some(a) = q.pop_front() {
            if let Action::Persist { spg, token, txn } = a {
                self.store.submit(spg, &txn);
                self.txns.push(txn.ops.clone());
                let more = self.set.on_commit(self.now, spg, token, &self.store);
                q.extend(more);
            }
        }
    }
    fn msg(&mut self, body: Body) {
        self.tid += 1;
        self.now += 1000;
        let a = self.set.handle_msg(
            self.now,
            Inbound {
                ingress: Default::default(),
                prio: pgwire::msgs::PRIO_DEFAULT,
                from: PRIM,
                tid: self.tid,
                body: Box::new(body),
            },
            &self.store,
        );
        self.run(a);
    }
    fn pg(&self) -> &peering::Pg {
        self.set.pg(self.spg()).expect("pg")
    }
    fn prim_info(&self, epoch: u32, last_update: Eversion) -> PgInfo {
        let mut info = PgInfo::new(SpgT {
            pgid: PgT::new(POOL, 3),
            shard: ShardId(0),
        });
        info.history = PgHistory {
            epoch_created: 5,
            same_interval_since: epoch,
            same_up_since: 5,
            same_primary_since: 5,
            last_epoch_started: epoch,
            last_interval_started: epoch,
            epoch_pool_created: 5,
            ..Default::default()
        };
        info.last_epoch_started = epoch;
        info.last_update = last_update;
        info.last_complete = last_update;
        info
    }
    fn activate_log(&mut self, epoch: u32, info: PgInfo, log: PgLog) {
        let m = MOSDPGLog {
            epoch,
            info,
            log,
            missing: Default::default(),
            query_epoch: epoch,
            past_intervals: PastIntervals::default(),
            to: ShardId(self.shard),
            from: ShardId(0),
            lease: None,
        };
        self.msg(Body::Peering(PeeringMsg::from(m)));
    }
    fn activate_info(&mut self, epoch: u32, info: PgInfo) {
        let m = MOSDPGInfo2 {
            spgid: self.spg(),
            epoch_sent: epoch,
            min_epoch: epoch,
            info,
            lease: None,
            lease_ack: None,
        };
        self.msg(Body::Peering(PeeringMsg::from(m)));
    }
    /// A new interval (epoch 6, the other two OSDs swap): the PG waits for its activation.
    fn new_interval(&mut self) {
        let a = self
            .set
            .handle_map(self.now, opt_map(6, self.shard as usize), &self.store);
        self.run(a);
        assert_eq!(self.pg().machine_state(), St::Stray);
    }
    fn write(&mut self, entries: Vec<LogEntry>, txn: Vec<u8>, pct: Eversion) {
        let tid = self.tid + 1000;
        let at = entries.last().map(|e| e.version).unwrap_or_default();
        let m = MOSDECSubOpWrite {
            pgid: self.spg(),
            map_epoch: 5,
            op: ECSubWrite {
                txn_zc: Vec::new(),
                txn_data_more: Vec::new(),
                txn_payload_at: None,
                txn_hints: Default::default(),
                from: PgShard {
                    osd: PRIM,
                    shard: ShardId(0),
                },
                tid,
                reqid: Default::default(),
                soid: entries.first().map(|e| e.soid.clone()).unwrap_or_default(),
                stats: ecwire::default_stats(),
                txn_middle: Bytes::new(),
                txn_data: Bytes::from(txn),
                at_version: at,
                trim_to: Eversion::default(),
                logbl: denc::to_vec(&entries[..]).expect("entries").into(),
                temp_added: Default::default(),
                temp_removed: Default::default(),
                updated_hit_set_history: None,
                pg_committed_to: pct,
                backfill_or_async_recovery: false,
            },
            min_epoch: 5,
            trace: [0; 3],
        };
        self.msg(Body::Ec(m.into()));
    }
    /// Dummy roll-forward sub-write to `pct`.
    fn advance(&mut self, pct: Eversion) {
        let t = Transaction::new().encode_v9().unwrap();
        self.write(vec![], t, pct);
    }
    fn gh(&self, o: &Hobject, g: u64) -> Ghobject {
        Ghobject::new(o.clone(), g, ShardId(self.shard))
    }
    fn txn(&self, f: impl FnOnce(&mut Transaction<'static>, Cx, &Self)) -> Vec<u8> {
        let mut t = Transaction::new();
        let c = t.coll(&denc::types::CollT::Pg(self.spg()));
        f(&mut t, c, self);
        t.encode_v9().unwrap()
    }
    /// Create `o` (v1) with one chunk of `A`.
    fn create(&mut self, o: &Hobject) {
        let ob = leak(oi(o, ev(1), 4096, None));
        let oc = o.clone();
        let t = self.txn(move |t, c, h| {
            let live = t.obj(&h.gh(&oc, LIVE));
            t.push(c, TxnOp::Touch { oid: live });
            t.push(
                c,
                TxnOp::Write {
                    oid: live,
                    off: 0,
                    data: Data::new(&A),
                },
            );
            t.push(
                c,
                TxnOp::SetAttrs {
                    oid: live,
                    attrs: vec![(b"_".as_slice(), ob)],
                },
            );
        });
        let e = entry(
            o,
            ev(1),
            Eversion::default(),
            md(|b| {
                b.create();
            }),
        );
        self.write(vec![e], t, Eversion::default());
    }
    /// CONVERT at `v` (prior `v - 1`): attrs only, `mod_desc` = SETATTRS {`_`: old OI, `dedup_link`: absent}.
    fn convert_entry(&self, o: &Hobject, v: u64) -> (LogEntry, Vec<u8>) {
        let old = oi(o, ev(v - 1), 4096, None);
        let ob = leak(oi(o, ev(v), 4096, None));
        let oc = o.clone();
        let t = self.txn(move |t, c, h| {
            let live = t.obj(&h.gh(&oc, LIVE));
            t.push(
                c,
                TxnOp::SetAttrs {
                    oid: live,
                    attrs: vec![(b"_".as_slice(), ob), (LINK, LINKV)],
                },
            );
        });
        let e = entry(
            o,
            ev(v),
            ev(v - 1),
            md(|b| {
                b.set_attrs(&[(b"_".to_vec(), Some(old.clone())), (LINK.to_vec(), None)]);
            }),
        );
        (e, t)
    }
    fn convert(&mut self, o: &Hobject, v: u64, pct: Eversion) {
        let (e, t) = self.convert_entry(o, v);
        self.write(vec![e], t, pct);
    }
    fn data(&self, o: &Hobject) -> Vec<u8> {
        self.store.objects(self.spg())[o].data.clone()
    }
    fn linked(&self, o: &Hobject) -> bool {
        self.store.objects(self.spg())[o].xattrs.contains_key(LINK)
    }
    /// Indexes of the persisted txns (from `from` on) that punch `o`.
    fn punch_txns(&self, from: usize, o: &Hobject) -> Vec<usize> {
        (from..self.txns.len())
            .filter(|i| {
                self.txns[*i]
                    .iter()
                    .any(|op| matches!(op, StoreOp::LinkPunch(h) if h == o))
            })
            .collect()
    }
}

static A: [u8; 4096] = [b'A'; 4096];
static B: [u8; 4096] = [b'B'; 4096];
const LINKV: &[u8] = b"link-value";

fn leak(b: Vec<u8>) -> &'static [u8] {
    Box::leak(b.into_boxed_slice())
}
fn oi(o: &Hobject, v: Eversion, size: u64, sv: Option<(i8, Eversion)>) -> Vec<u8> {
    let mut i = replwire::ObjectInfo::new(o.clone());
    i.version = v;
    i.size = size;
    if let Some((s, v)) = sv {
        i.shard_versions.insert(ShardId(s), v);
    }
    denc::to_vec(&i).unwrap()
}
fn md(f: impl FnOnce(&mut ModDescBuilder)) -> ObjectModDesc {
    let mut b = ModDescBuilder::new();
    f(&mut b);
    let (bl, ver, done) = b.finish();
    ObjectModDesc {
        version: ver,
        can_local_rollback: true,
        rollback_info_completed: done,
        bl,
    }
}
fn entry(o: &Hobject, v: Eversion, prior: Eversion, m: ObjectModDesc) -> LogEntry {
    let mut e = LogEntry::new(LogOp::MODIFY, o.clone(), v, prior);
    e.mod_desc = m;
    e
}

/// The data stays while the CONVERT can roll back; the advance past it punches in the txn of its LogCursors, once.
fn advance_punches_once(shard: usize) {
    let mut h = H::new(shard);
    h.activate_log(5, h.prim_info(5, Eversion::default()), PgLog::default());
    let o = obj("a");
    h.create(&o);
    h.convert(&o, 2, ev(1));
    assert_eq!(h.pg().log().log.can_rollback_to, ev(1));
    assert!(h.linked(&o));
    assert_eq!(h.data(&o), A.to_vec(), "entry above crt: no punch");
    assert!(h.punch_txns(0, &o).is_empty());
    let n = h.txns.len();
    h.advance(ev(2));
    let p = h.punch_txns(n, &o);
    assert_eq!(p.len(), 1, "{:?}", &h.txns[n..]);
    let t = &h.txns[p[0]];
    assert!(t.iter().any(|op| matches!(
        op,
        StoreOp::LogCursors { can_rollback_to, .. } if *can_rollback_to == ev(2)
    )));
    assert_eq!(h.data(&o), vec![0; 4096], "punched, size kept");
    assert!(h.linked(&o));
    // a later advance does not punch again
    let (e, t) = h.convert_entry(&obj("b"), 3);
    let n = h.txns.len();
    h.write(vec![e], t, ev(2));
    h.advance(ev(3));
    assert!(h.punch_txns(n, &o).is_empty());
}

/// Primary-capable (parity) shard.
#[test]
fn pc_shard_advance_punches_once() {
    advance_punches_once(2);
}

/// Nonprimary shard (no pwlc, `cleanup` path of NP): same rule.
#[test]
fn np_shard_advance_punches_once() {
    advance_punches_once(1);
}

/// merge_log: the authoritative log moves crt to its head in one step; the CONVERT below it is punched in that txn.
#[test]
fn merge_log_crt_jump_punches() {
    let mut h = H::new(2);
    h.activate_log(5, h.prim_info(5, Eversion::default()), PgLog::default());
    let o = obj("a");
    h.create(&o);
    h.convert(&o, 2, ev(1));
    assert_eq!(h.data(&o), A.to_vec());
    h.new_interval();
    let (e2, _) = h.convert_entry(&o, 2);
    let mut log = PgLog {
        head: ev(3),
        ..Default::default()
    };
    log.log.push_back(entry(
        &o,
        ev(1),
        Eversion::default(),
        md(|b| {
            b.create();
        }),
    ));
    log.log.push_back(e2);
    log.log.push_back(entry(
        &obj("other"),
        ev(3),
        Eversion::default(),
        md(|b| {
            b.create();
        }),
    ));
    let n = h.txns.len();
    h.activate_log(6, h.prim_info(6, ev(3)), log);
    assert_eq!(h.pg().machine_state(), St::ReplicaActive);
    assert_eq!(h.pg().log().log.can_rollback_to, ev(3));
    assert_eq!(h.punch_txns(n, &o).len(), 1);
    assert_eq!(h.data(&o), vec![0; 4096]);
}

/// Unlink at v3 (prior v2): the link removed, the data rewritten with `B`, the old range stashed (gen 3).
fn unlink(h: &mut H, o: &Hobject, pct: Eversion) {
    let ob = leak(oi(o, ev(3), 4096, None));
    let oc = o.clone();
    let t = h.txn(move |t, c, h| {
        let live = t.obj(&h.gh(&oc, LIVE));
        let st = t.obj(&h.gh(&oc, 3));
        t.push(c, TxnOp::Touch { oid: st });
        t.push(
            c,
            TxnOp::CloneRange2 {
                oid: live,
                dest_oid: st,
                src_off: 0,
                len: 4096,
                dest_off: 0,
            },
        );
        t.push(
            c,
            TxnOp::Write {
                oid: live,
                off: 0,
                data: Data::new(&B),
            },
        );
        t.push(
            c,
            TxnOp::SetAttrs {
                oid: live,
                attrs: vec![(b"_".as_slice(), ob)],
            },
        );
        t.push(
            c,
            TxnOp::RmAttr {
                oid: live,
                name: LINK,
            },
        );
    });
    let old = oi(o, ev(2), 4096, None);
    let e3 = entry(
        o,
        ev(3),
        ev(2),
        md(|b| {
            b.set_attrs(&[
                (b"_".to_vec(), Some(old.clone())),
                (LINK.to_vec(), Some(LINKV.to_vec())),
            ]);
            b.rollback_extents_v3(3, &[(0, 4096)], 4096, &[[0, 0]]);
        }),
    );
    h.write(vec![e3], t, pct);
    assert!(!h.linked(o));
    assert_eq!(h.data(o), B.to_vec());
}

/// Rolls the unlink back (new interval, auth head v2); returns the index of the first txn of the activation.
fn roll_back_unlink(h: &mut H, o: &Hobject) -> usize {
    h.new_interval();
    let n = h.txns.len();
    h.activate_info(6, h.prim_info(6, ev(2)));
    assert_eq!(h.pg().machine_state(), St::ReplicaActive);
    assert_eq!(h.pg().log().head(), ev(2));
    assert!(h.pg().missing().is_empty(), "rolled back, not missing");
    assert!(h.linked(o), "rollback restored the link");
    n
}

/// The txn of `p` both rewinds and punches.
fn rewind_and_punch(h: &H, n: usize, o: &Hobject) {
    let p = h.punch_txns(n, o);
    assert_eq!(p.len(), 1, "{:?}", &h.txns[n..]);
    assert!(
        h.txns[p[0]]
            .iter()
            .any(|op| matches!(op, StoreOp::LogRewind { .. })),
        "rewind and punch in one txn"
    );
}

/// A divergent unlink rolls back while the CONVERT is still above crt: link and old data return, the object is punched
/// once crt passes the CONVERT (here: the activation's roll-forward, same txn as the rewind).
#[test]
fn rolled_back_unlink_before_punch_is_punched_at_activation() {
    let mut h = H::new(2);
    h.activate_log(5, h.prim_info(5, Eversion::default()), PgLog::default());
    let o = obj("a");
    h.create(&o);
    h.convert(&o, 2, ev(1));
    unlink(&mut h, &o, ev(1));
    assert!(h.punch_txns(0, &o).is_empty());
    let n = roll_back_unlink(&mut h, &o);
    rewind_and_punch(&h, n, &o);
    assert_eq!(h.data(&o), vec![0; 4096]);
}

/// The CONVERT was punched and left L; the unlink after it rolls back: the restored link rejoins L and is punched at
/// the rewind (its newest entry is at crt).
#[test]
fn rolled_back_unlink_after_punch_rejoins() {
    let mut h = H::new(2);
    h.activate_log(5, h.prim_info(5, Eversion::default()), PgLog::default());
    let o = obj("a");
    h.create(&o);
    h.convert(&o, 2, ev(1));
    h.advance(ev(2));
    assert_eq!(h.punch_txns(0, &o).len(), 1);
    unlink(&mut h, &o, ev(2));
    let n = roll_back_unlink(&mut h, &o);
    rewind_and_punch(&h, n, &o);
    assert_eq!(h.data(&o), vec![0; 4096]);
}

/// Restart with the CONVERT above the persisted crt: L is rebuilt from the log, the activation's roll-forward punches.
#[test]
fn reload_rebuilds_candidates() {
    let mut h = H::new(2);
    h.activate_log(5, h.prim_info(5, Eversion::default()), PgLog::default());
    let o = obj("a");
    h.create(&o);
    h.convert(&o, 2, ev(1));
    h.restart();
    assert_eq!(h.pg().log().log.can_rollback_to, ev(1));
    h.new_interval();
    let n = h.txns.len();
    h.activate_info(6, h.prim_info(6, ev(2)));
    assert_eq!(h.pg().machine_state(), St::ReplicaActive);
    assert_eq!(h.pg().log().log.can_rollback_to, ev(2));
    assert_eq!(h.punch_txns(n, &o).len(), 1);
    assert_eq!(h.data(&o), vec![0; 4096]);
}

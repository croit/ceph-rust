// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Optimized EC across OSDs: `k + m` OSDs ([`Mc`] each, one core by default) wired by [`Wire`] as [`Pair`] wires two.
//! Pool 1 = EC user pool (isa `k`/`m`, chunk 4 KiB, overwrites + optimizations, shard 1 nonprimary), pool 4 = replicated
//! size 2 tier pool (`flashstore_dedup_tier` = `1=4`). Placement by `pg_upmap` (the lab map's CRUSH knows three OSDs):
//! PG seed `s` of pool 1 maps shard `i` to osd `(s + i) % n`, so primaries and shard positions rotate. Every OSD runs
//! dedup linking (`flashstore_dedup_link`, `flashstore_dedup_ec_link`) and collects EC fingerprints of pool 1 in deep scrub;
//! the map advertises the link feature bits [`Net::features`] gives each OSD (the mon's view of their boot).

use super::*;
use denc::types::{Hobject, ShardId, SnapId};
use messages::RecordRef;
use peering::PgStoreOps;
use peering::store::DedupListReq;

pub(super) const EC_POOL: i64 = 1;
pub(super) const TIER: i64 = 4;
/// pg_num of both pools.
const PGS: u32 = 8;
/// EC chunk size (stripe unit).
pub(super) const CHUNK: u32 = 4096;

pub(super) struct Net {
    pub(super) n: Vec<Mc>,
    pub(super) w: Wire,
    pub(super) k: u32,
    pub(super) m: u32,
    /// `osd_xinfo` features of each OSD in the maps this harness builds.
    pub(super) features: Vec<u64>,
    /// OSDs marked down in the maps this harness builds ([`Self::mark_down`]).
    down: BTreeSet<i32>,
    /// `up_from` of each OSD.
    up_from: Vec<u32>,
    pub(super) epoch: u32,
}

/// An object of the EC user pool: name, PG, raw hash.
#[derive(Clone)]
pub(super) struct EcObj {
    pub(super) name: String,
    pub(super) pg: PgT,
    pub(super) hash: u32,
}

impl Net {
    /// `k + m` single-core OSDs, both pools created and active.
    pub(super) fn new(k: u32, m: u32) -> Net {
        Net::with(k, m, 2048)
    }

    /// [`Self::new`] on devices with `wal_blocks` WAL blocks (room for big writes in flight).
    pub(super) fn with(k: u32, m: u32, wal_blocks: u64) -> Net {
        let size = (k + m) as i32;
        let mut net = Net {
            n: (0..size).map(|w| Mc::with_wal(w, 1, wal_blocks)).collect(),
            w: Wire::default(),
            k,
            m,
            features: vec![
                messages::FEATUREMASK_OSD_DEDUP_LINK
                    | messages::FEATUREMASK_OSD_DEDUP_ECLINK;
                size as usize
            ],
            down: BTreeSet::new(),
            up_from: vec![10; size as usize],
            epoch: 10,
        };
        for who in 0..size {
            net.conf(
                who,
                &[
                    ("flashstore_dedup_link", "true"),
                    ("flashstore_dedup_ec_link", "true"),
                    ("flashstore_deep_scrub_reformat", "1=collect_csum"),
                    ("flashstore_dedup_tier", "1=4"),
                ],
            );
        }
        net.up();
        net
    }

    /// Set config `kv` on every core of OSD `who`.
    pub(super) fn conf(&mut self, who: i32, kv: &[(&str, &str)]) {
        for o in &mut self.n[who as usize].osds {
            for (k, v) in kv {
                o.conf.set(crate::config::Level::Override, k, v).unwrap();
            }
            o.refresh_obs_conf();
        }
    }

    fn nodes(&mut self) -> Vec<&mut Mc> {
        self.n.iter_mut().collect()
    }

    /// The map of epoch `epoch` (module doc).
    pub(super) fn map(&self, epoch: u32) -> OsdMap {
        let size = self.n.len();
        let mut m = real_map();
        m.epoch = epoch;
        m.set_max_osd(size as i32);
        m.pools.retain(|id, _| matches!(*id, EC_POOL | TIER));
        m.pool_name.retain(|id, _| matches!(*id, EC_POOL | TIER));
        for (id, p) in m.pools.iter_mut() {
            p.pg_num = PGS;
            p.pgp_num = PGS;
            p.pg_num_pending = PGS;
            p.pg_num_target = PGS;
            if *id == TIER {
                p.size = 2;
                p.min_size = 1;
                continue;
            }
            p.ptype = osdmap::pool::TYPE_ERASURE;
            p.size = size as u8;
            p.min_size = (self.k + 1) as u8;
            p.stripe_width = self.k * CHUNK;
            p.erasure_code_profile = "ecl".into();
            p.flags &= !osdmap::pool::flags::OMAP;
            p.flags |= osdmap::pool::flags::EC_OVERWRITES | osdmap::pool::flags::EC_OPTIMIZATIONS;
            p.nonprimary_shards.insert(1);
        }
        let (k, mm) = (self.k.to_string(), self.m.to_string());
        let prof = [
            ("plugin", "isa"),
            ("technique", "reed_sol_van"),
            ("k", k.as_str()),
            ("m", mm.as_str()),
            ("stripe_unit", "4096"),
        ];
        m.erasure_code_profiles.insert(
            "ecl".into(),
            prof.iter()
                .map(|(a, b)| (a.to_string(), b.to_string()))
                .collect(),
        );
        for seed in 0..PGS {
            let n = size as u32;
            m.pg_upmap.insert(
                PgT::new(EC_POOL as u64, seed),
                (0..n).map(|i| ((seed + i) % n) as i32).collect(),
            );
            m.pg_upmap.insert(
                PgT::new(TIER as u64, seed),
                (0..2).map(|i| ((seed + i) % n) as i32).collect(),
            );
        }
        m.require_osd_release = release::UMBRELLA;
        m.osd_weight = vec![0x10000; size];
        m.osd_uuid = vec![Uuid([9; 16]); size];
        for i in 0..size {
            let up = !self.down.contains(&(i as i32));
            m.osd_state[i] = osd_state::EXISTS | if up { osd_state::UP } else { 0 };
            let o = &self.n[i].osds[0];
            m.client_addrs[i] = o.public_addrs.clone();
            m.cluster_addrs[i] = o.cluster_addrs.clone();
            m.hb_back_addrs[i] = o.hb_back_addrs.clone();
            m.hb_front_addrs[i] = o.hb_front_addrs.clone();
            let inf = &mut m.osd_info[i];
            inf.up_from = self.up_from[i];
            inf.up_thru = epoch;
            inf.down_at = if up { 0 } else { epoch };
            m.osd_xinfo[i].features = self.features[i];
        }
        m
    }

    /// The next map epoch to every OSD (a down-marked one runs on and sees it too); time runs `secs` (peering, read
    /// leases).
    pub(super) fn next_map(&mut self, secs: u64) {
        self.epoch += 1;
        let m = self.map(self.epoch);
        for n in &mut self.n {
            n.deliver(m.clone());
        }
        self.settle();
        self.run_for(Duration::from_secs(secs));
    }

    /// OSD `who` is down in the next map.
    pub(super) fn mark_down(&mut self, who: i32) {
        self.down.insert(who);
    }

    /// OSD `who` is up again (booted anew) in the next map.
    pub(super) fn mark_up(&mut self, who: i32) {
        self.down.remove(&who);
        self.up_from[who as usize] = self.epoch + 1;
    }

    pub(super) fn settle(&mut self) {
        let mut w = std::mem::take(&mut self.w);
        w.settle(&mut self.nodes());
        self.w = w;
    }

    pub(super) fn run_for(&mut self, d: Duration) {
        let mut w = std::mem::take(&mut self.w);
        w.run_for(&mut self.nodes(), d);
        self.w = w;
    }

    fn up(&mut self) {
        let m = self.map(self.epoch);
        for n in &mut self.n {
            n.deliver(m.clone());
        }
        self.settle();
        for pool in [EC_POOL as u64, TIER as u64] {
            let mut by: Vec<Vec<u32>> = vec![vec![]; self.n.len()];
            for seed in 0..PGS {
                by[m.pg_to_up_acting(PgT::new(pool, seed)).acting_primary as usize].push(seed);
            }
            for (who, seeds) in by.into_iter().enumerate() {
                if !seeds.is_empty() {
                    self.n[who].create_pgs(pool, seeds);
                }
            }
            self.settle();
        }
        self.run_for(Duration::from_secs(5));
    }

    pub(super) fn osdmap(&self) -> OsdMap {
        let up = (0..self.n.len())
            .find(|i| !self.down.contains(&(*i as i32)))
            .unwrap();
        self.n[up].osds[0].osdmap().unwrap().clone()
    }

    /// `(acting set, acting primary)` of `pg` in the current map.
    pub(super) fn acting(&self, pg: PgT) -> (Vec<i32>, i32) {
        let m = self.osdmap().pg_to_up_acting(pg);
        (m.acting, m.acting_primary)
    }

    /// The PG instance of `pg` on OSD `who` (its shard in the acting set; replicated: `NO_SHARD`).
    pub(super) fn spg_on(&self, pg: PgT, who: i32) -> SpgT {
        let shard = if pg.pool == EC_POOL as u64 {
            let (acting, _) = self.acting(pg);
            ShardId(acting.iter().position(|&o| o == who).expect("member") as i8)
        } else {
            ShardId::NO_SHARD
        };
        SpgT { pgid: pg, shard }
    }

    /// `n` objects of the EC pool, `in_pg`: all in one PG.
    pub(super) fn objects(&self, n: usize, in_pg: Option<PgT>) -> Vec<EcObj> {
        let map = self.osdmap();
        (0..)
            .map(|i| format!("ec{i}"))
            .map(|name| {
                let raw = map
                    .object_to_raw_pg(EC_POOL, name.as_bytes(), b"", b"", -1)
                    .unwrap();
                let pg = map.pool(EC_POOL).unwrap().raw_pg_to_pg(raw);
                EcObj {
                    name,
                    pg,
                    hash: raw.seed,
                }
            })
            .filter(|o| in_pg.is_none_or(|p| p == o.pg))
            .take(n)
            .collect()
    }

    /// Op `ops` on `oid` of `pool` from a client of the object's acting primary; its one reply.
    pub(super) fn op(&mut self, pool: i64, oid: &str, tid: u64, ops: Vec<OsdOp>) -> MOSDOpReply {
        let map = self.osdmap();
        let raw = map
            .object_to_raw_pg(pool, oid.as_bytes(), b"", b"", -1)
            .unwrap();
        let pg = map.pool(pool).unwrap().raw_pg_to_pg(raw);
        let (_, primary) = self.acting(pg);
        let op = self.n[primary as usize].op(pool, oid, ops);
        self.send(primary, tid, op)
    }

    /// `op` from a new client of OSD `who` (core 0); its one reply.
    pub(super) fn send(&mut self, who: i32, tid: u64, op: MOSDOp) -> MOSDOpReply {
        let node = &mut self.n[who as usize];
        let cl = node.client(0);
        let mut r = node.call(0, cl, tid, op);
        self.settle();
        r.extend(self.n[who as usize].replies(0, cl));
        assert_eq!(r.len(), 1, "one reply: {r:?}");
        r.remove(0).1
    }

    pub(super) fn write(&mut self, o: &EcObj, d: &[u8], tid: u64) {
        let r = self.op(EC_POOL, &o.name, tid, vec![OsdOp::writefull(d.to_vec())]);
        assert_eq!(r.result, 0, "write {}", o.name);
    }

    /// The whole object as a client of its primary reads it: `(result, data)`.
    pub(super) fn read(&mut self, o: &EcObj, tid: u64) -> (i32, Vec<u8>) {
        let r = self.op(EC_POOL, &o.name, tid, vec![OsdOp::read(0, 0)]);
        let d = r
            .ops
            .first()
            .map(|x| x.outdata.to_vec())
            .unwrap_or_default();
        (r.result, d)
    }

    /// Deep scrub of `pg` by its acting primary, run to the end.
    pub(super) fn deep_scrub(&mut self, pg: PgT) {
        let (_, primary) = self.acting(pg);
        let node = &mut self.n[primary as usize];
        let pgid = format!("{}.{:x}", pg.pool, pg.seed);
        let (r, _) = node.osds[0].pg_scrub_tell(true, false, Some(&pgid));
        assert_eq!(r, 0);
        self.run_for(Duration::from_secs(60));
    }

    /// The dedup record the acting primary of `o`'s PG holds for `o`, if any.
    pub(super) fn record(&mut self, o: &EcObj) -> Option<RecordRef> {
        let (_, primary) = self.acting(o.pg);
        let osd = &mut self.n[primary as usize].osds[0];
        let primary_pgs = osd.dedup_primary_pgs(EC_POOL);
        let part = osd
            .pg
            .store
            .dedup_list(&DedupListReq {
                primary_pgs,
                pool: EC_POOL,
                shard: 0,
                shard_bits: 0,
                after: Vec::new(),
                max: 10_000,
                retrieve_after_ns: 0,
                remove_before_ns: 0,
                max_duration_s: 0.0,
                max_examined: 0,
            })
            .unwrap()
            .unwrap();
        part.entries
            .iter()
            .find(|e| e.hash_key == o.hash.reverse_bits())
            .map(|e| RecordRef {
                pool: EC_POOL,
                alg: e.digest_alg,
                digest: e.digest.clone(),
                incarnation: e.incarnation,
                onode_id: e.onode_id,
                hash: o.hash,
            })
    }

    /// The shard object of `o` on OSD `who`: its link attr, whether it exists, and the bytes it allocates.
    pub(super) fn shard_state(
        &self,
        who: i32,
        o: &EcObj,
    ) -> (Option<opwire::dedup_link::LinkAttr>, bool, u64) {
        let spg = self.spg_on(o.pg, who);
        let h = Hobject::new(o.name.as_bytes(), SnapId::NOSNAP, o.hash, EC_POOL, b"");
        let g = storeadapt::gh(spg, &h);
        let cid = storeadapt::pg_coll(spg);
        self.n[who as usize].osds[0].pg.store.with_store(|st| {
            let Some(span) = st.span_stats(&cid, &g, 0, 64 << 20).unwrap() else {
                return (None, false, 0);
            };
            let attr = st
                .getattr(&cid, &g, opwire::dedup_link::LINK_ATTR)
                .unwrap()
                .map(|v| denc::from_slice(&v).unwrap());
            (attr, true, span.allocated)
        })
    }
}

/// A smoke check of the harness: EC PGs active on every OSD, a write lands on every shard, the primary reads it back.
#[test]
fn ec_net_writes_every_shard_and_reads_back() {
    let mut net = Net::new(2, 2);
    let map = net.osdmap();
    for (who, n) in net.n.iter().enumerate() {
        let states = n.osds[0].pg.set.pg_states();
        // every OSD holds one shard of each EC PG and the tier PGs upmap gives it
        assert_eq!(states.iter().filter(|(s, _)| s.pgid.pool == 1).count(), 8);
        for (spg, s) in states {
            let primary = map.pg_to_up_acting(spg.pgid).acting_primary == who as i32;
            let want = if primary { "active+clean" } else { "active" };
            assert_eq!(s, want, "osd.{who} {spg}");
        }
    }
    let o = net.objects(1, None).remove(0);
    let d: Vec<u8> = (0..20_000u32).map(|i| (i % 249) as u8).collect();
    net.write(&o, &d, 1);
    let (acting, _) = net.acting(o.pg);
    for who in acting {
        assert!(net.shard_state(who, &o).1, "osd.{who} holds a shard");
    }
    assert_eq!(net.read(&o, 2), (0, d));
}

/// The EC sub-write diagnostics on a real fan-out (perf.rs): the primary pairs every reply with its send (one round trip
/// per remote shard position, none unmatched, buckets covering them all) and every shard records exactly one
/// apply-latency sample per sub-write, so `subop_w_latency`'s count equals `subop_w`.
#[test]
fn ec_subwrite_latency_on_primary_and_shards() {
    let mut net = Net::new(2, 2);
    let o = net.objects(1, None).remove(0);
    let d: Vec<u8> = (0..8192u32).map(|i| (i % 251) as u8).collect();
    net.write(&o, &d, 1);
    let (acting, primary) = net.acting(o.pg);
    let remote: Vec<i32> = acting.iter().copied().filter(|w| *w != primary).collect();
    let p = &net.n[primary as usize].osds[0];
    let trips: u64 = p.perf.op.h_ec_sw.0.iter().flatten().sum();
    assert!(
        trips >= remote.len() as u64,
        "one round trip per remote shard position: {trips}"
    );
    assert_eq!(
        p.perf.op.ec_sw_no_start, 0,
        "every sub-write reply paired with its send"
    );
    // 3a: the stock op latency x bytes histogram is filled on the EC primary path too (one sample per client write)
    assert!(p.perf.op.op_w >= 1);
    assert_eq!(
        p.perf.op.h_w_in.0.iter().flatten().sum::<u64>(),
        p.perf.op.op_w,
        "EC primary writes land in op_w_latency_in_bytes_histogram"
    );
    let mut peers: Vec<i32> = p.perf.ec_sw_peers.iter().map(|s| s.peer).collect();
    peers.sort_unstable();
    let mut want = remote.clone();
    want.sort_unstable();
    assert_eq!(peers, want, "one peer slot per remote shard");
    for s in p.perf.ec_sw_peers.iter() {
        assert_eq!(
            s.count,
            s.buckets.iter().sum::<u64>(),
            "every trip in a bucket"
        );
        assert!(s.max_ns > 0 && s.sum_ns >= s.max_ns);
    }
    for who in &remote {
        let s = &net.n[*who as usize].osds[0];
        assert!(s.perf.op.subop_w > 0, "osd.{who} got the sub-write");
        assert_eq!(
            (s.perf.op.subop_w_lat.n, s.perf.op.subop_lat.n),
            (s.perf.op.subop_w, s.perf.op.subop_w),
            "osd.{who}: one apply-latency sample per sub-write"
        );
    }
}

// ---------------------------------------------------------------------------------- EC source linking (stage C)

use opwire::dedup_link::{self as dl, DEDUP_LINKED, DedupReq, DedupResult, DedupSource};

/// Content of `len` bytes for seed `s`.
pub(super) fn content(s: u8, len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8 ^ s).collect()
}

impl Net {
    /// Write `d` to every object of `o`, deep-scrub their PGs: the records of the acting primaries.
    pub(super) fn sources(&mut self, o: &[EcObj], d: &[u8], tid: u64) -> Vec<RecordRef> {
        for (i, x) in o.iter().enumerate() {
            self.write(x, d, tid + i as u64);
        }
        let pgs: BTreeSet<PgT> = o.iter().map(|x| x.pg).collect();
        for pg in pgs {
            self.deep_scrub(pg);
        }
        o.iter()
            .map(|x| {
                let r = self
                    .record(x)
                    .unwrap_or_else(|| panic!("{} recorded", x.name));
                assert_eq!(r.alg, denc::dedup::ECSHA256.code);
                r
            })
            .collect()
    }

    /// The master object name of record `r`.
    pub(super) fn master(r: &RecordRef) -> String {
        String::from_utf8(dl::master_name(r.alg, &r.digest).unwrap()).unwrap()
    }

    /// DEDUP of `srcs` (all of one digest) sent to the master's primary: the per-source `(result, reason)`, or the op's
    /// error.
    pub(super) fn dedup(&mut self, srcs: &[&RecordRef], tid: u64) -> Result<Vec<(u8, i32)>, i32> {
        let r0 = srcs[0];
        let mut o = OsdOp::new(opwire::op::DEDUP);
        let sources = srcs
            .iter()
            .map(|r| {
                let pg = self
                    .osdmap()
                    .pool(EC_POOL)
                    .unwrap()
                    .raw_pg_to_pg(PgT::new(EC_POOL as u64, r.hash));
                DedupSource {
                    osd: self.acting(pg).1,
                    incarnation: r.incarnation,
                    onode_id: r.onode_id,
                    hash: r.hash,
                }
            })
            .collect();
        o.indata = denc::to_vec(&DedupReq {
            user_pool: EC_POOL,
            alg: r0.alg,
            digest: r0.digest.clone(),
            sources,
        })
        .unwrap()
        .into();
        let r = self.op(TIER, &Net::master(r0), tid, vec![o]);
        if r.result != 0 {
            return Err(r.result);
        }
        Ok(denc::from_slice::<DedupResult>(&r.ops[0].outdata)
            .unwrap()
            .results
            .iter()
            .map(|x| (x.result, x.reason))
            .collect())
    }

    /// `(active keys, pending keys)` of master `n`; `None` = no master.
    pub(super) fn master_keys(&mut self, n: &str, tid: u64) -> Option<(usize, usize)> {
        let r = self.op(TIER, n, tid, vec![OsdOp::omap_get_vals(b"", 1000, b"")]);
        if r.result == -2 {
            return None;
        }
        assert_eq!(r.result, 0);
        let vals: opwire::OmapValsOut = denc::from_slice(&r.ops[0].outdata).unwrap();
        let states: Vec<u8> = vals.vals.values().map(|v| v[0]).collect();
        Some((
            states.iter().filter(|s| **s == dl::KEY_ACTIVE).count(),
            states.iter().filter(|s| **s == dl::KEY_PENDING).count(),
        ))
    }

    /// Every member of `o`'s acting set holds the link attr on its shard (all shards are Z+ for these sizes).
    pub(super) fn linked_everywhere(&self, o: &EcObj) -> dl::LinkAttr {
        let (acting, _) = self.acting(o.pg);
        let attrs: Vec<dl::LinkAttr> = acting
            .iter()
            .map(|&who| {
                self.shard_state(who, o)
                    .0
                    .unwrap_or_else(|| panic!("osd.{who} {}: linked", o.name))
            })
            .collect();
        assert!(
            attrs.windows(2).all(|w| w[0] == w[1]),
            "same link on every shard"
        );
        attrs[0].clone()
    }

    /// Two objects in two PGs with content `d`, linked through the real DEDUP flow: `(objects, records, master)`.
    pub(super) fn link_two(&mut self, d: &[u8]) -> (Vec<EcObj>, Vec<RecordRef>, String) {
        let all = self.objects(64, None);
        let a = all[0].clone();
        let b = all.iter().find(|x| x.pg != a.pg).unwrap().clone();
        let o = vec![a, b];
        let recs = self.sources(&o, d, 1);
        assert_eq!(recs[0].digest, recs[1].digest, "same F");
        assert_eq!(
            self.dedup(&[&recs[0], &recs[1]], 10),
            Ok(vec![(DEDUP_LINKED, 0); 2])
        );
        let n = Net::master(&recs[0]);
        (o, recs, n)
    }
}

/// (a) + (b): DEDUP of two EC sources: PROBE with data through the EC decode read, CONVERT on the acting primary
/// (attrs only, every shard), the master holds the content and two active keys; clients read the linked objects through
/// their primary from the master; the PG frees the shards' data once the CONVERT entry cannot roll back (rule P).
#[test]
fn ec_dedup_links_sources_on_every_shard_and_reads_serve_the_master() {
    let mut net = Net::new(2, 2);
    let d = content(1, 3 * 8192 + 100);
    let (o, _recs, n) = net.link_two(&d);
    for (i, x) in o.iter().enumerate() {
        let a = net.linked_everywhere(x);
        assert_eq!(
            (a.tier_pool, a.link_id, a.size),
            (TIER, 1 + i as u64, d.len() as u64)
        );
        assert!(net.record(x).is_none(), "record deleted by the CONVERT");
    }
    assert_eq!(net.master_keys(&n, 20), Some((2, 0)));
    let r = net.op(TIER, &n, 21, vec![OsdOp::read(0, 0)]);
    assert_eq!(
        (r.result, &r.ops[0].outdata[..]),
        (0, &d[..]),
        "master content"
    );
    for (i, x) in o.iter().enumerate() {
        assert_eq!(
            net.read(x, 30 + i as u64),
            (0, d.clone()),
            "{} through the primary",
            x.name
        );
    }
    // more writes to the PG move the shards' crt past the CONVERT: rule P punched every shard
    let fill = net.objects(256, Some(o[0].pg));
    let fill = fill.iter().find(|x| x.name != o[0].name).unwrap().clone();
    for i in 0..4u64 {
        net.write(&fill, &content(9, 4096), 40 + i);
    }
    net.run_for(Duration::from_secs(5));
    let (acting, _) = net.acting(o[0].pg);
    for who in acting {
        let (attr, exists, alloc) = net.shard_state(who, &o[0]);
        assert!(exists && attr.is_some(), "osd.{who}: linked shard");
        assert_eq!(alloc, 0, "osd.{who}: punched");
    }
    assert_eq!(net.read(&o[0], 50), (0, d.clone()));
}

impl Net {
    /// EC_DIRECT_READ of `[off, off + len)` of `o` sent to OSD `who` (its own shard): the reply.
    pub(super) fn direct_read(
        &mut self,
        who: i32,
        o: &EcObj,
        off: u64,
        len: u64,
        tid: u64,
    ) -> MOSDOpReply {
        let mut op = self.n[who as usize].op(EC_POOL, &o.name, vec![OsdOp::read(off, len)]);
        op.flags |= opwire::flag::EC_DIRECT_READ;
        op.pgid.shard = self.spg_on(o.pg, who).shard;
        self.send(who, tid, op)
    }

    /// Every other OSD's heartbeat clock slot for `peer` holds the exact offset of the two simulated clocks (what the
    /// heartbeat would publish; the harness carries no heartbeat traffic).
    fn trust_clock_of(&mut self, peer: i32) {
        let remote = self.n[peer as usize].osds[0].pg_mono() as i64;
        for (who, n) in self.n.iter_mut().enumerate() {
            if who as i32 == peer {
                continue;
            }
            let o = &mut n.osds[0];
            o.hb_clock_slot(peer, true);
            let Some(p) = o.hb.peers.get(&peer) else {
                continue;
            };
            let d = remote - o.pg_mono() as i64;
            if let Some(slot) = &p.clock_slot {
                slot.store(Some(peering::PeerClockBounds {
                    up_from: p.up_from,
                    lower: Some(d),
                    upper: Some(d),
                }));
            }
        }
    }

    fn direct_eagain(&self) -> u64 {
        self.n
            .iter()
            .map(|n| n.osds[0].perf.op.ec_direct_eagain)
            .sum()
    }
}

/// (c): direct shard reads of a linked object answer -EAGAIN on every data shard (the primary as shard and the
/// nonprimary one), also with warm pages, never the punched zeros; the client's redrive through the primary reads the
/// master. An unlinked object of the same PG is served directly.
#[test]
fn ec_direct_reads_of_a_linked_object_are_redriven_through_the_primary() {
    let mut net = Net::new(2, 2);
    for who in 0..4 {
        net.conf(who, &[("ec_optimized_direct", "true")]);
    }
    let d = content(2, 3 * 8192 + 100);
    let (o, _, _) = net.link_two(&d);
    let x = &o[0];
    let plain = net
        .objects(256, Some(x.pg))
        .into_iter()
        .find(|y| y.name != x.name && y.name != o[1].name)
        .unwrap();
    let pd = content(3, 3 * 8192);
    net.write(&plain, &pd, 20);
    let (acting, primary) = net.acting(x.pg);
    // this harness carries no heartbeat traffic: give the nonprimary shards the primary's clock bounds a heartbeat would
    // publish (adr 0683), else they never serve a direct read
    net.trust_clock_of(primary);
    // data shard j holds bytes [j * 4096, (j + 1) * 4096) of every stripe
    for (j, &who) in acting.iter().take(2).enumerate() {
        let off = j as u64 * u64::from(CHUNK);
        let mut tid = 100 + 10 * j as u64;
        // warm the plain object's pages: a cold first attempt may answer EAGAIN
        let mut r = net.direct_read(who, &plain, off, 100, tid);
        if r.result == -opwire::errno::EAGAIN {
            net.run_for(Duration::from_millis(100));
            tid += 1;
            r = net.direct_read(who, &plain, off, 100, tid);
        }
        assert_eq!(r.result, 0, "shard {j}: plain object served");
        assert_eq!(r.ops[0].outdata[..], pd[off as usize..off as usize + 100]);
        for attempt in 0..2 {
            let before = net.direct_eagain();
            let r = net.direct_read(who, x, off, 100, tid + 1 + attempt);
            assert_eq!(
                r.result,
                -opwire::errno::EAGAIN,
                "shard {j} attempt {attempt}: linked"
            );
            assert_eq!(net.direct_eagain(), before + 1);
            net.run_for(Duration::from_millis(100));
        }
        // the redrive through the primary
        let r = net.op(EC_POOL, &x.name, tid + 5, vec![OsdOp::read(off, 100)]);
        assert_eq!(
            (r.result, &r.ops[0].outdata[..]),
            (0, &d[off as usize..off as usize + 100])
        );
    }
}

impl Net {
    /// UNREF records staged by the stores of every OSD since mount, and those still queued.
    pub(super) fn unrefs(&self) -> (u64, usize) {
        let added = self
            .n
            .iter()
            .map(|n| n.osds[0].pg.store.unref_added())
            .sum();
        let queued = self
            .n
            .iter()
            .map(|n| n.osds[0].pg.store.unref_scan(None, 1000).unwrap().len())
            .sum();
        (added, queued)
    }

    pub(super) fn drains_idle(&self) -> bool {
        self.n
            .iter()
            .all(|n| n.osds[0].pg.calls.is_empty() && n.osds[0].pg.unref.is_idle())
    }
}

/// (d) + (e): a partial overwrite of a linked EC object promotes it (master fetch, LINK_PROMOTE, one optimized
/// overwrite of every shard dropping the link): every shard holds data again, size stays, the shards' `U` records drain
/// (LINK_HELD: not held) and one UNREF releases its key. Deleting the other linked object stages `U` through the stash
/// rename and its UNREF removes the master with its last key.
#[test]
fn ec_promote_and_delete_of_linked_objects_release_their_keys_and_the_master() {
    let mut net = Net::new(2, 2);
    let d = content(4, 3 * 8192 + 100);
    let (o, _, n) = net.link_two(&d);
    let (added0, _) = net.unrefs();
    let stat = |net: &mut Net, x: &EcObj, tid| {
        let r = net.op(EC_POOL, &x.name, tid, vec![OsdOp::stat()]);
        assert_eq!(r.result, 0);
        let s: opwire::StatOut = denc::from_slice(&r.ops[0].outdata).unwrap();
        (s.size, r.user_version)
    };
    let before = stat(&mut net, &o[0], 20);
    let r = net.op(
        EC_POOL,
        &o[0].name,
        21,
        vec![OsdOp::write(5000, b"xyz".to_vec())],
    );
    assert_eq!(r.result, 0, "promote + write");
    net.run_for(Duration::from_secs(2));
    let mut want = d.clone();
    want[5000..5003].copy_from_slice(b"xyz");
    assert_eq!(net.read(&o[0], 22), (0, want.clone()));
    let after = stat(&mut net, &o[0], 23);
    assert_eq!(after.0, before.0, "size unchanged");
    assert!(after.1 > before.1);
    let (acting, _) = net.acting(o[0].pg);
    for &who in &acting {
        let (attr, exists, alloc) = net.shard_state(who, &o[0]);
        assert!(exists && attr.is_none(), "osd.{who}: promoted");
        assert!(alloc > 0, "osd.{who}: data back");
    }
    let (added1, queued) = net.unrefs();
    assert!(added1 > added0, "the promote's rmattr staged U records");
    assert!(
        added1 - added0 <= u64::from(net.k + net.m),
        "at most one per shard"
    );
    assert_eq!(queued, 0, "drained");
    assert!(net.drains_idle());
    assert_eq!(net.master_keys(&n, 24), Some((1, 0)), "one key released");
    assert_eq!(
        net.read(&o[1], 25),
        (0, d.clone()),
        "the other link still serves"
    );
    // delete of the last linked object: U at the stash rename, UNREF removes the master
    let r = net.op(EC_POOL, &o[1].name, 26, vec![OsdOp::delete()]);
    assert_eq!(r.result, 0);
    net.run_for(Duration::from_secs(2));
    let (added2, queued) = net.unrefs();
    assert!(added2 > added1, "the delete staged U records");
    assert_eq!(queued, 0, "drained");
    assert!(net.drains_idle());
    assert_eq!(
        net.master_keys(&n, 27),
        None,
        "the last link removed the master"
    );
    assert_eq!(net.read(&o[1], 28).0, -2);
    assert_eq!(net.read(&o[0], 29), (0, want));
}

/// (f): gating and the classic guard. An OSD of the PG without the EC link bit (it has the stage-A link bit): CONVERT
/// is refused -EOPNOTSUPP before any txn, no shard gets a link, the master keeps nothing active. Once PGs hold links,
/// such a member makes every OSD hold exactly those PGs passive (the PGs without links stay active), until a map gives
/// the member the bit again in a new interval.
#[test]
fn ec_convert_needs_the_ec_link_bit_on_every_member_and_the_guard_holds_linked_pgs() {
    let mut net = Net::new(2, 2);
    let all = net.objects(64, None);
    let a = all[0].clone();
    let (acting, primary) = net.acting(a.pg);
    let lacking = *acting.iter().find(|&&w| w != primary).unwrap();
    let full = net.features[lacking as usize];
    net.features[lacking as usize] = messages::FEATUREMASK_OSD_DEDUP_LINK;
    net.next_map(5);
    let b = all.iter().find(|x| x.pg != a.pg).unwrap().clone();
    let d = content(5, 3 * 8192 + 100);
    let recs = net.sources(&[a.clone(), b.clone()], &d, 1);
    let r = net.dedup(&[&recs[0], &recs[1]], 10);
    // the source refused both CONVERTs -EOPNOTSUPP before any txn: the master keeps the keys pending
    assert_eq!(r, Ok(vec![(dl::DEDUP_PENDING, 0); 2]));
    for x in [&a, &b] {
        let (acting, _) = net.acting(x.pg);
        for who in acting {
            assert!(
                net.shard_state(who, x).0.is_none(),
                "osd.{who} {}: no link",
                x.name
            );
        }
        assert_eq!(net.read(x, 11), (0, d.clone()));
    }
    let n = Net::master(&recs[0]);
    assert_eq!(net.master_keys(&n, 12), Some((0, 2)));
    // the pending resolver RESOLVEs them at the EC sources' primaries: fenced (records deleted), the master goes
    net.run_for(Duration::from_secs(10));
    assert_eq!(net.master_keys(&n, 13), None, "both fenced: master removed");
    for (x, r) in [&a, &b].into_iter().zip(&recs) {
        assert_ne!(
            net.record(x).as_ref(),
            Some(r),
            "{}: fenced record deleted",
            x.name
        );
    }
    // the bit back: link two objects, then the member loses the EC bit again
    net.features[lacking as usize] = full;
    net.next_map(5);
    let d = content(6, 3 * 8192 + 100);
    let (o, _, _) = net.link_two(&d);
    let linked: BTreeSet<PgT> = o.iter().map(|x| x.pg).collect();
    net.features[lacking as usize] = messages::FEATUREMASK_OSD_DEDUP_LINK;
    net.next_map(5);
    for (who, node) in net.n.iter().enumerate() {
        let set = &node.osds[0].pg.set;
        for seed in 0..PGS {
            let pg = PgT::new(EC_POOL as u64, seed);
            assert_eq!(
                set.guard_holds(pg),
                linked.contains(&pg),
                "osd.{who} {pg:?}"
            );
        }
        let parked: BTreeSet<PgT> = set
            .guard_parked()
            .map(|s| s.pgid)
            .filter(|p| p.pool == 1)
            .collect();
        assert_eq!(
            parked, linked,
            "osd.{who}: exactly the PGs with links are held"
        );
    }
    let plain = all.iter().find(|x| !linked.contains(&x.pg)).unwrap();
    net.write(plain, &content(7, 5000), 30);
    // the member restarts with the bit (down, then up in a new interval): the held PGs come back and serve their links
    net.mark_down(lacking);
    net.next_map(5);
    net.features[lacking as usize] = full;
    net.mark_up(lacking);
    net.next_map(30);
    for (who, node) in net.n.iter().enumerate() {
        assert_eq!(node.osds[0].pg.set.guard_parked().count(), 0, "osd.{who}");
    }
    for (i, x) in o.iter().enumerate() {
        assert_eq!(net.read(x, 40 + i as u64), (0, d.clone()), "{}", x.name);
    }
}

/// LINK_HELD on an EC source (adr 4): a `U` record staged by a shard-local unlink that the PG does not hold (a rolled
/// back one) asks the object's acting primary, which still holds the link: the record is dropped, no UNREF.
#[test]
fn ec_unref_record_of_a_link_still_held_is_dropped_without_unref() {
    let mut net = Net::new(2, 2);
    let d = content(8, 3 * 8192 + 100);
    let (o, _, n) = net.link_two(&d);
    let x = &o[0];
    let (acting, primary) = net.acting(x.pg);
    let who = *acting.iter().find(|&&w| w != primary).unwrap();
    let spg = net.spg_on(x.pg, who);
    let h = Hobject::new(x.name.as_bytes(), SnapId::NOSNAP, x.hash, EC_POOL, b"");
    let (added0, _) = net.unrefs();
    net.n[who as usize].osds[0].pg.store.with_store(|st| {
        let mut t = store::obj::OTxn::new();
        t.unref = true;
        t.push(store::obj::TOp::RmAttr {
            cid: storeadapt::pg_coll(spg),
            oid: storeadapt::gh(spg, &h),
            name: dl::LINK_ATTR.to_vec().into(),
        });
        st.commit(&store::Mounting::for_tests(), &t).unwrap();
    });
    net.run_for(Duration::from_secs(5));
    let (added, queued) = net.unrefs();
    assert_eq!(added, added0 + 1, "one U record");
    assert_eq!(queued, 0, "dropped");
    assert!(net.drains_idle());
    assert_eq!(net.master_keys(&n, 20), Some((2, 0)), "no UNREF");
    assert_eq!(net.read(x, 21), (0, d));
}

impl Net {
    /// `f` on the store collection and object of master `n` on every member of its tier PG.
    pub(super) fn on_master<T>(
        &self,
        n: &str,
        f: impl Fn(
            &mut store::obj::Store<store::dev::SimDev, store::dev::SimClock>,
            denc::types::CollT,
            denc::types::Ghobject,
        ) -> T,
    ) -> Vec<T> {
        let map = self.osdmap();
        let raw = map
            .object_to_raw_pg(TIER, n.as_bytes(), b"", b"", -1)
            .unwrap();
        let pg = map.pool(TIER).unwrap().raw_pg_to_pg(raw);
        let spg = SpgT {
            pgid: pg,
            shard: ShardId::NO_SHARD,
        };
        let h = Hobject::new(n.as_bytes(), SnapId::NOSNAP, raw.seed, TIER, b"");
        let (acting, _) = self.acting(pg);
        acting
            .iter()
            .map(|&who| {
                self.n[who as usize].osds[0]
                    .pg
                    .store
                    .with_store(|st| f(st, storeadapt::pg_coll(spg), storeadapt::gh(spg, &h)))
            })
            .collect()
    }
}

/// (g): an `ecsha256` master records the user pool's geometry (`dedup_ecp` = k, stripe unit) at creation; a master whose
/// geometry differs from the source pool's refuses the source -EINVAL (nothing linked, the existing links stay).
#[test]
fn ec_master_with_another_geometry_refuses_sources_einval() {
    let mut net = Net::new(2, 2);
    let d = content(10, 3 * 8192 + 100);
    let (o, _, n) = net.link_two(&d);
    let ecp =
        |st: &mut store::obj::Store<_, _>, c, g| st.getattr(&c, &g, denc::dedup::ATTR_ECP).unwrap();
    for v in net.on_master(&n, ecp) {
        assert_eq!(v.as_deref(), Some(&denc::dedup::encode_ecp(2, CHUNK)[..]));
    }
    // the master's geometry differs from the pool's (as written by a pool of another stripe unit)
    net.on_master(&n, |st, cid, oid| {
        let mut t = store::obj::OTxn::new();
        t.push(store::obj::TOp::SetAttrs {
            cid,
            oid,
            attrs: vec![(
                denc::dedup::ATTR_ECP.to_vec().into(),
                denc::dedup::encode_ecp(2, 2 * CHUNK).into(),
            )],
        });
        st.commit(&store::Mounting::for_tests(), &t).unwrap();
    });
    let third = net
        .objects(64, None)
        .into_iter()
        .find(|x| o.iter().all(|y| y.name != x.name))
        .unwrap();
    let rec = net.sources(std::slice::from_ref(&third), &d, 20).remove(0);
    assert_eq!(net.dedup(&[&rec], 30), Ok(vec![(dl::DEDUP_REFUSED, -22)]));
    let (acting, _) = net.acting(third.pg);
    for who in acting {
        assert!(
            net.shard_state(who, &third).0.is_none(),
            "osd.{who}: not linked"
        );
    }
    assert_eq!(net.master_keys(&n, 31), Some((2, 0)));
    assert_eq!(net.read(&o[0], 32), (0, d));
}

/// Peak resident set of this process since the last [`reset_peak_rss`] (`VmHWM`, bytes; 0 where unknown).
fn peak_rss() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .and_then(|l| l.split_whitespace().nth(1)?.parse::<u64>().ok())
        })
        .map_or(0, |kb| kb << 10)
}

fn reset_peak_rss() {
    let _ = std::fs::write("/proc/self/clear_refs", "5");
}

/// (h): a source of the largest linkable size (64 MiB) links and promotes on EC: the 64 MiB EC write (client write,
/// promote overwrite) passes the EC write path's per-op limits and the ingress pools; the promote holds `S * (k + m) /
/// k` of the copy budget. Prints the time and the process's peak RSS growth of the promote (adr open question; run
/// alone with `--nocapture`: other tests share the process).
#[test]
fn ec_promote_of_a_64_mib_linked_object() {
    let mut net = Net::with(2, 2, 1 << 15);
    let size = opwire::dedup_link::DEDUP_MAX_OBJECT as usize;
    let d = content(11, size);
    let t = std::time::Instant::now();
    let (o, _, n) = net.link_two(&d);
    eprintln!(
        "ec64: write + scrub + link of two 64 MiB sources: {:?}",
        t.elapsed()
    );
    assert!(net.read(&o[0], 20).1 == d, "linked read");
    let media = |net: &Net| -> u64 { net.n.iter().map(|n| n.disk.stats().write_lbas << 12).sum() };
    let m0 = media(&net);
    reset_peak_rss();
    let rss0 = peak_rss();
    let t = std::time::Instant::now();
    let r = net.op(
        EC_POOL,
        &o[0].name,
        21,
        vec![OsdOp::write(size as u64 - 3, b"xyz".to_vec())],
    );
    assert_eq!(r.result, 0, "promote + write");
    let took = t.elapsed();
    let peak = peak_rss().saturating_sub(rss0);
    eprintln!(
        "ec64: promote of 64 MiB (k 2 m 2): {took:?}, peak RSS growth {} MiB incl. {} MiB written to the simulated \
         media (copy budget hold {} MiB)",
        peak >> 20,
        (media(&net) - m0) >> 20,
        (size as u64 * 4 / 2) >> 20
    );
    let mut want = d.clone();
    want[size - 3..].copy_from_slice(b"xyz");
    assert!(net.read(&o[0], 22).1 == want, "promoted data + write");
    let (acting, _) = net.acting(o[0].pg);
    for who in acting {
        assert!(
            net.shard_state(who, &o[0]).0.is_none(),
            "osd.{who}: promoted"
        );
    }
    net.run_for(Duration::from_secs(2));
    assert_eq!(net.master_keys(&n, 23), Some((1, 0)));
}

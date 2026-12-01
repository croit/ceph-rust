// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Qualification matrices of EC source linking on the simulated cluster (adr 0777-ec-dedup-source-linking,
//! Consequences), k2m2 and k4m2, object sizes with zero-size shards, one stripe and several stripes:
//! - divergence: CONVERT, promote and delete of a linked object (rule P before / after) applied on exactly a subset of
//!   the k+m shards (every subset) before the primary dies: every shard ends with the full old or the full new object,
//!   the link sits exactly on the Z+ shards, a link is punched iff no entry of it is above the shard's crt, decode
//!   reads return the expected bytes;
//! - PG split and merge with punched and not yet punched links;
//! - mark-lost of the OSDs that took acknowledged CONVERT / promote / delete (rolled back entirely, or unfound);
//! - recovery and backfill of links interrupted by repeated kills of the target;
//! - deep scrub of injected link damage (exact inconsistency, repair).
//!
//! Deep scrub is clean after every scenario.
mod common;
use common::*;
use ecback::{Backend, Geo};

const POOL: u64 = 1;
const C: u64 = 4096;
const LINK: &str = "dedup_link";

/// Pool geometry (optimized EC, identity chunk mapping: acting position = raw shard).
#[derive(Clone, Copy, Debug)]
struct G {
    k: u64,
    m: u64,
}

const K2M2: G = G { k: 2, m: 2 };
const K4M2: G = G { k: 4, m: 2 };

impl G {
    fn n(self) -> u64 {
        self.k + self.m
    }
    /// Logical sizes: zero-size shards (one and k-1 of them), one stripe, several stripes.
    fn sizes(self) -> Vec<u64> {
        vec![
            C / 2,
            C + 100,
            self.k * C - 100,
            2 * self.k * C + 3 * C + 100,
        ]
    }
    fn ss(self, size: u64, raw: u64) -> u64 {
        ec::geom::opt_shard_size(size, self.k * C, C, self.k as u32, raw as u32)
    }
    /// Expected shard files of `data` (index = raw shard).
    fn shards(self, data: &[u8]) -> Vec<Vec<u8>> {
        let be = Backend::from_parts(
            "isa",
            "reed_sol_van",
            (self.k as u32, self.m as u32),
            ((self.k * C) as u32, C as u32),
            (0..self.n() as u32).collect(),
            true,
        )
        .unwrap();
        let g = Geo { k: self.k, c: be.c };
        let n = data.len() as u64;
        let plen = g.shard_size(n, 0) as usize;
        let mut cols: Vec<Vec<u8>> = (0..be.k)
            .map(|r| {
                (0..plen)
                    .map(|so| {
                        data.get(g.shard_to_ro(r, so as u64) as usize)
                            .copied()
                            .unwrap_or(0)
                    })
                    .collect()
            })
            .collect();
        let mut padded = data.to_vec();
        padded.resize(plen.div_ceil(be.c as usize) * be.s as usize, 0);
        let enc = be.encode_stripes(&padded);
        for j in 0..be.m {
            cols.push(enc[be.k + j][..plen].to_vec());
        }
        for (r, c) in cols.iter_mut().enumerate() {
            c.truncate(g.shard_size(n, r) as usize);
        }
        cols
    }
}

fn cluster(seed: u64, g: G) -> Sim {
    cluster_n(seed, g, g.n() as i32 + 1)
}

fn cluster_n(seed: u64, g: G, osds: i32) -> Sim {
    cluster_log(seed, g, osds, 4)
}

/// `min_log`: log entries kept (4: trimmed soon, a returning shard is backfilled).
fn cluster_log(seed: u64, g: G, osds: i32, min_log: u64) -> Sim {
    let mut s = Sim::new(seed);
    for o in 0..osds {
        s.add_osd_cfg(o, |c| {
            c.ec_enable = ec::EcEnable::All;
            c.ec_enable_optimized = ec::EcEnable::All;
            c.ec_primary = true;
            c.ec_opt_primary = true;
            c.min_pg_log_entries = min_log;
            c.pg_log_trim_min = 1;
            c.pg_log_trim_max = 30;
        });
    }
    s.run_for(50 * MS);
    s.new_epoch(|m| {
        for o in 0..osds {
            m.features.insert(
                o,
                messages::link_feature_mask(true) | messages::link_feature_mask(false),
            );
        }
    });
    s.create_pool_ec_opt(POOL, g.k as u32, g.m as u32, C as u32, true, 1);
    s.run_for(2000 * MS);
    s.run_until(60_000 * MS, "ec pool clean", |s| s.pool_clean(POOL));
    s
}

fn pg() -> denc::types::PgT {
    denc::types::PgT::new(POOL, 0)
}

fn active(s: &Sim) -> bool {
    let lead = s.lead_spg(POOL, 0);
    let acting = s.acting_of(pg());
    s.pg(s.primary_of(pg()), lead)
        .is_some_and(|p| p.is_primary() && p.is_active() && p.acting() == acting.as_slice())
}

fn settle(s: &mut Sim) {
    s.run_until(120_000 * MS, "pool clean", |s| s.pool_clean(POOL));
    s.run_for(1000 * MS);
}

fn payload(seed: u64, len: u64) -> Vec<u8> {
    (0..len)
        .map(|j| (((j * 7) + seed * 13) % 251) as u8 | 1)
        .collect()
}

fn link_val() -> Vec<u8> {
    vec![0x4c; 40]
}

/// PG seed of `name` at the current pg_num.
fn seed_of(s: &Sim, name: &str) -> u32 {
    s.named_seed(POOL, name)
}

fn submit(s: &mut Sim, name: &str, ops: &[EcOp], size: Option<u64>) -> u64 {
    let seed = seed_of(s, name);
    s.write_ops(POOL, seed, name, ops, size).expect("accepted")
}

fn op(s: &mut Sim, name: &str, ops: &[EcOp], size: Option<u64>) {
    let tid = submit(s, name, ops, size);
    let l = s.lead_spg(POOL, seed_of(s, name));
    s.wait_writes(&[tid], l);
}

fn snapset() -> EcOp {
    EcOp::Attr(
        "snapset",
        denc::to_vec(&replwire::SnapSet::default()).unwrap(),
    )
}

fn put(s: &mut Sim, name: &str, d: &[u8]) {
    op(
        s,
        name,
        &[
            EcOp::Touch,
            EcOp::Write(0, d.to_vec()),
            EcOp::Attr("_u", b"user".to_vec()),
            snapset(),
        ],
        Some(d.len() as u64),
    );
}

/// A write of another object: every shard's crt advances past what is acked.
fn advance(s: &mut Sim, tag: u64) {
    op(
        s,
        &format!("adv{tag}"),
        &[EcOp::Touch, EcOp::Write(0, payload(tag, 3 * C)), snapset()],
        Some(3 * C),
    );
    s.run_for(500 * MS);
}

fn raw_of(s: &Sim, osd: i32) -> u64 {
    s.spg_on(osd, POOL, 0).shard.0 as u64
}

fn shard_obj(s: &Sim, osd: i32, name: &str) -> Option<peering::store::MemObj> {
    let spg = s.spg_on(osd, POOL, seed_of(s, name));
    s.nodes[&osd].store.objects(spg).remove(&hobj(POOL, name))
}

/// Client read through the op-layer interface (decode read); `Err(2)` = no such object.
fn read_ec(s: &mut Sim, name: &str, len: u64) -> Result<Vec<u8>, i32> {
    let lead = s.lead_spg(POOL, seed_of(s, name));
    let osd = s.primary_of(lead.pgid);
    let h = hobj(POOL, name);
    let mut ready = false;
    for _ in 0..4000 {
        s.call(osd, |set, now, store| {
            let (r, acts) = set
                .with_pg(now, lead, store, |pg| {
                    pg.ec_wait(&h, 0, len, store).is_ok_and(|w| w.is_none())
                })
                .expect("pg");
            ready = r;
            acts
        });
        if ready {
            break;
        }
        s.run_for(2 * MS);
    }
    assert!(ready, "read of {name} never ready");
    let pg = s.pg(osd, lead).unwrap();
    let size = peering::PgStoreOps::reads_refusable(&s.nodes[&osd].store, || {
        pg.ec_obj_size(&h, &s.nodes[&osd].store)
    })
    .expect("resident")
    .unwrap()
    .ok_or(2)?;
    let r = pg.ec_cache_read(&h, 0, len, size);
    s.ec_ops_ran(osd);
    r
}

fn request_scrub(s: &mut Sim, seed: u32, deep: bool, repair: bool) -> u64 {
    let lead = s.lead_spg(POOL, seed);
    let prim = s.primary_of(lead.pgid);
    let n = s.pg(prim, lead).unwrap().scrub_counts().0;
    s.call(prim, |set, now, st| {
        set.request_scrub(now, lead, deep, repair, st)
    });
    n
}

/// Deep scrub of PG `seed` to its end on a clean PG: no error, no inconsistent object.
fn deep_scrub_clean(s: &mut Sim, seed: u32, ctx: &str) {
    let lead = s.lead_spg(POOL, seed);
    let prim = s.primary_of(lead.pgid);
    let n = request_scrub(s, seed, true, false);
    s.run_until(60_000 * MS, "scrub finished", move |s| {
        let p = s.pg(prim, lead).unwrap();
        p.scrub_counts().0 > n && !p.scrub_running() && p.is_clean()
    });
    s.run_for(300 * MS);
    let p = s.pg(prim, lead).unwrap();
    let e = p.info().stats.stats.sum.num_scrub_errors;
    let bad = p.scrub_inconsistent().to_vec();
    assert_eq!((e, bad.len()), (0, 0), "{ctx}: deep scrub {bad:?}");
}

/// The operation that diverges.
#[derive(Clone, Copy, Debug)]
enum Op {
    /// CONVERT of a plain object.
    Convert,
    /// Promote of a linked object, rule P ran before (`punched`) or not.
    Promote { punched: bool },
    /// Delete of a linked object.
    Delete { punched: bool },
}

impl Op {
    fn all() -> [Op; 5] {
        [
            Op::Convert,
            Op::Promote { punched: false },
            Op::Promote { punched: true },
            Op::Delete { punched: false },
            Op::Delete { punched: true },
        ]
    }
    fn linked_before(self) -> bool {
        !matches!(self, Op::Convert)
    }
}

/// What a shard holds after the scenario, relative to its state before the op.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Is {
    Old,
    New,
    /// Both (a zero-size shard of an attrs-only change: not distinguishable).
    Either,
}

/// Attrs without the object info (`_`: rewritten with the shard version on nonprimary shards).
fn attrs_no_oi(o: &peering::store::MemObj) -> std::collections::BTreeMap<Vec<u8>, Vec<u8>> {
    let mut a = o.xattrs.clone();
    a.remove(b"_".as_slice());
    a
}

fn hole(o: &peering::store::MemObj, n: usize) -> bool {
    o.data.len() == n && o.data.iter().all(|b| *b == 0)
}

struct Case {
    g: G,
    size: u64,
    op: Op,
    /// acting positions (= raw shards) that apply the op before the primary dies (bit i = position i)
    applied: u64,
    seed: u64,
}

impl std::fmt::Display for Case {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "k{}m{} S={} {:?} applied={:0w$b} seed={}",
            self.g.k,
            self.g.m,
            self.size,
            self.op,
            self.applied,
            self.seed,
            w = self.g.n() as usize
        )
    }
}

/// Classify the shard object of raw shard `raw` (`now`) against its state before the op (`was`).
fn classify(
    c: &Case,
    raw: u64,
    was: &peering::store::MemObj,
    now: Option<&peering::store::MemObj>,
    d: &[u8],
) -> Option<Is> {
    let n = c.g.ss(c.size, raw) as usize;
    let zplus = n > 0;
    let lv = link_val();
    // the old state: the same attrs (the object info too: a rollback restores it), the old data or, for a linked
    // Z+ shard, the hole rule P leaves
    let old = |o: &peering::store::MemObj| {
        o.xattrs == was.xattrs
            && (o.data == was.data || (c.op.linked_before() && zplus && hole(o, n)))
    };
    let new = |o: &peering::store::MemObj| match c.op {
        Op::Convert => {
            let mut want = attrs_no_oi(was);
            if zplus {
                want.insert(LINK.as_bytes().to_vec(), lv.clone());
            }
            attrs_no_oi(o) == want && (o.data == was.data || (zplus && hole(o, n)))
        }
        Op::Promote { .. } => {
            let mut want = attrs_no_oi(was);
            want.remove(LINK.as_bytes());
            attrs_no_oi(o) == want && o.data == c.g.shards(d)[raw as usize]
        }
        Op::Delete { .. } => false,
    };
    match now {
        None => matches!(c.op, Op::Delete { .. }).then_some(Is::New),
        Some(o) => match (old(o), new(o)) {
            (true, true) => Some(Is::Either),
            (true, false) => Some(Is::Old),
            (false, true) => Some(Is::New),
            (false, false) => None,
        },
    }
}

/// Persisted log of `osd`'s shard: `name` has an entry above the shard's crt.
fn entry_above_crt(s: &Sim, osd: i32, name: &str) -> bool {
    let spg = s.spg_on(osd, POOL, seed_of(s, name));
    let p = &s.nodes[&osd].store.pgs[&spg].p;
    let h = hobj(POOL, name);
    p.log
        .log
        .iter()
        .any(|e| e.soid == h && e.version > p.log.can_rollback_to)
}

/// Runs one case; the outcome (`Is::Old` rolled back, `Is::New` kept).
fn run_case(c: &Case) -> Is {
    let g = c.g;
    let mut s = cluster(c.seed, g);
    let d = payload(c.seed, c.size);
    let by = payload(c.seed + 1, 2 * g.k * C + 7);
    put(&mut s, "a", &d);
    put(&mut s, "by", &by);
    if c.op.linked_before() {
        op(&mut s, "a", &[EcOp::Attr(LINK, link_val())], Some(c.size));
        if let Op::Promote { punched: true } | Op::Delete { punched: true } = c.op {
            advance(&mut s, 1);
        }
    }
    let acting = s.acting_of(pg());
    assert_eq!(acting.len() as u64, g.n());
    let before: Vec<_> = acting
        .iter()
        .map(|o| shard_obj(&s, *o, "a").unwrap())
        .collect();
    for (i, b) in before.iter().enumerate() {
        let n = g.ss(c.size, i as u64) as usize;
        let punched = matches!(
            c.op,
            Op::Promote { punched: true } | Op::Delete { punched: true }
        );
        assert_eq!(
            b.xattrs.contains_key(LINK.as_bytes()),
            c.op.linked_before() && n > 0,
            "{c}: raw {i} link before"
        );
        assert_eq!(
            n > 0 && hole(b, n),
            punched && n > 0,
            "{c}: raw {i} punched before"
        );
    }

    // the op reaches exactly the applied positions: the primary's own txn never commits when it is not one of them
    // (it dies with the commit pending), the other positions are cut off from the primary
    let prim = acting[0];
    if c.applied & 1 == 0 {
        s.pg_commit_hold = Some((prim, s.spg_on(prim, POOL, 0), u64::MAX / 4));
    }
    for (i, o) in acting.iter().enumerate().skip(1) {
        if c.applied & (1 << i) == 0 {
            s.partition(prim, *o);
        }
    }
    let ops: Vec<EcOp> = match c.op {
        Op::Convert => vec![EcOp::Attr(LINK, link_val())],
        Op::Promote { .. } => vec![EcOp::Write(0, d.clone()), EcOp::RmAttr(LINK)],
        Op::Delete { .. } => vec![EcOp::Remove],
    };
    let size = (!matches!(c.op, Op::Delete { .. })).then_some(c.size);
    let tid = submit(&mut s, "a", &ops, size);
    let lead = s.lead_spg(POOL, 0);
    s.run_for(300 * MS);
    for (i, o) in acting.iter().enumerate() {
        let now = shard_obj(&s, *o, "a");
        let changed = now
            .as_ref()
            .is_none_or(|n| n.xattrs != before[i].xattrs || n.data != before[i].data);
        let applied = c.applied & (1 << i) != 0;
        if !applied {
            assert!(!changed, "{c}: raw {i} did not apply the op");
        } else if g.ss(c.size, i as u64) > 0 || matches!(c.op, Op::Delete { .. }) {
            assert!(changed, "{c}: raw {i} applied the op");
        }
    }
    // shards outside the written set (zero-size shards of an attrs-only or partial write) get no sub-write
    let written: u64 = (0..g.n())
        .filter(|i| g.ss(c.size, *i) > 0 || matches!(c.op, Op::Delete { .. }))
        .fold(0, |w, i| w | 1 << i);
    let acked = s.is_acked(lead, tid);
    assert_eq!(
        acked,
        c.applied & written == written,
        "{c}: acked iff every written shard applied"
    );

    // the interval change: the primary dies (with whatever it did not commit), the rest peer, it comes back
    s.kill(prim);
    s.pg_commit_hold = None;
    let e0 = s.epoch();
    s.run_until(30_000 * MS, "primary marked down", |s| s.epoch() > e0);
    s.heal();
    s.run_until(60_000 * MS, "active without it", active);
    s.restart(prim);
    settle(&mut s);
    assert_eq!(s.acting_of(pg()), acting, "{c}");

    // every shard the full old or the full new object
    let mut seen = Vec::new();
    for (i, o) in acting.iter().enumerate() {
        let now = shard_obj(&s, *o, "a");
        let raw = raw_of(&s, *o);
        assert_eq!(raw, i as u64);
        let is = classify(c, raw, &before[i], now.as_ref(), &d)
            .unwrap_or_else(|| panic!("{c}: raw {i} mixed: {now:?} was {:?}", before[i]));
        seen.push(is);
    }
    let outcome = if seen.contains(&Is::New) {
        Is::New
    } else {
        Is::Old
    };
    assert!(
        seen.iter().all(|i| *i == outcome || *i == Is::Either),
        "{c}: mixed outcome {seen:?}"
    );
    if acked {
        assert_eq!(outcome, Is::New, "{c}: an acked op stays");
    }
    let linked = match (c.op, outcome) {
        (Op::Convert, Is::New) => true,
        (Op::Convert, _) => false,
        (_, Is::New) => false,
        _ => true,
    };
    let exists = !matches!((c.op, outcome), (Op::Delete { .. }, Is::New));

    // link on exactly the Z+ shards; punched iff no entry of it above the shard's crt
    if exists {
        for (i, o) in acting.iter().enumerate() {
            let n = g.ss(c.size, i as u64) as usize;
            let ob = shard_obj(&s, *o, "a").unwrap();
            assert_eq!(
                ob.xattrs.get(LINK.as_bytes()),
                (linked && n > 0).then(link_val).as_ref(),
                "{c}: raw {i} link"
            );
            if linked && n > 0 {
                let above = entry_above_crt(&s, *o, "a");
                assert_eq!(
                    hole(&ob, n),
                    !above,
                    "{c}: raw {i} punched iff no entry above crt (above: {above})"
                );
            }
        }
    }
    // one more crt advance: a linked object is punched everywhere
    advance(&mut s, 2);
    for (i, o) in acting.iter().enumerate() {
        let n = g.ss(c.size, i as u64) as usize;
        let ob = shard_obj(&s, *o, "a");
        match (exists, linked) {
            (false, _) => assert!(ob.is_none(), "{c}: raw {i} deleted"),
            (true, true) => assert!(
                n == 0 || hole(ob.as_ref().unwrap(), n),
                "{c}: raw {i} punched"
            ),
            (true, false) => assert!(ob.unwrap().data == g.shards(&d)[i], "{c}: raw {i} data"),
        }
    }
    // nothing readable lost: a plain object decodes to its bytes; a link reads through the master (content `d`,
    // not modelled), the bystander decodes
    if !exists {
        assert_eq!(read_ec(&mut s, "a", c.size), Err(2), "{c}");
    } else if !linked {
        assert_eq!(read_ec(&mut s, "a", c.size).as_deref(), Ok(&d[..]), "{c}");
    }
    assert_eq!(
        read_ec(&mut s, "by", by.len() as u64).as_deref(),
        Ok(&by[..]),
        "{c}"
    );
    deep_scrub_clean(&mut s, 0, &c.to_string());
    s.assert_ec_persisted_consistent();
    outcome
}

/// Every non-empty subset of the k+m positions.
fn subsets(g: G) -> impl Iterator<Item = u64> {
    1..(1u64 << g.n())
}

fn matrix(g: G, op: Op) -> usize {
    let (mut n, mut kept) = (0, 0);
    for (si, size) in g.sizes().into_iter().enumerate() {
        for applied in subsets(g) {
            let c = Case {
                g,
                size,
                op,
                applied,
                seed: 7000 + 100 * si as u64 + applied,
            };
            kept += usize::from(run_case(&c) == Is::New);
            n += 1;
        }
    }
    eprintln!(
        "k{}m{} {op:?}: {n} cases, {kept} kept, {} rolled back",
        g.k,
        g.m,
        n - kept
    );
    n
}

#[test]
fn diverge_k2m2_convert() {
    matrix(K2M2, Op::all()[0]);
}
#[test]
fn diverge_k2m2_promote_unpunched() {
    matrix(K2M2, Op::all()[1]);
}
#[test]
fn diverge_k2m2_promote_punched() {
    matrix(K2M2, Op::all()[2]);
}
#[test]
fn diverge_k2m2_delete_unpunched() {
    matrix(K2M2, Op::all()[3]);
}
#[test]
fn diverge_k2m2_delete_punched() {
    matrix(K2M2, Op::all()[4]);
}
#[test]
fn diverge_k4m2_convert() {
    matrix(K4M2, Op::all()[0]);
}
#[test]
fn diverge_k4m2_promote_unpunched() {
    matrix(K4M2, Op::all()[1]);
}
#[test]
fn diverge_k4m2_promote_punched() {
    matrix(K4M2, Op::all()[2]);
}
#[test]
fn diverge_k4m2_delete_unpunched() {
    matrix(K4M2, Op::all()[3]);
}
#[test]
fn diverge_k4m2_delete_punched() {
    matrix(K4M2, Op::all()[4]);
}

// ---- PG split and merge ------------------------------------------------------------------------------------------

/// The acting shards of `name`'s PG hold it linked: the link on every Z+ shard, none on a zero-size shard; data a
/// hole (`punched`) or the encoding of `d`.
fn linked_everywhere(s: &Sim, g: G, name: &str, d: &[u8], punched: bool) {
    let seed = seed_of(s, name);
    let want = g.shards(d);
    for osd in s.acting_of(denc::types::PgT::new(POOL, seed)) {
        let raw = s.spg_on(osd, POOL, seed).shard.0 as u64;
        let o = shard_obj(s, osd, name).unwrap_or_else(|| panic!("osd.{osd} has {name}"));
        let n = g.ss(d.len() as u64, raw) as usize;
        assert_eq!(
            o.xattrs.get(LINK.as_bytes()),
            (n > 0).then(link_val).as_ref(),
            "osd.{osd} raw {raw} {name}: link"
        );
        if punched {
            assert!(hole(&o, n), "osd.{osd} raw {raw} {name}: punched");
        } else {
            assert!(
                o.data == want[raw as usize],
                "osd.{osd} raw {raw} {name}: data kept"
            );
        }
    }
}

/// The acting shards of `name`'s PG hold it unlinked with the encoding of `d`.
fn plain_everywhere(s: &Sim, g: G, name: &str, d: &[u8]) {
    let seed = seed_of(s, name);
    let want = g.shards(d);
    for osd in s.acting_of(denc::types::PgT::new(POOL, seed)) {
        let raw = s.spg_on(osd, POOL, seed).shard.0 as usize;
        let o = shard_obj(s, osd, name).unwrap_or_else(|| panic!("osd.{osd} has {name}"));
        assert!(
            !o.xattrs.contains_key(LINK.as_bytes()),
            "osd.{osd} {name}: no link"
        );
        assert!(o.data == want[raw], "osd.{osd} raw {raw} {name}: data");
    }
}

/// A linked object whose shard has an entry above crt is not punched yet (rule P must still run on it), one without
/// is punched.
fn punched_iff_no_entry_above_crt(s: &Sim, g: G, name: &str, size: u64) {
    let seed = seed_of(s, name);
    for osd in s.acting_of(denc::types::PgT::new(POOL, seed)) {
        let raw = s.spg_on(osd, POOL, seed).shard.0 as u64;
        let n = g.ss(size, raw) as usize;
        if n == 0 {
            continue;
        }
        let o = shard_obj(s, osd, name).unwrap();
        let above = entry_above_crt(s, osd, name);
        assert_eq!(
            hole(&o, n),
            !above,
            "osd.{osd} raw {raw} {name}: above crt {above}"
        );
    }
}

/// A write in every PG of the pool: every shard's crt advances past what is acked.
fn advance_all(s: &mut Sim, tag: u64) {
    let n = s.pool_pg_num(POOL);
    for seed in 0..n {
        let name = (0..)
            .map(|j| format!("adv{tag}-{j}"))
            .find(|nm| seed_of(s, nm) == seed)
            .unwrap();
        op(
            s,
            &name,
            &[EcOp::Touch, EcOp::Write(0, payload(tag, 3 * C)), snapset()],
            Some(3 * C),
        );
    }
    s.run_for(500 * MS);
}

fn scrub_all_clean(s: &mut Sim, ctx: &str) {
    for seed in 0..s.pool_pg_num(POOL) {
        deep_scrub_clean(s, seed, &format!("{ctx} pg seed {seed}"));
    }
}

/// CONVERT of `objs`, submitted together: rule P has not run on the newest of them.
fn convert_unpunched<'a>(
    s: &mut Sim,
    g: G,
    objs: impl Iterator<Item = &'a (String, Vec<u8>)> + Clone,
) {
    let tids: Vec<(String, u64)> = objs
        .clone()
        .map(|(n, d)| {
            let t = submit(s, n, &[EcOp::Attr(LINK, link_val())], Some(d.len() as u64));
            (n.clone(), t)
        })
        .collect();
    for (n, t) in tids {
        let l = s.lead_spg(POOL, seed_of(s, &n));
        s.wait_writes(&[t], l);
    }
    // each object: punched iff no entry above crt; the newest ones are not punched yet
    let mut unpunched = 0;
    for (n, d) in objs {
        punched_iff_no_entry_above_crt(s, g, n, d.len() as u64);
        let seed = seed_of(s, n);
        let acting = s.acting_of(denc::types::PgT::new(POOL, seed));
        unpunched += usize::from(acting.iter().any(|o| entry_above_crt(s, *o, n)));
    }
    assert!(unpunched > 0, "some link not punched yet");
}

/// Links punched before a split (`p*`) and linked right before it, rule P not run yet (`u*`): the children keep every
/// link and punch the unpunched ones; a promote in a child; links made right before the merge (`m*`): the merged PG
/// keeps all links and punches them; deep scrub clean after each step.
fn split_merge(g: G, seed: u64) {
    let mut s = cluster(seed, g);
    let sizes = g.sizes();
    let names: Vec<(String, Vec<u8>)> = ["p", "u", "m"]
        .iter()
        .flat_map(|k| (0..8).map(move |i| (*k, i)))
        .map(|(k, i)| {
            let sz = sizes[i % sizes.len()];
            (format!("{k}{i}"), payload(seed + i as u64, sz))
        })
        .collect();
    let group = |k: &'static str| names.iter().filter(move |(n, _)| n.starts_with(k));
    for (n, d) in &names {
        put(&mut s, n, d);
    }
    for (n, d) in group("p") {
        op(
            &mut s,
            n,
            &[EcOp::Attr(LINK, link_val())],
            Some(d.len() as u64),
        );
    }
    advance_all(&mut s, 1);
    for (n, d) in group("p") {
        linked_everywhere(&s, g, n, d, true);
    }
    convert_unpunched(&mut s, g, group("u"));

    // split 1 -> 2 (pgp_num stays 1: the child sits on the parent's OSDs and shards)
    s.set_pg_num(POOL, 2);
    settle(&mut s);
    let seeds: std::collections::BTreeSet<u32> =
        names.iter().map(|(n, _)| seed_of(&s, n)).collect();
    assert_eq!(seeds.len(), 2, "objects in both children");
    for (n, d) in group("p").chain(group("u")) {
        punched_iff_no_entry_above_crt(&s, g, n, d.len() as u64);
    }
    advance_all(&mut s, 2);
    for (n, d) in group("p").chain(group("u")) {
        linked_everywhere(&s, g, n, d, true);
    }
    for (n, d) in group("m") {
        plain_everywhere(&s, g, n, d);
        assert_eq!(read_ec(&mut s, n, d.len() as u64).as_deref(), Ok(&d[..]));
    }
    scrub_all_clean(&mut s, "after split");
    // promote one link of each child
    let mut promoted = Vec::new();
    for sd in 0..2 {
        let (n, d) = group("p")
            .find(|(n, _)| seed_of(&s, n) == sd)
            .unwrap()
            .clone();
        op(
            &mut s,
            &n,
            &[EcOp::Write(0, d.clone()), EcOp::RmAttr(LINK)],
            Some(d.len() as u64),
        );
        plain_everywhere(&s, g, &n, &d);
        promoted.push(n);
    }

    // merge 2 -> 1 with fresh links (rule P not run) in both PGs
    convert_unpunched(&mut s, g, group("m"));
    s.begin_merge(POOL);
    s.run_until(120_000 * MS, "merged", |s| s.pool_pg_num(POOL) == 1);
    settle(&mut s);
    for (n, d) in &names {
        if !promoted.contains(n) {
            punched_iff_no_entry_above_crt(&s, g, n, d.len() as u64);
        }
    }
    advance_all(&mut s, 3);
    for (n, d) in &names {
        if promoted.contains(n) {
            plain_everywhere(&s, g, n, d);
            assert_eq!(read_ec(&mut s, n, d.len() as u64).as_deref(), Ok(&d[..]));
        } else {
            linked_everywhere(&s, g, n, d, true);
        }
    }
    scrub_all_clean(&mut s, "after merge");
    s.assert_ec_persisted_consistent();
}

#[test]
fn split_merge_k2m2() {
    for seed in [8100, 8101, 8102] {
        split_merge(K2M2, seed);
    }
}

#[test]
fn split_merge_k4m2() {
    for seed in [8200, 8201, 8202] {
        split_merge(K4M2, seed);
    }
}

// ---- mark-lost -----------------------------------------------------------------------------------------------------

fn lose(s: &mut Sim, osd: i32) {
    s.new_epoch(|m| {
        let e = m.epoch;
        m.osds.get_mut(&osd).unwrap().lost_at = e;
    });
}

/// `mark_unfound_lost delete` on the primary of PG 0, answered.
fn mark_unfound_deleted(s: &mut Sim) {
    let lead = s.lead_spg(POOL, 0);
    let prim = s.primary_of(pg());
    let mut out = None;
    s.call(prim, |set, now, store| {
        let (r, acts) = set.mark_unfound_lost(now, lead, peering::LostMode::Delete, store);
        out = r;
        acts
    });
    match out.expect("pg exists") {
        peering::LostReply::Later(tid) => {
            s.run_until(30_000 * MS, "marking answered", |s| {
                s.lost_done.iter().any(|(o, d)| *o == prim && d.tid == tid)
            });
            let (_, d) = s
                .lost_done
                .iter()
                .find(|(o, d)| *o == prim && d.tid == tid)
                .unwrap();
            assert!(d.result.is_ok(), "{:?}", d.result);
        }
        peering::LostReply::Now(r) => assert!(r.is_ok(), "{r:?}"),
    }
}

/// The objects of the mark-lost scenarios: `x` plain then CONVERT, `y` linked (punched) then promote, `z` linked
/// (punched) then delete, `w` linked (punched) and untouched; `b` plain bystander.
struct LostObjs {
    x: Vec<u8>,
    y: Vec<u8>,
    z: Vec<u8>,
    w: Vec<u8>,
    b: Vec<u8>,
}

fn lost_setup(s: &mut Sim, g: G, size: u64, seed: u64) -> LostObjs {
    let o = LostObjs {
        x: payload(seed, size),
        y: payload(seed + 1, size),
        z: payload(seed + 2, size),
        w: payload(seed + 3, size),
        b: payload(seed + 4, 2 * g.k * C + 5),
    };
    for (n, d) in [
        ("x", &o.x),
        ("y", &o.y),
        ("z", &o.z),
        ("w", &o.w),
        ("b", &o.b),
    ] {
        put(s, n, d);
    }
    for (n, d) in [("y", &o.y), ("z", &o.z), ("w", &o.w)] {
        op(s, n, &[EcOp::Attr(LINK, link_val())], Some(d.len() as u64));
    }
    advance(s, 1);
    for (n, d) in [("y", &o.y), ("z", &o.z), ("w", &o.w)] {
        linked_everywhere(s, g, n, d, true);
    }
    o
}

/// The acknowledged ops of the lost interval: CONVERT x, promote y, delete z.
fn lost_ops(s: &mut Sim, o: &LostObjs) {
    op(
        s,
        "x",
        &[EcOp::Attr(LINK, link_val())],
        Some(o.x.len() as u64),
    );
    op(
        s,
        "y",
        &[EcOp::Write(0, o.y.clone()), EcOp::RmAttr(LINK)],
        Some(o.y.len() as u64),
    );
    op(s, "z", &[EcOp::Remove], None);
}

/// mark-lost rolls the acknowledged ops back entirely (min_size = k: the k shards that took them are lost, the other
/// m shards of the older interval decide): the CONVERT is gone (a leak at the master), the promote and the delete
/// are undone (the link is back; reads -EIO once the master dropped it, adr 4). Nothing is mixed, the PG goes clean
/// on replacement OSDs and deep scrub is clean.
fn lost_rolls_back(g: G, size: u64, seed: u64) {
    assert_eq!(g.m, g.k, "the m surviving shards decode");
    let osds = (g.n() + g.k) as i32;
    let mut s = cluster_n(seed, g, osds);
    s.new_epoch(|m| m.pools.get_mut(&POOL).unwrap().min_size = g.k as u32);
    settle(&mut s);
    let o = lost_setup(&mut s, g, size, seed);
    let acting = s.acting_of(pg());
    // the parity shards' OSDs stop: the data shards alone take the ops
    for i in g.k..g.n() {
        s.kill(acting[i as usize]);
    }
    let e0 = s.epoch();
    s.run_until(60_000 * MS, "active on the data shards", |s| {
        let lead = s.lead_spg(POOL, 0);
        active(s)
            && s.pg(s.primary_of(pg()), lead)
                .is_some_and(|p| p.last_peering_reset() >= e0)
    });
    lost_ops(&mut s, &o);
    for i in 0..g.k {
        let osd = acting[i as usize];
        s.kill(osd);
        lose(&mut s, osd);
    }
    for i in g.k..g.n() {
        s.restart(acting[i as usize]);
    }
    let spares: Vec<i32> = (0..osds).filter(|o| !acting.contains(o)).collect();
    let mut up = acting.clone();
    up[..g.k as usize].copy_from_slice(&spares[..g.k as usize]);
    s.set_up_override(pg(), up.clone());
    s.run_until(120_000 * MS, "clean on the replacements", |s| {
        s.pool_clean(POOL) && s.acting_of(pg()) == up
    });
    s.run_for(1000 * MS);
    plain_everywhere(&s, g, "x", &o.x);
    assert_eq!(read_ec(&mut s, "x", size).as_deref(), Ok(&o.x[..]));
    for (n, d) in [("y", &o.y), ("z", &o.z), ("w", &o.w)] {
        linked_everywhere(&s, g, n, d, true);
    }
    assert_eq!(
        read_ec(&mut s, "b", o.b.len() as u64).as_deref(),
        Ok(&o.b[..])
    );
    deep_scrub_clean(&mut s, 0, "lost rolls back");
    s.assert_ec_persisted_consistent();
}

/// mark-lost leaves the acknowledged ops on k-1 shards of their interval next to one older shard (min_size lowered to
/// k afterwards, as an operator does): the converted and the promoted object are unfound unless their current shards
/// decode (zero-size shards count) or, for the link, recovery pushed it before the PG went active (unfound accounting
/// counts decodable shards, not links); `mark_unfound_lost delete` removes the unfound ones (the master keeps a key:
/// a leak), the delete stays, the untouched link and the bystander recover; nothing mixed, the PG goes clean,
/// deep scrub clean.
fn lost_unfound(g: G, size: u64, seed: u64) -> (bool, bool) {
    let osds = (g.n() + g.m) as i32;
    let mut s = cluster_n(seed, g, osds);
    let o = lost_setup(&mut s, g, size, seed);
    let acting = s.acting_of(pg());
    let last = acting[g.n() as usize - 1];
    s.kill(last);
    let e0 = s.epoch();
    s.run_until(60_000 * MS, "active without the last shard", |s| {
        let lead = s.lead_spg(POOL, 0);
        active(s)
            && s.pg(s.primary_of(pg()), lead)
                .is_some_and(|p| p.last_peering_reset() >= e0)
    });
    lost_ops(&mut s, &o);
    // the first m shards of the lost interval are lost (k-1 of it survive), the stale last shard returns
    let gone: Vec<i32> = acting[..g.m as usize].to_vec();
    for osd in &gone {
        s.kill(*osd);
        lose(&mut s, *osd);
    }
    s.new_epoch(|m| m.pools.get_mut(&POOL).unwrap().min_size = g.k as u32);
    s.restart(last);
    let spares: Vec<i32> = (0..osds).filter(|o| !acting.contains(o)).collect();
    let mut up = acting.clone();
    up[..gone.len()].copy_from_slice(&spares[..gone.len()]);
    s.set_up_override(pg(), up.clone());
    s.run_until(120_000 * MS, "clean or y unfound", |s| {
        let lead = s.lead_spg(POOL, 0);
        s.pool_clean(POOL) && s.acting_of(pg()) == up
            || s.pg(s.primary_of(pg()), lead)
                .is_some_and(|p| p.state_bits() & pgwire::state::RECOVERY_UNFOUND != 0)
    });
    let lead = s.lead_spg(POOL, 0);
    let unfound: Vec<Vec<u8>> = s
        .pg(s.primary_of(pg()), lead)
        .unwrap()
        .unfound()
        .into_iter()
        .map(|u| u.oid.oid.clone())
        .collect();
    assert!(
        unfound.iter().all(|n| n == b"x" || n == b"y"),
        "{unfound:?}"
    );
    let x_lost = unfound.contains(&b"x".to_vec());
    let y_lost = unfound.contains(&b"y".to_vec());
    if !unfound.is_empty() {
        mark_unfound_deleted(&mut s);
    }
    s.run_until(120_000 * MS, "clean", |s| {
        s.pool_clean(POOL) && s.acting_of(pg()) == up
    });
    s.run_for(1000 * MS);
    advance(&mut s, 2);
    if x_lost {
        assert_eq!(read_ec(&mut s, "x", size), Err(2));
    } else {
        linked_everywhere(&s, g, "x", &o.x, true);
    }
    if y_lost {
        assert_eq!(read_ec(&mut s, "y", size), Err(2));
    } else {
        plain_everywhere(&s, g, "y", &o.y);
        assert_eq!(read_ec(&mut s, "y", size).as_deref(), Ok(&o.y[..]));
    }
    let gone = [("x", x_lost), ("y", y_lost), ("z", true)];
    for n in gone.iter().filter(|g| g.1).map(|g| g.0) {
        for osd in &up {
            assert!(shard_obj(&s, *osd, n).is_none(), "osd.{osd}: {n} gone");
        }
    }
    assert_eq!(read_ec(&mut s, "z", size), Err(2));
    linked_everywhere(&s, g, "w", &o.w, true);
    assert_eq!(
        read_ec(&mut s, "b", o.b.len() as u64).as_deref(),
        Ok(&o.b[..])
    );
    deep_scrub_clean(&mut s, 0, "lost unfound");
    s.assert_ec_persisted_consistent();
    (x_lost, y_lost)
}

#[test]
fn mark_lost_rolls_back_acked_link_ops() {
    for (i, size) in K2M2.sizes().into_iter().enumerate() {
        lost_rolls_back(K2M2, size, 8300 + i as u64);
    }
}

#[test]
fn mark_lost_leaves_acked_link_ops_unfound() {
    for g in [K2M2, K4M2] {
        for (i, size) in g.sizes().into_iter().enumerate() {
            let (x, y) = lost_unfound(g, size, 8400 + 10 * g.k + i as u64);
            eprintln!("k{}m{} S={size}: unfound x {x} y {y}", g.k, g.m);
        }
    }
}

// ---- interval changes during recovery / backfill ---------------------------------------------------------------------

/// Model state of an object.
#[derive(Clone)]
enum St {
    Plain(Vec<u8>),
    Linked(Vec<u8>),
    Gone,
}

fn check_state(s: &mut Sim, g: G, name: &str, st: &St, ctx: &str) {
    match st {
        St::Plain(d) => {
            plain_everywhere(s, g, name, d);
            assert_eq!(
                read_ec(s, name, d.len() as u64).as_deref(),
                Ok(&d[..]),
                "{ctx} {name}"
            );
        }
        St::Linked(d) => linked_everywhere(s, g, name, d, true),
        St::Gone => {
            for osd in s.acting_of(pg()) {
                assert!(
                    shard_obj(s, osd, name).is_none(),
                    "{ctx}: osd.{osd} {name} gone"
                );
            }
            assert_eq!(read_ec(s, name, 1), Err(2), "{ctx} {name}");
        }
    }
}

/// Recovery of `osd`'s shard is under way: a push to it, or (it leads the PG) a recovery read or push it sent.
fn recovering(s: &Sim, osd: i32) -> bool {
    s.captured.iter().any(|(f, t, b)| match b {
        peering::Body::Repl(replwire::ReplMsg::Push(_)) => *t == osd || *f == osd,
        peering::Body::Ec(ecwire::EcMsg::Read(_)) => *f == osd,
        _ => false,
    })
}

/// The OSD of acting position `victim` is down while links are made, promoted and deleted (`backfill`: and while
/// enough other writes trim the log past it); then it returns and is killed again as soon as the first push reaches
/// it, `rounds` times, before it may finish. Every object ends as the model says, deep scrub clean.
fn recover_interrupted(g: G, victim: usize, backfill: bool, rounds: usize, seed: u64) {
    let mut s = cluster_log(seed, g, g.n() as i32 + 1, if backfill { 4 } else { 1000 });
    let sizes = g.sizes();
    let mut model: Vec<(String, St)> = (0..12)
        .map(|i| {
            let d = payload(seed + i as u64, sizes[i % sizes.len()]);
            (format!("r{i}"), St::Plain(d))
        })
        .collect();
    for (n, st) in &mut model {
        let St::Plain(d) = st.clone() else {
            unreachable!()
        };
        put(&mut s, n, &d);
    }
    for (i, (n, st)) in model.iter_mut().enumerate() {
        if i % 2 == 0 {
            let St::Plain(d) = st.clone() else {
                unreachable!()
            };
            op(
                &mut s,
                n,
                &[EcOp::Attr(LINK, link_val())],
                Some(d.len() as u64),
            );
            *st = St::Linked(d);
        }
    }
    advance(&mut s, 1);
    let acting = s.acting_of(pg());
    let vo = acting[victim];
    s.kill(vo);
    let e0 = s.epoch();
    s.run_until(60_000 * MS, "active without the victim", |s| {
        let lead = s.lead_spg(POOL, 0);
        active(s)
            && s.pg(s.primary_of(pg()), lead)
                .is_some_and(|p| p.last_peering_reset() >= e0)
    });
    // while it is down: promote, CONVERT, delete
    for (i, (n, st)) in model.iter_mut().enumerate() {
        match (i % 4, st.clone()) {
            (0, St::Linked(d)) => {
                op(
                    &mut s,
                    n,
                    &[EcOp::Write(0, d.clone()), EcOp::RmAttr(LINK)],
                    Some(d.len() as u64),
                );
                *st = St::Plain(d);
            }
            (1 | 3, St::Plain(d)) => {
                op(
                    &mut s,
                    n,
                    &[EcOp::Attr(LINK, link_val())],
                    Some(d.len() as u64),
                );
                *st = St::Linked(d);
            }
            (2, St::Linked(_)) => {
                op(&mut s, n, &[EcOp::Remove], None);
                *st = St::Gone;
            }
            _ => {}
        }
    }
    if backfill {
        for i in 0..40 {
            op(
                &mut s,
                &format!("f{i}"),
                &[EcOp::Touch, EcOp::Write(0, payload(i, 100)), snapset()],
                Some(100),
            );
        }
    }
    s.run_for(300 * MS);
    let (mut interrupted, mut scans) = (0, 0);
    for _ in 0..rounds {
        s.capture = true;
        s.captured.clear();
        s.restart(vo);
        let mut hit = false;
        for _ in 0..20_000 {
            if recovering(&s, vo) {
                hit = true;
                break;
            }
            if s.pool_clean(POOL) {
                break;
            }
            s.run_for(MS / 4);
        }
        s.capture = false;
        scans += s
            .captured
            .iter()
            .filter(|(_, t, b)| {
                *t == vo && matches!(b, peering::Body::Repl(replwire::ReplMsg::Scan(_)))
            })
            .count();
        if !hit {
            break;
        }
        interrupted += 1;
        s.kill(vo);
        let e0 = s.epoch();
        s.run_until(30_000 * MS, "victim marked down", |s| s.epoch() > e0);
        s.run_for(200 * MS);
    }
    assert!(
        interrupted > 0,
        "recovery to osd.{vo} interrupted at least once"
    );
    assert_eq!(
        scans > 0,
        backfill,
        "backfilled iff the log was trimmed past it"
    );
    eprintln!(
        "k{}m{} victim {victim} backfill {backfill}: interrupted {interrupted}x",
        g.k, g.m
    );
    if !s.nodes[&vo].alive {
        s.restart(vo);
    }
    settle(&mut s);
    assert_eq!(s.acting_of(pg()), acting);
    advance(&mut s, 2);
    let ctx = format!(
        "k{}m{} victim {victim} backfill {backfill} seed {seed}",
        g.k, g.m
    );
    for (n, st) in &model {
        check_state(&mut s, g, n, st, &ctx);
    }
    deep_scrub_clean(&mut s, 0, &ctx);
    s.assert_ec_persisted_consistent();
}

#[test]
fn recovery_interrupted_k2m2() {
    for victim in 0..4 {
        for seed in 0..2 {
            recover_interrupted(K2M2, victim, false, 3, 8500 + 10 * victim as u64 + seed);
        }
    }
}

#[test]
fn backfill_interrupted_k2m2() {
    for victim in 0..4 {
        for seed in 0..2 {
            recover_interrupted(K2M2, victim, true, 3, 8600 + 10 * victim as u64 + seed);
        }
    }
}

#[test]
fn recovery_interrupted_k4m2() {
    for victim in 0..6 {
        recover_interrupted(K4M2, victim, false, 3, 8700 + victim as u64);
        recover_interrupted(K4M2, victim, true, 3, 8800 + victim as u64);
    }
}

// ---- scrub of injected link damage -------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug)]
enum Damage {
    /// The link attr of a linked shard removed.
    Dropped,
    /// The link attr of a linked shard changed.
    Changed,
    /// A link attr on one shard of an unlinked object.
    Stray,
    /// Bytes under a punched link (never read: not an inconsistency).
    BytesUnder,
}

/// Deep scrub (repair) to its end; `(scrub errors, inconsistent objects)`.
fn scrub(s: &mut Sim, repair: bool) -> (i64, Vec<peering::scrubcmp::ObjReport>) {
    let lead = s.lead_spg(POOL, 0);
    let prim = s.primary_of(pg());
    let n = request_scrub(s, 0, true, repair);
    let want = n + if repair { 2 } else { 1 };
    s.run_until(60_000 * MS, "scrub finished", move |s| {
        let p = s.pg(prim, lead).unwrap();
        p.scrub_counts().0 >= want && !p.scrub_running() && p.is_clean()
    });
    s.run_for(300 * MS);
    let p = s.pg(prim, lead).unwrap();
    (
        p.info().stats.stats.sum.num_scrub_errors,
        p.scrub_inconsistent().to_vec(),
    )
}

/// One damage on one Z+ shard: deep scrub reports exactly that shard of that object (or nothing for bytes under a
/// link), repair restores it, the next deep scrub is clean.
fn scrub_damage(g: G, size: u64, raw: usize, dmg: Damage, seed: u64) {
    let mut s = cluster(seed, g);
    let d = payload(seed, size);
    put(&mut s, "a", &d);
    put(&mut s, "by", &payload(seed + 1, 2 * g.k * C + 7));
    let linked = !matches!(dmg, Damage::Stray);
    if linked {
        op(&mut s, "a", &[EcOp::Attr(LINK, link_val())], Some(size));
        advance(&mut s, 1);
        linked_everywhere(&s, g, "a", &d, true);
    }
    deep_scrub_clean(&mut s, 0, "before the damage");
    let osd = s.acting_of(pg())[raw];
    let spg = s.spg_on(osd, POOL, 0);
    let ob = s
        .nodes
        .get_mut(&osd)
        .unwrap()
        .store
        .pgs
        .get_mut(&spg)
        .unwrap()
        .objects
        .get_mut(&hobj(POOL, "a"))
        .unwrap();
    match dmg {
        Damage::Dropped => assert!(ob.xattrs.remove(LINK.as_bytes()).is_some()),
        Damage::Changed => assert!(
            ob.xattrs
                .insert(LINK.as_bytes().to_vec(), vec![0x4d; 40])
                .is_some()
        ),
        Damage::Stray => assert!(
            ob.xattrs
                .insert(LINK.as_bytes().to_vec(), link_val())
                .is_none()
        ),
        Damage::BytesUnder => ob.data.iter_mut().for_each(|b| *b = 0x5a),
    }
    let ctx = format!("k{}m{} S={size} raw {raw} {dmg:?}", g.k, g.m);
    let (e, bad) = scrub(&mut s, false);
    if let Damage::BytesUnder = dmg {
        assert_eq!((e, bad.len()), (0, 0), "{ctx}: {bad:?}");
        return;
    }
    assert_eq!(e, 1, "{ctx}: {bad:?}");
    assert_eq!(bad.len(), 1, "{ctx}: {bad:?}");
    assert_eq!(bad[0].soid, hobj(POOL, "a"), "{ctx}");
    assert_eq!(bad[0].bad_shards(), vec![raw as i32], "{ctx}");
    scrub(&mut s, true);
    if linked {
        linked_everywhere(&s, g, "a", &d, true);
    } else {
        plain_everywhere(&s, g, "a", &d);
    }
    deep_scrub_clean(&mut s, 0, &ctx);
}

#[test]
fn scrub_finds_and_repairs_link_damage() {
    let mut n = 0;
    for g in [K2M2, K4M2] {
        for (si, size) in g.sizes().into_iter().enumerate() {
            for raw in 0..g.n() as usize {
                if g.ss(size, raw as u64) == 0 {
                    continue;
                }
                for (di, dmg) in [
                    Damage::Dropped,
                    Damage::Changed,
                    Damage::Stray,
                    Damage::BytesUnder,
                ]
                .into_iter()
                .enumerate()
                {
                    scrub_damage(
                        g,
                        size,
                        raw,
                        dmg,
                        9000 + 1000 * g.k + 100 * si as u64 + 10 * raw as u64 + di as u64,
                    );
                    n += 1;
                }
            }
        }
    }
    eprintln!("scrub damage: {n} cases");
}

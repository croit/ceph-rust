// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! EC source linking end to end on the simulated cluster (adr 0777-ec-dedup-source-linking; optimized EC k=2 m=2, five
//! OSDs): CONVERT (attrs-only write, as opexec builds it) and the punch of rule P at the next crt advance on every Z+
//! shard, divergent CONVERT and promote (rollback, punch again), promote, recovery of a punched link to a replacement
//! OSD and backfill at equal versions, deep scrub of links and repair of a lost nonprimary link attr. The link-served client
//! read, the direct-read EAGAIN and the `U` records live in opexec / the store (not modelled by this simulator).
mod common;
use common::*;
use ecback::{Backend, Geo};
use peering::Body;
use replwire::ReplMsg;

const POOL: u64 = 1;
const K: u64 = 2;
const M: u64 = 2;
const C: u64 = 4096;
const LINK: &str = "dedup_link";
/// Every shard Z+.
const BIG: u64 = 2 * K * C + 3 * C + 100;
/// Raw 1 (the nonprimary shard) holds no byte.
const SMALL: u64 = C / 2;

fn cluster(seed: u64) -> Sim {
    let mut s = Sim::new(seed);
    for o in 0..5 {
        s.add_osd_cfg(o, |c| {
            c.ec_enable = ec::EcEnable::All;
            c.ec_enable_optimized = ec::EcEnable::All;
            c.ec_primary = true;
            c.ec_opt_primary = true;
            c.min_pg_log_entries = 4;
            c.pg_log_trim_min = 1;
            c.pg_log_trim_max = 30;
        });
    }
    s.run_for(50 * MS);
    // every OSD has the EC link bit (the classic guard never holds a PG with links) and the stage-A bit (EC source
    // fingerprints in deep scrubs)
    s.new_epoch(|m| {
        for o in 0..5 {
            m.features.insert(
                o,
                messages::link_feature_mask(true) | messages::link_feature_mask(false),
            );
        }
    });
    s.create_pool_ec_opt(POOL, K as u32, M as u32, C as u32, true, 1);
    s.run_for(2000 * MS);
    s.run_until(60_000 * MS, "ec pool clean", |s| s.pool_clean(POOL));
    s
}

fn pg() -> denc::types::PgT {
    denc::types::PgT::new(POOL, 0)
}

/// The PG is active on its current primary in the current acting set.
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

fn ss(n: u64, raw: u64) -> u64 {
    ec::geom::opt_shard_size(n, K * C, C, K as u32, raw as u32)
}

/// Expected shard files of `data` (index = raw shard, identity mapping).
fn o_shards(data: &[u8]) -> Vec<Vec<u8>> {
    let be = Backend::from_parts(
        "isa",
        "reed_sol_van",
        (K as u32, M as u32),
        ((K * C) as u32, C as u32),
        (0..(K + M) as u32).collect(),
        true,
    )
    .unwrap();
    let g = Geo { k: K, c: be.c };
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

fn submit(s: &mut Sim, name: &str, ops: &[EcOp], size: u64) -> u64 {
    s.write_ops(POOL, 0, name, ops, Some(size))
        .expect("accepted")
}

fn op(s: &mut Sim, name: &str, ops: &[EcOp], size: u64) {
    let tid = submit(s, name, ops, size);
    let l = s.lead_spg(POOL, 0);
    s.wait_writes(&[tid], l);
}

/// The head's (empty) snapset, as the op layer writes it.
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
        d.len() as u64,
    );
}

/// CONVERT on EC (opexec): the link attr and the object info, no data op.
fn convert_ops() -> Vec<EcOp> {
    vec![EcOp::Attr(LINK, link_val())]
}

/// Promote on EC (opexec): one overwrite of [0, S) with the master's bytes, the link attr removed, size unchanged.
fn promote_ops(d: &[u8]) -> Vec<EcOp> {
    vec![EcOp::Write(0, d.to_vec()), EcOp::RmAttr(LINK)]
}

/// A write of another object: its sub-writes carry the committed version, every shard advances crt past what is acked.
fn advance(s: &mut Sim, tag: u64) {
    op(
        s,
        &format!("adv{tag}"),
        &[
            EcOp::Touch,
            EcOp::Write(0, payload(tag, 2 * K * C)),
            snapset(),
        ],
        2 * K * C,
    );
    s.run_for(500 * MS);
}

fn raw_of(s: &Sim, osd: i32) -> u64 {
    s.spg_on(osd, POOL, 0).shard.0 as u64
}

fn shard_obj(s: &Sim, osd: i32, name: &str) -> Option<peering::store::MemObj> {
    let spg = s.spg_on(osd, POOL, 0);
    s.nodes[&osd].store.objects(spg).remove(&hobj(POOL, name))
}

/// Every acting shard holds `name` (logical `size`) as a punched link: a Z+ shard the attr and one hole of its shard
/// size, a zero-size shard neither attr nor data.
fn punched_everywhere(s: &Sim, name: &str, size: u64) {
    for osd in s.acting_of(pg()) {
        let raw = raw_of(s, osd);
        let o = shard_obj(s, osd, name).unwrap_or_else(|| panic!("osd.{osd} has {name}"));
        let n = ss(size, raw) as usize;
        if n == 0 {
            assert!(o.data.is_empty(), "osd.{osd} raw {raw} {name}: zero-size");
            assert!(
                !o.xattrs.contains_key(LINK.as_bytes()),
                "osd.{osd} raw {raw} {name}: no link on a zero-size shard"
            );
            continue;
        }
        assert_eq!(
            o.xattrs.get(LINK.as_bytes()),
            Some(&link_val()),
            "osd.{osd} raw {raw} {name}: link"
        );
        assert!(
            o.data.len() == n && o.data.iter().all(|b| *b == 0),
            "osd.{osd} raw {raw} {name}: hole of {n} (len {})",
            o.data.len()
        );
    }
}

/// Every acting shard holds `name` unlinked with the encoding of `d`.
fn plain_everywhere(s: &Sim, name: &str, d: &[u8]) {
    let want = o_shards(d);
    for osd in s.acting_of(pg()) {
        let raw = raw_of(s, osd) as usize;
        let o = shard_obj(s, osd, name).unwrap_or_else(|| panic!("osd.{osd} has {name}"));
        assert!(
            !o.xattrs.contains_key(LINK.as_bytes()),
            "osd.{osd} raw {raw} {name}: no link"
        );
        assert!(o.data == want[raw], "osd.{osd} raw {raw} {name}: data");
    }
}

/// No shard data of `name` was read by any sub-read since capture started.
fn no_data_read(s: &Sim, name: &str) {
    let h = hobj(POOL, name);
    for (_, to, b) in &s.captured {
        if let Body::Ec(ecwire::EcMsg::Read(m)) = b {
            assert!(
                !m.op.to_read.contains_key(&h),
                "{name}: data read sent to osd.{to}"
            );
        }
    }
}

fn pushes_to(s: &Sim, to: i32, name: &str) -> Vec<replwire::PushOp> {
    s.captured
        .iter()
        .filter_map(|(_, t, b)| match b {
            Body::Repl(ReplMsg::Push(m)) if *t == to => Some(m.pushes.clone()),
            _ => None,
        })
        .flatten()
        .filter(|o| o.soid == hobj(POOL, name) && o.version != Default::default())
        .collect()
}

/// `ops` on `name` reach the primary and the nonprimary shard only (both parity OSDs cut off from the primary; the
/// link attr is `linked_after` there, unchanged on parity), then the primary dies: the entry is divergent on raw 0 and
/// raw 1. The cluster settles with every OSD back; nothing is pushed (rolled back in place).
fn divergent(s: &mut Sim, name: &str, ops: &[EcOp], size: u64, linked_after: bool) {
    let acting = s.acting_of(pg());
    let prim = acting[0];
    s.partition(prim, acting[2]);
    s.partition(prim, acting[3]);
    submit(s, name, ops, size);
    s.run_for(200 * MS);
    for osd in [prim, acting[1]] {
        let o = shard_obj(s, osd, name).unwrap();
        assert_eq!(
            o.xattrs.contains_key(LINK.as_bytes()),
            linked_after,
            "osd.{osd} applied the entry"
        );
    }
    for osd in [acting[2], acting[3]] {
        let o = shard_obj(s, osd, name).unwrap();
        assert_ne!(
            o.xattrs.contains_key(LINK.as_bytes()),
            linked_after,
            "osd.{osd} did not get the entry"
        );
    }
    s.capture = true;
    s.captured.clear();
    s.kill(prim);
    let e0 = s.epoch();
    s.run_until(30_000 * MS, "primary marked down", |s| s.epoch() > e0);
    s.heal();
    s.run_until(60_000 * MS, "active without it", active);
    s.restart(prim);
    settle(s);
    // rolled back in place: no shard was pushed the object
    for osd in &acting {
        assert!(
            pushes_to(s, *osd, name).is_empty(),
            "{name} pushed to osd.{osd}"
        );
    }
    s.capture = false;
}

fn request_scrub(s: &mut Sim, deep: bool, repair: bool) -> u64 {
    let lead = s.lead_spg(POOL, 0);
    let prim = s.primary_of(pg());
    let n = s.pg(prim, lead).unwrap().scrub_counts().0;
    s.call(prim, |set, now, st| {
        set.request_scrub(now, lead, deep, repair, st)
    });
    n
}

/// Run a scrub to its end on a clean PG; `(scrub errors, inconsistent objects)` after it.
fn scrub(s: &mut Sim, deep: bool, repair: bool) -> (i64, Vec<peering::scrubcmp::ObjReport>) {
    let lead = s.lead_spg(POOL, 0);
    let prim = s.primary_of(pg());
    let n = request_scrub(s, deep, repair);
    // a repair scrub is followed by a verifying one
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

/// Scenario 1: CONVERT, then the next crt advance: every Z+ shard holds the link and one hole of its shard size, the
/// zero-size shard holds neither; nothing is punched before (the CONVERT can still roll back until the advance).
#[test]
fn convert_then_crt_advance_punches_every_z_plus_shard() {
    let mut s = cluster(401);
    let big = payload(1, BIG);
    let small = payload(2, SMALL);
    put(&mut s, "a", &big);
    put(&mut s, "z", &small);
    assert_eq!(ss(SMALL, 1), 0);
    op(&mut s, "a", &convert_ops(), BIG);
    op(&mut s, "z", &convert_ops(), SMALL);
    advance(&mut s, 1);
    punched_everywhere(&s, "a", BIG);
    punched_everywhere(&s, "z", SMALL);
    // the punch was not a write: object info, user attr and size stay
    for osd in s.acting_of(pg()) {
        let raw = raw_of(&s, osd);
        let o = shard_obj(&s, osd, "a").unwrap();
        assert_eq!(o.data.len() as u64, ss(BIG, raw));
        assert_eq!(
            o.xattrs.contains_key(b"_u".as_slice()),
            raw == 0 || raw >= K,
            "osd.{osd} raw {raw}: user attr on primary-capable shards only"
        );
    }
    s.assert_ec_persisted_consistent();
}

/// Scenario 2: A CONVERT on the primary and the nonprimary shard only, the primary dies: the entry rolls back, every
/// shard ends with exactly its old file and attrs (the data was never touched, nothing punched).
#[test]
fn divergent_convert_rolls_back_to_the_old_data() {
    let mut s = cluster(402);
    let big = payload(3, BIG);
    put(&mut s, "a", &big);
    s.run_for(500 * MS);
    let acting = s.acting_of(pg());
    let before: Vec<_> = acting
        .iter()
        .map(|o| shard_obj(&s, *o, "a").unwrap())
        .collect();
    divergent(&mut s, "a", &convert_ops(), BIG, true);
    assert_eq!(s.acting_of(pg()), acting);
    for (osd, b) in acting.iter().zip(&before) {
        let o = shard_obj(&s, *osd, "a").unwrap();
        assert!(o.data == b.data, "osd.{osd}: old data");
        assert_eq!(o.xattrs, b.xattrs, "osd.{osd}: old attrs, no link");
    }
    // later crt advances punch nothing: the object left the candidate set with the rollback
    advance(&mut s, 2);
    plain_everywhere(&s, "a", &big);
}

/// Scenario 3: Promote of a punched link: the master's data on every shard, the link removed everywhere.
#[test]
fn promote_restores_the_data_and_unlinks_every_shard() {
    let mut s = cluster(403);
    let big = payload(4, BIG);
    let small = payload(5, SMALL);
    put(&mut s, "a", &big);
    put(&mut s, "z", &small);
    op(&mut s, "a", &convert_ops(), BIG);
    op(&mut s, "z", &convert_ops(), SMALL);
    advance(&mut s, 1);
    punched_everywhere(&s, "a", BIG);
    op(&mut s, "a", &promote_ops(&big), BIG);
    op(&mut s, "z", &promote_ops(&small), SMALL);
    plain_everywhere(&s, "a", &big);
    plain_everywhere(&s, "z", &small);
    // no punch afterwards
    advance(&mut s, 2);
    plain_everywhere(&s, "a", &big);
    s.assert_ec_persisted_consistent();
}

/// Scenario 3b: A promote on the primary and the nonprimary shard only, the primary dies: the rollback restores the
/// link and the stashed bytes, and rule P punches the restored link at the rewind.
fn divergent_promote(seed: u64, punched_before: bool) {
    let mut s = cluster(seed);
    let big = payload(6, BIG);
    put(&mut s, "a", &big);
    op(&mut s, "a", &convert_ops(), BIG);
    if punched_before {
        advance(&mut s, 1);
        punched_everywhere(&s, "a", BIG);
    } else {
        // nothing moved crt past the CONVERT yet: the promote's sub-writes do (the punch of that txn finds no link
        // after the promote), its stash takes the old data
        for osd in s.acting_of(pg()) {
            assert!(
                shard_obj(&s, osd, "a")
                    .unwrap()
                    .data
                    .iter()
                    .any(|b| *b != 0),
                "osd.{osd}: not punched yet"
            );
        }
    }
    divergent(&mut s, "a", &promote_ops(&big), BIG, false);
    punched_everywhere(&s, "a", BIG);
    s.assert_ec_persisted_consistent();
}

#[test]
fn divergent_promote_before_the_punch_restores_the_link_and_punches() {
    divergent_promote(404, false);
}

#[test]
fn divergent_promote_after_the_punch_restores_the_punched_link() {
    divergent_promote(408, true);
}

/// Scenario 4: A punched link is recovered to the OSD that replaces the nonprimary shard's OSD: no shard data read, the
/// target holds the link and one hole; shallow and deep scrubs are clean afterwards.
#[test]
fn a_replacement_osd_gets_a_punched_link_without_reading() {
    let mut s = cluster(405);
    let big = payload(7, BIG);
    let small = payload(8, SMALL);
    put(&mut s, "a", &big);
    put(&mut s, "z", &small);
    op(&mut s, "a", &convert_ops(), BIG);
    op(&mut s, "z", &convert_ops(), SMALL);
    advance(&mut s, 1);
    let acting = s.acting_of(pg());
    let spare = (0..5).find(|o| !acting.contains(o)).unwrap();
    let mut up = acting.clone();
    up[1] = spare;
    s.capture = true;
    s.captured.clear();
    s.set_up_override(pg(), up.clone());
    s.run_until(120_000 * MS, "clean on the new set", |s| {
        s.pool_clean(POOL) && s.acting_of(pg()) == up
    });
    s.run_for(1000 * MS);
    no_data_read(&s, "a");
    no_data_read(&s, "z");
    let ps = pushes_to(&s, spare, "a");
    assert!(!ps.is_empty(), "a pushed to osd.{spare}");
    assert!(
        ps.iter()
            .all(|p| p.data.is_empty() && p.data_included.is_empty()),
        "{ps:?}"
    );
    punched_everywhere(&s, "a", BIG);
    punched_everywhere(&s, "z", SMALL);
    assert_eq!(scrub(&mut s, false, false).0, 0);
    let (e, bad) = scrub(&mut s, true, false);
    assert_eq!((e, bad.len()), (0, 0), "{bad:?}");
}

/// Scenario 4b: Backfill at equal versions (logs trimmed past a parity shard that holds the punched link already): the
/// link is pushed anyway, without data, and the target ends punched; scrub clean.
#[test]
fn backfill_at_equal_versions_keeps_a_punched_link() {
    let mut s = cluster(406);
    let big = payload(9, BIG);
    put(&mut s, "a", &big);
    op(&mut s, "a", &convert_ops(), BIG);
    advance(&mut s, 1);
    punched_everywhere(&s, "a", BIG);
    let acting = s.acting_of(pg());
    let victim = acting[3];
    s.kill(victim);
    s.run_until(60_000 * MS, "active without it", active);
    for i in 0..40 {
        op(
            &mut s,
            &format!("f{i}"),
            &[EcOp::Touch, EcOp::Write(0, payload(i, 100)), snapset()],
            100,
        );
    }
    s.run_for(300 * MS);
    s.capture = true;
    s.captured.clear();
    s.restart(victim);
    settle(&mut s);
    assert!(
        s.captured
            .iter()
            .any(|(_, t, b)| *t == victim && matches!(b, Body::Repl(ReplMsg::Scan(_)))),
        "backfilled, not log-recovered"
    );
    no_data_read(&s, "a");
    let pushes = pushes_to(&s, victim, "a");
    assert_eq!(pushes.len(), 1, "{pushes:?}");
    assert!(pushes[0].data.is_empty() && pushes[0].data_included.is_empty());
    punched_everywhere(&s, "a", BIG);
    let (e, bad) = scrub(&mut s, true, false);
    assert_eq!((e, bad.len()), (0, 0), "{bad:?}");
}

/// Scenario 4c: Deep scrub of a linked object is clean; the nonprimary shard loses the link attr: one inconsistency on
/// that shard, repaired by a link push (attr back, one hole), clean again.
#[test]
fn a_lost_nonprimary_link_attr_is_found_and_repaired() {
    let mut s = cluster(407);
    let big = payload(10, BIG);
    put(&mut s, "a", &big);
    op(&mut s, "a", &convert_ops(), BIG);
    advance(&mut s, 1);
    let (e, bad) = scrub(&mut s, true, false);
    assert_eq!((e, bad.len()), (0, 0), "{bad:?}");
    let np = s.acting_of(pg())[1];
    let spg = s.spg_on(np, POOL, 0);
    let removed = s
        .nodes
        .get_mut(&np)
        .unwrap()
        .store
        .pgs
        .get_mut(&spg)
        .unwrap()
        .objects
        .get_mut(&hobj(POOL, "a"))
        .unwrap()
        .xattrs
        .remove(LINK.as_bytes());
    assert!(removed.is_some());
    let (e, bad) = scrub(&mut s, true, false);
    assert_eq!(e, 1);
    assert_eq!(bad.len(), 1, "{bad:?}");
    assert_eq!(bad[0].soid, hobj(POOL, "a"));
    assert_eq!(bad[0].bad_shards(), vec![1], "the nonprimary shard");
    let prim = s.primary_of(pg());
    let lead = s.lead_spg(POOL, 0);
    assert!(
        s.pg(prim, lead)
            .unwrap()
            .state_string()
            .contains("inconsistent")
    );
    s.capture = true;
    s.captured.clear();
    scrub(&mut s, true, true);
    no_data_read(&s, "a");
    punched_everywhere(&s, "a", BIG);
    let (e, bad) = scrub(&mut s, true, false);
    assert_eq!((e, bad.len()), (0, 0), "{bad:?}");
    assert!(
        !s.pg(prim, lead)
            .unwrap()
            .state_string()
            .contains("inconsistent")
    );
}

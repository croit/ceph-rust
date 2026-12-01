// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Recovery / backfill pushes of EC dedup links (adr 0777-ec-dedup-source-linking 6, optimized EC k=4 m=2): no shard
//! data is read or decoded; every Z+ target gets one hole of its shard size, primary-capable targets all attrs,
//! nonprimary targets `_` and `dedup_link`, zero-size shards no link; an unlinked push over a linked shard drops the
//! link; backfill sends a link at equal versions as a punch-only push.
mod common;
use common::*;
use peering::Body;
use replwire::ReplMsg;

const POOL: u64 = 1;
const K: u64 = 4;
const C: u64 = 4096;
const LINK: &str = "dedup_link";

fn cluster(seed: u64) -> Sim {
    let mut s = Sim::new(seed);
    for o in 0..6 {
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
    // every OSD has the EC link bit: the classic guard never holds a PG with links
    s.new_epoch(|m| {
        for o in 0..6 {
            m.features.insert(o, messages::link_feature_mask(true));
        }
    });
    s.create_pool_ec_opt(POOL, K as u32, 2, C as u32, true, 1);
    s.run_for(2000 * MS);
    s.run_until(60_000 * MS, "ec pool clean", |s| s.pool_clean(POOL));
    s
}

/// The PG is active on its current primary in the current acting set.
fn active(s: &Sim) -> bool {
    let pg = denc::types::PgT::new(POOL, 0);
    let lead = s.lead_spg(POOL, 0);
    let acting = s.acting_of(pg);
    s.pg(s.primary_of(pg), lead)
        .is_some_and(|p| p.is_primary() && p.is_active() && p.acting() == acting.as_slice())
}

fn payload(len: u64) -> Vec<u8> {
    (0..len).map(|j| ((j * 7) % 251) as u8 | 1).collect()
}

fn link_val() -> Vec<u8> {
    vec![0x4c; 40]
}

/// Shard size of raw shard `raw` for logical size `n` (ec-optimized.md 2.2).
fn ss(n: u64, raw: u64) -> u64 {
    ec::geom::opt_shard_size(n, K * C, C, K as u32, raw as u32)
}

fn op(s: &mut Sim, name: &str, ops: &[EcOp], size: u64) {
    let tid = s
        .write_ops(POOL, 0, name, ops, Some(size))
        .expect("accepted");
    let l = s.lead_spg(POOL, 0);
    s.wait_writes(&[tid], l);
}

/// `name` with `size` bytes and a user attr.
fn put(s: &mut Sim, name: &str, size: u64) {
    op(
        s,
        name,
        &[
            EcOp::Touch,
            EcOp::Write(0, payload(size)),
            EcOp::Attr("_u", b"user".to_vec()),
        ],
        size,
    );
}

/// CONVERT on EC: only the link attr (the data stays until rule P).
fn link(s: &mut Sim, name: &str, size: u64) {
    op(s, name, &[EcOp::Attr(LINK, link_val())], size);
}

/// The shard object `name` of `osd` (its acting position = raw shard, identity mapping).
fn shard_obj(s: &Sim, osd: i32, name: &str) -> Option<peering::store::MemObj> {
    let spg = s.spg_on(osd, POOL, 0);
    s.nodes[&osd].store.objects(spg).remove(&hobj(POOL, name))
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

fn settle(s: &mut Sim) {
    s.run_until(120_000 * MS, "pool clean", |s| s.pool_clean(POOL));
    s.run_for(1000 * MS);
}

/// `osd` (raw shard `raw`) holds `name` as a link of logical size `size`: one hole of its shard size, attrs per kind.
fn linked_shard(s: &Sim, osd: i32, raw: u64, name: &str, size: u64) {
    let o = shard_obj(s, osd, name).unwrap_or_else(|| panic!("osd.{osd} has {name}"));
    let n = ss(size, raw) as usize;
    assert!(n > 0);
    assert_eq!(o.data, vec![0; n], "osd.{osd} raw {raw} {name}: hole of ss");
    assert_eq!(
        o.xattrs.get(LINK.as_bytes()),
        Some(&link_val()),
        "osd.{osd} {name}: link"
    );
    let np = (1..K).contains(&raw);
    let mut keys: Vec<&[u8]> = o.xattrs.keys().map(|k| k.as_slice()).collect();
    keys.sort();
    if np {
        assert_eq!(
            keys,
            vec![b"_".as_slice(), LINK.as_bytes()],
            "osd.{osd}: NP attrs"
        );
    } else {
        assert!(
            o.xattrs.contains_key(b"_u".as_slice()),
            "osd.{osd}: user attr"
        );
    }
}

/// The pushes of `name` to `osd`: one complete push without data, recovered to the shard size.
fn link_pushed(s: &Sim, osd: i32, raw: u64, name: &str, size: u64) {
    let ps = pushes_to(s, osd, name);
    assert_eq!(ps.len(), 1, "osd.{osd} {name}: one push {ps:?}");
    let p = &ps[0];
    assert!(p.data.is_empty() && p.data_included.is_empty(), "{p:?}");
    assert!(p.before_progress.first && p.after_progress.is_complete());
    assert_eq!(p.after_progress.data_recovered_to, ss(size, raw));
    assert_eq!(p.attrset.get(LINK.as_bytes()), Some(&link_val()));
}

/// `name` (`size` bytes) is linked while `osd` is down, then `osd` returns and is log-recovered.
fn link_while_down(s: &mut Sim, osd: i32, name: &str, size: u64) {
    put(s, name, size);
    s.kill(osd);
    s.run_until(60_000 * MS, "active without it", active);
    link(s, name, size);
    s.capture = true;
    s.captured.clear();
    s.restart(osd);
    settle(s);
    no_data_read(s, name);
}

/// Log recovery of a link to a nonprimary data shard and a parity shard: no read, holes, attrs per shard kind.
#[test]
fn recovery_pushes_a_link_to_np_and_parity_shards_without_reading() {
    let mut s = cluster(301);
    let acting = s.acting_of(denc::types::PgT::new(POOL, 0));
    let size = 2 * K * C + 3 * C + 100;
    for (name, raw) in [("a", 2u64), ("b", 4)] {
        let osd = acting[raw as usize];
        link_while_down(&mut s, osd, name, size);
        link_pushed(&s, osd, raw, name, size);
        linked_shard(&s, osd, raw, name, size);
    }
}

/// The primary missed the link: it takes the attrs from a source shard, reads no data and applies its own hole.
#[test]
fn the_primary_recovers_its_own_link_shard_without_reading() {
    let mut s = cluster(302);
    let pg = denc::types::PgT::new(POOL, 0);
    let acting = s.acting_of(pg);
    let size = 3 * K * C + 10;
    put(&mut s, "l", size);
    let old = acting[0];
    s.kill(old);
    s.run_until(60_000 * MS, "active without it", active);
    link(&mut s, "l", size);
    s.capture = true;
    s.restart(old);
    settle(&mut s);
    no_data_read(&s, "l");
    let raw = s.spg_on(old, POOL, 0).shard.0 as u64;
    linked_shard(&s, old, raw, "l", size);
}

/// An object smaller than (k-1) stripe units: a Z+ data shard gets the link, a zero-size shard never.
#[test]
fn zero_size_shards_get_no_link() {
    let mut s = cluster(303);
    let acting = s.acting_of(denc::types::PgT::new(POOL, 0));
    let size = C + 100;
    // raw 1 holds bytes [C, C+100): a link
    link_while_down(&mut s, acting[1], "a", size);
    link_pushed(&s, acting[1], 1, "a", size);
    linked_shard(&s, acting[1], 1, "a", size);
    // raw 3 holds none
    let z = acting[3];
    link_while_down(&mut s, z, "b", size);
    // the CONVERT is the interval's first write (all shards written): the shard is pushed, without the link
    for p in pushes_to(&s, z, "b") {
        assert!(
            p.data.is_empty() && !p.attrset.contains_key(LINK.as_bytes()),
            "{p:?}"
        );
    }
    let o = shard_obj(&s, z, "b").expect("zero-size shard object");
    assert!(o.data.is_empty() && !o.xattrs.contains_key(LINK.as_bytes()));
}

/// A shard holding a stale link gets the promoted (unlinked) object: the push carries data and the link is gone.
#[test]
fn an_unlinked_push_drops_a_stale_link() {
    let mut s = cluster(304);
    let acting = s.acting_of(denc::types::PgT::new(POOL, 0));
    let size = 2 * K * C;
    put(&mut s, "l", size);
    link(&mut s, "l", size);
    let victim = acting[2];
    assert!(
        shard_obj(&s, victim, "l")
            .unwrap()
            .xattrs
            .contains_key(LINK.as_bytes())
    );
    s.kill(victim);
    s.run_until(60_000 * MS, "active without it", active);
    // promote: data back, link gone (here as a rewrite of the object)
    op(
        &mut s,
        "l",
        &[EcOp::Remove, EcOp::Touch, EcOp::Write(0, payload(size))],
        size,
    );
    s.capture = true;
    s.restart(victim);
    settle(&mut s);
    let ps = pushes_to(&s, victim, "l");
    assert!(ps.iter().any(|p| !p.data.is_empty()), "pushed with data");
    let o = shard_obj(&s, victim, "l").unwrap();
    assert!(!o.xattrs.contains_key(LINK.as_bytes()), "link dropped");
    assert_eq!(o.data.len() as u64, ss(size, 2));
    assert!(o.data.iter().any(|b| *b != 0));
}

/// Backfill (logs trimmed past the returning shard) of a link it already holds at the same version: one punch-only push
/// (am. 1: the link marker only, no data, attrs or omap), the target punches its copy and keeps its attrs.
#[test]
fn backfill_pushes_a_link_at_equal_versions() {
    let mut s = cluster(305);
    let acting = s.acting_of(denc::types::PgT::new(POOL, 0));
    let size = 2 * K * C + 5;
    put(&mut s, "l", size);
    link(&mut s, "l", size);
    let victim = acting[4];
    let v0 = shard_obj(&s, victim, "l").unwrap();
    assert!(
        v0.data.iter().any(|b| *b != 0),
        "unpunched copy (no rule P here)"
    );
    s.kill(victim);
    s.run_until(60_000 * MS, "active without it", active);
    for i in 0..40 {
        op(
            &mut s,
            &format!("f{i}"),
            &[EcOp::Touch, EcOp::Write(0, payload(100))],
            100,
        );
    }
    s.run_for(300 * MS);
    s.capture = true;
    s.restart(victim);
    settle(&mut s);
    assert!(
        s.captured
            .iter()
            .any(|(_, t, b)| *t == victim && matches!(b, Body::Repl(ReplMsg::Scan(_)))),
        "backfilled, not log-recovered"
    );
    no_data_read(&s, "l");
    let ps = pushes_to(&s, victim, "l");
    assert_eq!(ps.len(), 1, "one push {ps:?}");
    let p = &ps[0];
    assert!(p.data.is_empty() && p.data_included.is_empty() && p.omap_entries.is_empty());
    assert!(p.before_progress.first && p.after_progress.is_complete());
    assert_eq!(p.after_progress.data_recovered_to, ss(size, 4));
    assert_eq!(
        p.attrset,
        std::collections::BTreeMap::from([(denc::dedup::LINK_PUNCH_PUSH.to_vec(), link_val())])
    );
    linked_shard(&s, victim, 4, "l", size);
}

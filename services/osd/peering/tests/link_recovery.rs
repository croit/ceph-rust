// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Recovery / backfill of dedup-linked objects (doc/spec/dedup-linking.md 8): a linked object (link attr `dedup_link`,
//! data freed) is pushed and pulled without data (one sparse hole, the attrs carry the link); a peer holding a stale
//! linked copy that receives an unlinked object loses the link attr.
mod common;
use common::*;
use peering::Body;
use replwire::ReplMsg;

const LINK: &str = "dedup_link";
const SIZE: u64 = 3 * 4096 + 100;

fn cfg(c: &mut peering::Config) {
    c.min_pg_log_entries = 10;
    c.pg_log_trim_min = 1;
    c.pg_log_trim_max = 50;
    c.log_dups_tracked = 20;
}

/// Three OSDs with the link feature bit (the classic guard holds a PG with links when a member lacks it), pool 1 size 3.
fn linked_cluster(seed: u64) -> Sim {
    let mut s = cluster_cfg(seed, &[0, 1, 2], 1, 3, 2, 1, cfg);
    s.new_epoch(|m| {
        for o in 0..3 {
            m.features.insert(o, messages::link_feature_mask(false));
        }
    });
    s.run_until(60_000 * MS, "pool clean", |s| s.pool_clean(1));
    s
}

fn data(seed: u8) -> Vec<u8> {
    (0..SIZE).map(|i| (i % 251) as u8 ^ seed).collect()
}

fn link_val(id: u8) -> Vec<u8> {
    vec![id; 40]
}

fn put(s: &mut Sim, name: &str, d: &[u8]) {
    let t = s
        .write_ops(
            1,
            0,
            name,
            &[EcOp::Touch, EcOp::Write(0, d.to_vec())],
            Some(d.len() as u64),
        )
        .expect("write accepted");
    s.wait_writes(&[t], spg(1, 0));
}

/// What CONVERT commits: the link attr, then every data block freed (the size stays).
fn link(s: &mut Sim, name: &str, id: u8) {
    let t = s
        .write_ops(
            1,
            0,
            name,
            &[EcOp::Attr(LINK, link_val(id)), EcOp::Zero(0, SIZE)],
            Some(SIZE),
        )
        .expect("convert accepted");
    s.wait_writes(&[t], spg(1, 0));
}

fn pushes_to(s: &Sim, to: i32, name: &str) -> Vec<replwire::PushOp> {
    s.captured
        .iter()
        .filter_map(|(_, t, b)| match b {
            Body::Repl(ReplMsg::Push(m)) if *t == to => Some(m.pushes.clone()),
            _ => None,
        })
        .flatten()
        .filter(|o| o.soid == hobj(1, name) && o.version != Default::default())
        .collect()
}

/// The pushes of `name` to `to` carried no data, the link attr, and covered the whole object.
fn pushed_without_data(s: &Sim, to: i32, name: &str) {
    let ps = pushes_to(s, to, name);
    assert!(!ps.is_empty(), "{name} pushed to osd.{to}");
    for p in &ps {
        assert!(p.data.is_empty() && p.data_included.is_empty(), "{p:?}");
        if p.before_progress.first {
            assert_eq!(p.attrset.get(LINK.as_bytes()), Some(&link_val(1)));
        }
    }
    let last = ps.last().unwrap();
    assert!(last.after_progress.is_complete());
    assert_eq!(last.after_progress.data_recovered_to, SIZE);
}

/// `name` on `osd`: `(link attr, data)`.
fn held(s: &Sim, osd: i32, name: &str) -> (Option<Vec<u8>>, Vec<u8>) {
    let o = &s.nodes[&osd].store.objects(spg(1, 0))[&hobj(1, name)];
    (o.xattrs.get(LINK.as_bytes()).cloned(), o.data.clone())
}

fn converge(s: &mut Sim, acting: &[i32]) {
    s.run_until(120_000 * MS, "pool clean", |s| s.pool_clean(1));
    let want = s.nodes[&acting[0]].store.objects(spg(1, 0));
    for o in acting {
        assert_eq!(
            s.nodes[o].store.objects(spg(1, 0)),
            want,
            "osd.{o} identical"
        );
    }
}

fn linked_ok(s: &Sim, osd: i32, name: &str) {
    let (l, d) = held(s, osd, name);
    assert_eq!(l, Some(link_val(1)), "osd.{osd} {name}: linked");
    assert_eq!(d, vec![0; SIZE as usize], "osd.{osd} {name}: size, no data");
}

/// Log-based recovery push: `old` had a plain copy (object exists on the target), `new` did not exist there.
#[test]
fn recovery_pushes_a_linked_object_without_data() {
    let mut s = linked_cluster(91);
    let acting = s.acting_of(spg(1, 0).pgid);
    let victim = acting[2];
    put(&mut s, "old", &data(1));
    s.kill(victim);
    s.run_for(300 * MS);
    link(&mut s, "old", 1);
    put(&mut s, "new", &data(2));
    link(&mut s, "new", 1);
    s.capture = true;
    s.restart(victim);
    converge(&mut s, &acting);
    for n in ["old", "new"] {
        pushed_without_data(&s, victim, n);
        linked_ok(&s, victim, n);
    }
}

/// The old primary missed the link: it pulls the linked object from a replica, without data.
#[test]
fn a_pull_of_a_linked_object_carries_no_data() {
    let mut s = linked_cluster(92);
    let acting = s.acting_of(spg(1, 0).pgid);
    let old = acting[0];
    put(&mut s, "old", &data(1));
    s.kill(old);
    s.run_for(2_000 * MS);
    link(&mut s, "old", 1);
    s.capture = true;
    s.restart(old);
    s.run_for(5_000 * MS);
    converge(&mut s, &acting);
    pushed_without_data(&s, old, "old");
    linked_ok(&s, old, "old");
}

/// Backfill (log too short) of a linked object.
#[test]
fn backfill_pushes_a_linked_object_without_data() {
    let mut s = linked_cluster(93);
    let acting = s.acting_of(spg(1, 0).pgid);
    let victim = acting[2];
    s.kill(victim);
    s.run_for(300 * MS);
    put(&mut s, "new", &data(2));
    link(&mut s, "new", 1);
    for i in 0..60 {
        s.write_obj(1, 0, &format!("f{i}"), b"x").unwrap();
        s.run_for(MS);
    }
    s.run_for(300 * MS);
    s.capture = true;
    s.restart(victim);
    converge(&mut s, &acting);
    pushed_without_data(&s, victim, "new");
    linked_ok(&s, victim, "new");
}

/// A peer with a stale linked copy gets the object promoted meanwhile: the push replaces it, the link attr is gone.
#[test]
fn an_unlinked_push_replaces_a_stale_linked_copy() {
    let mut s = linked_cluster(94);
    let acting = s.acting_of(spg(1, 0).pgid);
    let victim = acting[2];
    put(&mut s, "l", &data(1));
    link(&mut s, "l", 1);
    linked_ok(&s, victim, "l");
    s.kill(victim);
    s.run_for(300 * MS);
    // the primary promotes (data back, attr gone: here as a rewrite of the object)
    let t = s
        .write_ops(
            1,
            0,
            "l",
            &[EcOp::Remove, EcOp::Touch, EcOp::Write(0, data(1))],
            Some(SIZE),
        )
        .unwrap();
    s.wait_writes(&[t], spg(1, 0));
    s.capture = true;
    s.restart(victim);
    converge(&mut s, &acting);
    let ps = pushes_to(&s, victim, "l");
    assert!(ps.iter().any(|p| !p.data.is_empty()), "pushed with data");
    assert_eq!(held(&s, victim, "l"), (None, data(1)));
}

/// A primary that pulls a complete object into its own store queues a candidate for a deferred dedup record (doc/spec/
/// dedup-collection.md 13), with a copy of the pushed bytes, once the txn is durable; replicas that receive pushes never do.
#[test]
fn a_primary_pull_of_a_complete_object_queues_its_candidate() {
    let mut s = linked_cluster(95);
    let acting = s.acting_of(spg(1, 0).pgid);
    let old = acting[0];
    s.kill(old);
    s.run_for(2_000 * MS);
    put(&mut s, "pulled", &data(3));
    s.restart(old);
    for o in &acting {
        let st = s.nodes.get_mut(o).unwrap();
        st.store.dedup_write = Some(peering::store::DedupWriteCfg {
            min: 1,
            max: 64 << 20,
        });
        st.store.dedup_budget = Some(64 << 20);
    }
    s.run_for(5_000 * MS);
    converge(&mut s, &acting);
    let cands = s.nodes[&old].store.dedup_cands.borrow();
    assert_eq!(cands.len(), 1, "{cands:?}");
    let (spg_, _interval, c) = &cands[0];
    assert_eq!(*spg_, spg(1, 0));
    assert_eq!(c.soid, hobj(1, "pulled"));
    assert_eq!(c.data.len, data(3).len() as u64);
    assert_ne!(c.ev, Default::default());
    for o in acting.iter().filter(|o| **o != old) {
        assert!(s.nodes[o].store.dedup_cands.borrow().is_empty(), "osd.{o}");
    }
}

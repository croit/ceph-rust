// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! A dedup-linked object whose omap does not fit one recovery chunk (doc/spec/dedup-linking.md 8): the link attr
//! travels in the first chunk only, so the receiver must remember the push (or pull) in progress is a link and punch the
//! object with the completing chunk. Replicated pools, log-based push and pull.
mod common;
use common::*;
use peering::Body;
use replwire::ReplMsg;

const LINK: &str = "dedup_link";
const SIZE: u64 = 3 * 4096 + 100;
const CHUNK: usize = 100;
const KEYS: usize = 450;

fn cfg(c: &mut peering::Config) {
    c.recovery_max_omap_entries = CHUNK;
    c.min_pg_log_entries = 10;
    c.pg_log_trim_min = 1;
    c.pg_log_trim_max = 50;
    c.log_dups_tracked = 20;
}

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

/// `name`: data, KEYS omap keys, then what CONVERT commits (link attr, data freed).
fn put_linked(s: &mut Sim, name: &str) {
    let kv: Vec<(Vec<u8>, Vec<u8>)> = (0..KEYS)
        .map(|i| (format!("k{i:05}").into_bytes(), vec![(i % 251) as u8; 40]))
        .collect();
    let t = s
        .write_ops(
            1,
            0,
            name,
            &[
                EcOp::Touch,
                EcOp::Write(0, vec![7; SIZE as usize]),
                EcOp::OmapSet(kv),
            ],
            Some(SIZE),
        )
        .expect("write accepted");
    s.wait_writes(&[t], spg(1, 0));
    let t = s
        .write_ops(
            1,
            0,
            name,
            &[EcOp::Attr(LINK, vec![1; 40]), EcOp::Zero(0, SIZE)],
            Some(SIZE),
        )
        .expect("convert accepted");
    s.wait_writes(&[t], spg(1, 0));
}

fn chunks_to(s: &Sim, to: i32, name: &str) -> Vec<replwire::PushOp> {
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

/// `victim` missed the object, got it in several chunks (the link attr in the first only) and punched it.
fn recovered_punched(s: &Sim, victim: i32, name: &str) {
    let ps = chunks_to(s, victim, name);
    assert!(ps.len() > 2, "{name}: several chunks, got {}", ps.len());
    assert!(ps[0].attrset.contains_key(LINK.as_bytes()));
    assert!(ps[1..].iter().all(|p| p.attrset.is_empty()));
    let o = &s.nodes[&victim].store.objects(spg(1, 0))[&hobj(1, name)];
    assert!(o.xattrs.contains_key(LINK.as_bytes()), "linked");
    assert_eq!(o.omap.len(), KEYS, "omap complete");
    assert_eq!(
        s.nodes[&victim]
            .store
            .punches(spg(1, 0))
            .iter()
            .filter(|h| **h == hobj(1, name))
            .count(),
        1,
        "{name}: punched once by its completing chunk"
    );
}

#[test]
fn a_multi_chunk_link_push_ends_punched() {
    let mut s = linked_cluster(191);
    let acting = s.acting_of(spg(1, 0).pgid);
    let victim = acting[2];
    s.kill(victim);
    s.run_for(300 * MS);
    put_linked(&mut s, "big");
    s.capture = true;
    s.restart(victim);
    s.run_until(120_000 * MS, "pool clean", |s| s.pool_clean(1));
    recovered_punched(&s, victim, "big");
}

#[test]
fn a_multi_chunk_link_pull_ends_punched() {
    let mut s = linked_cluster(192);
    let acting = s.acting_of(spg(1, 0).pgid);
    let old = acting[0];
    s.kill(old);
    s.run_for(2_000 * MS);
    put_linked(&mut s, "big");
    s.capture = true;
    s.restart(old);
    s.run_for(5_000 * MS);
    s.run_until(120_000 * MS, "pool clean", |s| s.pool_clean(1));
    recovered_punched(&s, old, "big");
}

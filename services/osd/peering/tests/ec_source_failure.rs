// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! EC recovery and unreadable source shards: a shard whose copy of an object cannot serve a recovery read (its data or
//! its metadata is gone, its own missing set never knew) must be recorded as missing on that shard and rebuilt from the
//! healthy shards. Reading around it and marking the PG clean leaves a silently broken shard behind; retrying the same
//! broken source shard forever never recovers anything.
mod common;
use common::*;
use denc::types::{Eversion, Hobject, PgT};
use peering::*;

const POOL: u64 = 1;

fn ec_sim(seed: u64, n: i32) -> Sim {
    let mut s = Sim::new(seed);
    for o in 0..n {
        s.add_osd_cfg(o, |c| {
            c.ec_enable = ec::EcEnable::All;
            c.ec_primary = true;
        });
    }
    s.run_for(50 * MS);
    s
}

fn put(s: &mut Sim, name: &str, d: &[u8]) {
    let lead = s.lead_spg(POOL, 0);
    let t = s
        .write_ops(
            POOL,
            0,
            name,
            &[EcOp::Touch, EcOp::Write(0, d.to_vec())],
            Some(d.len() as u64),
        )
        .unwrap();
    s.wait_writes(&[t], lead);
}

/// The stored shard object of `osd`: `None` = the shard does not hold it.
fn piece(s: &Sim, osd: i32, name: &str) -> Option<MemObj> {
    let spg = s.spg_on(osd, POOL, 0);
    s.nodes[&osd].store.object(spg, &hobj(POOL, name))
}

/// Lose an object from a shard's store behind the PG's back: the data is gone, the shard's missing set (and so the
/// primary's view of it) still says it holds a current copy. Reading that shard fails.
fn lose_piece(s: &mut Sim, osd: i32, name: &str) {
    let spg = s.spg_on(osd, POOL, 0);
    let gone = s
        .nodes
        .get_mut(&osd)
        .unwrap()
        .store
        .pgs
        .get_mut(&spg)
        .and_then(|p| p.objects.remove(&hobj(POOL, name)));
    assert!(gone.is_some(), "osd.{osd} held {name}");
}

/// Make a shard's object_info of `name` unreadable (its data stays intact): every reader of its attributes fails.
fn lose_object_info(s: &mut Sim, osd: i32, name: &str) {
    let spg = s.spg_on(osd, POOL, 0);
    let oi = s
        .nodes
        .get_mut(&osd)
        .unwrap()
        .store
        .pgs
        .get_mut(&spg)
        .and_then(|p| p.objects.get_mut(&hobj(POOL, name)))
        .and_then(|o| o.xattrs.remove(b"_".as_slice()));
    assert!(oi.is_some(), "osd.{osd} held the object_info of {name}");
}

/// Run in 1 ms steps until `pred` holds (or the timeout passes); the caller asserts what it waited for. Never panics:
/// [`Sim::dump`] reads objects outside a form R run, which the strict sim stores refuse while a PG has a missing item.
fn settle(s: &mut Sim, timeout: Mono, pred: impl Fn(&Sim) -> bool) -> bool {
    let end = s.now + timeout;
    while !pred(s) {
        if s.now >= end {
            return false;
        }
        s.run_for(MS);
    }
    true
}

/// PG states and missing sets, without reading objects (see [`settle`]).
fn diag(s: &Sim, pg: PgT) -> String {
    let mut out = format!("map epoch {}, now {}ms\n", s.epoch(), s.now / MS);
    for (o, n) in &s.nodes {
        for (k, p) in n.set.pgs().filter(|(k, _)| k.pgid == pg) {
            out += &format!(
                "osd.{o} pg {k} {:?} {} missing {:?} errors {:?}\n",
                p.machine_state(),
                p.state_string(),
                p.missing()
                    .iter()
                    .map(|(h, i)| (String::from_utf8_lossy(&h.oid).into_owned(), i.need))
                    .collect::<Vec<_>>(),
                p.counters().errors
            );
        }
    }
    out += &s.trace_of("");
    out
}

/// A k2m2 EC pool pinned to `[a, b, c, d]` (acting position i = shard i, a = primary), clean, no objects yet.
fn ec_setup(seed: u64) -> (Sim, PgT, [i32; 4]) {
    let mut s = ec_sim(seed, 5);
    s.create_pool_ec(POOL, 2, 2, 4096, false, 1);
    s.run_until(60_000 * MS, "ec pool clean", |s| s.pool_clean(POOL));
    let pg = PgT::new(POOL, 0);
    let mut osds = [0i32; 4];
    osds.copy_from_slice(&s.acting_of(pg));
    s.set_up_override(pg, osds.to_vec());
    s.run_until(30_000 * MS, "pinned acting set clean", |s| {
        s.pool_clean(POOL)
    });
    (s, pg, osds)
}

/// What every shard held before the fault: a shard that misses the object has none yet, but must hold one afterwards.
fn pieces(s: &Sim, osds: [i32; 4]) -> [Option<MemObj>; 4] {
    osds.map(|osd| piece(s, osd, "o"))
}

/// Every acting shard holds the object again, byte-identical to what it held before the fault.
fn assert_all_shards_rebuilt(s: &Sim, pg: PgT, osds: [i32; 4], before: &[Option<MemObj>; 4]) {
    for (osd, want) in osds.into_iter().zip(before) {
        let p = piece(s, osd, "o");
        let Some(p) = p else {
            panic!(
                "osd.{osd} has no copy of the object after the PG went clean\n{}",
                diag(s, pg)
            );
        };
        if let Some(want) = want {
            assert!(
                p.data == want.data,
                "osd.{osd} shard bytes differ after recovery ({} vs {} bytes)\n{}",
                p.data.len(),
                want.data.len(),
                diag(s, pg)
            );
        }
        assert!(
            p.xattrs.contains_key(b"_".as_slice()),
            "osd.{osd} shard has no object_info after recovery\n{}",
            diag(s, pg)
        );
    }
}

/// A recovery read must not read around a source shard that lost the object: the shard is marked missing for it and
/// rebuilt from the healthy shards, so the PG is clean only once every shard holds the object again.
#[test]
fn a_source_shard_that_lost_the_data_is_rebuilt_before_the_pg_goes_clean() {
    let (mut s, pg, [a, b, c, d]) = ec_setup(911);
    let data: Vec<u8> = (0..9000).map(|i| (i % 251) as u8).collect();
    // d misses the object: it was down for the write, its log says so
    s.kill(d);
    s.run_for(300 * MS);
    put(&mut s, "o", &data);
    // b's copy of the object is gone, its missing set does not know
    let before = pieces(&s, [a, b, c, d]);
    lose_piece(&mut s, b, "o");
    s.restart(d);
    let clean = settle(&mut s, 60 * SEC, |s| s.pool_clean(POOL));
    assert_eq!(s.primary_of(pg), a);
    assert!(
        clean,
        "pg did not recover the object within 60s\n{}",
        diag(&s, pg)
    );
    assert_all_shards_rebuilt(&s, pg, [a, b, c, d], &before);
}

/// A source shard whose object_info cannot be read fails the attribute sub-read: its copy is damaged and must be marked
/// missing there (rebuilt from the healthy shards), and the recovery must go on with another source instead of asking
/// the same broken shard forever.
#[test]
fn a_source_shard_with_unreadable_object_info_is_rebuilt_instead_of_retried_forever() {
    let (mut s, pg, [a, b, c, d]) = ec_setup(912);
    let data: Vec<u8> = (0..9000).map(|i| ((i * 7) % 251) as u8).collect();
    // the primary misses the object: it was down for the write and takes it from a source shard's attributes
    s.kill(a);
    s.run_for(300 * MS);
    put(&mut s, "o", &data);
    assert_eq!(s.primary_of(pg), b);
    // b's object_info of that object is unreadable, its data intact: b is the first source the primary asks
    lose_object_info(&mut s, b, "o");
    let before = pieces(&s, [a, b, c, d]);
    s.restart(a);
    let clean = settle(&mut s, 60 * SEC, |s| s.pool_clean(POOL));
    assert_eq!(s.primary_of(pg), a);
    assert!(
        clean,
        "recovery of the object never finished (the unreadable source is retried forever)\n{}",
        diag(&s, pg)
    );
    assert_all_shards_rebuilt(&s, pg, [a, b, c, d], &before);
    let p = s.pg(a, s.lead_spg(POOL, 0)).expect("primary active");
    assert!(
        !p.missing().contains(&hobj(POOL, "o")),
        "{}",
        p.state_string()
    );
}

/// Our own shard's object_info unreadable during recovery: the copy is damaged, it must be marked missing and rebuilt
/// from the peers instead of retrying our own store forever.
#[test]
fn our_own_unreadable_shard_is_rebuilt_from_the_peers() {
    let (mut s, pg, [a, b, c, d]) = ec_setup(913);
    let data: Vec<u8> = (0..9000).map(|i| ((i * 13) % 251) as u8).collect();
    // d misses the object, so recovery runs while the primary's own copy is unreadable
    s.kill(d);
    s.run_for(300 * MS);
    put(&mut s, "o", &data);
    lose_object_info(&mut s, a, "o");
    let before = pieces(&s, [a, b, c, d]);
    s.restart(d);
    let clean = settle(&mut s, 60 * SEC, |s| s.pool_clean(POOL));
    assert_eq!(s.primary_of(pg), a);
    assert!(
        clean,
        "recovery of the object never finished (our own unreadable copy is retried forever)\n{}",
        diag(&s, pg)
    );
    assert_all_shards_rebuilt(&s, pg, [a, b, c, d], &before);
}

/// A recovery asked `to` for the attributes (`attrs_to_read`: object_info, omap) of `oid`: the first request of a
/// recovery whose object the sender misses itself.
fn asked_attrs(s: &Sim, from: i32, to: i32, oid: &Hobject) -> bool {
    s.captured.iter().any(|(f, t, b)| {
        *f == from
            && *t == to
            && matches!(b, peering::Body::Ec(ecwire::EcMsg::Read(r)) if r.op.attrs_to_read.contains(oid))
    })
}

/// Step in 1 ms steps until `pred` holds, for at most `window`: `false` when the window passed without it. Never panics
/// itself (see [`settle`]), so a caller can assert what it waited for.
fn holds_within(s: &mut Sim, window: Mono, pred: impl Fn(&Sim) -> bool) -> bool {
    let end = s.now + window;
    loop {
        if pred(s) {
            return true;
        }
        if s.now >= end {
            return false;
        }
        s.run_for(MS);
    }
}

/// A failed attempt whose broken source shard is already known must retry on another source at once: the next source
/// holds a readable copy, so nothing but the fixed 3 s cooldown of a failed object justifies waiting.
#[test]
fn ec_recovery_alternate_source_without_cooldown_source_oi() {
    let (mut s, pg, [a, b, c, d]) = ec_setup(914);
    let obj = hobj(POOL, "o");
    let data: Vec<u8> = (0..9000).map(|i| ((i * 17) % 251) as u8).collect();
    // a misses the object (down for the write) and takes its attributes from a source shard: the first source is b,
    // whose object_info is unreadable while its data is intact
    s.kill(a);
    s.run_for(300 * MS);
    put(&mut s, "o", &data);
    lose_object_info(&mut s, b, "o");
    s.captured.clear();
    s.capture = true;
    s.restart(a);
    assert!(
        holds_within(&mut s, 60 * SEC, |s| asked_attrs(s, a, b, &obj)),
        "the recovery never asked the first source osd.{b} for the attributes\n{}",
        diag(&s, pg)
    );
    // the request to b went out; its failure (no object_info in the answer) follows at once
    let asked_at = s.now;
    // the cooldown of a failed object is 3 s: c and d hold readable copies, one of them must be asked inside it
    assert!(
        holds_within(&mut s, 3 * SEC - MS, |s| [c, d]
            .into_iter()
            .any(|o| asked_attrs(s, a, o, &obj))),
        "no request to an alternate source c/d within the 3 s cooldown of the failed attempt (asked b at {}ms, \
         now {}ms)\n{}",
        asked_at / MS,
        s.now / MS,
        diag(&s, pg)
    );
}

/// Our own copy's object_info is unreadable, which the failed attempt itself records as damage: the repair from the
/// healthy peers must start at once instead of waiting out the fixed 3 s cooldown of a failed object.
#[test]
fn ec_recovery_alternate_source_without_cooldown_own_oi() {
    let (mut s, pg, [a, b, c, d]) = ec_setup(915);
    let obj = hobj(POOL, "o");
    let spg_a = s.spg_on(a, POOL, 0);
    let data: Vec<u8> = (0..9000).map(|i| ((i * 19) % 251) as u8).collect();
    // d misses the object, so recovery runs while our own copy's object_info is unreadable
    s.kill(d);
    s.run_for(300 * MS);
    put(&mut s, "o", &data);
    lose_object_info(&mut s, a, "o");
    s.captured.clear();
    s.capture = true;
    s.restart(d);
    assert_eq!(s.primary_of(pg), a);
    // the local object_info read fails and marks our own copy damaged (missing) right there
    assert!(
        holds_within(&mut s, 60 * SEC, |s| s
            .pg(a, spg_a)
            .is_some_and(|p| p.missing().contains(&obj))),
        "the recovery never found our own copy damaged\n{}",
        diag(&s, pg)
    );
    let damaged_at = s.now;
    // the cooldown of a failed object is 3 s: the peers holding a readable copy must be read inside it
    assert!(
        holds_within(&mut s, 3 * SEC - MS, |s| [b, c]
            .into_iter()
            .any(|o| asked_attrs(s, a, o, &obj))),
        "no request to a peer source b/c within the 3 s cooldown of the failed attempt (damaged at {}ms, \
         now {}ms)\n{}",
        damaged_at / MS,
        s.now / MS,
        diag(&s, pg)
    );
}

/// Recovery sub-reads of `oid` from `from` to `to`: every `MOSDECSubOpRead` (attributes, omap or data) that one source
/// was asked for that object.
fn asked_count(s: &Sim, from: i32, to: i32, oid: &Hobject) -> usize {
    s.captured
        .iter()
        .filter(|(f, t, b)| {
            *f == from
                && *t == to
                && matches!(b, peering::Body::Ec(ecwire::EcMsg::Read(r))
                    if r.op.attrs_to_read.contains(oid)
                        || r.op.omap_headers_to_read.contains(oid)
                        || r.op.omap_read_from.contains_key(oid)
                        || r.op.to_read.contains_key(oid))
        })
        .count()
}

/// Make a shard's stored object_info of `name` name the version before the one it holds: the shard still answers the
/// attribute read, but the answer is not the version a recovery needs (a stale copy, as after a divergent write), and
/// nothing about the copy is damaged.
fn stale_object_info(s: &mut Sim, osd: i32, name: &str) {
    let spg = s.spg_on(osd, POOL, 0);
    let obj = s
        .nodes
        .get_mut(&osd)
        .expect("osd is up")
        .store
        .pgs
        .get_mut(&spg)
        .and_then(|p| p.objects.get_mut(&hobj(POOL, name)))
        .expect("the shard holds the object");
    let mut oi: replwire::ObjectInfo =
        denc::from_slice(obj.xattrs.get(b"_".as_slice()).expect("object_info")).expect("decodes");
    oi.version = Eversion::new(oi.version.epoch, oi.version.version - 1);
    obj.xattrs
        .insert(b"_".to_vec(), denc::to_vec(&oi).expect("encode"));
}

/// A source that answers a readable object_info at a version behind the one recovery needs cannot serve it: its copy is
/// recorded missing on that shard (rebuilt from the healthy shards) and another source is asked at once, instead of the
/// same unusable answer being re-asked every cooldown.
#[test]
fn a_source_behind_the_needed_version_is_rebuilt_instead_of_reasked() {
    let (mut s, pg, [a, b, c, d]) = ec_setup(916);
    let obj = hobj(POOL, "o");
    let data: Vec<u8> = (0..9000).map(|i| ((i * 29) % 251) as u8).collect();
    // a misses the object (down for the write); b is the first source it asks and b's copy is one version behind it
    s.kill(a);
    s.run_for(300 * MS);
    put(&mut s, "o", &data);
    let before = pieces(&s, [a, b, c, d]);
    stale_object_info(&mut s, b, "o");
    s.captured.clear();
    s.capture = true;
    s.restart(a);
    assert_eq!(s.primary_of(pg), a);
    let spg_a = s.spg_on(a, POOL, 0);
    assert!(
        holds_within(&mut s, 60 * SEC, |s| asked_attrs(s, a, b, &obj)),
        "the recovery never asked the first source osd.{b} for the attributes\n{}",
        diag(&s, pg)
    );
    // the answer names an older version, so b cannot serve the recovery: another holder is asked at once, without the
    // 3 s cooldown of a failed object
    let answered_at = s.now;
    assert!(
        holds_within(&mut s, 3 * SEC - MS, |s| [c, d]
            .into_iter()
            .any(|o| asked_attrs(s, a, o, &obj))),
        "no request to an alternate source c/d within the 3 s cooldown of the failed attempt (asked b at {}ms, \
         now {}ms)\n{}",
        answered_at / MS,
        s.now / MS,
        diag(&s, pg)
    );
    // the stale copy is rebuilt from the healthy shards: every shard holds the object again and the PG is clean
    let clean = settle(&mut s, 60 * SEC, |s| s.pool_clean(POOL));
    assert!(
        clean,
        "the pg never recovered after the stale source\n{}",
        diag(&s, pg)
    );
    assert_all_shards_rebuilt(&s, pg, [a, b, c, d], &before);
    // the stale source is out of the source list: asked once, never again on a cooldown
    assert_eq!(
        asked_count(&s, a, b, &obj),
        1,
        "osd.{b} was asked again for an object it cannot serve (answered at {}ms, now {}ms)\n{}",
        answered_at / MS,
        s.now / MS,
        diag(&s, pg)
    );
    assert!(s.pg(a, spg_a).is_some_and(|p| p.missing().is_empty()));
}

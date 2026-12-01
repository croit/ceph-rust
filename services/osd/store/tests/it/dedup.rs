// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Dedup pipeline store side (adr 0593-dedup-deep-scrub-reformat, doc/spec/dedup-collection.md 5): data version tracking
//! per collection, the bump rules of every op, persistence, generations, the `FEAT_DEDUP` gate and fsck of the new
//! record formats.

use crate::objmodel::pgc;
use denc::types::{CollT, Ghobject, Hobject, ShardId, SnapId};
use store::dev::{CrashPolicy, SimClock, SimConfig, SimDev, SimDisk, SimImage};
use store::fsck::fsck;
use store::layout::{FEAT_DEDUP, MkfsParams, mkfs, read_super};
use store::obj::onode::fsck_refs;
use store::obj::{DataVersion, OTxn, ObjError, Store, StoreCfg, TOp};

type St = Store<SimDev, SimClock>;

fn g(oid: &str) -> Ghobject {
    Ghobject::new(
        Hobject::new(oid.as_bytes(), SnapId::NOSNAP, 7, 1, b""),
        Ghobject::NO_GEN,
        ShardId::NO_SHARD,
    )
}

fn c1() -> CollT {
    pgc(1, 0)
}

fn sim() -> SimConfig {
    let mut s = SimConfig::new(128 << 20);
    s.seed = 11;
    s
}

fn image() -> SimImage {
    image_shards(1)
}

fn image_shards(shards: u32) -> SimImage {
    let disk = SimDisk::new(sim());
    let p = MkfsParams {
        shards,
        wal_blocks: 512,
        align_blocks: 1,
        meta_pct: 8,
        node_size: 8192,
        ..Default::default()
    };
    mkfs(&mut disk.queue(), &mut SimClock::default(), &p).unwrap();
    disk.image()
}

fn open(img: &SimImage) -> (SimDisk, St) {
    let disk = SimDisk::from_image(img, sim());
    let d2 = disk.clone();
    let (st, _) =
        Store::mount(move || d2.queue(), SimClock::default(), StoreCfg::default()).unwrap();
    (disk, st)
}

fn features(img: &SimImage) -> u64 {
    let d = SimDisk::from_image(img, sim());
    read_super(&mut d.queue(), &mut SimClock::default())
        .unwrap()
        .0
        .features
}

fn fsck_ok(img: &SimImage) {
    let d = SimDisk::from_image(img, sim());
    fsck(&mut d.queue(), &mut SimClock::default(), Some(&fsck_refs)).unwrap();
}

fn track(st: &mut St, on: bool) {
    let mut t = OTxn::new();
    t.push(TOp::SetCollDvTrack { cid: c1(), on });
    st.commit(&store::Mounting::for_tests(), &t).unwrap();
}

fn run(st: &mut St, f: impl FnOnce(&mut OTxn)) {
    let mut t = OTxn::new();
    f(&mut t);
    st.commit(&store::Mounting::for_tests(), &t).unwrap();
}

fn dv(st: &mut St, o: &str) -> DataVersion {
    st.data_version(&c1(), &g(o)).unwrap().unwrap()
}

/// Close `st` cleanly and return the device image.
fn image_of(mut st: St, disk: &SimDisk) -> SimImage {
    st.sync(&store::Mounting::for_tests()).unwrap();
    drop(st);
    disk.image()
}

/// A PG collection created in a pool with `set_pool_dv` tracks from its creation; `FEAT_DEDUP` is durable with it, and
/// a collection of another pool does not track.
#[test]
fn a_pg_created_in_a_tracked_pool_tracks_from_its_creation() {
    let img = image();
    let (disk, mut st) = open(&img);
    st.set_pool_dv(1, true);
    run(&mut st, |t| {
        t.mkcoll(c1());
    });
    run(&mut st, |t| {
        t.mkcoll(pgc(2, 0));
    });
    assert_eq!(st.coll_dv_on(&c1()).unwrap(), Some(true));
    assert_eq!(st.coll_dv_on(&pgc(2, 0)).unwrap(), Some(false));
    assert_eq!(st.data_version(&c1(), &g("o")).unwrap(), None);
    run(&mut st, |t| {
        t.write(c1(), &g("o"), 0, b"data");
    });
    assert_eq!(dv(&mut st, "o").dv_gen, 1, "tracked from the creation");
    let img = image_of(st, &disk);
    assert_ne!(features(&img) & FEAT_DEDUP, 0);
    fsck_ok(&img);
}

/// Switching a pool's tracking queues one txn per device shard, however many PG collections of the pool there are, and
/// switching back to the same state queues none.
#[test]
fn switching_a_pool_queues_one_txn_per_shard() {
    let img = image_shards(2);
    let (disk, mut st) = open(&img);
    for seed in 0..64 {
        run(&mut st, |t| {
            t.mkcoll(pgc(1, seed));
        });
    }
    let shards: std::collections::BTreeSet<usize> =
        (0..64).map(|seed| st.shard_of(&pgc(1, seed))).collect();
    assert_eq!(shards.len(), 2, "the PGs span both shards");
    assert_eq!(st.switch_pool_dv(1, true).unwrap(), shards.len());
    // the txns wait behind the feature bit's superblock write: drained before the state is read
    st.sync(&store::Mounting::for_tests()).unwrap();
    for seed in 0..64 {
        assert_eq!(st.coll_dv_on(&pgc(1, seed)).unwrap(), Some(true));
    }
    assert_eq!(st.switch_pool_dv(1, true).unwrap(), 0, "nothing differs");
    assert_eq!(st.switch_pool_dv(1, false).unwrap(), shards.len());
    st.sync(&store::Mounting::for_tests()).unwrap();
    for seed in 0..64 {
        assert_eq!(st.coll_dv_on(&pgc(1, seed)).unwrap(), Some(false));
    }
    let img = image_of(st, &disk);
    fsck_ok(&img);
}

#[test]
fn data_version_bump_rules() {
    let img = image();
    let (disk, mut st) = open(&img);
    run(&mut st, |t| {
        t.mkcoll(c1());
    });
    // no tracking yet: neither the feature bit nor a counter
    let a: &'static [u8] = vec![b'a'; 64 << 10].leak();
    run(&mut st, |t| {
        t.write(c1(), &g("pre"), 0, a);
    });
    assert_eq!(dv(&mut st, "pre").dv, 0);
    assert!(!dv(&mut st, "pre").tracking);
    let img = image_of(st, &disk);
    assert_eq!(
        features(&img) & FEAT_DEDUP,
        0,
        "no tracking, no feature bit"
    );

    let (disk, mut st) = open(&img);
    track(&mut st, true);
    let gen1 = dv(&mut st, "pre").dv_gen;
    assert_eq!(gen1, 1);
    // touch of a new object: created and bumped once
    run(&mut st, |t| {
        t.touch(c1(), &g("obj3"));
    });
    let v3 = dv(&mut st, "obj3").dv;
    assert_eq!(v3, 1);
    run(&mut st, |t| {
        t.write(c1(), &g("obj"), 0, a);
    });
    let mut v = dv(&mut st, "obj").dv;
    assert_eq!(v, 1);
    // attrs and omap leave it unchanged
    run(&mut st, |t| {
        t.setattr(c1(), &g("obj"), b"_", b"x");
        t.omap_set(c1(), &g("obj"), b"k", b"v");
    });
    assert_eq!(dv(&mut st, "obj").dv, v);
    // every data change counts once: touch of an existing object, zero, truncate, write
    let b4: &'static [u8] = vec![b'b'; 4096].leak();
    for step in 0..4 {
        run(&mut st, |t| match step {
            0 => {
                t.touch(c1(), &g("obj"));
            }
            1 => {
                t.zero(c1(), &g("obj"), 0, 4096);
            }
            2 => {
                t.truncate(c1(), &g("obj"), 32 << 10);
            }
            _ => {
                t.write(c1(), &g("obj"), 0, b4);
            }
        });
        let n = dv(&mut st, "obj").dv;
        assert_eq!(n, v + 1, "step {step}");
        v = n;
    }
    // two writes in one txn: two changes
    run(&mut st, |t| {
        t.write(c1(), &g("obj"), 0, b4)
            .write(c1(), &g("obj"), 8192, b4);
    });
    assert_eq!(dv(&mut st, "obj").dv, v + 2);
    v += 2;
    // truncate of a missing object changes nothing
    run(&mut st, |t| {
        t.truncate(c1(), &g("missing"), 0);
    });
    assert!(st.data_version(&c1(), &g("missing")).unwrap().is_none());
    // clone: destination only, a new object with its own counter
    let id_obj = dv(&mut st, "obj").id;
    run(&mut st, |t| {
        t.push(TOp::Clone {
            cid: c1(),
            src: g("obj"),
            dst: g("obj2"),
        });
    });
    assert_eq!(dv(&mut st, "obj").dv, v);
    assert_eq!(dv(&mut st, "obj2").dv, 1);
    assert_ne!(dv(&mut st, "obj2").id, id_obj);
    // clone_range: destination only
    run(&mut st, |t| {
        t.push(TOp::CloneRange {
            cid: c1(),
            src: g("obj"),
            dst: g("obj3"),
            src_off: 0,
            len: 4096,
            dst_off: 0,
        });
    });
    assert_eq!(dv(&mut st, "obj").dv, v);
    assert_eq!(dv(&mut st, "obj3").dv, v3 + 1);
    // rename keeps the counter
    run(&mut st, |t| {
        t.push(TOp::MoveRename {
            cid: c1(),
            oid: g("obj3"),
            dcid: c1(),
            doid: g("obj3r"),
        });
    });
    assert_eq!(dv(&mut st, "obj3r").dv, v3 + 1);
    // recreated object: same counter, new id
    run(&mut st, |t| {
        t.write(c1(), &g("obj4"), 0, a);
    });
    let first = dv(&mut st, "obj4");
    run(&mut st, |t| {
        t.remove(c1(), &g("obj4"));
    });
    run(&mut st, |t| {
        t.write(c1(), &g("obj4"), 0, a);
    });
    let second = dv(&mut st, "obj4");
    assert_eq!(second.dv, first.dv);
    assert_ne!(second.id, first.id);

    // persistence across remount, feature bit durable, records pass fsck
    let before = [
        dv(&mut st, "obj"),
        dv(&mut st, "obj2"),
        dv(&mut st, "obj3r"),
    ];
    let img = image_of(st, &disk);
    assert_ne!(features(&img) & FEAT_DEDUP, 0);
    fsck_ok(&img);
    let (disk, mut st) = open(&img);
    assert_eq!(
        [
            dv(&mut st, "obj"),
            dv(&mut st, "obj2"),
            dv(&mut st, "obj3r")
        ],
        before
    );

    // tracking off: writes leave the counter; switched on again: a new generation
    track(&mut st, false);
    run(&mut st, |t| {
        t.write(c1(), &g("obj"), 0, b4);
    });
    let off = dv(&mut st, "obj");
    assert_eq!((off.dv, off.tracking, off.dv_gen), (v, false, gen1));
    track(&mut st, false);
    assert_eq!(
        dv(&mut st, "obj").dv_gen,
        gen1,
        "repeating the state changes nothing"
    );
    track(&mut st, true);
    let on = dv(&mut st, "obj");
    assert_eq!((on.dv, on.tracking, on.dv_gen), (v, true, gen1 + 1));
    run(&mut st, |t| {
        t.write(c1(), &g("obj"), 0, b4);
    });
    assert_eq!(dv(&mut st, "obj").dv, v + 1);
    let img = image_of(st, &disk);
    fsck_ok(&img);
    let (_disk, mut st) = open(&img);
    assert_eq!(dv(&mut st, "obj").dv_gen, gen1 + 1);
}

fn lz4() -> Option<store::compress::CompSpec> {
    Some(store::compress::CompSpec {
        alg: store::compress::Alg::Lz4,
        ratio_permille: 875,
        min_bytes: 8192,
        chunk_blks: 16,
    })
}

/// Run the store until nothing is queued, in flight or waiting (the driver's polls; a queued sticky-feature write is
/// part of it, adr 0756 step 11).
fn settle(st: &mut St) {
    let mut acked = Vec::new();
    for _ in 0..100_000 {
        if st.quiet() {
            return;
        }
        st.poll(&mut acked).unwrap();
        acked.clear();
        st.idle();
    }
    panic!("the store never settled");
}

/// Rewrite `[off, off + data.len())` of `o` as the deep-scrub engines do: expect the data state read before. The first
/// compressed chunk of the store queues the `FEAT_COMPRESSION` superblock write and the rewrite is not applied
/// (`try_local` never waits, adr 0756 step 11): the engine runs the object again on its next pass, and so does this.
fn reformat(
    st: &mut St,
    o: &str,
    off: u64,
    data: &[u8],
    expect: DataVersion,
    comp: Option<store::compress::CompSpec>,
    max_frags: u32,
) -> bool {
    let mut t = OTxn::new();
    t.comp = comp;
    t.push(TOp::Reformat {
        cid: c1(),
        oid: g(o),
        off,
        data: store::obj::txn::Bytes::Borrowed(data),
        expect,
        max_frags,
    });
    let tok = 1 << 40;
    let mut r = st.try_local(&t, tok).unwrap();
    if !r && comp.is_some() && st.features() & store::layout::FEAT_COMPRESSION == 0 {
        settle(st);
        r = st.try_local(&t, tok).unwrap();
    }
    st.sync(&store::Mounting::for_tests()).unwrap();
    r
}

fn span(st: &mut St, o: &str, off: u64, len: u64) -> store::obj::SpanStats {
    st.span_stats(&c1(), &g(o), off, len).unwrap().unwrap()
}

fn tracked_store() -> (SimDisk, St) {
    let img = image();
    let (disk, mut st) = open(&img);
    run(&mut st, |t| {
        t.mkcoll(c1());
    });
    track(&mut st, true);
    (disk, st)
}

#[test]
fn reformat_recompress_keeps_data_and_version() {
    let (disk, mut st) = tracked_store();
    let d: &'static [u8] = (0..512u32 << 10)
        .map(|i| b"abcdefgh"[(i / 512 % 8) as usize])
        .collect::<Vec<u8>>()
        .leak();
    run(&mut st, |t| {
        t.write(c1(), &g("o"), 0, d);
    });
    let before = span(&mut st, "o", 0, d.len() as u64);
    assert_eq!(
        (
            before.allocated,
            before.allocated_compressed,
            before.extents > 0
        ),
        (512 << 10, 0, true)
    );
    let v = dv(&mut st, "o");
    let est = store::compress::estimate_blocks(
        &mut store::compress::SoftCodec::default(),
        lz4().unwrap(),
        0,
        d,
    );
    assert!(reformat(&mut st, "o", 0, d, v, lz4(), 0));
    let after = span(&mut st, "o", 0, d.len() as u64);
    assert_eq!(
        est,
        (after.allocated + after.allocated_compressed) / 4096,
        "the estimate is what staging stores"
    );
    assert_eq!(after.allocated, 0, "every chunk compressed");
    assert!(after.allocated_compressed > 0 && after.allocated_compressed < 512 << 10);
    assert_eq!(after.stored_compressed, 512 << 10);
    assert_eq!(dv(&mut st, "o"), v, "a reformat is not a data change");
    assert_eq!(st.read(&c1(), &g("o"), 0, d.len() as u64).unwrap(), d);
    let img = image_of(st, &disk);
    fsck_ok(&img);
    let (_disk, mut st) = open(&img);
    assert_eq!(st.read(&c1(), &g("o"), 0, d.len() as u64).unwrap(), d);
}

#[test]
fn reformat_refuses_changed_objects() {
    let (_disk, mut st) = tracked_store();
    let a: &'static [u8] = vec![b'a'; 64 << 10].leak();
    let b: &'static [u8] = vec![b'b'; 4096].leak();
    run(&mut st, |t| {
        t.write(c1(), &g("o"), 0, a);
    });
    let v = dv(&mut st, "o");
    // a client write after the read: the rewrite of the old bytes must not apply
    run(&mut st, |t| {
        t.write(c1(), &g("o"), 4096, b);
    });
    assert!(!reformat(&mut st, "o", 0, a, v, lz4(), 0));
    let got = st.read(&c1(), &g("o"), 0, 8192).unwrap();
    assert_eq!(&got[4096..], b);
    // recreated object: same counter, other id
    let v = dv(&mut st, "o");
    run(&mut st, |t| {
        t.remove(c1(), &g("o"));
    });
    run(&mut st, |t| {
        t.write(c1(), &g("o"), 0, a);
    });
    let v2 = dv(&mut st, "o");
    let stale = DataVersion { dv: v2.dv, ..v };
    assert!(!reformat(&mut st, "o", 0, a, stale, lz4(), 0));
    // past the end, unaligned, empty, missing object
    assert!(!reformat(&mut st, "o", 32 << 10, a, v2, lz4(), 0));
    assert!(!reformat(&mut st, "o", 100, &a[..4096], v2, lz4(), 0));
    assert!(!reformat(&mut st, "o", 0, &[], v2, lz4(), 0));
    assert!(!reformat(&mut st, "missing", 0, a, v2, lz4(), 0));
    // tracking off: no version guard, no rewrite
    track(&mut st, false);
    let v3 = dv(&mut st, "o");
    assert!(!reformat(&mut st, "o", 0, a, v3, lz4(), 0));
    track(&mut st, true);
    let v4 = dv(&mut st, "o");
    assert!(reformat(&mut st, "o", 0, a, v4, lz4(), 0));
    assert_eq!(st.read(&c1(), &g("o"), 0, a.len() as u64).unwrap(), a);
}

#[test]
fn reformat_defragment_only_when_better() {
    let (disk, mut st) = tracked_store();
    let a: &'static [u8] = vec![b'a'; 256 << 10].leak();
    let c: &'static [u8] = vec![b'c'; 4096].leak();
    run(&mut st, |t| {
        t.write(c1(), &g("o"), 0, a);
    });
    // contiguous already: a rewrite is not less fragmented
    let s0 = span(&mut st, "o", 0, a.len() as u64);
    assert_eq!(s0.frags, 1);
    let v = dv(&mut st, "o");
    assert!(!reformat(&mut st, "o", 0, a, v, None, s0.frags as u32));
    // every other block overwritten (copy on write): scattered
    for blk in (0..64).step_by(2) {
        run(&mut st, |t| {
            t.write(c1(), &g("o"), blk * 4096, c);
        });
    }
    let want: Vec<u8> = (0..64)
        .flat_map(|blk| {
            if blk % 2 == 0 {
                c.to_vec()
            } else {
                a[..4096].to_vec()
            }
        })
        .collect();
    let s1 = span(&mut st, "o", 0, a.len() as u64);
    assert!(s1.frags > 1, "{s1:?}");
    let v = dv(&mut st, "o");
    assert!(reformat(&mut st, "o", 0, &want, v, None, s1.frags as u32));
    let s2 = span(&mut st, "o", 0, a.len() as u64);
    assert!(s2.frags < s1.frags, "{s1:?} -> {s2:?}");
    assert_eq!(dv(&mut st, "o"), v);
    assert_eq!(st.read(&c1(), &g("o"), 0, a.len() as u64).unwrap(), want);
    let img = image_of(st, &disk);
    fsck_ok(&img);
}

#[test]
fn span_stats_sees_shared_extents() {
    let (_disk, mut st) = tracked_store();
    let a: &'static [u8] = vec![b'a'; 64 << 10].leak();
    run(&mut st, |t| {
        t.write(c1(), &g("o"), 0, a);
    });
    assert_eq!(span(&mut st, "o", 0, 64 << 10).allocated_shared, 0);
    run(&mut st, |t| {
        t.push(TOp::Clone {
            cid: c1(),
            src: g("o"),
            dst: g("c"),
        });
    });
    let s = span(&mut st, "o", 0, 64 << 10);
    assert_eq!(s.allocated_shared, 64 << 10, "{s:?}");
    // a partial range counts only its blocks
    let p = span(&mut st, "o", 8192, 8192);
    assert_eq!((p.stored, p.allocated), (8192, 8192));
}

#[test]
fn dedup_records_persist_and_pass_fsck() {
    use store::obj::dedup::shard_range;
    let (disk, mut st) = tracked_store();
    for i in 0..20 {
        let name = format!("o{i}");
        run(&mut st, |t| {
            t.write(c1(), &g(&name), 0, b"data");
        });
        record(&mut st, &name, i, 1000 + i as u64);
    }
    let (lo, hi) = shard_range(1, 0, 0);
    let recs = st.dedup_scan(&lo, &hi, 100, false).unwrap();
    run(&mut st, |t| {
        t.push(TOp::DedupKv {
            shard: 0,
            puts: vec![],
            dels: vec![recs[3].0.clone()],
            del_range: None,
        });
    });
    let img = image_of(st, &disk);
    fsck_ok(&img);
    let (disk, mut st) = open(&img);
    assert!(st.check(true).unwrap().errors.is_empty());
    let got = st.dedup_scan(&lo, &hi, 100, false).unwrap();
    assert_eq!(got.len(), 19);
    assert!(got.windows(2).all(|w| w[0].0 < w[1].0));
    run(&mut st, |t| {
        t.push(TOp::DedupKv {
            shard: 0,
            puts: vec![],
            dels: vec![],
            del_range: Some((lo.clone(), hi.clone())),
        });
    });
    assert!(st.dedup_scan(&lo, &hi, 100, false).unwrap().is_empty());
    assert!(
        st.check(true).unwrap().errors.is_empty(),
        "dangling pointers/flags allowed"
    );
    fsck_ok(&image_of(st, &disk));
}

/// `zero` over whole blocks frees their extents and keeps the logical size (the source side of a link conversion relies
/// on it: setattr(link) + zero leaves no data blocks behind).
#[test]
fn zero_frees_extents_keeps_size() {
    const N: u64 = 4 << 20;
    let (disk, mut st) = tracked_store();
    let d: &'static [u8] = vec![0x5a; N as usize].leak();
    run(&mut st, |t| {
        t.write(c1(), &g("o"), 0, d);
    });
    let s = span(&mut st, "o", 0, N);
    assert_eq!((s.stored, s.allocated), (N, N), "{s:?}");
    run(&mut st, |t| {
        t.zero(c1(), &g("o"), 0, N);
    });
    let s = span(&mut st, "o", 0, N);
    assert_eq!((s.stored, s.allocated, s.extents), (0, 0, 0), "{s:?}");
    assert_eq!(st.stat(&c1(), &g("o")).unwrap().unwrap().size, N);
    // a size that ends inside a block: a zero up to the end frees the last block too; one that stops short keeps it
    const M: u64 = 3 * 4096 + 100;
    for (name, zero_len, alloc) in [("t", M, 0), ("u", M - 1, 4096), ("v", 4096 + 50, 3 * 4096)] {
        run(&mut st, |t| {
            t.write(c1(), &g(name), 0, &d[..M as usize]);
        });
        run(&mut st, |t| {
            t.zero(c1(), &g(name), 0, zero_len);
        });
        let s = span(&mut st, name, 0, M);
        assert_eq!(s.allocated, alloc, "{name}: {s:?}");
        assert_eq!(st.stat(&c1(), &g(name)).unwrap().unwrap().size, M);
        let back = st.read(&c1(), &g(name), 0, M).unwrap();
        assert!(back[..zero_len as usize].iter().all(|&b| b == 0));
        assert!(back[zero_len as usize..].iter().all(|&b| b == 0x5a));
    }
    // a zero from inside the last block to the end keeps that block's head
    const W: u64 = 4096 + 100;
    run(&mut st, |t| {
        t.write(c1(), &g("w"), 0, &d[..W as usize]);
    });
    run(&mut st, |t| {
        t.zero(c1(), &g("w"), W - 50, 50);
    });
    let back = st.read(&c1(), &g("w"), 0, W).unwrap();
    assert_eq!(back[..W as usize - 50], d[..W as usize - 50]);
    assert!(back[W as usize - 50..].iter().all(|&b| b == 0));
    assert_eq!(span(&mut st, "w", 0, W).allocated, 2 * 4096);
    fsck_ok(&image_of(st, &disk));
}

#[test]
fn first_link_makes_feat_dedup_durable() {
    use store::obj::onode::LINK_ATTR;
    let img = image();
    let (disk, mut st) = open(&img);
    run(&mut st, |t| {
        t.mkcoll(c1());
        t.write(c1(), &g("o"), 0, b"data");
    });
    let img = image_of(st, &disk);
    assert_eq!(features(&img) & FEAT_DEDUP, 0, "no link, no feature bit");
    let (disk, mut st) = open(&img);
    run(&mut st, |t| {
        t.setattr(c1(), &g("o"), LINK_ATTR, b"v");
    });
    assert_eq!(st.is_linked(&c1(), &g("o")).unwrap(), Some(true));
    let img = image_of(st, &disk);
    assert_ne!(
        features(&img) & FEAT_DEDUP,
        0,
        "FEAT_DEDUP is durable before the first linked onode"
    );
    fsck_ok(&img);
}

/// The first master transaction is size-checked before preparation enables FEAT_DEDUP.
#[test]
fn first_large_pending_master_passes_preflight_and_enables_dedup() {
    use store::obj::onode::PEND_ATTR;
    let img = image();
    assert_eq!(features(&img) & FEAT_DEDUP, 0);
    for gate_fails in [false, true] {
        let (disk, mut st) = open(&img);
        run(&mut st, |t| {
            t.mkcoll(c1());
        });
        let data = vec![7; 16 << 20];
        let pend = [1u32.to_le_bytes().as_slice(), &3u64.to_le_bytes()].concat();
        let mut t = OTxn::new();
        t.touch(c1(), &g("master"));
        t.setattr(c1(), &g("master"), PEND_ATTR, &pend);
        t.push(TOp::Truncate {
            cid: c1(),
            oid: g("master"),
            size: 0,
        });
        t.write(c1(), &g("master"), 0, &data);
        st.check_txn(&t).expect("preflight before the feature gate");
        assert_eq!(features(&disk.image()) & FEAT_DEDUP, 0);
        if gate_fails {
            disk.fail_writes(0, 2);
        }
        let r = st.commit(&store::Mounting::for_tests(), &t);
        if gate_fails {
            assert!(matches!(r, Err(ObjError::Unsupported(_))), "{r:?}");
            assert!(matches!(
                st.getattr(&c1(), &g("master"), PEND_ATTR),
                Err(ObjError::NoEnt)
            ));
        } else {
            r.unwrap();
            assert_eq!(
                st.getattr(&c1(), &g("master"), PEND_ATTR).unwrap(),
                Some(pend)
            );
            assert_eq!(
                st.read(&c1(), &g("master"), 0, data.len() as u64).unwrap(),
                data
            );
        }
        st.sync(&store::Mounting::for_tests()).unwrap();
        disk.clear_faults();
        let img = image_of(st, &disk);
        assert_eq!(features(&img) & FEAT_DEDUP != 0, !gate_fails);
        fsck_ok(&img);
    }
}

/// The FEAT_DEDUP gate write failed (both superblock copies refuse writes): a txn that sets, removes or moves a reserved
/// attr, or clones an object holding one, is refused `Unsupported` and leaves nothing behind (no attr with zeroed data
/// and no `F_LINK`); ops that touch no reserved key keep working.
#[test]
fn reserved_attrs_are_refused_when_the_feat_dedup_gate_failed() {
    use store::obj::onode::{LINK_ATTR, PEND_ATTR};
    let img = image();
    let (disk, mut st) = open(&img);
    run(&mut st, |t| {
        t.mkcoll(c1());
        t.write(c1(), &g("o"), 0, b"data");
    });
    disk.fail_writes(0, 2);
    let refused = |st: &mut St, ops: Vec<TOp<'static>>| {
        let mut t = OTxn::new();
        for o in ops {
            t.push(o);
        }
        assert!(
            matches!(
                st.commit(&store::Mounting::for_tests(), &t),
                Err(ObjError::Unsupported(_))
            ),
            "refused"
        );
    };
    for k in [LINK_ATTR, PEND_ATTR] {
        refused(
            &mut st,
            vec![TOp::SetAttrs {
                cid: c1(),
                oid: g("o"),
                attrs: vec![(k.to_vec().into(), b"v".to_vec().into())],
            }],
        );
        refused(
            &mut st,
            vec![TOp::RmAttr {
                cid: c1(),
                oid: g("o"),
                name: k.to_vec().into(),
            }],
        );
    }
    // a new object carrying the link attr is not created either
    refused(
        &mut st,
        vec![
            TOp::Write {
                cid: c1(),
                oid: g("n"),
                off: 0,
                data: b"zeros".to_vec().into(),
            },
            TOp::SetAttrs {
                cid: c1(),
                oid: g("n"),
                attrs: vec![(LINK_ATTR.to_vec().into(), b"v".to_vec().into())],
            },
        ],
    );
    assert_eq!(st.is_linked(&c1(), &g("o")).unwrap(), Some(false));
    assert_eq!(st.is_linked(&c1(), &g("n")).unwrap(), None, "nothing left");
    // plain attrs and clones are unaffected
    run(&mut st, |t| {
        t.setattr(c1(), &g("o"), b"user", b"x");
        t.push(TOp::Clone {
            cid: c1(),
            src: g("o"),
            dst: g("c"),
        });
    });
    assert_eq!(st.is_linked(&c1(), &g("c")).unwrap(), Some(false));
    // (the gate retried once more with the first txn still parked; settle it while the faults are on)
    st.sync(&store::Mounting::for_tests()).unwrap();
    disk.clear_faults();
    let img = image_of(st, &disk);
    assert_eq!(features(&img) & FEAT_DEDUP, 0);
    fsck_ok(&img);
}

#[test]
fn link_flag_follows_the_link_attr() {
    use store::obj::onode::LINK_ATTR;
    let (disk, mut st) = tracked_store();
    let linked = |st: &mut St, o: &str| st.is_linked(&c1(), &g(o)).unwrap();
    run(&mut st, |t| {
        t.write(c1(), &g("o"), 0, b"data");
        t.write(c1(), &g("u"), 0, b"data");
        t.setattr(c1(), &g("u"), b"_dedup_link", b"user xattr");
    });
    assert_eq!(
        (linked(&mut st, "o"), linked(&mut st, "u")),
        (Some(false), Some(false))
    );
    assert_eq!(linked(&mut st, "none"), None);
    run(&mut st, |t| {
        t.setattr(c1(), &g("o"), LINK_ATTR, b"v");
    });
    assert_eq!(linked(&mut st, "o"), Some(true));
    assert_eq!(
        linked(&mut st, "u"),
        Some(false),
        "a user xattr does not link"
    );
    // a linked object is never cloned (a clone would hold its link key a second time): the txn is refused
    let mut t = OTxn::new();
    t.push(TOp::Clone {
        cid: c1(),
        src: g("o"),
        dst: g("c"),
    });
    assert!(matches!(
        st.commit(&store::Mounting::for_tests(), &t),
        Err(ObjError::Invalid(_))
    ));
    assert_eq!(linked(&mut st, "c"), None);
    // a clone of the unlinked object, then linked
    run(&mut st, |t| {
        t.push(TOp::Clone {
            cid: c1(),
            src: g("u"),
            dst: g("c"),
        });
        t.setattr(c1(), &g("c"), LINK_ATTR, b"v");
    });
    assert_eq!(linked(&mut st, "c"), Some(true));
    let (disk2, mut st2) = {
        let img = image_of(st, &disk);
        fsck_ok(&img);
        open(&img)
    };
    assert_eq!(linked(&mut st2, "o"), Some(true), "persists across remount");
    run(&mut st2, |t| {
        t.push(TOp::RmAttr {
            cid: c1(),
            oid: g("o"),
            name: LINK_ATTR.to_vec().into(),
        });
        t.push(TOp::RmAttrs {
            cid: c1(),
            oid: g("c"),
        });
    });
    assert_eq!(
        (linked(&mut st2, "o"), linked(&mut st2, "c")),
        (Some(false), Some(false))
    );
    run(&mut st2, |t| {
        t.setattr(c1(), &g("o"), LINK_ATTR, b"v");
    });
    run(&mut st2, |t| {
        t.push(TOp::Remove {
            cid: c1(),
            oid: g("o"),
        });
    });
    assert_eq!(linked(&mut st2, "o"), None);
    let img = image_of(st2, &disk2);
    fsck_ok(&img);
    let (_d, mut st3) = open(&img);
    assert_eq!(linked(&mut st3, "c"), Some(false));
}

/// A link attr value (doc/spec/dedup-linking.md 5): tier pool 9, SHA-256, digest `[d; 32]`, incarnation 5, `link`.
fn link_val(d: u8, link: u64) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&9i64.to_le_bytes());
    body.push(1);
    body.extend_from_slice(&32u32.to_le_bytes());
    body.extend_from_slice(&[d; 32]);
    body.extend_from_slice(&5u64.to_le_bytes());
    body.extend_from_slice(&link.to_le_bytes());
    body.extend_from_slice(&4096u64.to_le_bytes());
    let mut v = vec![1, 1];
    v.extend_from_slice(&(body.len() as u32).to_le_bytes());
    v.extend_from_slice(&body);
    v
}

/// The UNREF queue records of `st`: `(tier pool, incarnation, link id) -> value`.
fn unrefs(st: &mut St) -> Vec<((i64, u64, u64), store::obj::dedup::UnrefValue)> {
    use store::obj::dedup::{UnrefValue, parse_unref_key, unref_range};
    let (a, b) = unref_range();
    st.dedup_scan(&a, &b, 1000, false)
        .unwrap()
        .into_iter()
        .map(|(k, v, _)| {
            (
                {
                    let (tier, _, _, inc, link) = parse_unref_key(&k).unwrap();
                    (tier, inc, link)
                },
                UnrefValue::decode(&v).unwrap(),
            )
        })
        .collect()
}

#[test]
fn unref_records_only_with_the_mark() {
    use store::obj::dedup::{UnrefValue, unref_key};
    use store::obj::onode::LINK_ATTR;
    let (disk, mut st) = tracked_store();
    run(&mut st, |t| {
        for (i, o) in ["a", "b", "c", "d", "e", "src"].iter().enumerate() {
            t.write(c1(), &g(o), 0, b"data");
            if *o != "src" {
                let v: &'static [u8] = link_val(i as u8, i as u64 + 1).leak();
                t.setattr(c1(), &g(o), LINK_ATTR, v);
            }
        }
        t.write(c1(), &g("plain"), 0, b"data");
    });
    // unmarked unlinks (recovery pushes, stray removal): no record
    run(&mut st, |t| {
        t.push(TOp::RmAttr {
            cid: c1(),
            oid: g("a"),
            name: LINK_ATTR.to_vec().into(),
        });
        t.push(TOp::Remove {
            cid: c1(),
            oid: g("b"),
        });
    });
    assert!(unrefs(&mut st).is_empty());
    // marked: rmattr of the link attr, rmattrs, remove, replaced clone destination; a plain object and a user xattr
    // queue nothing
    let mut t = OTxn::new();
    t.unref = true;
    t.push(TOp::RmAttrs {
        cid: c1(),
        oid: g("c"),
    });
    t.push(TOp::Remove {
        cid: c1(),
        oid: g("d"),
    });
    t.push(TOp::Clone {
        cid: c1(),
        src: g("src"),
        dst: g("e"),
    });
    t.push(TOp::Remove {
        cid: c1(),
        oid: g("plain"),
    });
    t.push(TOp::RmAttr {
        cid: c1(),
        oid: g("a"),
        name: LINK_ATTR.to_vec().into(),
    });
    st.commit(&store::Mounting::for_tests(), &t).unwrap();
    let got = unrefs(&mut st);
    let want: Vec<_> = [("c", 2u8), ("d", 3), ("e", 4)]
        .into_iter()
        .map(|(o, i)| {
            (
                (9, 5, i as u64 + 1),
                UnrefValue {
                    alg: 1,
                    digest: vec![i; 32],
                    oid: g(o),
                },
            )
        })
        .collect();
    assert_eq!(got, want);
    assert_eq!(
        want[0].1.master_name().unwrap(),
        format!("sha256.{}", "02".repeat(32))
    );
    assert_eq!(st.is_linked(&c1(), &g("e")).unwrap(), Some(false));
    // the drain deletes finished records through the dedup KV op (puts of U keys stay refused)
    let mut t = OTxn::new();
    t.push(TOp::DedupKv {
        shard: 0,
        puts: vec![(unref_key(9, 1, &[0; 32], 5, 99), vec![1])],
        dels: vec![],
        del_range: None,
    });
    assert!(st.commit(&store::Mounting::for_tests(), &t).is_err());
    let mut t = OTxn::new();
    t.push(TOp::DedupKv {
        shard: 0,
        puts: vec![],
        dels: vec![unref_key(9, 1, &[2; 32], 5, 3)],
        del_range: None,
    });
    st.commit(&store::Mounting::for_tests(), &t).unwrap();
    assert_eq!(unrefs(&mut st).len(), 2);
    let img = image_of(st, &disk);
    assert_ne!(features(&img) & FEAT_DEDUP, 0);
    fsck_ok(&img);
    let (_d, mut st) = open(&img);
    assert_eq!(unrefs(&mut st).len(), 2, "records are durable");
}

/// Crash matrix of unlinks that queue UNREF: a linked object's removal and its record are atomic.
#[test]
fn crash_matrix_unref_records() {
    use store::obj::onode::LINK_ATTR;
    let img0 = image();
    let (d, mut st) = open(&img0);
    run(&mut st, |t| {
        t.mkcoll(c1());
        for i in 0..6u8 {
            let (d, v): (&'static [u8], &'static [u8]) =
                (vec![i; 8192].leak(), link_val(i, i as u64).leak());
            t.write(c1(), &g(&format!("l{i}")), 0, d);
            t.setattr(c1(), &g(&format!("l{i}")), LINK_ATTR, v);
        }
    });
    st.checkpoint(&store::Mounting::for_tests()).unwrap();
    drop(st);
    let img = d.image();
    let mut sc = Vec::new();
    for i in 0..6u8 {
        let mut t = OTxn::new();
        t.unref = true;
        if i % 2 == 0 {
            t.push(TOp::Remove {
                cid: c1(),
                oid: g(&format!("l{i}")),
            });
        } else {
            t.push(TOp::RmAttr {
                cid: c1(),
                oid: g(&format!("l{i}")),
                name: LINK_ATTR.to_vec().into(),
            });
            let d: &'static [u8] = vec![i; 8192].leak();
            t.write(c1(), &g(&format!("l{i}")), 0, d);
        }
        sc.push(t);
    }
    let check = |img: &SimImage| -> Result<(), String> {
        let dd = SimDisk::from_image(img, sim());
        fsck(&mut dd.queue(), &mut SimClock::default(), Some(&fsck_refs))?;
        let d2 = dd.clone();
        let (mut st, _) =
            Store::mount(move || d2.queue(), SimClock::default(), StoreCfg::default())
                .map_err(|e| format!("mount: {e:?}"))?;
        let recs = unrefs(&mut st);
        for i in 0..6u8 {
            let linked = st
                .is_linked(&c1(), &g(&format!("l{i}")))
                .map_err(|e| format!("{e:?}"))?;
            let rec = recs.iter().any(|((_, _, l), _)| *l == i as u64);
            if rec == (linked == Some(true)) {
                return Err(format!("l{i}: linked {linked:?}, record {rec}"));
            }
        }
        Ok(())
    };
    let events = crash_run(&img, 1, None, &sc).events();
    check(&crash_run(&img, 1, None, &sc).image()).unwrap();
    let mut n = 0;
    for k in 0..events {
        for (pi, pol) in [
            CrashPolicy::DROP_ALL,
            CrashPolicy::PERSIST_ALL,
            CrashPolicy::MIXED,
        ]
        .into_iter()
        .enumerate()
        {
            let disk = crash_run(&img, k * 7 + pi as u64 + 1, Some(k), &sc);
            disk.crash_now();
            if let Err(e) = check(&disk.crash_image(pol)) {
                panic!("crash at event {k} policy #{pi}: {e}");
            }
            n += 1;
        }
    }
    eprintln!("unref crash matrix: {events} events, {n} scenarios");
    assert!(n > 30);
}

// ------------------------------------------------------------------------------------- crash matrix (format change)

/// Script: tracking on, then 24 full overwrites of 4 objects (content byte = write index), a dedup record with every
/// third write in the same txn.
fn crash_script() -> Vec<OTxn<'static>> {
    let mut sc = Vec::new();
    let mut t = OTxn::new();
    t.push(TOp::SetCollDvTrack {
        cid: c1(),
        on: true,
    });
    sc.push(t);
    for i in 0..24u8 {
        let mut t = OTxn::new();
        let d: &'static [u8] = vec![i; 8192].leak();
        t.write(c1(), &g(&format!("o{}", i % 4)), 0, d);
        sc.push(t);
        if i % 3 == 0 {
            let mut t = OTxn::new();
            t.push(TOp::DedupRecord {
                cid: c1(),
                oid: g(&format!("o{}", i % 4)),
                alg: store::obj::dedup::DigestAlg::Sha256,
                digest: vec![i; 32],
                ts_ns: i as u64 + 1,
                ev: (0, 0),
                // The harness captures the actual onode id/state after the preceding write.
                expect: DataVersion {
                    id: 0,
                    dv_gen: 0,
                    dv: 0,
                    tracking: true,
                },
            });
            sc.push(t);
        }
    }
    sc
}

/// Run the script on `img`, crash at IO event `k` (if any).
fn crash_run(img: &SimImage, seed: u64, k: Option<u64>, sc: &[OTxn<'static>]) -> SimDisk {
    let mut s2 = sim();
    s2.seed = seed;
    let disk = SimDisk::from_image(img, s2);
    let d2 = disk.clone();
    let (mut st, _) =
        Store::mount(move || d2.queue(), SimClock::default(), StoreCfg::default()).unwrap();
    if let Some(k) = k {
        disk.arm_crash(disk.events() + k);
    }
    for (i, t) in sc.iter().enumerate() {
        if disk.crashed() {
            break;
        }
        let mut t = t.clone();
        for op in &mut t.ops {
            if let TOp::DedupRecord {
                cid, oid, expect, ..
            } = op
            {
                match st.data_version(cid, oid) {
                    Ok(Some(now)) => *expect = now,
                    Err(_) if disk.crashed() => break,
                    other => panic!("capture: {other:?}"),
                }
            }
        }
        if disk.crashed() {
            break;
        }
        match st.queue(&t, i as u64 + 1) {
            Ok(_) => {}
            Err(_) if disk.crashed() => break,
            Err(e) => panic!("queue: {e:?}"),
        }
        let mut a = Vec::new();
        if st.poll(&mut a).is_err() {
            break;
        }
        if i % 5 == 0 {
            st.shards[0].sh.request_checkpoint();
        }
    }
    if !disk.crashed() {
        let mut a = Vec::new();
        for _ in 0..200 {
            if st.poll(&mut a).is_err() {
                break;
            }
            st.idle();
        }
    }
    disk
}

/// Recovered state invariants: fsck, feature bit before any record that needs it, data version atomic with the data,
/// records only with their write.
fn crash_check(img: &SimImage) -> Result<(), String> {
    let d = SimDisk::from_image(img, sim());
    fsck(&mut d.queue(), &mut SimClock::default(), Some(&fsck_refs))?;
    let feat = features(img) & FEAT_DEDUP != 0;
    let d2 = d.clone();
    let (mut st, _) = Store::mount(move || d2.queue(), SimClock::default(), StoreCfg::default())
        .map_err(|e| format!("mount: {e:?}"))?;
    let report = st.check(true).map_err(|e| format!("{e:?}"))?;
    if !report.errors.is_empty() {
        return Err(format!("{report:?}"));
    }
    let (lo, hi) = store::obj::dedup::shard_range(1, 0, 0);
    let recs = if feat {
        st.dedup_scan(&lo, &hi, 100, false)
            .map_err(|e| format!("{e:?}"))?
    } else {
        Vec::new()
    };
    let mut last = [None::<u8>; 4];
    for o in 0..4u8 {
        let Some(v) = st
            .data_version(&c1(), &g(&format!("o{o}")))
            .map_err(|e| format!("{e:?}"))?
        else {
            continue;
        };
        let data = st
            .read(&c1(), &g(&format!("o{o}")), 0, 8192)
            .map_err(|e| format!("{e:?}"))?;
        let i = data[0];
        if data.iter().any(|b| *b != i) || i % 4 != o {
            return Err(format!("o{o}: torn or foreign content {i}"));
        }
        if !feat && v.dv != 0 {
            return Err(format!("o{o}: data version {} without FEAT_DEDUP", v.dv));
        }
        // tracking was on before the first write: the counter is the number of writes the content shows
        if v.tracking && v.dv != (i / 4) as u64 + 1 {
            return Err(format!(
                "o{o}: content of write {i} with data version {}",
                v.dv
            ));
        }
        last[o as usize] = Some(i);
    }
    for (k, _, _) in recs {
        let i = store::obj::dedup::parse_key(&k).unwrap().digest[0];
        if last[(i % 4) as usize] != Some(i) {
            return Err(format!("record of write {i} without its write"));
        }
    }
    Ok(())
}

#[test]
fn crash_matrix_tracking_and_records() {
    let img0 = image();
    let (d, mut st) = open(&img0);
    run(&mut st, |t| {
        t.mkcoll(c1());
    });
    st.checkpoint(&store::Mounting::for_tests()).unwrap();
    drop(st);
    let img = d.image();
    let sc = crash_script();
    let events = crash_run(&img, 1, None, &sc).events();
    assert!(crash_check(&crash_run(&img, 1, None, &sc).image()).is_ok());
    let mut n = 0;
    for k in 0..events {
        for (pi, pol) in [
            CrashPolicy::DROP_ALL,
            CrashPolicy::PERSIST_ALL,
            CrashPolicy::MIXED,
        ]
        .into_iter()
        .enumerate()
        {
            let disk = crash_run(&img, k * 7 + pi as u64 + 1, Some(k), &sc);
            disk.crash_now();
            if let Err(e) = crash_check(&disk.crash_image(pol)) {
                panic!("crash at event {k} policy #{pi}: {e}");
            }
            n += 1;
        }
    }
    eprintln!("dedup crash matrix: {events} events, {n} scenarios");
    assert!(n > 30);
}

/// A deep-scrub rewrite never blocks the PG core (review M6): on a cold page cache it is refused (`Ok(false)`, the
/// page loads it started serve the next try), then applies once the pages are in.
#[test]
fn reformat_on_a_cold_cache_never_waits() {
    let (disk, mut st) = tracked_store();
    let a: &'static [u8] = vec![b'a'; 16 << 10].leak();
    run(&mut st, |t| {
        t.write(c1(), &g("target"), 0, a);
    });
    // small inline objects: a tree many times the reopened cache
    let small: &'static [u8] = vec![b's'; 400].leak();
    let objs: Vec<String> = (0..10_000).map(|i| format!("o{i:05}")).collect();
    for chunk in objs.chunks(100) {
        run(&mut st, |t| {
            for o in chunk {
                t.write(c1(), &g(o), 0, small);
            }
        });
    }
    let v = dv(&mut st, "target");
    let img = image_of(st, &disk);
    // a cache far smaller than the tree: the object's pages are not resident after the mount
    let disk = SimDisk::from_image(&img, sim());
    let d2 = disk.clone();
    let mut cfg = StoreCfg::default();
    cfg.shard.cache_pages = 32;
    let (mut st, _) = Store::mount(move || d2.queue(), SimClock::default(), cfg).unwrap();
    let mut t = OTxn::new();
    t.comp = lz4();
    t.push(TOp::Reformat {
        cid: c1(),
        oid: g("target"),
        off: 0,
        data: store::obj::txn::Bytes::Borrowed(a),
        expect: v,
        max_frags: 0,
    });
    assert!(
        !st.try_local(&t, 1 << 40).unwrap(),
        "a page miss must not be waited for"
    );
    let mut tries = 1;
    while !st.try_local(&t, 1 << 40).unwrap() {
        st.idle();
        st.poll(&mut Vec::new()).unwrap();
        tries += 1;
        assert!(tries < 10_000, "the started loads never completed");
    }
    st.sync(&store::Mounting::for_tests()).unwrap();
    assert_eq!(st.read(&c1(), &g("target"), 0, a.len() as u64).unwrap(), a);
}

/// Store-local checked recording, used by every lifecycle and replay test below.
fn record(
    st: &mut St,
    name: &str,
    digest: u8,
    ts_ns: u64,
) -> (Vec<u8>, store::obj::dedup::RecordValue) {
    record_ev(st, name, digest, ts_ns, (0, 0))
}

fn record_ev(
    st: &mut St,
    name: &str,
    digest: u8,
    ts_ns: u64,
    ev: (u32, u64),
) -> (Vec<u8>, store::obj::dedup::RecordValue) {
    use store::obj::dedup::{DigestAlg, RecordValue, key};
    let expect = dv(st, name);
    let k = key(
        1,
        DigestAlg::Sha256,
        &[digest; 32],
        g(name).hobj.hash.reverse_bits(),
        expect.id,
    );
    let mut t = OTxn::new();
    t.push(TOp::DedupRecord {
        cid: c1(),
        oid: g(name),
        alg: DigestAlg::Sha256,
        digest: vec![digest; 32],
        ts_ns,
        ev,
        expect,
    });
    assert!(st.try_local(&t, ts_ns).unwrap());
    st.sync(&store::Mounting::for_tests()).unwrap();
    let v = RecordValue::decode(&st.dedup_get(&c1(), &k).unwrap().unwrap()).unwrap();
    (k, v)
}

fn flagged(st: &mut St, id: u64) -> bool {
    use store::obj::{
        keys::onode_key,
        onode::{F_DREC, Onode},
    };
    // The check loads the onodes through the normal blocking read path.
    let rep = st.check(false).unwrap();
    assert!(rep.errors.is_empty(), "{rep:?}");
    let mut v = Vec::new();
    if !st.shards[0].sh.get(&onode_key(id), &mut v).unwrap() {
        return false;
    }
    Onode::decode(&v).unwrap().flags & F_DREC != 0
}

#[test]
fn rescrub_keeps_identity_write_replaces_incarnation_and_stale_capture_is_dropped() {
    use store::obj::dedup::{DigestAlg, pointer_key};
    let (disk, mut st) = tracked_store();
    run(&mut st, |t| {
        t.write(c1(), &g("o"), 0, b"data");
    });
    let before = dv(&mut st, "o");
    let (k, a) = record(&mut st, "o", 1, 100);
    let (k2, b) = record(&mut st, "o", 1, 200);
    assert_eq!(k, k2);
    assert_eq!((a.incarnation, b.incarnation, b.ts_ns), (100, 100, 200));
    assert!(flagged(&mut st, before.id));
    run(&mut st, |t| {
        t.write(c1(), &g("o"), 0, b"new!");
    });
    assert!(st.dedup_get(&c1(), &k).unwrap().is_none());
    assert!(
        st.dedup_get(&c1(), &pointer_key(1, before.id))
            .unwrap()
            .is_none()
    );
    let mut t = OTxn::new();
    t.push(TOp::DedupRecord {
        cid: c1(),
        oid: g("o"),
        alg: DigestAlg::Sha256,
        digest: vec![1; 32],
        ts_ns: 250,
        ev: (0, 0),
        expect: before,
    });
    assert!(!st.try_local(&t, 250).unwrap());
    let (new, c) = record(&mut st, "o", 2, 300);
    assert_ne!(new, k);
    assert_eq!(c.incarnation, 300);
    // Changing the digest without a write also removes the previous key atomically.
    let (latest, _) = record(&mut st, "o", 3, 400);
    assert!(st.dedup_get(&c1(), &new).unwrap().is_none());
    assert_eq!(
        st.dedup_get(&c1(), &pointer_key(1, before.id)).unwrap(),
        Some(latest.clone())
    );
    // A write of the same bytes removes the record too; recollection at the same key must create a new incarnation.
    run(&mut st, |t| {
        t.write(c1(), &g("o"), 0, b"new!");
    });
    assert!(st.dedup_get(&c1(), &latest).unwrap().is_none());
    let (same, d) = record(&mut st, "o", 3, 500);
    assert_eq!(same, latest);
    assert_eq!(d.incarnation, 500);
    let img = image_of(st, &disk);
    let (_, mut st) = open(&img);
    assert_eq!(st.dedup_get(&c1(), &same).unwrap(), Some(d.encode()));
    assert!(st.check(true).unwrap().errors.is_empty());
}

/// Record value v2 (doc/spec/dedup-collection.md 12.6): the eversion round-trips, a same-key rescrub keeps the
/// incarnation only while data state and eversion are unchanged, a version 1 value is refused and counted apart.
#[test]
fn record_value_v2_eversion_and_legacy_values() {
    use store::obj::dedup::{DigestAlg, RecordValue, key, pointer_key};
    let (_, mut st) = tracked_store();
    run(&mut st, |t| {
        t.write(c1(), &g("o"), 0, b"data");
    });
    let (k, a) = record_ev(&mut st, "o", 1, 100, (3, 77));
    assert_eq!(a.ev, (3, 77));
    let (_, b) = record_ev(&mut st, "o", 1, 200, (3, 77));
    assert_eq!((b.incarnation, b.ts_ns, b.ev), (100, 200, (3, 77)));
    // the eversion moved on (an xattr-only op, a partial write): same key, new incarnation
    let (k2, c) = record_ev(&mut st, "o", 1, 300, (3, 78));
    assert_eq!((k2, c.incarnation, c.ev), (k.clone(), 300, (3, 78)));
    // an EC record is a record like any other (algorithm 2 key)
    let id = dv(&mut st, "o").id;
    let ec = key(
        1,
        DigestAlg::EcSha256,
        &[9; 32],
        g("o").hobj.hash.reverse_bits(),
        id,
    );
    assert_eq!(
        store::obj::dedup::parse_key(&ec).unwrap().alg,
        DigestAlg::EcSha256
    );
    // a version 1 value (as written before the eversion field) is refused and counted apart by the check
    let mut v1 = c.encode();
    v1[0] = 1;
    v1.drain(33..45);
    assert!(RecordValue::is_legacy(&v1) && RecordValue::decode(&v1).is_none());
    let shard = st.dedup_shards()[0];
    run(&mut st, |t| {
        t.push(TOp::DedupKv {
            shard,
            puts: vec![(k.clone(), v1.clone())],
            dels: vec![],
            del_range: None,
        });
    });
    assert_eq!(
        st.dedup_get(&c1(), &pointer_key(1, id)).unwrap(),
        Some(k.clone())
    );
    let rep = st.check(false).unwrap();
    assert_eq!(rep.dedup_legacy, 1, "{rep:?}");
    assert!(rep.errors.is_empty(), "{rep:?}");
}

#[test]
fn every_data_mutation_invalidates_with_tracking_on_and_off() {
    use store::obj::dedup::pointer_key;
    for tracking in [true, false] {
        for op in [
            "write",
            "append",
            "zero",
            "truncate",
            "clone_range",
            "clone",
            "move_onto",
            "move_of",
            "remove",
        ] {
            let (_, mut st) = tracked_store();
            run(&mut st, |t| {
                t.write(c1(), &g("o"), 0, b"old data");
                t.write(c1(), &g("src"), 0, b"new data");
            });
            let id = dv(&mut st, "o").id;
            let (k, _) = record(&mut st, "o", 1, 100);
            let (src_key, _) = record(&mut st, "src", 2, 101);
            let src_id = dv(&mut st, "src").id;
            track(&mut st, tracking);
            run(&mut st, |t| match op {
                "write" => {
                    t.write(c1(), &g("o"), 0, b"X");
                }
                "append" => {
                    t.write(c1(), &g("o"), 8, b"X");
                }
                "zero" => {
                    t.zero(c1(), &g("o"), 1, 2);
                }
                "truncate" => {
                    t.truncate(c1(), &g("o"), 4);
                }
                "clone_range" => {
                    t.push(TOp::CloneRange {
                        cid: c1(),
                        src: g("src"),
                        dst: g("o"),
                        src_off: 0,
                        len: 8,
                        dst_off: 0,
                    });
                }
                "clone" => {
                    t.push(TOp::Clone {
                        cid: c1(),
                        src: g("src"),
                        dst: g("o"),
                    });
                }
                "move_onto" => {
                    t.push(TOp::MoveRename {
                        cid: c1(),
                        oid: g("src"),
                        dcid: c1(),
                        doid: g("o"),
                    });
                }
                "move_of" => {
                    t.push(TOp::MoveRename {
                        cid: c1(),
                        oid: g("o"),
                        dcid: c1(),
                        doid: g("new"),
                    });
                }
                "remove" => {
                    t.remove(c1(), &g("o"));
                }
                _ => unreachable!(),
            });
            st.sync(&store::Mounting::for_tests()).unwrap();
            assert!(
                st.dedup_get(&c1(), &k).unwrap().is_none(),
                "{op} tracking={tracking}"
            );
            assert!(
                st.dedup_get(&c1(), &pointer_key(1, id)).unwrap().is_none(),
                "{op}"
            );
            assert!(!flagged(&mut st, id), "{op} left flag");
            if op == "move_onto" {
                assert!(st.dedup_get(&c1(), &src_key).unwrap().is_none());
                assert!(
                    st.dedup_get(&c1(), &pointer_key(1, src_id))
                        .unwrap()
                        .is_none()
                );
                assert!(!flagged(&mut st, src_id));
            } else {
                assert!(
                    st.dedup_get(&c1(), &src_key).unwrap().is_some(),
                    "{op} changed source"
                );
            }
            if op == "clone" {
                let new_id = dv(&mut st, "o").id;
                assert!(!flagged(&mut st, new_id), "clone copied F_DREC");
            }
        }
    }
}

#[test]
fn metadata_and_reformat_preserve_records() {
    for tracking in [true, false] {
        let (_, mut st) = tracked_store();
        run(&mut st, |t| {
            t.write(c1(), &g("o"), 0, &[7; 8192]);
        });
        let (k, v) = record(&mut st, "o", 7, 100);
        let expect = dv(&mut st, "o");
        let mut t = OTxn::new();
        t.push(TOp::Reformat {
            cid: c1(),
            oid: g("o"),
            off: 0,
            data: vec![7; 8192].into(),
            expect,
            max_frags: 0,
        });
        assert!(st.try_local(&t, 200).unwrap());
        st.sync(&store::Mounting::for_tests()).unwrap();
        track(&mut st, tracking);
        run(&mut st, |t| {
            t.setattr(c1(), &g("o"), b"a", b"v");
            t.push(TOp::OmapSetKeys {
                cid: c1(),
                oid: g("o"),
                pairs: vec![(b"k".as_slice().into(), b"v".as_slice().into())],
            });
            t.push(TOp::OmapSetHeader {
                cid: c1(),
                oid: g("o"),
                header: b"h".as_slice().into(),
            });
            t.push(TOp::OmapRmKeys {
                cid: c1(),
                oid: g("o"),
                keys: vec![b"k".as_slice().into()],
            });
            t.push(TOp::OmapClear {
                cid: c1(),
                oid: g("o"),
            });
            t.push(TOp::RmAttrs {
                cid: c1(),
                oid: g("o"),
            });
        });
        assert_eq!(st.dedup_get(&c1(), &k).unwrap(), Some(v.encode()));
        assert!(flagged(&mut st, expect.id));
    }
}

#[test]
fn fences_preserve_new_record_and_fsck_rejects_missing_pointer() {
    use store::obj::dedup::{RecordValue, pointer_key};
    let (_, mut st) = tracked_store();
    run(&mut st, |t| {
        t.write(c1(), &g("o"), 0, b"data");
    });
    let id = dv(&mut st, "o").id;
    let (old, v) = record(&mut st, "o", 1, 100);
    let fence = |st: &mut St, key: &Vec<u8>, incarnation| {
        let mut t = OTxn::new();
        t.push(TOp::DedupRecordDel {
            shard: 0,
            key: key.clone(),
            incarnation,
        });
        assert!(st.try_local(&t, 500).unwrap());
        st.sync(&store::Mounting::for_tests()).unwrap();
    };
    fence(&mut st, &old, v.incarnation);
    assert!(
        st.check(true).unwrap().errors.is_empty(),
        "flag without pointer is allowed"
    );
    let (same, newer) = record(&mut st, "o", 1, 200);
    assert_eq!(same, old);
    fence(&mut st, &old, v.incarnation);
    assert_eq!(st.dedup_get(&c1(), &same).unwrap(), Some(newer.encode()));
    let (different, latest) = record(&mut st, "o", 2, 300);
    fence(&mut st, &old, v.incarnation);
    assert_eq!(
        st.dedup_get(&c1(), &pointer_key(1, id)).unwrap(),
        Some(different.clone())
    );
    assert_eq!(
        st.dedup_get(&c1(), &different).unwrap(),
        Some(latest.encode())
    );
    // Fence deletes pointer and record; injecting that record alone must fail logical fsck.
    fence(&mut st, &different, latest.incarnation);
    run(&mut st, |t| {
        t.push(TOp::DedupKv {
            shard: 0,
            puts: vec![(different, RecordValue { ..latest }.encode())],
            dels: vec![],
            del_range: None,
        });
    });
    let report = st.check(true).unwrap();
    assert!(
        report
            .errors
            .iter()
            .any(|e| e.contains("no matching pointer")),
        "{report:?}"
    );
}

/// PG-local incarnations and link ids may coincide for different masters on one shard.
#[test]
fn unref_intents_keep_distinct_master_identities_and_drain() {
    use store::obj::dedup::{unref_key, unref_range};
    use store::obj::onode::LINK_ATTR;
    let (disk, mut st) = tracked_store();
    run(&mut st, |t| {
        for (name, digest) in [("a", 1), ("b", 2)] {
            t.write(c1(), &g(name), 0, b"data");
            t.setattr(c1(), &g(name), LINK_ATTR, link_val(digest, 7).leak());
        }
    });
    let mut t = OTxn::new();
    t.unref = true;
    for name in ["a", "b"] {
        t.push(TOp::Remove {
            cid: c1(),
            oid: g(name),
        });
    }
    st.commit(&store::Mounting::for_tests(), &t).unwrap();
    assert_eq!(unrefs(&mut st).len(), 2);
    let img = image_of(st, &disk);
    fsck_ok(&img);
    let (_disk, mut st) = open(&img);
    assert_eq!(unrefs(&mut st).len(), 2, "both intents replay");
    for digest in [1, 2] {
        let mut t = OTxn::new();
        t.push(TOp::DedupKv {
            shard: 0,
            puts: vec![],
            dels: vec![unref_key(9, 1, &[digest; 32], 5, 7)],
            del_range: None,
        });
        st.commit(&store::Mounting::for_tests(), &t).unwrap();
        assert_eq!(unrefs(&mut st).len(), 2 - digest as usize);
    }
    let (lo, hi) = unref_range();
    assert!(st.dedup_scan(&lo, &hi, 10, false).unwrap().is_empty());
}

fn pending_objects(st: &mut St) -> Vec<Ghobject> {
    let (lo, hi) = store::obj::dedup::pend_range();
    st.dedup_scan(&lo, &hi, 100, false)
        .unwrap()
        .into_iter()
        .map(|(k, _, _)| store::obj::dedup::parse_pend_key(&k).unwrap())
        .collect()
}

/// Recovery's temp-to-head rename moves P atomically, including destination replacement.
#[test]
fn pending_index_follows_rename_and_head_clone() {
    use store::obj::onode::PEND_ATTR;
    let (disk, mut st) = tracked_store();
    run(&mut st, |t| {
        for name in ["temp", "final"] {
            t.setattr(c1(), &g(name), PEND_ATTR, b"pending");
        }
        t.write(c1(), &g("plain"), 0, b"data");
    });
    let added = st.pend_added();
    run(&mut st, |t| {
        t.push(TOp::MoveRename {
            cid: c1(),
            oid: g("temp"),
            dcid: c1(),
            doid: g("final"),
        });
    });
    assert!(
        st.pend_added() > added,
        "renamed pending state wakes the scanner"
    );
    run(&mut st, |t| {
        t.push(TOp::Clone {
            cid: c1(),
            src: g("final"),
            dst: g("clone"),
        });
        let mut snapshot = g("final");
        snapshot.hobj.snap = SnapId(1);
        t.push(TOp::Clone {
            cid: c1(),
            src: g("final"),
            dst: snapshot,
        });
    });
    let added = st.pend_added();
    run(&mut st, |t| {
        let mut snapshot = g("final");
        snapshot.hobj.snap = SnapId(1);
        let mut renamed = g("renamed-snapshot");
        renamed.hobj.snap = SnapId(2);
        t.push(TOp::MoveRename {
            cid: c1(),
            oid: snapshot,
            dcid: c1(),
            doid: renamed,
        });
        // Recovery/migration SetAttrs obeys the same head-only rule as clone and rename.
        let mut imported = g("imported-snapshot");
        imported.hobj.snap = SnapId(3);
        t.setattr(c1(), &imported, PEND_ATTR, b"pending");
    });
    assert_eq!(
        st.pend_added(),
        added,
        "snapshots do not wake the head resolver"
    );
    let mut expected = vec![g("final"), g("clone")];
    expected.sort_by_key(store::obj::dedup::pend_key);
    assert_eq!(pending_objects(&mut st), expected);
    let img = image_of(st, &disk);
    fsck_ok(&img);
    let (_disk, mut st) = open(&img);
    assert_eq!(pending_objects(&mut st), expected);
    // A plain source replacing a pending destination drops its P record for both paths.
    run(&mut st, |t| {
        t.push(TOp::Clone {
            cid: c1(),
            src: g("plain"),
            dst: g("clone"),
        });
        t.push(TOp::MoveRename {
            cid: c1(),
            oid: g("plain"),
            dcid: c1(),
            doid: g("final"),
        });
    });
    assert!(pending_objects(&mut st).is_empty());
}

#[test]
fn crash_matrix_pending_index_rename() {
    use store::obj::onode::PEND_ATTR;
    let (disk, mut st) = tracked_store();
    run(&mut st, |t| {
        t.setattr(c1(), &g("temp"), PEND_ATTR, b"pending");
        t.write(c1(), &g("final"), 0, b"old");
    });
    let img = image_of(st, &disk);
    let mut t = OTxn::new();
    t.push(TOp::MoveRename {
        cid: c1(),
        oid: g("temp"),
        dcid: c1(),
        doid: g("final"),
    });
    let script = vec![t];
    let events = crash_run(&img, 1, None, &script).events();
    for k in 0..events {
        for policy in [
            CrashPolicy::DROP_ALL,
            CrashPolicy::PERSIST_ALL,
            CrashPolicy::MIXED,
        ] {
            let disk = crash_run(&img, k + 1, Some(k), &script);
            disk.crash_now();
            let img = disk.crash_image(policy);
            fsck_ok(&img);
            let (_disk, mut st) = open(&img);
            let source_exists = st.data_version(&c1(), &g("temp")).unwrap().is_some();
            assert_eq!(
                pending_objects(&mut st),
                vec![g(if source_exists { "temp" } else { "final" })],
                "rename and P record disagree at event {k}, policy {policy:?}"
            );
        }
    }
}

// ------------------------------------------------------------------------- link punch (adr 0777-ec-dedup-source-linking)

fn punch(t: &mut OTxn, o: &Ghobject) {
    t.push(TOp::LinkPunch {
        cid: c1(),
        oid: o.clone(),
    });
}

/// `(link_bytes, link_objs)` of the test collection.
fn link_stats(st: &mut St) -> (u64, u64) {
    let s = st.coll_stats(&c1()).unwrap().unwrap();
    (s.link_bytes, s.link_objs)
}

fn stash(o: &str, gen_: u64) -> Ghobject {
    let mut x = g(o);
    x.generation = gen_;
    x
}

/// `LinkPunch` frees the data of a linked object (partial last block included), keeps its size and sets `F_LINKP`
/// (counted in `link_bytes`); an unlinked or absent object is left alone. The decision sees the txn's staged state.
#[test]
fn link_punch_frees_only_linked_objects() {
    use store::obj::onode::LINK_ATTR;
    const M: u64 = 3 * 4096 + 100;
    let (disk, mut st) = tracked_store();
    let d: &'static [u8] = vec![0x5a; M as usize].leak();
    let v: &'static [u8] = link_val(1, 1).leak();
    run(&mut st, |t| {
        for o in ["l", "u", "s"] {
            t.write(c1(), &g(o), 0, d);
        }
        t.setattr(c1(), &g("l"), LINK_ATTR, v);
    });
    assert_eq!(link_stats(&mut st), (0, 1), "linked, not punched");
    let before = dv(&mut st, "l");
    run(&mut st, |t| {
        punch(t, &g("l"));
        punch(t, &g("u"));
        punch(t, &g("absent"));
        // linked earlier in the same txn: punched
        t.setattr(c1(), &g("s"), LINK_ATTR, v);
        punch(t, &g("s"));
    });
    for o in ["l", "s"] {
        let s = span(&mut st, o, 0, M);
        assert_eq!((s.stored, s.allocated, s.extents), (0, 0, 0), "{o}: {s:?}");
        assert_eq!(st.stat(&c1(), &g(o)).unwrap().unwrap().size, M);
        assert!(st.read(&c1(), &g(o), 0, M).unwrap().iter().all(|&b| b == 0));
    }
    assert_eq!(span(&mut st, "u", 0, M).allocated, 4 * 4096);
    assert_eq!(st.read(&c1(), &g("u"), 0, M).unwrap(), d);
    assert_eq!(st.stat(&c1(), &g("absent")).unwrap(), None);
    assert_eq!(link_stats(&mut st), (2 * M, 2));
    assert_eq!(
        dv(&mut st, "l").dv,
        before.dv + 1,
        "an applied punch is a data change"
    );
    // unlinked in the same txn before the punch: nothing
    run(&mut st, |t| {
        t.push(TOp::RmAttr {
            cid: c1(),
            oid: g("u"),
            name: LINK_ATTR.to_vec().into(),
        });
        punch(t, &g("u"));
    });
    assert_eq!(span(&mut st, "u", 0, M).allocated, 4 * 4096);
    // a punch of a punched object is a no-op: no data version bump, its dedup record stays
    let (k, rv) = record(&mut st, "l", 9, 100);
    let punched = dv(&mut st, "l");
    run(&mut st, |t| {
        punch(t, &g("l"));
    });
    assert_eq!(link_stats(&mut st), (2 * M, 2));
    assert_eq!(dv(&mut st, "l"), punched, "no data change");
    assert_eq!(st.dedup_get(&c1(), &k).unwrap(), Some(rv.encode()));
    assert!(flagged(&mut st, punched.id));
    // the replicated CONVERT form (setattr(link) + zero of the whole object) punches too; a small (inline) object
    run(&mut st, |t| {
        t.write(c1(), &g("r"), 0, d);
        t.write(c1(), &g("i"), 0, b"tiny");
    });
    run(&mut st, |t| {
        t.setattr(c1(), &g("r"), LINK_ATTR, v);
        t.zero(c1(), &g("r"), 0, M);
        t.setattr(c1(), &g("i"), LINK_ATTR, v);
        punch(t, &g("i"));
    });
    assert_eq!(span(&mut st, "r", 0, M).allocated, 0);
    assert_eq!(span(&mut st, "i", 0, 4).allocated, 0);
    assert_eq!(st.read(&c1(), &g("i"), 0, 4).unwrap(), vec![0; 4]);
    assert_eq!(link_stats(&mut st), (3 * M + 4, 4));
    let img = image_of(st, &disk);
    fsck_ok(&img);
    let (_d, mut st) = open(&img);
    assert_eq!(link_stats(&mut st), (3 * M + 4, 4), "persists");
    assert_eq!(st.check(true).unwrap().errors, Vec::<String>::new());
}

/// `F_LINKP` (counted as `link_bytes`) goes with every data change and with `F_LINK`; attr, omap, touch and rename keep
/// it.
#[test]
fn punched_flag_clears_on_data_changes_and_unlink() {
    use store::obj::onode::LINK_ATTR;
    let (disk, mut st) = tracked_store();
    let v: &'static [u8] = link_val(1, 1).leak();
    let src: &'static [u8] = vec![7; 8192].leak();
    run(&mut st, |t| {
        t.write(c1(), &g("src"), 0, src);
    });
    type Op = Box<dyn Fn(&mut OTxn, &Ghobject)>;
    let ops: Vec<(&str, Op, bool)> = vec![
        (
            "write",
            Box::new(|t, o| {
                t.write(c1(), o, 0, b"x");
            }),
            false,
        ),
        (
            "zero",
            Box::new(|t, o| {
                t.zero(c1(), o, 0, 4096);
            }),
            false,
        ),
        (
            "truncate",
            Box::new(|t, o| {
                t.truncate(c1(), o, 4096);
            }),
            false,
        ),
        (
            "clone_range",
            Box::new(|t, o| {
                t.push(TOp::CloneRange {
                    cid: c1(),
                    src: g("src"),
                    dst: o.clone(),
                    src_off: 0,
                    len: 4096,
                    dst_off: 0,
                });
            }),
            false,
        ),
        (
            "rmattr",
            Box::new(|t, o| {
                t.push(TOp::RmAttr {
                    cid: c1(),
                    oid: o.clone(),
                    name: LINK_ATTR.to_vec().into(),
                });
            }),
            false,
        ),
        (
            "rmattrs",
            Box::new(|t, o| {
                t.push(TOp::RmAttrs {
                    cid: c1(),
                    oid: o.clone(),
                });
            }),
            false,
        ),
        (
            "touch",
            Box::new(|t, o| {
                t.touch(c1(), o);
            }),
            true,
        ),
        (
            "setattr",
            Box::new(|t, o| {
                t.setattr(c1(), o, b"_u", b"v");
            }),
            true,
        ),
        (
            "omap",
            Box::new(|t, o| {
                t.omap_set(c1(), o, b"k", b"v");
            }),
            true,
        ),
    ];
    for (name, op, keeps) in &ops {
        let o = g(name);
        run(&mut st, |t| {
            t.write(c1(), &o, 0, src);
            t.setattr(c1(), &o, LINK_ATTR, v);
            punch(t, &o);
        });
        let (lb, lo) = link_stats(&mut st);
        run(&mut st, |t| {
            op(t, &o);
        });
        let linked = st.is_linked(&c1(), &o).unwrap() == Some(true);
        let want = if *keeps {
            (lb, lo)
        } else {
            (lb - 8192, lo - !linked as u64)
        };
        assert_eq!(link_stats(&mut st), want, "{name}");
    }
    // a rename keeps the flag (the onode moves), into a stash generation it no longer counts
    let o = g("ren");
    run(&mut st, |t| {
        t.write(c1(), &o, 0, src);
        t.setattr(c1(), &o, LINK_ATTR, v);
        punch(t, &o);
    });
    let (lb, lo) = link_stats(&mut st);
    let ren = |st: &mut St, a: &Ghobject, b: &Ghobject| {
        run(st, |t| {
            t.push(TOp::MoveRename {
                cid: c1(),
                oid: a.clone(),
                dcid: c1(),
                doid: b.clone(),
            });
        })
    };
    ren(&mut st, &o, &stash("ren", 3));
    assert_eq!(link_stats(&mut st), (lb - 8192, lo - 1));
    ren(&mut st, &stash("ren", 3), &o);
    assert_eq!(link_stats(&mut st), (lb, lo));
    fsck_ok(&image_of(st, &disk));
}

/// A marked txn that renames a link into a stash generation queues its UNREF (adr 0777-ec-dedup-source-linking 4);
/// the rename back, an unmarked rename and a plain object queue nothing.
#[test]
fn unref_on_rename_into_a_stash() {
    use store::obj::dedup::UnrefValue;
    use store::obj::onode::LINK_ATTR;
    let (disk, mut st) = tracked_store();
    run(&mut st, |t| {
        for (i, o) in ["a", "b"].iter().enumerate() {
            let v: &'static [u8] = link_val(i as u8, i as u64 + 1).leak();
            t.write(c1(), &g(o), 0, b"data");
            t.setattr(c1(), &g(o), LINK_ATTR, v);
        }
        t.write(c1(), &g("p"), 0, b"data");
    });
    let ren = |st: &mut St, marked: bool, a: Ghobject, b: Ghobject| {
        let mut t = OTxn::new();
        t.unref = marked;
        t.push(TOp::MoveRename {
            cid: c1(),
            oid: a,
            dcid: c1(),
            doid: b,
        });
        st.commit(&store::Mounting::for_tests(), &t).unwrap();
    };
    ren(&mut st, false, g("b"), stash("b", 4));
    ren(&mut st, true, g("p"), stash("p", 4));
    assert!(unrefs(&mut st).is_empty());
    ren(&mut st, true, g("a"), stash("a", 4));
    let want = vec![(
        (9, 5, 1),
        UnrefValue {
            alg: 1,
            digest: vec![0; 32],
            oid: g("a"),
        },
    )];
    assert_eq!(unrefs(&mut st), want);
    ren(&mut st, true, stash("a", 4), g("a"));
    ren(&mut st, true, stash("b", 4), g("b"));
    assert_eq!(unrefs(&mut st), want, "a rename to the head queues nothing");
    assert_eq!(st.is_linked(&c1(), &g("a")).unwrap(), Some(true));
    fsck_ok(&image_of(st, &disk));
}

/// `clone_range` that cannot share (compressed source) copies only the source's blocks that hold data: holes stay
/// holes in the destination (its old data there is gone), so cloning a punched link allocates nothing.
#[test]
fn clone_range_copy_keeps_holes() {
    use store::obj::onode::LINK_ATTR;
    const N: u64 = 256 << 10;
    let (disk, mut st) = tracked_store();
    let d: &'static [u8] = (0..N)
        .map(|i| (i / 4096) as u8 % 3)
        .collect::<Vec<_>>()
        .leak();
    let v: &'static [u8] = link_val(1, 1).leak();
    let old: &'static [u8] = vec![0xee; N as usize].leak();
    let mut t = OTxn::new();
    t.comp = lz4();
    t.write(c1(), &g("c"), 0, d);
    t.write(c1(), &g("dst"), 0, old);
    st.commit(&store::Mounting::for_tests(), &t).unwrap();
    assert!(span(&mut st, "c", 0, N).allocated < N, "compressed");
    // a hole in the middle of the compressed source
    run(&mut st, |t| {
        t.zero(c1(), &g("c"), 64 << 10, 64 << 10);
    });
    let crange = |st: &mut St, s: &str, dst: Ghobject, off: u64, len: u64| {
        run(st, |t| {
            t.push(TOp::CloneRange {
                cid: c1(),
                src: g(s),
                dst,
                src_off: off,
                len,
                dst_off: off,
            });
        });
    };
    crange(&mut st, "c", g("dst"), 0, N);
    let want = st.read(&c1(), &g("c"), 0, N).unwrap();
    assert_eq!(st.read(&c1(), &g("dst"), 0, N).unwrap(), want);
    let s = span(&mut st, "dst", 64 << 10, 64 << 10);
    assert_eq!(s.allocated, 0, "source hole stays a hole: {s:?}");
    // head and tail holes of the source over old destination data: holes too
    let mut t = OTxn::new();
    t.comp = lz4();
    t.write(c1(), &g("ht"), 0, d);
    t.write(c1(), &g("dst2"), 0, old);
    st.commit(&store::Mounting::for_tests(), &t).unwrap();
    run(&mut st, |t| {
        t.zero(c1(), &g("ht"), 0, 32 << 10);
        t.zero(c1(), &g("ht"), N - (32 << 10), 32 << 10);
    });
    crange(&mut st, "ht", g("dst2"), 0, N);
    assert_eq!(
        st.read(&c1(), &g("dst2"), 0, N).unwrap(),
        st.read(&c1(), &g("ht"), 0, N).unwrap()
    );
    for off in [0, N - (32 << 10)] {
        let s = span(&mut st, "dst2", off, 32 << 10);
        assert_eq!(s.allocated, 0, "hole at {off}: {s:?}");
    }
    // an unaligned range keeps the destination's bytes outside it
    crange(&mut st, "c", stash("c", 2), 100, 8000);
    let got = st.read(&c1(), &stash("c", 2), 0, 8100).unwrap();
    assert!(got[..100].iter().all(|&b| b == 0));
    assert_eq!(got[100..], want[100..8100]);
    // a punched compressed link clones to nothing
    run(&mut st, |t| {
        t.setattr(c1(), &g("c"), LINK_ATTR, v);
        punch(t, &g("c"));
    });
    crange(&mut st, "c", stash("c", 3), 0, N);
    let s = span(&mut st, "c", 0, N);
    assert_eq!(s.allocated, 0);
    let s = st.span_stats(&c1(), &stash("c", 3), 0, N).unwrap().unwrap();
    assert_eq!((s.allocated, s.extents), (0, 0), "{s:?}");
    assert_eq!(st.stat(&c1(), &stash("c", 3)).unwrap().unwrap().size, N);
    // a punched raw link with a partial last block: the shared middle and the copied tail stay holes
    let u: &'static [u8] = vec![3; N as usize + 100].leak();
    run(&mut st, |t| {
        t.write(c1(), &g("u"), 0, u);
        t.setattr(c1(), &g("u"), LINK_ATTR, v);
        punch(t, &g("u"));
    });
    crange(&mut st, "u", stash("u", 3), 0, N + 100);
    let s = st
        .span_stats(&c1(), &stash("u", 3), 0, N + 100)
        .unwrap()
        .unwrap();
    assert_eq!((s.allocated, s.extents), (0, 0), "{s:?}");
    assert_eq!(
        st.stat(&c1(), &stash("u", 3)).unwrap().unwrap().size,
        N + 100
    );
    fsck_ok(&image_of(st, &disk));
}

/// Crash matrix of punches: a linked object is either intact with its data or punched with `link_bytes` counting it
/// (fsck recounts both counters).
#[test]
fn crash_matrix_link_punch() {
    use store::obj::onode::LINK_ATTR;
    let (disk, mut st) = tracked_store();
    run(&mut st, |t| {
        for i in 0..6u8 {
            let (d, v): (&'static [u8], &'static [u8]) =
                (vec![i + 1; 8192 + 100].leak(), link_val(i, i as u64).leak());
            t.write(c1(), &g(&format!("l{i}")), 0, d);
            t.setattr(c1(), &g(&format!("l{i}")), LINK_ATTR, v);
        }
    });
    let img = image_of(st, &disk);
    let sc: Vec<OTxn<'static>> = (0..6u8)
        .map(|i| {
            let mut t = OTxn::new();
            punch(&mut t, &g(&format!("l{i}")));
            t
        })
        .collect();
    let check = |img: &SimImage| -> Result<(), String> {
        let dd = SimDisk::from_image(img, sim());
        fsck(&mut dd.queue(), &mut SimClock::default(), Some(&fsck_refs))?;
        let d2 = dd.clone();
        let (mut st, _) =
            Store::mount(move || d2.queue(), SimClock::default(), StoreCfg::default())
                .map_err(|e| format!("mount: {e:?}"))?;
        let mut punched = 0;
        for i in 0..6u8 {
            let data = st
                .read(&c1(), &g(&format!("l{i}")), 0, 8192 + 100)
                .map_err(|e| format!("{e:?}"))?;
            if data.iter().all(|&b| b == 0) {
                punched += 1;
            } else if data.iter().any(|&b| b != i + 1) {
                return Err(format!("l{i}: torn data"));
            }
        }
        let s = link_stats(&mut st);
        if s != (punched * (8192 + 100), 6) {
            return Err(format!("{punched} punched, stats {s:?}"));
        }
        Ok(())
    };
    let events = crash_run(&img, 1, None, &sc).events();
    check(&crash_run(&img, 1, None, &sc).image()).unwrap();
    for k in 0..events {
        for (pi, pol) in [
            CrashPolicy::DROP_ALL,
            CrashPolicy::PERSIST_ALL,
            CrashPolicy::MIXED,
        ]
        .into_iter()
        .enumerate()
        {
            let disk = crash_run(&img, k * 7 + pi as u64 + 1, Some(k), &sc);
            disk.crash_now();
            if let Err(e) = check(&disk.crash_image(pol)) {
                panic!("crash at event {k} policy #{pi}: {e}");
            }
        }
    }
}

/// The same submit-time cache fill covers ordinary device runs and receiver-side pre-written claims.
#[test]
fn candidate_runs_and_preclaims_share_the_read_cache_and_forget_rule() {
    for prewrite in [false, true] {
        let (disk, mut st) = open(&image());
        run(&mut st, |t| {
            t.mkcoll(c1());
        });
        st.set_write_cache_budget(64 << 20);
        let data = bytes::Bytes::from((0..300_000).map(|i| (i % 251) as u8).collect::<Vec<_>>());
        let mut tickets = Vec::new();
        if prewrite {
            let piece = st.pre_piece();
            for off in (0..data.len() / store::BLK * store::BLK).step_by(piece) {
                let end = (off + piece).min(data.len() / store::BLK * store::BLK);
                tickets.push(
                    st.pre_write(&c1(), &data.slice(off..end))
                        .expect("pre-write admitted"),
                );
            }
        }
        let mut t = OTxn::new();
        t.write(c1(), &g("written"), 0, &data);
        t.payloads.0.push(crc::Payload {
            owner: data.clone(),
            blocks: None,
            grid: 0,
        });
        t.cache_writes.push((c1(), g("written"), 1));
        st.commit(&store::Mounting::for_tests(), &t).unwrap();
        st.sync(&store::Mounting::for_tests()).unwrap();
        if prewrite {
            assert!(st.shards[0].sh.pre_stats().claimed_bytes > 0);
        }
        let receipt = st
            .write_receipt(&c1(), 1)
            .expect("all runs cached at submit");
        assert!(receipt.resident());
        let before = disk.stats().reads;
        let parts = st
            .read_written(&c1(), &g("written"), 0, data.len() as u64)
            .unwrap();
        assert_eq!(
            parts
                .parts
                .into_iter()
                .flat_map(|p| p.0.to_vec())
                .collect::<Vec<_>>(),
            data
        );
        assert_eq!(disk.stats().reads, before);
        assert_eq!(
            st.write_cache_usage().2,
            data.len().div_ceil(store::BLK) as u64 * store::BLK as u64
        );
        // A partial overwrite frees part of an original run: its receipt cannot outlive that free.
        run(&mut st, |t| {
            t.write(c1(), &g("written"), 4096, &[1; 4096]);
        });
        assert!(!receipt.resident());
        drop(tickets);
    }
}

#[test]
fn cache_only_miss_never_reads_the_device() {
    let (disk, mut st) = open(&image());
    run(&mut st, |t| {
        t.mkcoll(c1());
    });
    run(&mut st, |t| {
        t.write(c1(), &g("uncached"), 0, &[9; 8192]);
    });
    st.sync(&store::Mounting::for_tests()).unwrap();
    let before = disk.stats().reads;
    assert!(matches!(
        st.read_written(&c1(), &g("uncached"), 0, 8192),
        Err(ObjError::NoEnt)
    ));
    assert_eq!(disk.stats().reads, before);
    // The ordinary path still reads successfully after the cache-only mode was restored.
    assert_eq!(
        st.read(&c1(), &g("uncached"), 0, 8192).unwrap(),
        vec![9; 8192]
    );
}

#[test]
fn candidate_with_multiple_runs_is_refused_before_copying_any() {
    let (_disk, mut st) = open(&image());
    run(&mut st, |t| {
        t.mkcoll(c1());
    });
    let first_run = store::obj::onode::MAX_RUN as usize * store::BLK;
    st.set_write_cache_budget(first_run as u64);
    let data = vec![7; first_run + store::BLK];
    let oid = g("multiple-runs");
    let mut t = OTxn::new();
    t.write(c1(), &oid, 0, &data);
    t.cache_writes.push((c1(), oid.clone(), 1));
    st.commit(&store::Mounting::for_tests(), &t).unwrap();

    assert_eq!(st.write_cache_usage(), (0, 0, 0));
    assert!(st.write_receipt(&c1(), 1).is_none());
    assert_eq!(st.read(&c1(), &oid, 0, data.len() as u64).unwrap(), data);
}

#[test]
fn cache_only_fragmented_reads_borrow_each_run_even_below_the_client_copy_threshold() {
    let (disk, mut st) = open(&image());
    run(&mut st, |t| {
        t.mkcoll(c1());
    });
    st.set_write_cache_budget(64 << 20);
    for (i, name, off, byte) in [
        (1, "parts", 0, 1),
        (2, "separator", 0, 9),
        (3, "parts", 4096, 2),
    ] {
        let data = vec![byte; 4096];
        let mut t = OTxn::new();
        t.write(c1(), &g(name), off, &data);
        t.cache_writes.push((c1(), g(name), i));
        st.commit(&store::Mounting::for_tests(), &t).unwrap();
    }
    st.sync(&store::Mounting::for_tests()).unwrap();
    let first = st.read_written(&c1(), &g("parts"), 0, 8192).unwrap();
    assert_eq!(
        first.parts.len(),
        2,
        "fragmented hashing must not flatten cached bytes"
    );
    let before = disk.stats().reads;
    let second = st.read_written(&c1(), &g("parts"), 0, 8192).unwrap();
    assert_eq!(disk.stats().reads, before);
    assert_eq!(second.parts.len(), 2);
    for (i, ((a, _), (b, _))) in first.parts.iter().zip(&second.parts).enumerate() {
        assert_eq!(a.as_ptr(), b.as_ptr(), "the cache owns both references");
        assert_eq!(&a[..], vec![(i + 1) as u8; 4096]);
    }
}

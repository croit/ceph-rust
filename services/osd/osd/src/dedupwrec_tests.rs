// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Deferred write-time dedup records (doc/spec/dedup-collection.md 13, adr 0593 am. 5): a primary that writes a whole
//! object of a collected pool caches its device runs at submit and queues a metadata ticket; the core hashes it when it
//! has spare capacity, so the object is linkable without a deep scrub.

use super::dedupsrc_tests::*;
use super::*;
use peering::PgStoreOps;
use serde_json::json;

fn pair_with(set: &[(&str, &str)]) -> Pair {
    let mut p = Pair::new(2, 2);
    for who in [0, 1] {
        for o in &mut p.node(who).osds {
            for (k, v) in [
                ("flashstore_dedup_link", "true"),
                ("flashstore_deep_scrub_reformat", "1=collect_csum"),
            ]
            .iter()
            .chain(set.iter())
            {
                o.conf.set(crate::config::Level::Override, k, v).unwrap();
            }
        }
    }
    p.up();
    p
}

/// The counters of the primary of `o` / of the other OSD, summed over each node's cores.
fn counters(p: &Pair, o: &Obj) -> (peering::WriteRecCounters, peering::WriteRecCounters) {
    let c = p.a.owner(o.spg.pgid.pool, o.spg.pgid.seed);
    let c1 = p.b.owner(o.spg.pgid.pool, o.spg.pgid.seed);
    (
        p.a.osds[c].pg.store.dedup_skipped().wrec,
        p.b.osds[c1].pg.store.dedup_skipped().wrec,
    )
}

#[test]
fn whole_object_write_records_what_a_deep_scrub_would() {
    let mut p = pair_with(&[]);
    let o = objects(&p, 1).remove(0);
    let d = data(1);
    write(&mut p, &o, &d, 1);
    // the idle core hashed it: no scrub
    let r = record(&p, &o).expect("recorded by the job, no scrub");
    let (a, b) = counters(&p, &o);
    assert_eq!(
        (a.queued, a.recorded, a.hashed_bytes, a.copied_bytes),
        (
            1,
            1,
            d.len() as u64,
            d.len().div_ceil(store::BLK) as u64 * store::BLK as u64
        )
    );
    assert_eq!(a.depth, 0);
    assert!(
        a.budget_used >= d.len() as u64,
        "the cache retains the write for readers"
    );
    assert!(a.budget_peak >= d.len() as u64);
    assert_eq!((b.queued, b.recorded), (0, 0), "the replica takes none");
    use sha2::Digest;
    assert_eq!(r.digest, sha2::Sha256::digest(&d).to_vec());
    // a deep scrub of the same state makes the very same record
    deep_scrub(&mut p, o.spg);
    assert_eq!(record(&p, &o).unwrap(), r);
    // an overwrite replaces it (new digest, new incarnation) and records again
    let d2 = data(2);
    write(&mut p, &o, &d2, 2);
    let r2 = record(&p, &o).unwrap();
    assert_ne!(r2.digest, r.digest);
    assert_eq!(r2.digest, sha2::Sha256::digest(&d2).to_vec());
    deep_scrub(&mut p, o.spg);
    assert_eq!(record(&p, &o).unwrap(), r2);
}

#[test]
fn client_activity_restarts_the_quiet_period_and_runtime_options_repace_the_job() {
    let mut p = pair_with(&[]);
    let object = objects(&p, 16)
        .into_iter()
        .find(|o| p.a.owner(o.spg.pgid.pool, o.spg.pgid.seed) == 1)
        .expect("an object on the worker core");
    let pg = object.spg.pgid;
    let core = p.a.owner(pg.pool, pg.seed);
    let sender = 1 - core;
    let link = p.a.client(core);
    let quiet = Duration::from_millis(1);
    let default_slice = 32 << 10;
    let write = p.a.op(
        POOL,
        &object.name,
        vec![OsdOp::writefull(vec![7; 3 * default_slice])],
    );
    let (ty, ver, _, segs) = ClientMsg::Op(write).encode(u64::MAX).unwrap();
    p.a.osds[core].set_now(p.a.t);
    p.a.osds[core].on_unknown_message(link, 1, ty, ver, &segs);

    // Reap local durability with the replica and hasher still unpolled.
    for _ in 0..10 {
        p.a.t += quiet;
        let osd = &mut p.a.osds[core];
        osd.pg.store.with_store(|s| s.idle());
        osd.poll_store_completions(p.a.t);
    }
    assert_eq!(counters(&p, &object).0.depth, 1);
    assert!(p.a.replies(core, link).is_empty());

    let other_link = p.a.client(sender);
    let mut stat = p.a.op(POOL, &object.name, vec![OsdOp::stat()]);
    stat.osdmap_epoch += 1; // park it so only admission can restart the quiet period
    let (ty, ver, _, segs) = ClientMsg::Op(stat).encode(u64::MAX).unwrap();
    let mut now = p.a.t;
    p.a.osds[sender].set_now(now);
    p.a.osds[sender].on_unknown_message(other_link, 2, ty, ver, &segs);
    let (dst, msg) = p.a.osds[sender].poll_xmsg().unwrap();
    assert_eq!(dst, core);
    assert!(matches!(msg, XMsg::Op { tid: 2, .. }));

    let osd = &mut p.a.osds[core];
    osd.poll_store_completions(now);
    assert_eq!(osd.pg.store.dedup_skipped().wrec.hashed_bytes, 0);
    osd.on_xmsg_send_first(sender, msg, now);
    assert_eq!(osd.pg_parked_len(), 1);
    // Repeated activity moves the sleep deadline without changing the timer polled on driven passes.
    let timer = osd.next_timer();
    assert_ne!(timer, Some(now + quiet));
    for _ in 0..5 {
        assert_eq!(osd.next_timer(), timer);
        assert_eq!(osd.dedup_write_deadline(now), Some(now + quiet));
        assert!(!osd.poll_dedup_write(now + quiet / 2));
        now += quiet / 2;
        osd.set_now(now);
        osd.mark_client_activity();
    }
    assert_eq!(osd.next_timer(), timer);
    assert_eq!(osd.dedup_write_deadline(now), Some(now + quiet));
    // the loop passes of the quiet period
    osd.pg.set.qos_iteration();
    osd.pg.set.qos_iteration();
    assert!(!osd.poll_dedup_write(now + quiet - Duration::from_nanos(1)));
    assert_eq!(osd.dedup_write_deadline(now + quiet), None);
    assert!(osd.poll_dedup_write(now + quiet));
    assert_eq!(counters(&p, &object).0.hashed_bytes, default_slice as u64);

    // Deliver replica durability at a later time and let the primary send the write reply.
    p.a.t = now + 2 * quiet;
    for i in 0..p.a.n {
        while let Some((dst, msg)) = p.a.osds[i].poll_xmsg() {
            p.a.osds[dst].on_xmsg(i, msg, p.a.t);
        }
    }
    assert!(p.exchange());
    p.b.settle();
    assert!(p.exchange());
    for i in 0..p.a.n {
        while let Some((dst, msg)) = p.a.osds[i].poll_xmsg() {
            p.a.osds[dst].on_xmsg(i, msg, p.a.t);
        }
    }
    assert_eq!(p.a.replies(core, link)[0].1.result, 0);

    let osd = &mut p.a.osds[core];
    assert_eq!(osd.dedup_write_deadline(p.a.t), Some(p.a.t + quiet));
    osd.pg.set.qos_iteration();
    osd.pg.set.qos_iteration();
    assert!(!osd.poll_dedup_write(p.a.t + quiet - Duration::from_nanos(1)));
    assert!(osd.poll_dedup_write(p.a.t + quiet));
    let hashed = (2 * default_slice) as u64;
    assert_eq!(counters(&p, &object).0.hashed_bytes, hashed);

    // Change both settings while the job is active, with the control core updating its worker.
    let now = p.a.t + quiet;
    let set = |p: &mut Pair, key, value| {
        let cmd = json!({"prefix": "config set", "var": key, "val": value});
        let (r, msg, _) = p.a.osds[0]
            .run_command(&cmd.to_string(), &crate::tell::ReplyTo::Internal)
            .unwrap();
        assert_eq!(r, 0, "{msg}");
        while let Some((dst, msg)) = p.a.osds[0].poll_xmsg() {
            p.a.osds[dst].on_xmsg(0, msg, now);
        }
    };
    p.a.osds[core].set_now(now);
    p.a.osds[core].mark_client_activity();
    set(&mut p, "flashstore_dedup_write_records_quiet_us", "4000");
    set(&mut p, "flashstore_dedup_write_records_slice_kib", "5");
    assert_eq!(
        p.a.osds[core].dedup_write_deadline(now),
        Some(now + Duration::from_millis(4))
    );
    assert!(!p.a.osds[core].poll_dedup_write(now + quiet));
    assert_eq!(counters(&p, &object).0.hashed_bytes, hashed);

    set(&mut p, "flashstore_dedup_write_records_quiet_us", "0");
    let osd = &mut p.a.osds[core];
    // no quiet period, but activity in this iteration: the core passes twice more instead of sleeping
    assert_eq!(osd.dedup_write_deadline(now), Some(now));
    osd.pg.set.qos_client_held();
    assert!(!osd.poll_dedup_write(now));
    osd.pg.set.qos_iteration();
    osd.pg.set.qos_iteration();
    assert_eq!(osd.dedup_write_deadline(now), None);
    assert!(
        osd.poll_dedup_write(now),
        "eligible two passes after activity"
    );
    assert_eq!(
        counters(&p, &object).0.hashed_bytes,
        hashed + (8 << 10),
        "the next slice uses 5 KiB rounded up to two store blocks"
    );
}

#[test]
fn a_write_committing_after_disable_counts_its_handoff() {
    let mut p = pair_with(&[]);
    let object = objects(&p, 1).remove(0);
    let core = p.a.owner(object.spg.pgid.pool, object.spg.pgid.seed);
    let link = p.a.client(core);
    let data = data(1);
    let op =
        p.a.op(POOL, &object.name, vec![OsdOp::writefull(data.clone())]);
    let (ty, ver, _, segs) = ClientMsg::Op(op).encode(u64::MAX).unwrap();
    let osd = &mut p.a.osds[core];
    osd.set_now(p.a.t);
    osd.on_unknown_message(link, 1, ty, ver, &segs);
    let w = osd.pg.store.dedup_skipped().wrec;
    assert_eq!((w.offered, w.unhashed_bytes), (0, data.len() as u64));
    osd.pg.store.set_dedup_write_records(false);
    for _ in 0..10 {
        p.a.t += Duration::from_millis(1);
        osd.pg.store.with_store(|s| s.idle());
        osd.poll_store_completions(p.a.t);
    }
    let w = counters(&p, &object).0;
    assert_eq!((w.offered, w.dropped_off, w.queued), (1, 1, 0));
    assert_eq!((w.depth, w.unhashed_bytes, w.hashed_bytes), (0, 0, 0));
}

#[test]
fn deferred_record_options_refuse_out_of_range_runtime_values() {
    let mut p = pair_with(&[]);
    let osd = &mut p.a.osds[0];
    for (key, default, bad, bounds) in [
        (
            "flashstore_dedup_write_records_quiet_us",
            "1000",
            ["-1", "100001"],
            ["0", "100000"],
        ),
        (
            "flashstore_dedup_write_records_slice_kib",
            "32",
            ["3", "1025"],
            ["4", "1024"],
        ),
    ] {
        let version = osd.conf.version();
        for value in bad {
            let cmd = json!({"prefix": "config set", "var": key, "val": value});
            assert_eq!(
                osd.run_command(&cmd.to_string(), &crate::tell::ReplyTo::Internal)
                    .unwrap()
                    .0,
                -22,
                "{key}={value}"
            );
            assert_eq!(osd.conf.get(key), Some(default));
            assert_eq!(osd.conf.version(), version);
        }
        for value in bounds {
            let cmd = json!({"prefix": "config set", "var": key, "val": value});
            assert_eq!(
                osd.run_command(&cmd.to_string(), &crate::tell::ReplyTo::Internal)
                    .unwrap()
                    .0,
                0,
                "{key}={value}"
            );
            assert_eq!(osd.conf.get(key), Some(value));
        }
    }
}

#[test]
fn written_duplicates_link_without_a_deep_scrub() {
    let mut p = pair_with(&[]);
    let o = objects(&p, 2);
    let d = data(5);
    for (i, x) in o.iter().enumerate() {
        write(&mut p, x, &d, 1 + i as u64);
    }
    let size = d.len() as u64;
    let rec = record(&p, &o[0]).unwrap();
    assert_eq!(record(&p, &o[1]).unwrap().digest, rec.digest);
    let r = probe(&mut p, &rec, true, 10);
    assert_eq!((r.r, r.size), (0, size));
    assert_eq!(&r.data[..], &d[..]);
    assert_eq!(convert(&mut p, convert_msg(&rec, 1, size), 11), 0);
    for who in [0, 1] {
        let (attr, alloc) = stored(&mut p, who, &o[0]);
        assert!(attr.is_some(), "osd.{who} holds the link");
        assert_eq!(alloc, 0);
    }
    assert_eq!(stat(&mut p, &o[0], 12).0, size);
}

#[test]
fn gates_pool_option_budget_size_zero_and_partial_writes() {
    // option off
    let mut p = pair_with(&[("flashstore_dedup_write_records", "false")]);
    let o = objects(&p, 1).remove(0);
    write(&mut p, &o, &data(1), 1);
    assert!(record(&p, &o).is_none());
    let w = counters(&p, &o).0;
    assert_eq!((w.queued, w.copied_bytes, w.dropped_budget_full), (0, 0, 0));
    deep_scrub(&mut p, o.spg);
    assert!(record(&p, &o).is_some(), "the scrub still records");

    // pool without collection: nothing is copied
    let mut p = pair_with(&[("flashstore_deep_scrub_reformat", "")]);
    let o = objects(&p, 1).remove(0);
    write(&mut p, &o, &data(1), 1);
    assert!(record(&p, &o).is_none());
    assert_eq!(counters(&p, &o).0.copied_bytes, 0, "never copied");

    // a budget too small for the object: dropped and counted, the scrub covers it
    let mut p = pair_with(&[("flashstore_dedup_write_records_budget", "16384")]);
    let o = objects(&p, 1).remove(0);
    write(&mut p, &o, &data(1), 1);
    assert!(record(&p, &o).is_none());
    let w = counters(&p, &o).0;
    assert_eq!((w.queued, w.dropped_too_large, w.copied_bytes), (0, 1, 0));
    deep_scrub(&mut p, o.spg);
    assert!(record(&p, &o).is_some());

    // budget 0: no copies at all
    let mut p = pair_with(&[("flashstore_dedup_write_records_budget", "0")]);
    let o = objects(&p, 1).remove(0);
    write(&mut p, &o, &data(1), 1);
    assert!(record(&p, &o).is_none());
    assert_eq!(counters(&p, &o).0.dropped_too_large, 0, "not even offered");

    // sizes and zeros
    let mut p = pair_with(&[]);
    let o = objects(&p, 5);
    write(&mut p, &o[0], &[7; 100], 1);
    assert!(record(&p, &o[0]).is_none(), "below the minimum size");
    write(&mut p, &o[1], &vec![0; 8192], 2);
    assert!(record(&p, &o[1]).is_none(), "all zero");
    write(&mut p, &o[2], &data(3), 3);
    assert!(record(&p, &o[2]).is_some());
    // partial overwrite: the record goes (data changed), none is made
    let op =
        p.a.op(POOL, &o[2].name, vec![OsdOp::write(10, vec![9; 20])]);
    assert_eq!(client_op(&mut p, 4, op).result, 0);
    assert!(record(&p, &o[2]).is_none());
    // a write at offset 0 shorter than the object is partial too
    write(&mut p, &o[3], &data(4), 5);
    let op =
        p.a.op(POOL, &o[3].name, vec![OsdOp::write(0, vec![9; 5000])]);
    assert_eq!(client_op(&mut p, 6, op).result, 0);
    assert!(record(&p, &o[3]).is_none());
    // create + one write of [0, size) is a whole write
    let op = p.a.op(
        POOL,
        &o[4].name,
        vec![OsdOp::new(opwire::op::CREATE), OsdOp::write(0, data(8))],
    );
    assert_eq!(client_op(&mut p, 7, op).result, 0);
    assert!(record(&p, &o[4]).is_some());
    // a write beyond the end (hole) is partial
    let before = counters(&p, &o[0]).0.queued;
    let op =
        p.a.op(POOL, &o[4].name, vec![OsdOp::write(100_000, vec![1; 5000])]);
    assert_eq!(client_op(&mut p, 8, op).result, 0);
    assert!(record(&p, &o[4]).is_none());
    assert_eq!(counters(&p, &o[0]).0.queued, before);
}

#[test]
fn an_object_with_clones_is_not_recorded() {
    let mut p = pair_with(&[]);
    let o = objects(&p, 1).remove(0);
    write(&mut p, &o, &data(1), 1);
    assert!(record(&p, &o).is_some());
    // a writefull under a newer snap context clones the head first
    let mut op = p.a.op(POOL, &o.name, vec![OsdOp::writefull(data(2))]);
    op.snap_seq = 2;
    op.snaps = vec![2].into();
    assert_eq!(client_op(&mut p, 2, op).result, 0);
    assert!(record(&p, &o).is_none(), "head with a clone: no record");
    // and a later whole write of it stays unrecorded
    write(&mut p, &o, &data(3), 3);
    assert!(record(&p, &o).is_none());
}

#[test]
fn zero_write_admission_precedes_background_zero_detection() {
    let mut p = pair_with(&[]);
    let o = objects(&p, 3);
    // Both a large zero payload and one whose last byte is nonzero reach admission.
    // The too-large counter observes the admission attempt even for all-zero data.
    for (i, last) in [0, 1].into_iter().enumerate() {
        let mut d = vec![0; (4 << 20) + 1];
        *d.last_mut().unwrap() = last;
        write(&mut p, &o[i], &d, i as u64 + 1);
        let w = counters(&p, &o[i]).0;
        assert_eq!(w.dropped_too_large, i as u64 + 1);
        assert_eq!((w.copied_bytes, w.hashed_bytes, w.dropped_zero), (0, 0, 0));
    }
    write(&mut p, &o[2], &vec![0; 8192], 3);
    let w = counters(&p, &o[2]).0;
    assert_eq!((w.queued, w.dropped_zero, w.hashed_bytes), (1, 1, 8192));
    assert!(record(&p, &o[2]).is_none());
}

#[test]
fn bursty_client_activity_still_admits_when_the_hasher_keeps_up() {
    let mut p = pair_with(&[]);
    let o = objects(&p, 1);
    let c = p.a.owner(o[0].spg.pgid.pool, o[0].spg.pgid.seed);
    for (i, poll_first) in [false, true, false, true].into_iter().enumerate() {
        p.a.osds[c].pg.set.qos_client_held();
        if poll_first {
            p.a.osds[c].poll_store(p.a.t);
        }
        // Exercise both delivery phases: admission must not depend on a store poll publishing client activity.
        write(&mut p, &o[0], &data(i as u8 + 1), i as u64 + 1);
        let w = counters(&p, &o[0]).0;
        assert_eq!(
            (w.offered, w.dropped_busy, w.queued, w.recorded, w.depth),
            (i as u64 + 1, 0, i as u64 + 1, i as u64 + 1, 0)
        );
        assert!(w.copied_bytes > 0);
        assert!(record(&p, &o[0]).is_some());
    }
}

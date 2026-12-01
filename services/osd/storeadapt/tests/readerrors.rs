// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Local read problems are never folded into "absent" (backfill removals, recovery pushes derive decisions from
//! these answers): damaged object_info is `corrupt`, a missing object is `NoObject`.
mod common;
use common::*;
use denc::types::*;
use opexec::ObjView;
use peering::store::{PgStoreOps, StoreReadError};
use store::obj::OTxn;

fn h(name: &str) -> Hobject {
    Hobject::new(name.as_bytes(), SnapId::NOSNAP, 5, 1, b"")
}

fn put(ad: &Ad, s: SpgT, name: &str, oi: &[u8]) {
    let o = Ghobject::new(h(name), Ghobject::NO_GEN, s.shard);
    let mut t = OTxn::new();
    t.touch(CollT::Pg(s), &o);
    t.setattr(CollT::Pg(s), &o, b"_", oi);
    ad.with_store(|st| st.commit(&store::Mounting::for_tests(), &t))
        .unwrap();
}

#[test]
fn damaged_object_info_is_reported_not_skipped() {
    let (_d, ad, _) = new_adapter(64, 1, 1);
    let s = spg(1, 0);
    ad.submit_create(s);
    for n in ["a", "b", "c"] {
        put(&ad, s, n, &oi_bytes(&h(n), Eversion::new(1, 5), 0));
    }
    put(&ad, s, "bad", &[1, 2, 3]);
    let l = ad.list_objects(s, &Hobject::MIN(), 0, 100).unwrap();
    assert_eq!(l.objs.len(), 3);
    assert_eq!(
        l.corrupt,
        vec![h("bad")],
        "damaged object listed as corrupt"
    );
    assert_eq!(l.names().len(), 4);
    assert_eq!(
        ad.recovery_info_checked(s, &h("bad")).unwrap_err(),
        StoreReadError::Corrupt
    );
    assert_eq!(
        ad.recovery_info_checked(s, &h("nope")).unwrap_err(),
        StoreReadError::NoObject
    );
    assert!(ad.recovery_info_checked(s, &h("a")).is_ok());
    assert_eq!(
        ad.object_version(s, &h("bad")),
        Err(StoreReadError::Corrupt)
    );
    assert_eq!(
        ad.object_version(s, &h("nope")),
        Err(StoreReadError::NoObject)
    );
    // max counts corrupt entries too, `next` continues after them
    let l = ad.list_objects(s, &Hobject::MIN(), 0, 2).unwrap();
    assert_eq!(l.objs.len() + l.corrupt.len(), 2);
    assert!(!l.next.max);
    assert!(
        ad.notes.borrow().iter().any(|n| n.contains("undecodable")),
        "operator note raised"
    );
}

#[test]
fn store_key_limits_match_what_the_executor_is_told() {
    let (_d, ad, _) = new_adapter(64, 1, 1);
    let s = spg(1, 0);
    ad.submit_create(s);
    let max = ad.ov_max_omap_key();
    assert!(max > 100 && max < 10_000, "{max}");
    let o = Ghobject::new(h("k"), Ghobject::NO_GEN, s.shard);
    let ok = vec![b'x'; max];
    let mut t = OTxn::new();
    t.touch(CollT::Pg(s), &o);
    t.omap_set(CollT::Pg(s), &o, &ok, b"v");
    ad.with_store(|st| st.commit(&store::Mounting::for_tests(), &t))
        .expect("key of exactly the advertised limit");
    let bad = vec![b'x'; max + 1];
    let mut t = OTxn::new();
    t.omap_set(CollT::Pg(s), &o, &bad, b"v");
    assert_eq!(
        ad.with_store(|st| st.commit(&store::Mounting::for_tests(), &t)),
        Err(store::obj::ObjError::NameTooLong)
    );
    // object names: the advertised predicate agrees with the store
    let fits = |n: usize| {
        let g = Ghobject::new(h(&"n".repeat(n)), Ghobject::NO_GEN, s.shard);
        let f = ad.with_store(|st| st.name_fits(&g));
        let mut t = OTxn::new();
        t.touch(CollT::Pg(s), &g);
        let r = ad.with_store(|st| st.commit(&store::Mounting::for_tests(), &t));
        assert_eq!(f, r.is_ok(), "name len {n}: predicate {f}, commit {r:?}");
        f
    };
    assert!(fits(10));
    assert!(!fits(5000));
    let edge = (10..5000).rev().find(|n| fits(*n)).unwrap();
    assert!(!fits(edge + 1));
    // floor of the unchecked size gate is derived from the store, never zero for a normal rig
    assert!(ad.with_store(|st| st.check_wire_floor()) > 0);
}

/// A recovery read that needs cold store pages or data inside [`PgStoreOps::reads_later`] (adr 0756 form R) answers
/// `Later` without waiting for the device (no simulated time passes) and is never damage (no operator note, never
/// `Io` / `Corrupt`); under a residency lease the re-runs after the loads converge to the full push.
#[test]
fn a_cold_recovery_read_is_later_never_damage_and_converges() {
    let sim = sim_cfg(256, 41);
    let img = fresh_image(&sim, 1, 1024);
    let (disk, ad) = open(&img, &sim, &store::obj::StoreCfg::default());
    let s = spg(1, 0);
    ad.submit_create(s);
    let data = incompressible(96 << 10, 7);
    for i in 0..300 {
        let name = format!("o{i:04}");
        let o = Ghobject::new(h(&name), Ghobject::NO_GEN, s.shard);
        let oi = oi_bytes(&h(&name), Eversion::new(1, 5), data.len() as u64);
        let mut t = OTxn::new();
        t.touch(CollT::Pg(s), &o);
        t.write(CollT::Pg(s), &o, 0, &data);
        t.setattr(CollT::Pg(s), &o, b"_", &oi);
        ad.with_store(|st| st.commit(&store::Mounting::for_tests(), &t))
            .unwrap();
    }
    ad.with_store(|st| st.checkpoint(&store::Mounting::for_tests()))
        .unwrap();
    drop(ad);
    // a fresh mount: every tree page below the roots and every data block is cold
    let (_d, ad) = open(&disk.image(), &sim, &store::obj::StoreCfg::default());
    let st = ad.shared();
    let soid = h("o0150");
    let t0 = st.borrow().clk.t;
    assert_eq!(
        ad.reads_later(0, || ad.recovery_info_checked(s, &soid)),
        Err(StoreReadError::Later)
    );
    assert_eq!(st.borrow().clk.t, t0, "the read never waited");
    assert!(
        !st.borrow_mut().take_blocked(),
        "the refusal does not leak into the next executor pass"
    );
    let lease = ad.lease_open(s);
    assert_ne!(lease, 0);
    let mut later = 1;
    // the store wake: device completions reaped (`poll`), the simulated clock moved to the next one (`idle`)
    let mut run = |f: &dyn Fn() -> Result<(), StoreReadError>| loop {
        st.borrow_mut().poll(&mut Vec::new()).unwrap();
        st.borrow_mut().idle();
        match ad.reads_later(lease, f) {
            Ok(()) => break,
            Err(StoreReadError::Later) => later += 1,
            Err(e) => panic!("never damage: {e:?}"),
        }
        assert!(later < 1000, "the loads must converge");
    };
    let ri = std::cell::RefCell::new(None);
    run(&|| {
        *ri.borrow_mut() = Some(ad.recovery_info_checked(s, &soid)?);
        Ok(())
    });
    let ri = ri.into_inner().expect("read");
    assert_eq!(ri.size, data.len() as u64);
    let push = std::cell::RefCell::new(None);
    run(&|| {
        let p = ad.build_push(s, &ri, &Default::default(), 1 << 20, 64)?;
        *push.borrow_mut() = Some(p);
        Ok(())
    });
    let push = push.into_inner().expect("built");
    assert_eq!(&push.data[..], &data[..], "the whole object in one chunk");
    assert!(push.after_progress.data_complete);
    assert!(later > 1, "the cold reads were refused, not waited for");
    assert!(ad.notes.borrow().is_empty(), "a refusal is never damage");
    ad.lease_release(lease);
}

/// A 1 MiB overwrite of `name` as the OSD write path queues it.
fn overwrite(s: SpgT, name: &str, val: u8) -> peering::store::StoreTxn {
    use replwire::txn::{Transaction, TxnOp};
    let data = vec![val; 1 << 20];
    let mut wire = Transaction::new();
    let c = wire.coll(&CollT::Pg(s));
    let o = wire.obj(&Ghobject::new(h(name), Ghobject::NO_GEN, s.shard));
    wire.push(
        c,
        TxnOp::Write {
            oid: o,
            off: 0,
            data: data.as_slice().into(),
        },
    );
    peering::store::StoreTxn {
        ops: vec![peering::store::StoreOp::ApplyTxn {
            middle: Default::default(),
            data: wire.encode_v9().unwrap().into(),
        }],
    }
}

/// adr 0756 step 2: the backfill reads of the primary (`list_objects`, `object_version`, `omap_keys_over`) answer
/// `Later` on cold store pages without waiting for the device and are never damage. Run in the read session of a lease
/// ([`PgStoreOps::lease_session`]) they wait only for the writes queued before the session's first run: they converge
/// while a stream of writes keeps parking behind it (builders naming the whole collection, as the write path queues them
/// behind a busy shard FIFO), which refuses every read outside a session.
#[test]
fn cold_backfill_reads_are_later_and_a_lease_session_outlasts_a_write_stream() {
    let sim = sim_cfg(256, 43);
    let img = fresh_image(&sim, 1, 1024);
    let (disk, ad) = open(&img, &sim, &store::obj::StoreCfg::default());
    let s = spg(1, 0);
    ad.submit_create(s);
    const N: usize = 300;
    for i in 0..N {
        let name = format!("o{i:04}");
        let o = Ghobject::new(h(&name), Ghobject::NO_GEN, s.shard);
        let oi = oi_bytes(&h(&name), Eversion::new(1, 5), 4096);
        let mut t = OTxn::new();
        t.touch(CollT::Pg(s), &o);
        t.write(CollT::Pg(s), &o, 0, &[0x31; 4096]);
        t.setattr(CollT::Pg(s), &o, b"_", &oi);
        ad.with_store(|st| st.commit(&store::Mounting::for_tests(), &t))
            .unwrap();
    }
    ad.with_store(|st| st.checkpoint(&store::Mounting::for_tests()))
        .unwrap();
    drop(ad);
    // a fresh mount: every tree page below the roots is cold
    let (_d, mut ad) = open(&disk.image(), &sim, &store::obj::StoreCfg::default());
    let st = ad.shared();
    let t0 = st.borrow().clk.t;
    let first = h("o0150");
    assert_eq!(
        ad.reads_later(0, || ad.object_version(s, &first)),
        Err(StoreReadError::Later)
    );
    assert_eq!(
        ad.reads_later(0, || ad.omap_keys_over(s, &first, 4)),
        Err(StoreReadError::Later)
    );
    assert_eq!(
        ad.reads_later(0, || ad
            .list_objects(s, &Hobject::MIN(), 0, 512)
            .map(|_| ())),
        Err(StoreReadError::Later)
    );
    assert_eq!(st.borrow().clk.t, t0, "the reads never waited");
    let lease = ad.lease_open(s);
    assert_ne!(lease, 0);
    let in_session = |ad: &Ad| {
        ad.reads_later(lease, || {
            ad.lease_session(lease, || {
                let l = ad.list_objects(s, &Hobject::MIN(), 0, 512)?;
                let v = ad.object_version(s, &first)?;
                let heavy = ad.omap_keys_over(s, &first, 4)?;
                Ok((l, v, heavy))
            })
        })
    };
    // the session's first run takes its barrier before any write is queued
    assert_eq!(in_session(&ad).map(|_| ()), Err(StoreReadError::Later));
    // large writes always park behind the shard FIFO
    ad.with_store(|st| st.set_prep_allowance(Some(std::time::Duration::ZERO)));
    let mut tok = 1;
    let (mut parked_runs, mut refused_outside) = (0, 0);
    let (listing, v, heavy) = loop {
        // the store wake: device completions reaped (`poll`), the simulated clock moved to the next one (`idle`)
        let mut acked = Vec::new();
        ad.poll_store(&mut acked);
        st.borrow_mut().idle();
        // a write queued behind the session's barrier: an overwrite of a listed object, parked while the session runs
        let name = format!("o{:04}", tok % N as u64);
        let _ = ad.queue(s, &overwrite(s, &name, tok as u8), tok);
        tok += 1;
        if st.borrow().queued_count() > 0 {
            parked_runs += 1;
            refused_outside += usize::from(
                ad.reads_later(lease, || ad.list_objects(s, &Hobject::MIN(), 0, 512))
                    == Err(StoreReadError::Later),
            );
        }
        match in_session(&ad) {
            Ok(r) => break r,
            Err(StoreReadError::Later) => assert!(tok < 2000, "the session starved"),
            Err(e) => panic!("never damage: {e:?}"),
        }
    };
    assert_eq!(
        parked_runs as u64,
        tok - 1,
        "a write was parked at every run"
    );
    assert_eq!(
        refused_outside, parked_runs,
        "outside a session the parked writes refuse the listing"
    );
    assert_eq!(listing.objs.len(), N, "the whole listing");
    assert!(listing.corrupt.is_empty());
    assert_eq!(v, Eversion::new(1, 5));
    assert!(!heavy);
    assert!(ad.notes.borrow().is_empty(), "a refusal is never damage");
    ad.lease_release(lease);
}

/// adr 0756 amendment 2: a primary recovery read (`recovery_info_checked`; a clone's head SnapSet while clients write
/// the head) run in the read session of the wait's lease waits only for the writes queued before the session's first
/// run: it converges while a write to the very object it reads keeps parking, which refuses every read of the object
/// outside a session.
#[test]
fn a_recovery_read_in_a_lease_session_outlasts_writes_to_its_object() {
    let sim = sim_cfg(256, 47);
    let img = fresh_image(&sim, 1, 1024);
    let (disk, ad) = open(&img, &sim, &store::obj::StoreCfg::default());
    let s = spg(1, 0);
    ad.submit_create(s);
    for i in 0..300 {
        let name = format!("o{i:04}");
        let o = Ghobject::new(h(&name), Ghobject::NO_GEN, s.shard);
        let oi = oi_bytes(&h(&name), Eversion::new(1, 5), 4096);
        let mut t = OTxn::new();
        t.touch(CollT::Pg(s), &o);
        t.write(CollT::Pg(s), &o, 0, &[0x31; 4096]);
        t.setattr(CollT::Pg(s), &o, b"_", &oi);
        ad.with_store(|st| st.commit(&store::Mounting::for_tests(), &t))
            .unwrap();
    }
    ad.with_store(|st| st.checkpoint(&store::Mounting::for_tests()))
        .unwrap();
    drop(ad);
    // a fresh mount: every tree page below the roots is cold
    let (_d, mut ad) = open(&disk.image(), &sim, &store::obj::StoreCfg::default());
    let st = ad.shared();
    let head = h("o0150");
    let lease = ad.lease_open(s);
    assert_ne!(lease, 0);
    let in_session = |ad: &Ad| {
        ad.reads_later(lease, || {
            ad.lease_session(lease, || ad.recovery_info_checked(s, &head))
        })
    };
    assert_eq!(
        in_session(&ad).map(|_| ()),
        Err(StoreReadError::Later),
        "cold"
    );
    // large writes always park behind the shard FIFO
    ad.with_store(|st| st.set_prep_allowance(Some(std::time::Duration::ZERO)));
    let mut tok = 1;
    let (mut parked_runs, mut refused_outside) = (0, 0);
    let ri = loop {
        // the store wake: device completions reaped (`poll`), the simulated clock moved to the next one (`idle`)
        let mut acked = Vec::new();
        ad.poll_store(&mut acked);
        st.borrow_mut().idle();
        // a write of the object, parked while the session runs
        let _ = ad.queue(s, &overwrite(s, "o0150", tok as u8), tok);
        tok += 1;
        if st.borrow().queued_count() > 0 {
            parked_runs += 1;
            refused_outside += usize::from(
                ad.reads_later(lease, || ad.recovery_info_checked(s, &head))
                    == Err(StoreReadError::Later),
            );
        }
        match in_session(&ad) {
            Ok(r) => break r,
            Err(StoreReadError::Later) => assert!(tok < 2000, "the session starved"),
            Err(e) => panic!("never damage: {e:?}"),
        }
    };
    assert_eq!(
        parked_runs as u64,
        tok - 1,
        "a write was parked at every run"
    );
    assert_eq!(
        refused_outside, parked_runs,
        "outside a session the parked writes refuse the read"
    );
    assert_eq!(ri.version, Eversion::new(1, 5));
    assert!(ad.notes.borrow().is_empty(), "a refusal is never damage");
    ad.lease_release(lease);
}

/// An overlay read: one object's stored state read through the adapter's read view (`object_version`, the read the
/// client-write plan does for the write's `prior_version`, peering's `Pg::write_entry_prior`), on a store whose
/// object_info index spans leaf pages. After a fresh mount that read misses its pages: inside one
/// [`PgStoreOps::reads_refusable`] run (adr 0756 step 13) it answers `Later` without waiting for the device -- no
/// simulated time passes -- and is never damage (`Io` / `Corrupt` / an operator note). Under a residency lease the
/// re-runs after the loads converge to the stored version; the write that reads it is refused as `WriteErr::Blocked`
/// and runs again after the same wake.
#[test]
fn an_overlay_read_on_a_cold_page_is_refused_and_converges() {
    let sim = sim_cfg(256, 59);
    let img = fresh_image(&sim, 1, 1024);
    let (disk, ad) = open(&img, &sim, &store::obj::StoreCfg::default());
    let s = spg(1, 0);
    ad.submit_create(s);
    // enough objects that the collection's object_info pages are leaves: with a handful of names the whole index is the
    // one page the mount keeps, and the read never misses
    for chunk in 0..30u32 {
        // the object_info bytes outlive the txn that borrows them: it is committed after the batch is built
        let ois: Vec<Vec<u8>> = (0..100u32)
            .map(|i| {
                let n = chunk * 100 + i;
                oi_bytes(&h(&format!("o{n:05}")), Eversion::new(1, 5), 4096)
            })
            .collect();
        let mut t = OTxn::new();
        for (i, oi) in ois.iter().enumerate() {
            let n = chunk * 100 + i as u32;
            let name = format!("o{n:05}");
            let o = Ghobject::new(h(&name), Ghobject::NO_GEN, s.shard);
            t.touch(CollT::Pg(s), &o);
            t.setattr(CollT::Pg(s), &o, b"_", oi);
        }
        ad.with_store(|st| st.commit(&store::Mounting::for_tests(), &t))
            .unwrap();
    }
    let soid = h("o01500");
    assert_eq!(ad.object_version(s, &soid), Ok(Eversion::new(1, 5)));
    ad.with_store(|st| st.checkpoint(&store::Mounting::for_tests()))
        .unwrap();
    drop(ad);
    // a fresh mount: the object_info leaves the read needs are cold
    let (_d, ad) = open(&disk.image(), &sim, &store::obj::StoreCfg::default());
    let st = ad.shared();
    let t0 = st.borrow().clk.t;
    assert_eq!(
        ad.reads_later(0, || ad.reads_refusable(|| ad.object_version(s, &soid))),
        Err(StoreReadError::Later)
    );
    assert_eq!(st.borrow().clk.t, t0, "the read never waited");
    assert!(
        !st.borrow_mut().take_blocked(),
        "the refusal does not leak into the caller's scope"
    );
    let lease = ad.lease_open(s);
    assert_ne!(lease, 0, "the refused write's read leases what it loaded");
    let mut wakes = 0;
    let got = loop {
        // the store wake: device completions reaped (`poll`), the simulated clock moved to the next one (`idle`)
        st.borrow_mut().poll(&mut Vec::new()).unwrap();
        st.borrow_mut().idle();
        wakes += 1;
        match ad.reads_later(lease, || ad.reads_refusable(|| ad.object_version(s, &soid))) {
            Ok(r) => break r.expect("never an error once resident"),
            Err(StoreReadError::Later) => {}
            Err(e) => panic!("never damage: {e:?}"),
        }
        assert!(wakes < 1000, "the loads must converge");
    };
    assert_eq!(got, Eversion::new(1, 5));
    assert!(ad.notes.borrow().is_empty(), "a refusal is never damage");
    ad.lease_release(lease);
}

/// An EC shard read on cold store pages or data maps the store's refusal to an errno (`-EIO`, the EC read paths know
/// only errnos); run inside [`PgStoreOps::reads_refusable`] (adr 0756 step 8) the run answers `Later` whatever the
/// read made of it, without waiting for the device and without leaking the refusal into the caller's scope. The re-runs
/// after the loads converge to the exact bytes.
#[test]
fn a_cold_ec_shard_read_in_a_refusable_run_is_later_never_an_errno() {
    let sim = sim_cfg(256, 43);
    let img = fresh_image(&sim, 1, 1024);
    let (disk, ad) = open(&img, &sim, &store::obj::StoreCfg::default());
    let s = SpgT {
        pgid: PgT::new(1, 0),
        shard: ShardId(1),
    };
    ad.submit_create(s);
    let data = incompressible(96 << 10, 9);
    for i in 0..300 {
        let name = format!("e{i:04}");
        let o = Ghobject::new(h(&name), Ghobject::NO_GEN, s.shard);
        let mut t = OTxn::new();
        t.touch(CollT::Pg(s), &o);
        t.write(CollT::Pg(s), &o, 0, &data);
        ad.with_store(|st| st.commit(&store::Mounting::for_tests(), &t))
            .unwrap();
    }
    ad.with_store(|st| st.checkpoint(&store::Mounting::for_tests()))
        .unwrap();
    drop(ad);
    // a fresh mount: every tree page below the roots and every data block is cold
    let (_d, ad) = open(&disk.image(), &sim, &store::obj::StoreCfg::default());
    let st = ad.shared();
    let soid = h("e0150");
    let len = data.len() as u64;
    let t0 = st.borrow().clk.t;
    assert_eq!(
        ad.reads_refusable(|| ad.ec_read(s, &soid, 0, len)),
        Err(StoreReadError::Later)
    );
    assert_eq!(st.borrow().clk.t, t0, "the read never waited");
    assert!(
        !st.borrow_mut().take_blocked(),
        "the refusal does not leak into the caller's scope"
    );
    let lease = ad.lease_open(s);
    let mut later = 1;
    let got = loop {
        st.borrow_mut().poll(&mut Vec::new()).unwrap();
        st.borrow_mut().idle();
        match ad.reads_later(lease, || {
            ad.reads_refusable(|| ad.ec_read(s, &soid, 0, len))
        }) {
            Ok(r) => break r.expect("never an errno once resident"),
            Err(StoreReadError::Later) => later += 1,
            Err(e) => panic!("only Later: {e:?}"),
        }
        assert!(later < 1000, "the loads must converge");
    };
    assert_eq!(got, (data.clone(), len));
    assert!(later > 1, "the cold reads were refused, not waited for");
    assert!(ad.notes.borrow().is_empty(), "a refusal is never damage");
    ad.lease_release(lease);
}

// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Residency leases (adr 0043 am. 18): an op that waits for its store loads (a held replica write, an EC own-shard
//! wait) keeps what its probes loaded resident until it consumes it. Without the lease a completed load could expire
//! (prefetch TTL) or be evicted (tree page CLOCK, data cache envelope) before the op retried: re-load, possibly forever.

use crate::objmodel::pgc;
use denc::types::{Ghobject, Hobject, ShardId, SnapId};
use store::dev::{SimClock, SimConfig, SimDev, SimDisk};
use store::layout::{MkfsParams, mkfs};
use store::obj::{OTxn, Store, StoreCfg};
use store::shard::ShardCfg;

type St = Store<SimDev, SimClock>;

struct Rig {
    disk: SimDisk,
    st: St,
    sim: SimConfig,
    cfg: StoreCfg,
}

impl Rig {
    fn new(cap_mib: u64, cache_pages: usize) -> Rig {
        let mut sim = SimConfig::new(cap_mib << 20);
        sim.seed = 7;
        let disk = SimDisk::new(sim.clone());
        {
            let mut dev = disk.queue();
            let mut clk = SimClock::default();
            let p = MkfsParams {
                shards: 1,
                wal_blocks: 2048,
                align_blocks: 1,
                meta_pct: 12,
                node_size: 8192,
                ..Default::default()
            };
            mkfs(&mut dev, &mut clk, &p).unwrap();
        }
        let mut cfg = StoreCfg {
            shard: ShardCfg {
                cache_pages,
                ..StoreCfg::default().shard
            },
            ..StoreCfg::default()
        };
        cfg.shard.val_comp_min = 0;
        let d2 = disk.clone();
        let (st, _) = Store::mount(move || d2.queue(), SimClock::default(), cfg.clone()).unwrap();
        Rig { disk, st, sim, cfg }
    }

    /// Checkpoint, remount on the image: every tree page and data block cold.
    fn remount(&mut self) {
        self.st.checkpoint(&store::Mounting::for_tests()).unwrap();
        let img = self.disk.image();
        let disk = SimDisk::from_image(&img, self.sim.clone());
        let d2 = disk.clone();
        let (st, _) =
            Store::mount(move || d2.queue(), SimClock::default(), self.cfg.clone()).unwrap();
        self.disk = disk;
        self.st = st;
    }

    fn poll(&mut self) {
        let mut a = vec![];
        self.st.poll(&mut a).unwrap();
        self.st.idle();
    }

    /// Advance the clock by `ns` (prefetch TTL, admission waiter age) and run the store's sweep.
    fn age(&mut self, ns: u64) {
        self.st.clk.t += ns;
        self.poll();
    }
}

fn g(name: &str) -> Ghobject {
    Ghobject::new(
        Hobject::new(name.as_bytes(), SnapId::NOSNAP, 3, 1, b""),
        Ghobject::NO_GEN,
        ShardId::NO_SHARD,
    )
}

fn data(i: u8, len: usize) -> Vec<u8> {
    (0..len).map(|j| (j as u8).wrapping_mul(31) ^ i).collect()
}

/// Prefetch completes, then the run outlives the prefetch TTL before the op retries: unleased it is dropped and the op
/// must read it again (the livelock of a held op under pressure); under the lease it stays until released.
#[test]
fn a_leased_prefetch_run_survives_the_ttl_until_released() {
    let mut r = Rig::new(256, 4096);
    let c = pgc(1, 0);
    let len = 1usize << 20;
    let mut t = OTxn::new();
    t.mkcoll(c);
    r.st.commit(&store::Mounting::for_tests(), &t).unwrap();
    for (i, n) in ["held", "free"].iter().enumerate() {
        let (o, d) = (g(n), data(i as u8, len));
        let mut t = OTxn::new();
        t.write(c, &o, 0, &d);
        t.setattr(c, &o, b"_", b"oi");
        r.st.commit(&store::Mounting::for_tests(), &t).unwrap();
    }
    r.remount();
    let (held, free) = (g("held"), g("free"));
    let lease = r.st.lease_open(&c).unwrap();
    // both ops prefetch their data; only `held` runs under a lease
    for (o, l) in [(&held, lease), (&free, 0)] {
        r.st.lease_use(l);
        let mut spins = 0;
        while !(r.st.warm(&c, o, 0, len as u64).unwrap()
            && r.st.warm_data(&c, o, 0, len as u64).unwrap())
        {
            r.st.lease_use(0);
            spins += 1;
            assert!(spins < 100_000, "loads never complete");
            r.poll();
            r.st.lease_use(l);
        }
        r.st.lease_use(0);
    }
    assert_eq!(
        r.st.shards[0].pf_leased_usage(),
        (4, 256),
        "the leased runs are held"
    );
    assert_eq!(
        r.st.shards[0].pf_usage(),
        (8, 256),
        "only the unleased runs take admission capacity (a held op never blocks another's admission)"
    );
    // the op's retry comes late (busy core, many held PGs): far past the TTL
    for _ in 0..20 {
        r.age(100_000_000);
    }
    let ios = r.st.shards[0].stats.read_ios;
    r.st.lease_use(lease);
    let ready = r.st.warm(&c, &held, 0, len as u64).unwrap()
        && r.st.warm_data(&c, &held, 0, len as u64).unwrap();
    r.st.lease_use(0);
    assert!(
        ready,
        "the leased run must still be there: the waiting op progresses"
    );
    assert_eq!(
        r.st.shards[0].stats.read_ios, ios,
        "nothing of the leased op was read again"
    );
    assert!(
        !r.st.warm_data(&c, &free, 0, len as u64).unwrap(),
        "control: the unleased run expired and is read again"
    );
    assert!(r.st.shards[0].stats.read_ios > ios);
    assert_eq!(r.st.read(&c, &held, 0, len as u64).unwrap(), data(0, len));
    r.st.lease_release(lease);
    assert_eq!(r.st.leases_open(), 0);
    assert_eq!(r.st.shards[0].pf_leased_usage(), (0, 0));
    assert_eq!(r.st.shards[0].sh.pinned_pages(), 0);
}

/// Warm `o` (tree path only) under `lease` (0 = none) until resident, polling the store for the loads.
fn warm_until(r: &mut Rig, o: &Ghobject, lease: u64) {
    let c = pgc(1, 0);
    for _ in 0..100_000 {
        r.st.lease_use(lease);
        let ok = r.st.warm(&c, o, 0, 4096).unwrap();
        r.st.lease_use(0);
        if ok {
            return;
        }
        r.poll();
    }
    panic!("loads of {o:?} never complete");
}

/// The tree pages a held op's probe loaded stay resident under its lease while other ops churn the page cache; an
/// unleased op's pages are evicted meanwhile (its next probe loads them again: the livelock without the lease).
#[test]
fn leased_tree_pages_stay_resident_under_cache_churn() {
    let mut r = Rig::new(512, 64);
    let c = pgc(1, 0);
    let mut t = OTxn::new();
    t.mkcoll(c);
    r.st.commit(&store::Mounting::for_tests(), &t).unwrap();
    let names: Vec<Ghobject> = (0..3000).map(|i| g(&format!("obj-{i:05}"))).collect();
    let d = data(1, 4096);
    for chunk in names.chunks(100) {
        let mut t = OTxn::new();
        for o in chunk {
            t.write(c, o, 0, &d);
            t.setattr(c, o, b"_", &[7u8; 200]);
        }
        r.st.commit(&store::Mounting::for_tests(), &t).unwrap();
    }
    r.remount();
    let (held, free) = (&names[1500], &names[2900]);
    let lease = r.st.lease_open(&c).unwrap();
    warm_until(&mut r, held, lease);
    warm_until(&mut r, free, 0);
    let pinned = r.st.shards[0].sh.pinned_pages();
    assert!(pinned > 0, "the leased probe's misses are pinned");
    // other ops load far more pages than the cache holds
    for _ in 0..2 {
        for o in names[..1400].iter().step_by(3) {
            warm_until(&mut r, o, 0);
        }
    }
    let ev = r.st.shards[0].sh.tree_stats().evictions;
    assert!(ev > 64, "the churn evicted pages ({ev})");
    r.st.lease_use(lease);
    let ok = r.st.warm(&c, held, 0, 4096).unwrap();
    r.st.lease_use(0);
    assert!(ok, "the held op's pages stayed resident: its retry passes");
    assert!(
        !r.st.warm(&c, free, 0, 4096).unwrap(),
        "control: the unleased op's pages were evicted and load again"
    );
    r.st.lease_release(lease);
    assert_eq!(r.st.shards[0].sh.pinned_pages(), 0);
    assert_eq!(r.st.leases_open(), 0);
}

/// Leased admission waiters retain FIFO order without expiry and receive named wakes when capacity frees.
#[test]
fn a_refused_leased_admission_is_woken_when_capacity_frees() {
    let mut r = Rig::new(256, 4096);
    let c = pgc(1, 0);
    let mut t = OTxn::new();
    t.mkcoll(c);
    r.st.commit(&store::Mounting::for_tests(), &t).unwrap();
    let len = 4usize << 20;
    let objs: Vec<Ghobject> = (0..9).map(|i| g(&format!("big-{i}"))).collect();
    for (i, o) in objs.iter().enumerate() {
        let d = data(i as u8, len);
        let mut t = OTxn::new();
        t.write(c, o, 0, &d);
        t.setattr(c, o, b"_", b"oi");
        r.st.commit(&store::Mounting::for_tests(), &t).unwrap();
    }
    r.remount();
    for o in &objs {
        warm_until(&mut r, o, 0);
    }
    // seven 4 MiB client reads fill the prefetch table (in flight)
    let admitted = 7;
    for o in &objs[..admitted] {
        assert!(!r.st.warm_data(&c, o, 0, len as u64).unwrap());
    }
    assert_eq!(r.st.shards[0].pf_waiters(), 0, "all admitted");
    let (held, other) = (&objs[7], &objs[8]);
    let lease = r.st.lease_open(&c).unwrap();
    r.st.lease_use(lease);
    assert!(
        !r.st.warm_data(&c, held, 0, len as u64).unwrap(),
        "refused: the table is full"
    );
    r.st.lease_use(0);
    assert_eq!(r.st.shards[0].pf_waiters(), 1);
    // the held op does not probe for a while (it waits for the wake); a client op probes and finds the queue
    r.age(10_000_000_000);
    let younger = r.st.lease_open_client(&c).unwrap();
    r.st.lease_use_client(younger, false);
    assert!(!r.st.warm_data(&c, other, 0, len as u64).unwrap());
    r.st.lease_use(0);
    assert_eq!(
        r.st.shards[0].pf_waiters(),
        2,
        "the leased waiter keeps its place ahead of the younger client op"
    );
    // the admitted reads complete and are consumed: their capacity frees and must wake the held op
    r.st.take_wake();
    let mut woke = false;
    for o in &objs[..admitted] {
        for _ in 0..100_000 {
            if r.st.warm_data(&c, o, 0, len as u64).unwrap() {
                break;
            }
            r.poll();
        }
        r.st.take_wake();
        r.st.read(&c, o, 0, len as u64).unwrap();
        r.poll();
        woke |= r.st.take_wake();
    }
    assert!(woke, "freed capacity woke the held op");
    // the held op's retry is admitted and completes
    let mut done = false;
    for _ in 0..100_000 {
        r.st.lease_use(lease);
        done = r.st.warm_data(&c, held, 0, len as u64).unwrap();
        r.st.lease_use(0);
        if done {
            break;
        }
        r.poll();
    }
    assert!(done, "the held op progressed once capacity freed");
    let i = objs.iter().position(|o| o == held).unwrap();
    assert_eq!(
        r.st.read(&c, held, 0, len as u64).unwrap(),
        data(i as u8, len)
    );
    r.st.lease_release(lease);
    r.st.lease_release(younger);
    assert_eq!(r.st.leases_open(), 0);
    assert_eq!(r.st.shards[0].pf_waiters(), 0);
    assert_eq!(r.st.shards[0].pf_leased_usage(), (0, 0));
}

/// Read `name` of `o` in non-blocking mode under `lease` (0 = none) until it is served, polling the store for the loads
/// (adr 0756 form R). Returns the refusals.
fn nb_getattr_until(r: &mut Rig, o: &Ghobject, lease: u64) -> u32 {
    let c = pgc(1, 0);
    for refusals in 0..100_000 {
        let old = r.st.begin_nonblock();
        r.st.lease_use(lease);
        let res = r.st.getattr(&c, o, b"_");
        r.st.lease_use(0);
        r.st.end_nonblock(old);
        match res {
            Ok(v) => {
                assert_eq!(v.as_deref(), Some(&[7u8; 200][..]));
                return refusals;
            }
            Err(store::obj::ObjError::WouldBlock) => r.poll(),
            Err(e) => panic!("{e:?}"),
        }
    }
    panic!("loads of {o:?} never complete");
}

/// A non-blocking read under a lease (a recovery read waiting for its loads, adr 0756) pins the tree pages it missed like a
/// leased probe: its re-run after the wake passes while other ops churn the cache. Unleased, the same read is refused
/// again (its pages were evicted), the livelock the lease prevents.
#[test]
fn a_leased_nonblocking_read_pins_its_misses_under_cache_churn() {
    let mut r = Rig::new(512, 64);
    let c = pgc(1, 0);
    let mut t = OTxn::new();
    t.mkcoll(c);
    r.st.commit(&store::Mounting::for_tests(), &t).unwrap();
    let names: Vec<Ghobject> = (0..3000).map(|i| g(&format!("obj-{i:05}"))).collect();
    let d = data(1, 4096);
    for chunk in names.chunks(100) {
        let mut t = OTxn::new();
        for o in chunk {
            t.write(c, o, 0, &d);
            t.setattr(c, o, b"_", &[7u8; 200]);
        }
        r.st.commit(&store::Mounting::for_tests(), &t).unwrap();
    }
    r.remount();
    let t0 = r.st.clk.t;
    let old = r.st.begin_nonblock();
    let first = r.st.getattr(&c, &names[1500], b"_");
    r.st.end_nonblock(old);
    assert!(
        matches!(first, Err(store::obj::ObjError::WouldBlock)),
        "{first:?}"
    );
    assert_eq!(r.st.clk.t, t0, "the refused read never waited");
    assert!(
        !r.st.take_blocked(),
        "the refusal does not leak into the next executor run"
    );
    let (held, free) = (&names[1500], &names[2900]);
    let lease = r.st.lease_open(&c).unwrap();
    assert!(
        nb_getattr_until(&mut r, held, lease) > 0,
        "cold: refused first"
    );
    nb_getattr_until(&mut r, free, 0);
    assert!(
        r.st.shards[0].sh.pinned_pages() > 0,
        "the leased read's misses are pinned"
    );
    for _ in 0..2 {
        for o in names[..1400].iter().step_by(3) {
            nb_getattr_until(&mut r, o, 0);
        }
    }
    let ev = r.st.shards[0].sh.tree_stats().evictions;
    assert!(ev > 64, "the churn evicted pages ({ev})");
    assert_eq!(
        nb_getattr_until(&mut r, held, lease),
        0,
        "the held read's pages stayed resident"
    );
    assert!(
        nb_getattr_until(&mut r, free, 0) > 0,
        "control: the unleased read's pages were evicted"
    );
    r.st.lease_release(lease);
    assert_eq!(r.st.shards[0].sh.pinned_pages(), 0);
    assert_eq!(r.st.leases_open(), 0);
}

/// One non-blocking `getattr` of `o` under client lease `lease` (`first`: its engine's oldest): `None` = served, else
/// the cause of its refusal.
fn nb_client_try(r: &mut Rig, o: &Ghobject, lease: u64, first: bool) -> Option<Vec<u64>> {
    let c = pgc(1, 0);
    r.st.cause_begin();
    let old = r.st.begin_nonblock();
    r.st.lease_use_client(lease, first);
    let res = r.st.getattr(&c, o, b"_");
    r.st.lease_use(0);
    r.st.end_nonblock(old);
    match res {
        Ok(_) => None,
        Err(store::obj::ObjError::WouldBlock) => {
            let mut t = store::toks::Toks::<8>::new();
            r.st.cause_take(&mut t);
            Some(t.as_slice().to_vec())
        }
        Err(e) => panic!("{e:?}"),
    }
}

/// The client leases of a shard (refused ops of the PG executor, adr 0756 step 6) pin at most its client lease budget
/// together; a lease used as its engine's first pins past it (its op completes however small the cache is). A lease
/// refused room pins nothing, names only the shard's lease token (not the loads it submitted: they may be evicted before
/// it runs again) and is woken by the next client lease release.
#[test]
fn client_leases_pin_within_the_budget_and_an_engines_first_past_it() {
    let mut r = Rig::new(512, 64);
    let c = pgc(1, 0);
    let mut t = OTxn::new();
    t.mkcoll(c);
    r.st.commit(&store::Mounting::for_tests(), &t).unwrap();
    let names: Vec<Ghobject> = (0..3000).map(|i| g(&format!("obj-{i:05}"))).collect();
    let d = data(1, 4096);
    for chunk in names.chunks(100) {
        let mut t = OTxn::new();
        for o in chunk {
            t.write(c, o, 0, &d);
            t.setattr(c, o, b"_", &[7u8; 200]);
        }
        r.st.commit(&store::Mounting::for_tests(), &t).unwrap();
    }
    r.remount();
    let budget = r.st.shards[0].sh.txn_page_budget();
    let lease = store::toks::tok_lease(0);
    // a lease that is not its engine's first reads cold objects until it is refused room
    let other = r.st.lease_open_client(&c).unwrap();
    let mut starved = None;
    'objs: for o in names.iter().step_by(7) {
        loop {
            match nb_client_try(&mut r, o, other, false) {
                None => break,
                Some(cause) if cause == [lease] => {
                    starved = Some(o.clone());
                    break 'objs;
                }
                Some(_) => r.poll(),
            }
        }
    }
    let starved = starved.expect("the budget is reached");
    let (pages, _) = r.st.shards[0].client_leased_usage();
    assert!(
        pages > 0 && pages <= budget,
        "{pages} pages, budget {budget}"
    );
    // refused room again however often it runs: no pin, no load churn on its behalf
    r.poll();
    assert_eq!(
        nb_client_try(&mut r, &starved, other, false),
        Some(vec![lease])
    );
    assert_eq!(r.st.shards[0].client_leased_usage().0, pages);
    // the engine's first lease pins past the budget
    let first = r.st.lease_open_client(&c).unwrap();
    for o in names.iter().skip(3).step_by(11).take(150) {
        while nb_client_try(&mut r, o, first, true).is_some() {
            r.poll();
        }
    }
    let past = r.st.shards[0].client_leased_usage().0;
    assert!(
        past > budget,
        "the first lease pinned {past}, budget {budget}"
    );
    let mut woke = store::toks::Toks::<32>::new();
    let mut all = false;
    r.st.take_wake_set(&mut woke, &mut all);
    assert!(!woke.as_slice().contains(&lease), "no release yet");
    // its release wakes the lease refused room, whose read then completes within the budget
    r.st.lease_release(first);
    let mut woke = store::toks::Toks::<32>::new();
    r.st.take_wake_set(&mut woke, &mut all);
    assert!(woke.as_slice().contains(&lease), "{:?}", woke.as_slice());
    assert_eq!(r.st.shards[0].client_leased_usage().0, pages);
    for n in 0.. {
        match nb_client_try(&mut r, &starved, other, false) {
            None => break,
            Some(cause) => assert!(cause != [lease] && n < 1000, "{cause:?} after {n} runs"),
        }
        r.poll();
    }
    assert!(r.st.shards[0].client_leased_usage().0 <= budget);
    r.st.lease_release(other);
    assert_eq!(r.st.shards[0].client_leased_usage(), (0, 0));
    assert_eq!(r.st.shards[0].sh.pinned_pages(), 0);
    assert_eq!(r.st.leases_open(), 0);
}

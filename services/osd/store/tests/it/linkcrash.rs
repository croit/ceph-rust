// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Crash / replay qualification of the store side of EC source linking (adr 0777-ec-dedup-source-linking,
//! Consequences): the shard txn shapes of CONVERT, rule P, promote, rollback, delete and link push, crashed at every IO
//! event of their commit (every crash policy), then crashed again during the replay and the continuation, on every
//! device model of the simulator, compression off and on. The recovered state must equal the crash-free state after
//! some prefix of the script (atomic txns), not before the last acked txn (durable acks), pass fsck and the deep check,
//! and run the rest of the script to the crash-free final state (replay leaves a correct store). The SPDK and kernel
//! tier rows run by default; the rows that only change deallocate / tear behaviour are soaks (`cargo test --test linkcrash -- --ignored`).

use denc::types::{CollT, Ghobject, Hobject, PgT, ShardId, SnapId, SpgT};
use std::collections::BTreeMap;
use store::dev::{
    Clock, CrashPolicy, DeallocLimits, SimClock, SimConfig, SimDev, SimDisk, SimImage,
};
use store::fsck::fsck;
use store::layout::{MkfsParams, mkfs};
use store::obj::onode::{LINK_ATTR, fsck_refs};
use store::obj::txn::Bytes;
use store::obj::{CollStats, OTxn, Store, StoreCfg, TOp};

type St = Store<SimDev, SimClock>;

/// Device models the simulator offers below the store.
#[derive(Clone, Copy, Debug)]
enum Dev {
    /// SPDK tier: commands issued at submit, NVMe DSM deallocate, AWUPF 1 LBA.
    Spdk,
    /// Kernel tier: commands issued at the end of the core pass (`submits_at_flush`, WAL sealed there), io_uring
    /// discard (one range per command).
    Kernel,
    /// Kernel tier on a queue without discard: freed blocks are never deallocated.
    KernelNoDiscard,
    /// A device with AWUPF = 64 LBAs: multi-block writes are never torn.
    Atomic64,
}

fn sim(dev: Dev, seed: u64) -> SimConfig {
    let mut s = SimConfig::new(128 << 20);
    s.seed = seed;
    // deallocates stay in flight across txns
    s.dealloc_ns = 500_000;
    match dev {
        Dev::Spdk => {}
        Dev::Kernel => {
            s.submit_at_flush = true;
            s.dealloc = DeallocLimits {
                max_ranges: 1,
                range_lbas: 1 << 20,
                max_lbas: 1 << 20,
                gran_lbas: 1,
                via: "uring-discard",
            };
        }
        Dev::KernelNoDiscard => {
            s.submit_at_flush = true;
            s.dealloc = DeallocLimits::off("off(queue without discard)");
        }
        Dev::Atomic64 => {
            s.awupf_lbas = 64;
            s.awun_lbas = 64;
        }
    }
    s
}

const POLICIES: [CrashPolicy; 3] = [
    CrashPolicy::DROP_ALL,
    CrashPolicy::PERSIST_ALL,
    CrashPolicy::MIXED,
];

// ------------------------------------------------------------------------------------------------ objects and shapes

/// One compression chunk (`lz4()`: 16 blocks).
const CH: u64 = 64 << 10;
/// Shard sizes: two whole deallocate windows and a partial block (punching it frees windows: deallocates), three full
/// chunks and a partial block, three blocks and a partial one, an inline-sized object.
const HU: u64 = (2 << 20) + 100;
const B: u64 = 3 * CH + 100;
const M: u64 = 3 * 4096 + 100;
const T: u64 = 100;
const OI_OLD: &[u8] = b"oi-old";
const OI_NEW: &[u8] = b"oi-new";

fn cid() -> CollT {
    CollT::Pg(SpgT {
        pgid: PgT::new(1, 0),
        shard: ShardId(1),
    })
}

fn gobj(name: &str, generation: u64) -> Ghobject {
    Ghobject::new(
        Hobject::new(name.as_bytes(), SnapId::NOSNAP, 7, 1, b""),
        generation,
        ShardId(1),
    )
}

fn h(name: &str) -> Ghobject {
    gobj(name, Ghobject::NO_GEN)
}

fn meta() -> Ghobject {
    Ghobject::pgmeta(1, 0, ShardId(1))
}

fn lk(v: Vec<u8>) -> &'static [u8] {
    v.leak()
}

fn lz4() -> Option<store::compress::CompSpec> {
    Some(store::compress::CompSpec {
        alg: store::compress::Alg::Lz4,
        ratio_permille: 875,
        min_bytes: 8192,
        chunk_blks: 16,
    })
}

/// Shard data `tag` of `len` bytes: one nonzero byte per block (compressible, never zero).
fn data(tag: u8, len: u64) -> &'static [u8] {
    lk((0..len)
        .map(|i| ((i / 4096) as u8).wrapping_mul(29) ^ tag | 1)
        .collect())
}

/// A link attr value (doc/spec/dedup-linking.md 5): tier pool 9, SHA-256, digest `[d; 32]`, incarnation 5, `link`.
fn link_val(d: u8, link: u64) -> &'static [u8] {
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
    lk(v)
}

fn setattrs(t: &mut OTxn<'static>, o: &Ghobject, attrs: &[(&'static [u8], &'static [u8])]) {
    t.push(TOp::SetAttrs {
        cid: cid(),
        oid: o.clone(),
        attrs: attrs
            .iter()
            .map(|(k, v)| (Bytes::Borrowed(k), Bytes::Borrowed(v)))
            .collect(),
    });
}

fn rm_link(t: &mut OTxn<'static>, o: &Ghobject) {
    t.push(TOp::RmAttr {
        cid: cid(),
        oid: o.clone(),
        name: LINK_ATTR.to_vec().into(),
    });
}

fn punch(t: &mut OTxn<'static>, name: &str) {
    t.push(TOp::LinkPunch {
        cid: cid(),
        oid: h(name),
    });
}

fn rename(t: &mut OTxn<'static>, a: Ghobject, b: Ghobject) {
    t.push(TOp::MoveRename {
        cid: cid(),
        oid: a,
        dcid: cid(),
        doid: b,
    });
}

fn clone_range(t: &mut OTxn<'static>, src: Ghobject, dst: Ghobject, len: u64) {
    t.push(TOp::CloneRange {
        cid: cid(),
        src,
        dst,
        src_off: 0,
        len,
        dst_off: 0,
    });
}

/// CONVERT of an EC shard: object info and link attr, no data.
fn convert(t: &mut OTxn<'static>, name: &str, link: u64) {
    setattrs(
        t,
        &h(name),
        &[(b"_", OI_NEW), (LINK_ATTR, link_val(link as u8, link))],
    );
}

/// Promote (EC optimized overwrite of `[0, size)`): the generator's stash clone of the old shard bytes into `gen_`,
/// the overwrite, the link attr removed, the object info.
fn promote(t: &mut OTxn<'static>, name: &str, size: u64, gen_: u64, tag: u8) {
    clone_range(t, h(name), gobj(name, gen_), size);
    if size > 0 {
        t.write(cid(), &h(name), 0, data(tag, size));
    }
    rm_link(t, &h(name));
    setattrs(t, &h(name), &[(b"_", OI_NEW)]);
}

/// Rollback of a promote: stashed bytes back, old attrs (the link), stash removed, then rule P of the rewind.
fn unpromote(t: &mut OTxn<'static>, name: &str, size: u64, gen_: u64, link: u64) {
    clone_range(t, gobj(name, gen_), h(name), size);
    setattrs(
        t,
        &h(name),
        &[(b"_", OI_OLD), (LINK_ATTR, link_val(link as u8, link))],
    );
    t.remove(cid(), &gobj(name, gen_));
    punch(t, name);
}

/// Delete of an EC head: rename into a stash generation.
fn delete(t: &mut OTxn<'static>, name: &str, gen_: u64) {
    rename(t, h(name), gobj(name, gen_));
}

/// Rollback of a delete: rename back, then rule P of the rewind.
fn undelete(t: &mut OTxn<'static>, name: &str, gen_: u64) {
    rename(t, gobj(name, gen_), h(name));
    punch(t, name);
}

/// Link push apply on a Z+ target: one hole of the shard size, the attrs, `F_LINK` + `F_LINKP`.
fn link_push(t: &mut OTxn<'static>, name: &str, size: u64, link: u64) {
    t.remove(cid(), &h(name));
    t.touch(cid(), &h(name));
    setattrs(
        t,
        &h(name),
        &[(b"_", OI_NEW), (LINK_ATTR, link_val(link as u8, link))],
    );
    t.truncate(cid(), &h(name), size);
    punch(t, name);
}

// ------------------------------------------------------------------------------------------------- scripts

/// Txns of one scenario. Every script txn sets the pgmeta cursor key to its 1-based index (the log cursor change of
/// a PG txn): the recovered cursor names the prefix the state must match.
struct Sc {
    comp: bool,
    cursor: bool,
    txns: Vec<OTxn<'static>>,
}

impl Sc {
    fn new(comp: bool, cursor: bool) -> Sc {
        Sc {
            comp,
            cursor,
            txns: Vec::new(),
        }
    }

    /// One txn; `marked` = a PG txn that appends log entries ([`OTxn::unref`]).
    fn step(&mut self, marked: bool, f: impl FnOnce(&mut OTxn<'static>)) {
        let mut t = OTxn::new();
        t.sys = true;
        t.unref = marked;
        if self.comp {
            t.comp = lz4();
        }
        f(&mut t);
        if self.cursor {
            let n = self.txns.len() as u64 + 1;
            t.omap_set(cid(), &meta(), b"cur", lk(n.to_le_bytes().to_vec()));
        }
        self.txns.push(t);
    }
}

struct Scn {
    setup: Sc,
    script: Sc,
    /// Semantic checks of the crash-free snapshots (`[0]` = after setup, `[i]` = after script txn `i`).
    check: fn(&[Snap], bool),
}

fn setup_sc(comp: bool, f: impl FnOnce(&mut Sc)) -> Sc {
    let mut s = Sc::new(comp, false);
    s.step(false, |t| {
        t.mkcoll(cid());
    });
    s.step(false, |t| {
        t.push(TOp::SetCollDvTrack {
            cid: cid(),
            on: true,
        });
    });
    f(&mut s);
    s.step(false, |t| {
        t.omap_set(cid(), &meta(), b"cur", lk(0u64.to_le_bytes().to_vec()));
    });
    s
}

// ------------------------------------------------------------------------------------------------- state snapshot

#[derive(Clone, Debug, PartialEq)]
struct Obj {
    size: u64,
    /// FNV-1a of the content.
    data: u64,
    zeros: bool,
    attrs: BTreeMap<Vec<u8>, Vec<u8>>,
    linked: Option<bool>,
    /// Physical bytes of the data extents (raw and compressed); inline data has none.
    allocated: u64,
    stored: u64,
    extents: u64,
    dv: Option<u64>,
}

#[derive(Clone, Debug, PartialEq)]
struct Snap {
    step: u64,
    objs: BTreeMap<Ghobject, Obj>,
    stats: CollStats,
    /// UNREF records: `(link id, object)`.
    unrefs: Vec<(u64, Ghobject)>,
}

impl Snap {
    fn o(&self, name: &str) -> Option<&Obj> {
        self.objs.get(&h(name))
    }
    fn g(&self, name: &str, gen_: u64) -> Option<&Obj> {
        self.objs.get(&gobj(name, gen_))
    }
    fn head(&self, name: &str) -> &Obj {
        self.o(name)
            .unwrap_or_else(|| panic!("step {}: no {name}", self.step))
    }
    fn unref_links(&self) -> Vec<u64> {
        let mut v: Vec<u64> = self.unrefs.iter().map(|(l, _)| *l).collect();
        v.sort();
        v
    }
    fn links(&self) -> (u64, u64) {
        (self.stats.link_bytes, self.stats.link_objs)
    }
}

fn fnv(b: &[u8]) -> u64 {
    b.iter().fold(0xcbf2_9ce4_8422_2325u64, |h, &x| {
        (h ^ x as u64).wrapping_mul(0x100_0000_01b3)
    })
}

fn snap(st: &mut St) -> Result<Snap, String> {
    let e = |e: store::obj::ObjError| format!("{e:?}");
    let c = cid();
    let (all, more) = st.list(&c, &Ghobject::MIN(), None, 1000).map_err(e)?;
    assert!(more.is_none());
    let mut objs = BTreeMap::new();
    let mut step = None;
    for o in all {
        if o.is_pgmeta() {
            let v = st.omap_get(&c, &o, &[b"cur"]).map_err(e)?;
            let cur = v.get(&b"cur"[..]).ok_or("no cursor")?;
            step = Some(u64::from_le_bytes(cur[..8].try_into().unwrap()));
            continue;
        }
        let size = st.stat(&c, &o).map_err(e)?.ok_or("listed, no stat")?.size;
        let bytes = st.read(&c, &o, 0, size).map_err(e)?;
        let s = if size > 0 {
            st.span_stats(&c, &o, 0, size).map_err(e)?.unwrap()
        } else {
            Default::default()
        };
        let ob = Obj {
            size,
            data: fnv(&bytes),
            zeros: bytes.iter().all(|&b| b == 0),
            attrs: st.getattrs(&c, &o).map_err(e)?,
            linked: st.is_linked(&c, &o).map_err(e)?,
            allocated: s.allocated + s.allocated_compressed,
            stored: s.stored,
            extents: s.extents,
            dv: st.data_version(&c, &o).map_err(e)?.map(|v| v.dv),
        };
        objs.insert(o, ob);
    }
    let (a, b) = store::obj::dedup::unref_range();
    let mut unrefs: Vec<(u64, Ghobject)> = st
        .dedup_scan(&a, &b, 1000, false)
        .map_err(e)?
        .into_iter()
        .map(|(k, v, _)| {
            let (_, _, _, _, link) = store::obj::dedup::parse_unref_key(&k).unwrap();
            (link, store::obj::dedup::UnrefValue::decode(&v).unwrap().oid)
        })
        .collect();
    unrefs.sort();
    Ok(Snap {
        step: step.ok_or("no pgmeta")?,
        objs,
        stats: st.coll_stats(&c).map_err(e)?.ok_or("no collection")?,
        unrefs,
    })
}

/// Invariants of every state: `link_objs` counts the linked heads, `link_bytes` the sizes of the linked heads that
/// read zeros (punched: no data extent; the scripts link no all-zero data).
fn invariants(s: &Snap) {
    let heads = s
        .objs
        .iter()
        .filter(|(o, x)| o.generation == Ghobject::NO_GEN && x.linked == Some(true));
    let (mut lb, mut lo) = (0, 0);
    for (o, x) in heads {
        lo += 1;
        if x.zeros {
            lb += x.size;
            assert_eq!(x.extents, 0, "step {}: {o:?} punched with extents", s.step);
        }
        assert!(x.attrs.contains_key(LINK_ATTR), "step {}: {o:?}", s.step);
    }
    assert_eq!(s.links(), (lb, lo), "step {}", s.step);
}

// ------------------------------------------------------------------------------------------------- store driving

/// Checkpoint-heavy store: a checkpoint starts as soon as anything is dirty, so crash points land in page, bitmap and
/// root writes, and freed windows are released (deallocated) between txns.
fn cfg() -> StoreCfg {
    let mut c = StoreCfg::default();
    c.shard.dirty_soft_pages = 1;
    c.shard.ckpt_interval_ns = 20_000;
    c
}

fn open(dev: Dev, img: &SimImage, seed: u64) -> Result<(SimDisk, St), String> {
    let disk = SimDisk::from_image(img, sim(dev, seed));
    let d2 = disk.clone();
    let (st, _) = Store::mount(move || d2.queue(), SimClock::default(), cfg())
        .map_err(|e| format!("mount: {e:?}"))?;
    Ok((disk, st))
}

fn commit(dev: Dev, st: &mut St, t: &OTxn) {
    st.commit(&store::Mounting::for_tests(), t).unwrap();
    if matches!(dev, Dev::Kernel | Dev::KernelNoDiscard) {
        st.end_pass();
    }
}

/// mkfs on the device model, setup txns, clean close.
fn base(dev: Dev, setup: &Sc) -> SimImage {
    let disk = SimDisk::new(sim(dev, 11));
    let p = MkfsParams {
        shards: 1,
        wal_blocks: 512,
        align_blocks: 1,
        meta_pct: 8,
        node_size: 8192,
        ..Default::default()
    };
    mkfs(&mut disk.queue(), &mut SimClock::default(), &p).unwrap();
    let (disk, mut st) = open(dev, &disk.image(), 11).unwrap();
    for t in &setup.txns {
        commit(dev, &mut st, t);
    }
    st.sync(&store::Mounting::for_tests()).unwrap();
    drop(st);
    disk.image()
}

/// Crash-free snapshots: after setup and after each script txn.
fn clean_snaps(dev: Dev, img: &SimImage, sc: &[OTxn<'static>]) -> Vec<Snap> {
    let (disk, mut st) = open(dev, img, 3).unwrap();
    let mut v = vec![snap(&mut st).unwrap()];
    for t in sc {
        commit(dev, &mut st, t);
        v.push(snap(&mut st).unwrap());
    }
    st.sync(&store::Mounting::for_tests()).unwrap();
    drop(st);
    let (_d, mut st) = open(dev, &disk.image(), 4).unwrap();
    assert_eq!(&snap(&mut st).unwrap(), v.last().unwrap(), "remount");
    v
}

enum Crash {
    /// No crash: drain and close.
    None,
    /// Power fails at IO event `k` counted after the mount.
    AfterMount(u64),
    /// Power fails at IO event `k` counted from the mount on (replay crashes).
    FromMount(u64),
}

struct Run {
    disk: SimDisk,
    /// Highest script index acked (durable) before the crash.
    acked: u64,
    /// IO events of the mount.
    mount_events: u64,
    /// Power failed inside the mount (replay).
    in_mount: bool,
}

/// Mount `img`, queue the script from txn `from` on as a core loop does (end of pass, polls, checkpoint requests).
fn drive(
    dev: Dev,
    img: &SimImage,
    seed: u64,
    crash: Crash,
    sc: &[OTxn<'static>],
    from: u64,
) -> Run {
    let disk = SimDisk::from_image(img, sim(dev, seed));
    if let Crash::FromMount(k) = crash {
        disk.arm_crash(k);
    }
    let d2 = disk.clone();
    let mounted = Store::mount(move || d2.queue(), SimClock::default(), cfg());
    let mount_events = disk.events();
    let mut st = match mounted {
        Ok((st, _)) => st,
        Err(e) => {
            assert!(disk.crashed(), "mount: {e:?}");
            return Run {
                disk,
                acked: from,
                mount_events,
                in_mount: true,
            };
        }
    };
    if let Crash::AfterMount(k) = crash {
        disk.arm_crash(mount_events + k);
    }
    let mut acks = Vec::new();
    for (i, t) in sc.iter().enumerate().skip(from as usize) {
        if disk.crashed() {
            break;
        }
        match st.queue(t, i as u64 + 1) {
            Ok(_) => {}
            Err(_) if disk.crashed() => break,
            Err(e) => panic!("queue {i}: {e:?}"),
        }
        st.end_pass();
        if st.poll(&mut acks).is_err() {
            assert!(disk.crashed());
            break;
        }
        if i % 3 == 1 {
            st.shards[0].sh.request_checkpoint();
        }
        // device idle gaps after some txns: background work (checkpoints, deallocates) runs there
        if i % 2 == 1 && !gap(&mut st, &disk, &mut acks) {
            break;
        }
    }
    // settle: every txn durable, checkpoints done, freed windows deallocated
    for _ in 0..50 {
        if !gap(&mut st, &disk, &mut acks) {
            break;
        }
        if st.quiet()
            && st.shards.iter().all(|s| {
                let g = s.sh.gauges();
                g.trim_held == 0 && g.trim_cand_windows == 0
            })
        {
            break;
        }
    }
    acks.sort();
    let want: Vec<u64> = (from + 1..=from + acks.len() as u64).collect();
    assert_eq!(acks, want, "acks in script order");
    if !disk.crashed() {
        assert_eq!(from + acks.len() as u64, sc.len() as u64, "all acked");
        st.sync(&store::Mounting::for_tests()).unwrap();
    }
    drop(st);
    Run {
        acked: acks.last().copied().unwrap_or(from),
        disk,
        mount_events,
        in_mount: false,
    }
}

/// A core loop through a device idle gap long enough for background deallocates (the device idle table needs two looks
/// of a quiet shard one `BG_BUSY_GAP_NS` apart, then the pause after the last command). False = power failed.
fn gap(st: &mut St, disk: &SimDisk, acks: &mut Vec<u64>) -> bool {
    const SWEEP_NS: u64 = 1_000_000;
    let end = st.clk.t + 3 * store::shard::BG_BUSY_GAP_NS;
    while st.clk.t < end {
        if st.quiet() {
            let t = (st.clk.t + SWEEP_NS).min(end);
            st.clk.idle(Some(t));
        } else {
            st.idle();
        }
        st.end_pass();
        if st.poll(acks).is_err() {
            assert!(disk.crashed());
            return false;
        }
        if disk.crashed() {
            return false;
        }
    }
    true
}

/// fsck, mount (replay), deep check and snapshot of a power-loss image.
fn recover(dev: Dev, img: &SimImage) -> Result<Snap, String> {
    let d = SimDisk::from_image(img, sim(dev, 5));
    fsck(&mut d.queue(), &mut SimClock::default(), Some(&fsck_refs))?;
    let (_d, mut st) = open(dev, img, 5)?;
    let rep = st.check(true).map_err(|e| format!("check: {e:?}"))?;
    if !rep.errors.is_empty() {
        return Err(format!("check: {:?}", rep.errors));
    }
    snap(&mut st)
}

/// The recovered state is the crash-free state of a script prefix that holds every acked txn.
fn prefix_ok(got: &Snap, snaps: &[Snap], acked: u64) -> Result<(), String> {
    let want = snaps
        .get(got.step as usize)
        .ok_or_else(|| format!("cursor {} beyond the script", got.step))?;
    if got != want {
        return Err(format!(
            "state of step {} differs:\n got {got:?}\nwant {want:?}",
            got.step
        ));
    }
    if got.step < acked {
        return Err(format!("step {} recovered, {acked} acked", got.step));
    }
    Ok(())
}

/// Crash at every IO event of the script (each policy), then crash again in the replay mount or the continuation,
/// then run the script to its end: every recovered state is a prefix state, the end state the crash-free one.
fn matrix(scn: fn(bool) -> Scn, dev: Dev, comp: bool) {
    let s = scn(comp);
    let sc = &s.script.txns;
    let n = sc.len() as u64;
    let img = base(dev, &s.setup);
    let snaps = clean_snaps(dev, &img, sc);
    for x in &snaps {
        invariants(x);
    }
    (s.check)(&snaps, comp);
    let clean = drive(dev, &img, 1, Crash::None, sc, 0);
    assert_eq!(
        recover(dev, &clean.disk.image()).unwrap(),
        snaps[n as usize]
    );
    let events = clean.disk.events() - clean.mount_events;
    let deallocs = clean.disk.stats().deallocs;
    let (mut runs, mut in_dealloc, mut in_replay) = (0, 0, 0);
    for k in 0..events {
        for (pi, pol) in POLICIES.into_iter().enumerate() {
            let label = format!("{dev:?} comp {comp} event {k}/{events} policy #{pi}");
            let seed = k * 7 + pi as u64 + 1;
            let r = drive(dev, &img, seed, Crash::AfterMount(k), sc, 0);
            r.disk.crash_now();
            in_dealloc += (r.disk.inflight_deallocs() > 0) as u64;
            let img1 = r.disk.crash_image(pol);
            let got = recover(dev, &img1).unwrap_or_else(|e| panic!("{label}: {e}"));
            prefix_ok(&got, &snaps, r.acked).unwrap_or_else(|e| panic!("{label}: {e}"));
            // second power loss: in the replay mount or in the continuation of the script
            let k2 = (k * 5 + pi as u64 * 3) % (r.mount_events + events + 1);
            let r2 = drive(dev, &img1, seed + 1, Crash::FromMount(k2), sc, got.step);
            in_replay += r2.in_mount as u64;
            let img2 = if r2.disk.crashed() {
                r2.disk.crash_now();
                r2.disk.crash_image(pol)
            } else {
                r2.disk.image()
            };
            let got2 = recover(dev, &img2).unwrap_or_else(|e| panic!("{label} k2 {k2}: {e}"));
            prefix_ok(&got2, &snaps, r2.acked.max(got.step))
                .unwrap_or_else(|e| panic!("{label} k2 {k2}: {e}"));
            let r3 = drive(dev, &img2, seed + 2, Crash::None, sc, got2.step);
            let fin = recover(dev, &r3.disk.image()).unwrap_or_else(|e| panic!("{label} end: {e}"));
            assert_eq!(fin, snaps[n as usize], "{label}: end state");
            runs += 1;
        }
    }
    eprintln!(
        "{dev:?} comp {comp}: {events} events ({deallocs} deallocates), {runs} crash runs, {in_dealloc} with a \
         deallocate in flight, {in_replay} second crashes in the replay mount"
    );
    assert!(events > 3 * n, "{dev:?}: {events} events for {n} txns");
}

// ------------------------------------------------------------------------------------------------- scenarios

/// Scenario 1: CONVERT (attrs only, marked) then rule P (cursor change + punch), a write that reuses the freed blocks,
/// P again for the rest (small, inline-sized and zero-size shards) and for objects it must leave alone.
fn convert_punch(comp: bool) -> Scn {
    let setup = setup_sc(comp, |s| {
        s.step(false, |t| {
            t.write(cid(), &h("big"), 0, data(1, B));
            t.write(cid(), &h("mid"), 0, data(2, M));
            t.write(cid(), &h("tiny"), 0, data(3, T));
            t.touch(cid(), &h("zero"));
            t.write(cid(), &h("huge"), 0, data(6, HU));
            t.write(cid(), &h("p"), 0, data(4, B));
            for o in ["big", "mid", "tiny", "zero", "huge", "p"] {
                setattrs(t, &h(o), &[(b"_", OI_OLD)]);
            }
        });
    });
    let mut script = Sc::new(comp, true);
    for (i, o) in ["big", "mid", "tiny", "zero", "huge"].iter().enumerate() {
        script.step(true, |t| convert(t, o, i as u64 + 1));
    }
    script.step(false, |t| {
        punch(t, "big");
        punch(t, "mid");
        punch(t, "huge");
    });
    script.step(true, |t| {
        t.write(cid(), &h("p"), 0, data(5, B));
    });
    script.step(false, |t| {
        for o in ["tiny", "zero", "big", "p", "absent"] {
            punch(t, o);
        }
    });
    Scn {
        setup,
        script,
        check: |s, comp| {
            if comp {
                assert!(s[0].head("big").allocated < B, "compressed source");
            }
            assert_eq!(s[5].links(), (0, 5), "converted, nothing punched");
            assert!(s[5].head("big").allocated > 0);
            assert_eq!(s[5].head("big").data, s[0].head("big").data);
            assert_eq!(s[6].links(), (B + M + HU, 5));
            assert_eq!(s[8].links(), (B + M + T + HU, 5));
            assert!(s[8].head("p").allocated > 0 && s[8].head("p").linked == Some(false));
            assert!(s.iter().all(|x| x.unrefs.is_empty()));
            assert!(s[8].o("absent").is_none());
        },
    }
}

/// Setup: `objs` (name, size) written, linked (link id = index + 1), the first `punched` of them punched; `plain`
/// objects written.
fn linked_setup(
    comp: bool,
    objs: &[(&'static str, u64)],
    punched: usize,
    plain: &[(&'static str, u64)],
) -> Sc {
    let (objs, plain) = (objs.to_vec(), plain.to_vec());
    setup_sc(comp, move |s| {
        s.step(false, |t| {
            for (i, (o, size)) in objs.iter().enumerate() {
                if *size > 0 {
                    t.write(cid(), &h(o), 0, data(i as u8 + 1, *size));
                } else {
                    t.touch(cid(), &h(o));
                }
                setattrs(t, &h(o), &[(b"_", OI_OLD)]);
            }
            for (i, (o, size)) in plain.iter().enumerate() {
                t.write(cid(), &h(o), 0, data(0x20 + i as u8, *size));
            }
        });
        s.step(false, |t| {
            for (i, (o, _)) in objs.iter().enumerate() {
                convert(t, o, i as u64 + 1);
            }
        });
        s.step(false, |t| {
            for (o, _) in &objs[..punched] {
                punch(t, o);
            }
        });
    })
}

/// Scenario 2: Promote of punched links (stash clone of holes) and of an unpunched one (stash clone of the pre-CONVERT
/// data: the copy fallback on a compressed source), then the stash removals at roll forward, unmarked and marked.
fn promote_scn(comp: bool) -> Scn {
    let setup = linked_setup(
        comp,
        &[
            ("big", B),
            ("mid", M),
            ("tiny", T),
            ("huge", HU),
            ("pre", B),
        ],
        4,
        &[],
    );
    let mut script = Sc::new(comp, true);
    script.step(true, |t| promote(t, "big", B, 10, 0x40));
    script.step(true, |t| promote(t, "pre", B, 11, 0x41));
    script.step(true, |t| promote(t, "mid", M, 12, 0x42));
    script.step(true, |t| promote(t, "tiny", T, 13, 0x43));
    script.step(true, |t| promote(t, "huge", HU, 14, 0x44));
    script.step(false, |t| {
        t.remove(cid(), &gobj("big", 10));
        t.remove(cid(), &gobj("pre", 11));
        punch(t, "big");
        punch(t, "pre");
    });
    script.step(true, |t| {
        for (o, g) in [("mid", 12), ("tiny", 13), ("huge", 14)] {
            t.remove(cid(), &gobj(o, g));
        }
    });
    Scn {
        setup,
        script,
        check: |s, comp| {
            if comp {
                assert!(s[0].head("pre").allocated < B, "compressed source");
            }
            assert_eq!(s[0].links(), (B + M + T + HU, 5));
            let (big, st) = (s[1].head("big"), s[1].g("big", 10).unwrap());
            assert_eq!((big.linked, big.data), (Some(false), fnv(data(0x40, B))));
            assert!(big.allocated > 0 && !big.attrs.contains_key(LINK_ATTR));
            assert_eq!(
                (st.size, st.allocated, st.zeros),
                (B, 0, true),
                "stash of holes"
            );
            assert_eq!(s[1].unref_links(), vec![1]);
            assert_eq!(s[1].links(), (M + T + HU, 4));
            let st = s[2].g("pre", 11).unwrap();
            assert_eq!(st.data, s[0].head("pre").data, "pre-CONVERT bytes stashed");
            assert!(st.allocated > 0);
            assert_eq!(s[2].unref_links(), vec![1, 5]);
            let st = s[5].g("huge", 14).unwrap();
            assert_eq!(
                (st.size, st.allocated, st.zeros),
                (HU, 0, true),
                "stash of holes"
            );
            assert_eq!(s[5].links(), (0, 0));
            assert_eq!(s[5].unref_links(), vec![1, 2, 3, 4, 5]);
            assert!(s[7].objs.keys().all(|o| o.generation == Ghobject::NO_GEN));
            assert_eq!(s[7].unref_links(), vec![1, 2, 3, 4, 5]);
        },
    }
}

/// Scenario 3: Rollbacks: delete rolled back by the rename back (punched and unpunched link, P in the same txn),
/// CONVERT rolled back by SETATTRS (link attr removed, P a no-op), promote rolled back (holes and link back, P in the
/// same txn).
fn rollback_scn(comp: bool) -> Scn {
    let setup = linked_setup(comp, &[("a", B), ("d", B), ("b", HU), ("c", M)], 2, &[]);
    let mut script = Sc::new(comp, true);
    script.step(true, |t| delete(t, "a", 20));
    script.step(true, |t| delete(t, "b", 21));
    script.step(false, |t| undelete(t, "a", 20));
    script.step(false, |t| undelete(t, "b", 21));
    script.step(false, |t| {
        setattrs(t, &h("c"), &[(b"_", OI_OLD)]);
        rm_link(t, &h("c"));
        punch(t, "c");
    });
    script.step(true, |t| promote(t, "d", B, 22, 0x50));
    script.step(false, |t| unpromote(t, "d", B, 22, 2));
    Scn {
        setup,
        script,
        check: |s, _| {
            assert_eq!(s[0].links(), (2 * B, 4));
            assert!(s[1].o("a").is_none());
            assert_eq!(s[1].g("a", 20).unwrap().linked, Some(true));
            assert_eq!(s[1].links(), (B, 3));
            assert_eq!(s[2].unref_links(), vec![1, 3]);
            assert!(
                s[2].g("b", 21).unwrap().allocated > 0,
                "blocks move with the stash"
            );
            assert_eq!(s[3].links(), (2 * B, 3));
            assert_eq!(s[3].head("a").allocated, 0);
            let b = s[4].head("b");
            assert_eq!(
                (b.linked, b.allocated),
                (Some(true), 0),
                "punched at the rewind"
            );
            assert_eq!(s[4].links(), (2 * B + HU, 4));
            assert_eq!(s[4].unref_links(), vec![1, 3], "rollback keeps the records");
            let c = s[5].head("c");
            assert_eq!((c.linked, c.data), (Some(false), s[0].head("c").data));
            assert!(!c.attrs.contains_key(LINK_ATTR) && c.allocated > 0);
            assert_eq!(s[5].links(), (2 * B + HU, 3));
            assert_eq!(s[6].unref_links(), vec![1, 2, 3]);
            assert_eq!(s[6].links(), (B + HU, 2));
            let d = s[7].head("d");
            assert_eq!((d.linked, d.allocated, d.zeros), (Some(true), 0, true));
            assert_eq!(d.attrs.get(&b"_"[..]).map(|v| &v[..]), Some(OI_OLD));
            assert!(s[7].g("d", 22).is_none());
            assert_eq!(s[7].links(), (2 * B + HU, 3));
        },
    }
}

/// Scenario 4: Delete of links (marked rename into a stash: `U`), stash removals at roll forward unmarked and marked
/// (with a write of another object that reuses the freed blocks).
fn delete_scn(comp: bool) -> Scn {
    let setup = linked_setup(
        comp,
        &[("a", B), ("c", M), ("b", B), ("huge", HU)],
        2,
        &[("p", B)],
    );
    let mut script = Sc::new(comp, true);
    script.step(true, |t| delete(t, "a", 30));
    script.step(true, |t| delete(t, "b", 31));
    script.step(true, |t| delete(t, "c", 32));
    script.step(true, |t| delete(t, "huge", 33));
    script.step(false, |t| {
        t.remove(cid(), &gobj("a", 30));
    });
    script.step(true, |t| {
        t.remove(cid(), &gobj("b", 31));
        t.write(cid(), &h("p"), 0, data(10, B));
    });
    script.step(false, |t| {
        t.remove(cid(), &gobj("c", 32));
        t.remove(cid(), &gobj("huge", 33));
    });
    Scn {
        setup,
        script,
        check: |s, _| {
            assert_eq!(s[0].links(), (B + M, 4));
            assert_eq!(s[4].links(), (0, 0));
            assert_eq!(s[4].unref_links(), vec![1, 2, 3, 4]);
            assert_eq!(s[4].g("a", 30).unwrap().allocated, 0);
            assert!(s[4].g("b", 31).unwrap().allocated > 0);
            assert_eq!(s[4].g("b", 31).unwrap().data, s[0].head("b").data);
            assert_eq!(s[4].g("huge", 33).unwrap().data, s[0].head("huge").data);
            assert!(s[5].g("a", 30).is_none());
            assert!(s[6].g("b", 31).is_none() && s[6].head("p").allocated > 0);
            assert_eq!(s[6].unref_links(), vec![1, 2, 3, 4], "same key, once");
            assert!(s[7].objs.keys().all(|o| o.generation == Ghobject::NO_GEN));
        },
    }
}

/// Scenario 5: Link push apply (unmarked) over stale data, over a link, over an unpunched link, onto no object, of a
/// zero-size shard, over stale data of whole windows; a plain push over a link drops it.
fn push_scn(comp: bool) -> Scn {
    let setup = linked_setup(
        comp,
        &[("l", B), ("w", B), ("u", M)],
        2,
        &[("s", B), ("hs", HU)],
    );
    let mut script = Sc::new(comp, true);
    script.step(false, |t| link_push(t, "s", B, 11));
    script.step(false, |t| link_push(t, "l", B, 12));
    script.step(false, |t| link_push(t, "u", M, 13));
    script.step(false, |t| link_push(t, "n", M, 14));
    script.step(false, |t| link_push(t, "z", 0, 15));
    script.step(false, |t| link_push(t, "hs", HU, 16));
    script.step(false, |t| {
        t.remove(cid(), &h("w"));
        t.write(cid(), &h("w"), 0, data(0x60, B));
        setattrs(t, &h("w"), &[(b"_", OI_NEW)]);
    });
    Scn {
        setup,
        script,
        check: |s, _| {
            assert_eq!(s[0].links(), (2 * B, 3));
            for (i, o) in ["s", "l", "u", "n", "z", "hs"].iter().enumerate() {
                let x = s[6].head(o);
                assert_eq!((x.linked, x.allocated), (Some(true), 0), "{o}");
                assert_eq!(
                    x.attrs.get(LINK_ATTR).map(|v| &v[..]),
                    Some(link_val(11 + i as u8, 11 + i as u64))
                );
            }
            assert_eq!(s[6].links(), (3 * B + 2 * M + HU, 7));
            assert_eq!(s[7].head("w").linked, Some(false));
            assert_eq!(s[7].links(), (2 * B + 2 * M + HU, 6));
            assert!(s.iter().all(|x| x.unrefs.is_empty()), "pushes are unmarked");
        },
    }
}

/// Compression off and on.
fn both(scn: fn(bool) -> Scn, dev: Dev) {
    for comp in [false, true] {
        matrix(scn, dev, comp);
    }
}

#[test]
#[cfg_attr(
    not(feature = "soak"),
    ignore = "T4: soak: cargo test -p store --features soak"
)]
fn crash_convert_punch_spdk() {
    both(convert_punch, Dev::Spdk);
}

#[test]
#[cfg_attr(
    not(feature = "soak"),
    ignore = "T4: soak: cargo test -p store --features soak"
)]
fn crash_convert_punch_kernel() {
    both(convert_punch, Dev::Kernel);
}

#[test]
#[ignore = "T4: soak: the device models that only change deallocate / tear behaviour"]
fn crash_convert_punch_kernel_nodiscard() {
    both(convert_punch, Dev::KernelNoDiscard);
}

#[test]
#[ignore = "T4: soak: the device models that only change deallocate / tear behaviour"]
fn crash_convert_punch_atomic64() {
    both(convert_punch, Dev::Atomic64);
}

#[test]
#[cfg_attr(
    not(feature = "soak"),
    ignore = "T4: soak: cargo test -p store --features soak"
)]
fn crash_promote_spdk() {
    both(promote_scn, Dev::Spdk);
}

#[test]
#[cfg_attr(
    not(feature = "soak"),
    ignore = "T4: soak: cargo test -p store --features soak"
)]
fn crash_promote_kernel() {
    both(promote_scn, Dev::Kernel);
}

#[test]
#[ignore = "T4: soak: the device models that only change deallocate / tear behaviour"]
fn crash_promote_kernel_nodiscard() {
    both(promote_scn, Dev::KernelNoDiscard);
}

#[test]
#[ignore = "T4: soak: the device models that only change deallocate / tear behaviour"]
fn crash_promote_atomic64() {
    both(promote_scn, Dev::Atomic64);
}

#[test]
#[cfg_attr(
    not(feature = "soak"),
    ignore = "T4: soak: cargo test -p store --features soak"
)]
fn crash_rollback_spdk() {
    both(rollback_scn, Dev::Spdk);
}

#[test]
#[cfg_attr(
    not(feature = "soak"),
    ignore = "T4: soak: cargo test -p store --features soak"
)]
fn crash_rollback_kernel() {
    both(rollback_scn, Dev::Kernel);
}

#[test]
#[ignore = "T4: soak: the device models that only change deallocate / tear behaviour"]
fn crash_rollback_kernel_nodiscard() {
    both(rollback_scn, Dev::KernelNoDiscard);
}

#[test]
#[ignore = "T4: soak: the device models that only change deallocate / tear behaviour"]
fn crash_rollback_atomic64() {
    both(rollback_scn, Dev::Atomic64);
}

#[test]
#[cfg_attr(
    not(feature = "soak"),
    ignore = "T4: soak: cargo test -p store --features soak"
)]
fn crash_delete_spdk() {
    both(delete_scn, Dev::Spdk);
}

#[test]
#[cfg_attr(
    not(feature = "soak"),
    ignore = "T4: soak: cargo test -p store --features soak"
)]
fn crash_delete_kernel() {
    both(delete_scn, Dev::Kernel);
}

#[test]
#[ignore = "T4: soak: the device models that only change deallocate / tear behaviour"]
fn crash_delete_kernel_nodiscard() {
    both(delete_scn, Dev::KernelNoDiscard);
}

#[test]
#[ignore = "T4: soak: the device models that only change deallocate / tear behaviour"]
fn crash_delete_atomic64() {
    both(delete_scn, Dev::Atomic64);
}

#[test]
#[cfg_attr(
    not(feature = "soak"),
    ignore = "T4: soak: cargo test -p store --features soak"
)]
fn crash_push_spdk() {
    both(push_scn, Dev::Spdk);
}

#[test]
#[cfg_attr(
    not(feature = "soak"),
    ignore = "T4: soak: cargo test -p store --features soak"
)]
fn crash_push_kernel() {
    both(push_scn, Dev::Kernel);
}

#[test]
#[ignore = "T4: soak: the device models that only change deallocate / tear behaviour"]
fn crash_push_kernel_nodiscard() {
    both(push_scn, Dev::KernelNoDiscard);
}

#[test]
#[ignore = "T4: soak: the device models that only change deallocate / tear behaviour"]
fn crash_push_atomic64() {
    both(push_scn, Dev::Atomic64);
}

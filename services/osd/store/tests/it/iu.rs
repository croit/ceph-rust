// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Device indirection unit (qlc step 2): on a drive that reports a 16 KiB unit (QLC) the allocator starts every data run
//! on a unit boundary and ends it on a whole number of units, so the drive writes whole units instead of rewriting one
//! around each end of a run. The same workload runs on the simulator with a 4 KiB and a 16 KiB unit; the share of device
//! writes that a drive would read-modify-write must drop. Small (below one unit) writes stay sub-unit by nature, so the
//! assertion is a drop, and the numbers are printed.

use denc::types::{CollT, Ghobject, Hobject, PgT, ShardId, SnapId, SpgT};
use store::compress::Codec;
use store::dev::sim::SimStats;
use store::dev::{SimClock, SimConfig, SimDev, SimDisk};
use store::layout::{MkfsParams, mkfs};
use store::obj::{OTxn, Store, StoreCfg};
use store::rng::Rng;

type St = Store<SimDev, SimClock>;

const CAP_MIB: u64 = 512;
const BLK: u64 = 4096;
/// Objects of 4 MiB (the RBD / CephFS default) and their payload blocks.
const OBJ: usize = 8;
const OBJ_BYTES: usize = 4 << 20;
/// 64 KiB overwrites per random-write txn (one txn carries several, so its data runs dominate the txn's other writes).
const CHUNK: usize = 64 << 10;
const CHUNKS: u64 = 8;
const TXNS: u64 = 8;

fn pgc(pool: u64, seed: u32) -> CollT {
    CollT::Pg(SpgT {
        pgid: PgT::new(pool, seed),
        shard: ShardId::NO_SHARD,
    })
}

fn g(name: &str, hash: u32) -> Ghobject {
    Ghobject::new(
        Hobject::new(name.as_bytes(), SnapId::NOSNAP, hash, 1, b""),
        Ghobject::NO_GEN,
        ShardId::NO_SHARD,
    )
}

fn commit(st: &mut St, t: &OTxn) {
    st.commit(&store::Mounting::for_tests(), t)
        .unwrap_or_else(|e| panic!("commit failed: {e:?}"));
}

/// Device writes of a phase and how many of them are no whole 16 KiB unit at an offset that is one.
#[derive(Clone, Copy, Default)]
struct Tally {
    writes: u64,
    unaligned: u64,
}

impl Tally {
    fn of(before: SimStats, after: SimStats) -> Tally {
        Tally {
            writes: after.writes - before.writes,
            unaligned: after.unaligned_writes - before.unaligned_writes,
        }
    }
    /// Percent of the writes a drive would read-modify-write, with the raw counts.
    fn share(&self) -> f64 {
        100.0 * self.unaligned as f64 / self.writes.max(1) as f64
    }
    fn line(&self, what: &str) -> String {
        format!(
            "{what}: {:>6} device writes, {:>6} unaligned ({:.1} %)",
            self.writes,
            self.unaligned,
            self.share()
        )
    }
}

/// Mount a store on a simulator of a drive with indirection unit `iu_bytes` and run both workloads: (1) `OBJ` objects of
/// 4 MiB written whole, one per txn; (2) `TXNS` txns of `CHUNKS` random 64 KiB overwrites each. Returns the device-write
/// tallies of each phase and the store's first data block.
fn arm(iu_bytes: u32) -> (Tally, Tally, u64) {
    let mut sim = SimConfig::new(CAP_MIB << 20);
    sim.seed = 7;
    sim.iu_bytes = iu_bytes;
    // both arms are judged by what a 16 KiB-unit drive would rewrite: the 4 KiB arm's placement is the one of a device
    // without the unit rule
    sim.unaligned_ref_bytes = 16384;
    let disk = SimDisk::new(sim);
    let mut dev = disk.queue();
    let mut clk = SimClock::default();
    let p = MkfsParams {
        shards: 1,
        wal_blocks: 1024,
        align_blocks: 1,
        meta_pct: 8,
        ..Default::default()
    };
    let (_, dirs) = mkfs(&mut dev, &mut clk, &p).unwrap();
    let d2 = disk.clone();
    let (mut st, _) = Store::mount(move || d2.queue(), SimClock::default(), StoreCfg::default())
        .unwrap_or_else(|e| panic!("mount failed: {e:?}"));
    let c = pgc(1, 0);
    let mut t = OTxn::new();
    t.mkcoll(c);
    commit(&mut st, &t);
    let objs: Vec<Ghobject> = (0..OBJ).map(|i| g(&format!("iu/{i}"), i as u32)).collect();
    // (1) sequential 4 MiB objects: the store writes them in 256 KiB runs
    let before = disk.stats();
    for (i, o) in objs.iter().enumerate() {
        // distinct content per object (a block pattern, not compressible runs of one byte)
        let mut payload = vec![0u8; OBJ_BYTES];
        for (k, b) in payload.chunks_mut(BLK as usize).enumerate() {
            b[..8].copy_from_slice(&((i as u64) << 32 | k as u64).to_le_bytes());
        }
        let mut t = OTxn::new();
        t.write(c, o, 0, &payload);
        commit(&mut st, &t);
    }
    st.sync(&store::Mounting::for_tests()).unwrap();
    let seq = Tally::of(before, disk.stats());
    // (2) random 64 KiB overwrites
    let mut rng = Rng::new(11);
    let before = disk.stats();
    for _ in 0..TXNS {
        let mut bufs = Vec::new();
        for _ in 0..CHUNKS {
            let mut b = vec![0u8; CHUNK];
            let x = rng.below(1u64 << 20).to_le_bytes();
            b[..8].copy_from_slice(&x);
            bufs.push(b);
        }
        let mut t = OTxn::new();
        for b in &bufs {
            let o = &objs[rng.below(OBJ as u64) as usize];
            let off = rng.below(OBJ_BYTES as u64 / CHUNK as u64) * CHUNK as u64;
            t.write(c, o, off, b);
        }
        commit(&mut st, &t);
    }
    st.sync(&store::Mounting::for_tests()).unwrap();
    let rand = Tally::of(before, disk.stats());
    (seq, rand, dirs[0].data_start)
}

#[test]
fn sixteen_k_unit_drops_the_unaligned_device_writes() {
    let (tlc_seq, tlc_rand, start4k) = arm(4096);
    let (qlc_seq, qlc_rand, start16k) = arm(16384);
    eprintln!("data region start {start4k} (4 KiB unit), {start16k} (16 KiB unit)");
    eprintln!("4 KiB unit  {}", tlc_seq.line("4 MiB sequential"));
    eprintln!("4 KiB unit  {}", tlc_rand.line("64 KiB random"));
    eprintln!("16 KiB unit {}", qlc_seq.line("4 MiB sequential"));
    eprintln!("16 KiB unit {}", qlc_rand.line("64 KiB random"));
    assert_eq!(start4k, start16k);
    // the workload's value: a data region off the unit boundary (the normal case: the region follows the WAL and meta
    // areas, which are no multiples of a 16 KiB unit). On the boundary itself the 4 KiB allocator is aligned by luck and
    // there is nothing to win.
    assert_ne!(
        start4k % 4,
        0,
        "test image: data region on a 16 KiB boundary"
    );
    assert!(
        tlc_seq.writes > 0 && qlc_seq.writes > 0,
        "no device writes counted"
    );
    // a 4 MiB write is 16 maximal runs: its device writes dominate the txn's other writes
    assert!(
        qlc_seq.share() < tlc_seq.share() / 2.0,
        "16 KiB unit: {:.1} % unaligned, 4 KiB unit: {:.1} %",
        qlc_seq.share(),
        tlc_seq.share()
    );
    assert!(
        qlc_rand.share() < tlc_rand.share(),
        "16 KiB unit: {:.1} % unaligned, 4 KiB unit: {:.1} %",
        qlc_rand.share(),
        tlc_rand.share()
    );
}

/// A compressed chunk whose payload needs five 4 KiB blocks is stored compressed under a 16 KiB unit: the exact-size run
/// request keeps its five blocks (a rounded-down request of four made the store release the reservation and write the
/// chunk raw). The run starts on a whole 16 KiB unit; its end is inside the next unit, as the chunk's size dictates.
#[test]
fn compressed_five_block_chunk_stays_compressed_at_16k_unit() {
    /// Logical blocks of the compressed chunk (one whole chunk of `CompSpec::chunk_blks`).
    const RAW_BLOCKS: usize = 16;
    /// Physical blocks the compressed chunk must need, deliberately not a multiple of the 16 KiB unit (4 blocks).
    const PHYS_BLOCKS: usize = 5;
    let mut sim = SimConfig::new(CAP_MIB << 20);
    sim.seed = 7;
    sim.iu_bytes = 16384;
    let disk = SimDisk::new(sim);
    let p = MkfsParams {
        shards: 1,
        wal_blocks: 1024,
        align_blocks: 1,
        meta_pct: 8,
        ..Default::default()
    };
    mkfs(&mut disk.queue(), &mut SimClock::default(), &p).unwrap();
    let d2 = disk.clone();
    let (mut st, _) = Store::mount(move || d2.queue(), SimClock::default(), StoreCfg::default())
        .unwrap_or_else(|e| panic!("mount failed: {e:?}"));
    let c = pgc(1, 0);
    let mut t = OTxn::new();
    t.mkcoll(c);
    commit(&mut st, &t);
    // Partly random bytes (every `step`-th byte) so zstd's payload lands in the fifth block: the density is searched, the
    // payload that matches is the one written.
    let raw_len = RAW_BLOCKS * BLK as usize;
    let mut codec = store::compress::SoftCodec::default();
    let mut cbuf = vec![0u8; store::compress::bound(raw_len)];
    let mut rng = Rng::new(0x51c0);
    let mut payload = Vec::new();
    for step in 1..=16usize {
        let mut p = vec![0u8; raw_len];
        for (i, b) in p.iter_mut().enumerate() {
            *b = if i % step == 0 {
                rng.below(256) as u8
            } else {
                0
            };
        }
        let clen = codec
            .compress(store::compress::Alg::Zstd, &p, &mut cbuf)
            .expect("zstd compress");
        if store::compress::kept_blocks(RAW_BLOCKS, clen, 875) == Some(PHYS_BLOCKS) {
            payload = p;
            break;
        }
    }
    assert_eq!(
        payload.len(),
        raw_len,
        "no payload compressed into five blocks"
    );
    let o = g("iu/compressed-five", 7);
    let mut t = OTxn::new();
    t.comp = Some(store::compress::CompSpec {
        alg: store::compress::Alg::Zstd,
        ratio_permille: 875,
        min_bytes: 8192,
        chunk_blks: RAW_BLOCKS as u8,
    });
    t.write(c, &o, 0, &payload);
    commit(&mut st, &t);
    st.sync(&store::Mounting::for_tests()).unwrap();
    let kv = st.shards[0].sh.dump_blocking(&mut st.clk).unwrap();
    let (_, v) = kv
        .iter()
        .find(|(k, _)| k[0] == store::obj::keys::T_EXT && k[10..14] == [0, 0, 0, 0])
        .expect("extent record of chunk 0");
    let e = store::obj::onode::ExtRaw::new(v).expect("extent record decodes");
    let m = e.comp().expect("stored compressed, not raw");
    assert_eq!(m.raw_blks as usize, RAW_BLOCKS);
    assert_eq!(e.len() as usize, PHYS_BLOCKS, "physical blocks");
    assert_eq!(e.pba() % 4, 0, "physical start off a 16 KiB unit");
    assert_eq!(st.read(&c, &o, 0, raw_len as u64).unwrap(), payload);
}

// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Crash matrix of the at-rest encrypted store (adr 0763 point 2, step 5): the plain crash harness (`tests/common`,
//! the matrices of `tests/crash.rs`) with [`EncryptedDev`] between the shard and the faulting device.
//!
//! Every scenario runs two arms that differ in one thing, the device layer: the plain store, and the store formatted
//! with a root secret and mounted through the decorator. The arms share the workload seed, the device timing seed and
//! the cut, so the two stores are cut at the same write and must recover the same state (lsn, keyspace, acked prefix,
//! fsck verdict). Each remount also checks the harness's whole invariant set through the decorator: every acked txn is
//! there, the recovered state is the model prefix, and the data of every live object reads back intact. The encrypted
//! arm additionally shows that no plaintext of any written payload reaches the device: the payloads of the run's model
//! are scanned for in the raw crash image.
//!
//! The write-path stages of adr 0763 step 5 are cut as follows:
//! - *before encrypt*: [`Cut`] above the decorator drops the write before it is transformed
//!   (`crash_encrypt_stage_before_encrypt`).
//! - *after encrypt, before submit*: [`Cut`] below the decorator drops the submit
//!   (`crash_encrypt_stage_after_encrypt_before_submit`).
//! - *after submit, before completion*: [`Cut`] below the decorator forwards the write, then the device dies before its
//!   completion, so the crash policy decides what the media kept
//!   (`crash_encrypt_stage_after_submit_before_completion`).
//! - *WAL append*, *checkpoint write*, *root slot A/B update*: the same cuts aimed at the block range of that stage
//!   ([`Class`], from the shard geometry), plus the lost-newest-root matrix for the A/B update of the root pair
//!   (`crash_encrypt_stage_superblock_ab_update`).
//! - every stage is crossed again by the exhaustive every-IO-boundary matrices (`crash_encrypt_every_io_boundary`,
//!   `crash_encrypt_matches_the_plain_matrix_at_every_cut`, `crash_encrypt_checkpoint_heavy`).
//!
//! The superblock copies (blocks 0 and 1) are the only plaintext blocks of an encrypted store (adr 0763 point 4): every
//! payload scan here skips them, and scans only blocks the store wrote.
//!
//! A remount of a crash image with the wrong key is refused before a data block is read and never replays the WAL
//! (`crash_encrypt_wrong_key_is_refused_and_the_wal_is_not_replayed`).

use crate::common::*;

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::rc::Rc;

use store::dev::{
    BlockDev, Completion, CrashPolicy, DeallocLimits, EncryptedDev, Geometry, Nanos, OldestIo,
    SimClock, SimDev, SimDisk, SimImage, Submit,
};
use store::encrypt::{RootSecret, mount_key, queue_cipher};
use store::layout::{ShardDir, Superblock, read_dirs, read_super, read_super_only};
use store::shard::ShardCfg;
use store::state::{Op as StoreOp, Record};
use store::{BLK, StoreError};

/// Root secret of the rig: 128 bytes, the length the mon's config-key holds (adr 0763 point 10). Derived from a byte,
/// so two rigs get unrelated keys.
fn secret(seed: u8) -> RootSecret {
    RootSecret::new(
        (0..128u8)
            .map(|i| i.wrapping_mul(37).wrapping_add(seed).rotate_left(1))
            .collect(),
    )
}

/// The two arms of an A/B: the same store geometry and workload, formatted plain and encrypted. Encryption changes no
/// address, so the same seed touches the same blocks in both arms.
fn ab_env(
    capacity_mib: u64,
    wal_blocks: u64,
    awupf: u32,
    scfg: &ShardCfg,
    root: &RootSecret,
) -> (Env, Env) {
    ab_env_ext(capacity_mib, wal_blocks, awupf, scfg, 6, 8192, root)
}

/// [`ab_env`] with the meta size and page size of `make_env_ext`.
#[allow(clippy::too_many_arguments)]
fn ab_env_ext(
    capacity_mib: u64,
    wal_blocks: u64,
    awupf: u32,
    scfg: &ShardCfg,
    meta_pct: u32,
    node_size: u32,
    root: &RootSecret,
) -> (Env, Env) {
    let enc = make_env_enc_ext(
        capacity_mib,
        wal_blocks,
        awupf,
        scfg.clone(),
        meta_pct,
        node_size,
        root,
    );
    let plain = make_env_ext(
        capacity_mib,
        wal_blocks,
        awupf,
        scfg.clone(),
        meta_pct,
        node_size,
    );
    let (a, b) = (&enc.dir, &plain.dir);
    assert_eq!(
        (
            a.region_start,
            a.region_blocks,
            a.root_a,
            a.root_b,
            a.wal_start,
            a.wal_blocks,
            a.meta_start,
            a.meta_blocks,
            a.data_start,
            a.data_blocks
        ),
        (
            b.region_start,
            b.region_blocks,
            b.root_a,
            b.root_b,
            b.wal_start,
            b.wal_blocks,
            b.meta_start,
            b.meta_blocks,
            b.data_start,
            b.data_blocks
        ),
        "the encrypted store has the plain store's geometry"
    );
    assert_ne!(enc.sb.features & store::layout::FEAT_ENCRYPTED, 0);
    assert_eq!(plain.sb.features & store::layout::FEAT_ENCRYPTED, 0);
    (plain, enc)
}

// ---- the plaintext scan ---------------------------------------------------------------------------------

/// Occurrences of `needle` in `hay` (a raw device scan).
fn occurrences(hay: &[u8], needle: &[u8]) -> usize {
    let mut count = 0;
    let mut at = 0;
    while at + needle.len() <= hay.len() {
        match hay[at..hay.len() - needle.len() + 1]
            .iter()
            .position(|&b| b == needle[0])
        {
            Some(found) => {
                let pos = at + found;
                if &hay[pos..pos + needle.len()] == needle {
                    count += 1;
                    at = pos + needle.len();
                } else {
                    at = pos + 1;
                }
            }
            None => break,
        }
    }
    count
}

/// Plaintext fingerprints of what a run wrote: the first 32 bytes of up to four data blocks of every object write and of
/// every KV value of at least 32 bytes (tree, WAL and omap payloads). 32 bytes of a pattern cannot appear in ciphertext
/// by accident, and a torn write keeps the first bytes of what it tried to write.
fn needles(model: &[Record]) -> Vec<Vec<u8>> {
    let mut out: Vec<Vec<u8>> = Vec::new();
    for rec in model {
        for op in &rec.ops {
            match op {
                StoreOp::Put(k, v) if k.starts_with(b"obj/") => {
                    let (_, n, seed) = dec_obj(v);
                    for i in 0..n.min(4) {
                        let mut blk = vec![0u8; BLK];
                        pattern(seed, i, &mut blk);
                        out.push(blk[..32].to_vec());
                    }
                }
                StoreOp::Put(_, v) if v.len() >= 32 => out.push(v[..32].to_vec()),
                _ => {}
            }
        }
        if out.len() >= 12 {
            break;
        }
    }
    out.truncate(12);
    out
}

/// How many of `needles` appear on the raw device: the plaintext of written payloads. Blocks 0 and 1 are the superblock
/// A/B copies, the only plaintext blocks of an encrypted store (adr 0763 point 4), so the scan skips them; blocks the
/// store never wrote are all zero and are skipped too (nothing can be found in them).
fn plaintext_hits(img: &SimImage, needles: &[Vec<u8>]) -> usize {
    let mut hits = 0;
    for (lba, blk) in img.written_lbas() {
        if lba < 2 || blk.iter().all(|&b| b == 0) {
            continue;
        }
        for needle in needles {
            if occurrences(blk, needle) > 0 {
                hits += 1;
            }
        }
    }
    hits
}

// ---- the stage cuts -------------------------------------------------------------------------------------

/// The write-path stage a cut is aimed at, told apart by the block range of the command it cuts (adr 0763 step 5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Class {
    /// The WAL ring: the append of a txn's record.
    Wal,
    /// The metadata region: tree pages, allocator bitmaps and metadata cells of a checkpoint.
    Meta,
    /// A root slot (`root_a`/`root_b`): the store's A/B update of its durable root.
    Root,
    /// A data extent of an object.
    Data,
}

impl Class {
    fn of(lba: u64, dir: &ShardDir) -> Option<Class> {
        let in_range = |start: u64, blocks: u64| lba >= start && lba < start + blocks;
        if in_range(dir.wal_start, dir.wal_blocks) {
            Some(Class::Wal)
        } else if in_range(dir.meta_start, dir.meta_blocks) {
            Some(Class::Meta)
        } else if lba == dir.root_a || lba == dir.root_b {
            Some(Class::Root)
        } else if in_range(dir.data_start, dir.data_blocks) {
            Some(Class::Data)
        } else {
            None
        }
    }

    fn name(self) -> &'static str {
        match self {
            Class::Wal => "wal append",
            Class::Meta => "checkpoint write",
            Class::Root => "root slot A/B update",
            Class::Data => "data extent",
        }
    }
}

/// What the rig's device does with the first write of the armed class (adr 0763 step 5).
#[derive(Clone, Copy, Debug)]
struct CutPlan {
    class: Class,
    /// The write never reaches the media: below the decorator that is a power loss after the buffer was encrypted and
    /// before its submit; above the decorator, one before the write entered the encryption path at all.
    drop: bool,
}

/// The scenario's one cut, shared by every device the scenario opens: only the first mount after arming cuts, a remount
/// after the power loss runs uncut.
type Armed = Rc<RefCell<Option<CutPlan>>>;

fn armed(plan: Option<CutPlan>) -> Armed {
    Rc::new(RefCell::new(plan))
}

/// The device of the stage cuts: a pass-through decorator over `D` that cuts the power at the first write of the
/// planned class. Placed below [`EncryptedDev`] it cuts after encryption, placed above it before encryption.
struct Cut<D: BlockDev> {
    inner: D,
    disk: SimDisk,
    dir: ShardDir,
    armed: Armed,
}

impl<D: BlockDev> Cut<D> {
    fn new(inner: D, disk: &SimDisk, dir: &ShardDir, armed: Armed) -> Cut<D> {
        Cut {
            inner,
            disk: disk.clone(),
            dir: dir.clone(),
            armed,
        }
    }

    /// The plan, if this write is the one it targets: the scenario's cut is consumed.
    fn take(&mut self, lba: u64) -> Option<CutPlan> {
        let plan = (*self.armed.borrow())?;
        if Class::of(lba, &self.dir) != Some(plan.class) {
            return None;
        }
        *self.armed.borrow_mut() = None;
        Some(plan)
    }
}

impl<D: BlockDev> BlockDev for Cut<D> {
    type Buf = D::Buf;
    fn name(&self) -> &str {
        self.inner.name()
    }
    fn rmw_domain(&self) -> u64 {
        self.inner.rmw_domain()
    }
    fn note_pass(&mut self, now: u64) {
        self.inner.note_pass(now);
    }

    fn geometry(&self) -> Geometry {
        self.inner.geometry()
    }
    fn alloc_buf(&mut self, len: usize) -> Self::Buf {
        self.inner.alloc_buf(len)
    }
    fn alloc_buf_uninit(&mut self, len: usize) -> Self::Buf {
        self.inner.alloc_buf_uninit(len)
    }
    fn try_alloc_buf_uninit(&mut self, len: usize) -> Option<Self::Buf> {
        self.inner.try_alloc_buf_uninit(len)
    }
    fn try_alloc_io_uninit(&mut self, len: usize) -> Option<Self::Buf> {
        self.inner.try_alloc_io_uninit(len)
    }
    fn release_pooled(&mut self) {
        self.inner.release_pooled();
    }
    fn ram_reads(&self) -> bool {
        self.inner.ram_reads()
    }
    fn alloc_buf_ram_uninit(&mut self, len: usize) -> Self::Buf {
        self.inner.alloc_buf_ram_uninit(len)
    }
    fn trim_ram(&mut self, consumer: u32, budget: u64) {
        self.inner.trim_ram(consumer, budget);
    }
    fn view_buf(&mut self, data: &bytes::Bytes) -> Option<Self::Buf> {
        self.inner.view_buf(data)
    }
    fn queue_space(&self) -> usize {
        self.inner.queue_space()
    }
    fn queue_depth(&self) -> usize {
        self.inner.queue_depth()
    }
    fn in_flight(&self) -> usize {
        self.inner.in_flight()
    }
    fn oldest_in_flight(&self) -> Option<OldestIo> {
        self.inner.oldest_in_flight()
    }

    fn submit_write(&mut self, lba: u64, buf: Self::Buf, tag: u64) -> Submit<Self::Buf> {
        match self.take(lba) {
            // The write stayed in the shard's memory (or in the decorator's encrypted staging buffer): the power loss
            // leaves nothing of it on the media, and the queue it was submitted to is gone.
            Some(plan) if plan.drop => {
                self.disk.crash_now();
                Ok(())
            }
            // The write reached the device, its completion never does: the crash policy decides what the media kept.
            Some(_) => {
                let submitted = self.inner.submit_write(lba, buf, tag);
                self.disk.crash_now();
                submitted
            }
            None => self.inner.submit_write(lba, buf, tag),
        }
    }
    fn submit_read(&mut self, lba: u64, buf: Self::Buf, tag: u64) -> Submit<Self::Buf> {
        self.inner.submit_read(lba, buf, tag)
    }
    fn submits_at_flush(&self) -> bool {
        self.inner.submits_at_flush()
    }
    fn issue(&mut self) {
        self.inner.issue();
    }
    fn wait_hint(&mut self) -> Option<std::time::Duration> {
        self.inner.wait_hint()
    }
    fn wait_completion(&mut self, max: std::time::Duration) {
        self.inner.wait_completion(max);
    }
    fn dealloc_limits(&self) -> DeallocLimits {
        self.inner.dealloc_limits()
    }
    fn submit_deallocate(&mut self, ranges: &[(u64, u32)], tag: u64) -> Submit<Self::Buf> {
        self.inner.submit_deallocate(ranges, tag)
    }
    fn deallocate_all(&mut self) -> Result<u64, String> {
        self.inner.deallocate_all()
    }
    fn submit_write_zeroes(&mut self, lba: u64, nlba: u32, tag: u64) -> Submit<Self::Buf> {
        self.inner.submit_write_zeroes(lba, nlba, tag)
    }
    fn poll(&mut self, now: Nanos, out: &mut Vec<Completion<Self::Buf>>) -> usize {
        self.inner.poll(now, out)
    }
    fn next_deadline(&self) -> Option<Nanos> {
        self.inner.next_deadline()
    }
    fn is_dead(&self) -> bool {
        self.inner.is_dead()
    }
}

/// The cipher of one queue handle for `sb` from `root`, or the store's mount refusal (wrong key, no key, unknown cipher,
/// plain store): the same call the store's mount makes before it wraps a device (adr 0763 point 9).
fn cipher_of(root: &RootSecret, sb: &Superblock) -> Result<xts::Xts256, StoreError> {
    let key = mount_key(sb, Some(root))?.ok_or_else(|| {
        StoreError::Encryption(
            "the rig's store is not encrypted: mount it through the plain arm".into(),
        )
    })?;
    queue_cipher(&key)
}

/// The cut below the decorator: shard -> [`EncryptedDev`] -> [`Cut`] -> disk (the phases after encryption).
#[derive(Clone)]
struct CutBelow {
    root: RootSecret,
    armed: Armed,
}

impl Opener for CutBelow {
    type Dev = EncryptedDev<Cut<SimDev>>;

    fn device(&self, env: &Env, disk: &SimDisk) -> Result<Self::Dev, StoreError> {
        let cut = Cut::new(disk.queue(), disk, &env.dir, Rc::clone(&self.armed));
        Ok(EncryptedDev::new(cut, cipher_of(&self.root, &env.sb)?))
    }

    fn head(
        &self,
        env: &Env,
        disk: &SimDisk,
        clk: &mut SimClock,
    ) -> Result<(Self::Dev, Superblock, ShardDir), StoreError> {
        let mut cut = Cut::new(disk.queue(), disk, &env.dir, Rc::clone(&self.armed));
        let sb = read_super_only(&mut cut, clk)?;
        let mut dev = EncryptedDev::new(cut, cipher_of(&self.root, &sb)?);
        let dirs = read_dirs(&mut dev, clk, &sb)?;
        Ok((dev, sb, dirs[0].clone()))
    }

    fn fsck(&self, env: &Env, disk: &SimDisk) -> Result<(), String> {
        // fsck writes nothing, so an armed cut cannot fire there: the rig's plain encrypted layer checks the image
        Encrypted::new(&self.root).fsck(env, disk)
    }

    fn newest_root(&self, env: &Env, img: &SimImage) -> u64 {
        Encrypted::new(&self.root).newest_root(env, img)
    }
}

/// The cut above the decorator: shard -> [`Cut`] -> [`EncryptedDev`] -> disk. The write that dies was never encrypted.
#[derive(Clone)]
struct CutAbove {
    root: RootSecret,
    armed: Armed,
}

impl Opener for CutAbove {
    type Dev = Cut<EncryptedDev<SimDev>>;

    fn device(&self, env: &Env, disk: &SimDisk) -> Result<Self::Dev, StoreError> {
        let enc = EncryptedDev::new(disk.queue(), cipher_of(&self.root, &env.sb)?);
        Ok(Cut::new(enc, disk, &env.dir, Rc::clone(&self.armed)))
    }

    fn head(
        &self,
        env: &Env,
        disk: &SimDisk,
        clk: &mut SimClock,
    ) -> Result<(Self::Dev, Superblock, ShardDir), StoreError> {
        let mut raw = disk.queue();
        let sb = read_super_only(&mut raw, clk)?;
        let enc = EncryptedDev::new(raw, cipher_of(&self.root, &sb)?);
        let mut dev = Cut::new(enc, disk, &env.dir, Rc::clone(&self.armed));
        let dirs = read_dirs(&mut dev, clk, &sb)?;
        Ok((dev, sb, dirs[0].clone()))
    }

    fn fsck(&self, env: &Env, disk: &SimDisk) -> Result<(), String> {
        Encrypted::new(&self.root).fsck(env, disk)
    }

    fn newest_root(&self, env: &Env, img: &SimImage) -> u64 {
        Encrypted::new(&self.root).newest_root(env, img)
    }
}

/// The plain arm of a stage cut: shard -> [`Cut`] -> disk.
#[derive(Clone)]
struct PlainCut {
    armed: Armed,
}

impl Opener for PlainCut {
    type Dev = Cut<SimDev>;

    fn device(&self, env: &Env, disk: &SimDisk) -> Result<Self::Dev, StoreError> {
        Ok(Cut::new(
            disk.queue(),
            disk,
            &env.dir,
            Rc::clone(&self.armed),
        ))
    }

    fn head(
        &self,
        env: &Env,
        disk: &SimDisk,
        clk: &mut SimClock,
    ) -> Result<(Self::Dev, Superblock, ShardDir), StoreError> {
        let mut cut = Cut::new(disk.queue(), disk, &env.dir, Rc::clone(&self.armed));
        let (sb, dirs) = read_super(&mut cut, clk)?;
        Ok((cut, sb, dirs[0].clone()))
    }

    fn fsck(&self, env: &Env, disk: &SimDisk) -> Result<(), String> {
        Plain.fsck(env, disk)
    }

    fn newest_root(&self, env: &Env, img: &SimImage) -> u64 {
        Plain.newest_root(env, img)
    }
}

// ---- one arm ---------------------------------------------------------------------------------------------

/// What one arm recovered from a cut.
struct Arm {
    lsn: u64,
    kv: BTreeMap<Vec<u8>, Vec<u8>>,
    /// The crash image the arm recovered from (raw, before the mount).
    image: SimImage,
    /// Plaintext fingerprints of everything the run wrote until the cut.
    payloads: Vec<Vec<u8>>,
    crashed_starting: bool,
    crashed_ending: bool,
    acked: u64,
}

/// Run one arm until the cut, remount, and report what it recovered. `warmup` txns run to completion first and `arm`
/// runs after them: a stage cut needs a store with acked state (and a mount writes its epoch root slot, which must not
/// be the cut either).
#[allow(clippy::too_many_arguments)]
fn run_arm<O: Opener + Clone>(
    env: &Env,
    op: O,
    seed: u64,
    ntxn: u64,
    burst: u64,
    policy: CrashPolicy,
    warmup: u64,
    arm: impl FnOnce(&mut Harness<O>),
) -> Arm
where
    O::Dev: BlockDev<Buf = Vec<u8>>,
{
    let mut h = Harness::with_opener(env, seed, op);
    if warmup > 0 {
        assert!(h.run(warmup, burst), "seed {seed}: the warm-up crashed");
    }
    arm(&mut h);
    h.run(ntxn, burst);
    assert!(
        h.disk.crashed(),
        "seed {seed}: the cut of this scenario was never reached"
    );
    let crashed_starting = h.shard.ckpt_starting();
    let crashed_ending = h.shard.state().tree.fz_ending();
    h.disk.crash_now();
    let image = h.disk.crash_image(policy);
    let payloads = needles(&h.model);
    let acked = h.acked;
    h.crash_and_remount(policy, None)
        .unwrap_or_else(|m| panic!("seed {seed} {policy:?}: remount: {m}"));
    let kv = h.shard.dump_blocking(&mut h.clk).expect("dump");
    Arm {
        lsn: h.shard.state().lsn,
        kv,
        image,
        payloads,
        crashed_starting,
        crashed_ending,
        acked,
    }
}

/// One stage cut on both arms, same seed and policy: they must recover the same state, and the encrypted image must hold
/// no plaintext of the payloads. Returns both arms (the plain one is the scan's control: it holds the payloads).
fn stage_ab<O: Opener + Clone>(
    plain: &Env,
    enc: &Env,
    plan: CutPlan,
    policy: CrashPolicy,
    seed: u64,
    ntxn: u64,
    enc_op: impl FnOnce(Armed) -> O,
) -> (Arm, Arm)
where
    O::Dev: BlockDev<Buf = Vec<u8>>,
{
    // a store with state: the cut then lands in a stage of a busy store, not at its very beginning
    const WARMUP: u64 = 8;
    let pa = armed(None);
    let a = run_arm(
        plain,
        PlainCut {
            armed: Rc::clone(&pa),
        },
        seed,
        ntxn,
        4,
        policy,
        WARMUP,
        |_| *pa.borrow_mut() = Some(plan),
    );
    let ea = armed(None);
    let b = run_arm(
        enc,
        enc_op(Rc::clone(&ea)),
        seed,
        ntxn,
        4,
        policy,
        WARMUP,
        |_| *ea.borrow_mut() = Some(plan),
    );
    assert_eq!(
        a.lsn,
        b.lsn,
        "seed {seed} {}: the encrypted store recovered lsn {} where the plain one recovered {}",
        plan.class.name(),
        b.lsn,
        a.lsn
    );
    assert_eq!(
        a.kv,
        b.kv,
        "seed {seed} {}: the encrypted store recovered a different keyspace",
        plan.class.name()
    );
    assert_eq!(
        plaintext_hits(&b.image, &b.payloads),
        0,
        "seed {seed} {}: plaintext of the run's payloads is on the device",
        plan.class.name()
    );
    (a, b)
}

// ---- the matrices ----------------------------------------------------------------------------------------

/// The exhaustive every-IO-boundary matrix over the encryption decorator: the same cut points and policies as the plain
/// matrix. Every cut must crash in gen 0 and recover a consistent store (acked prefix, model, data, allocator, fsck).
#[test]
fn crash_encrypt_every_io_boundary() {
    let root = secret(1);
    let env = make_env_enc(
        64,
        512,
        1,
        ShardCfg {
            wal_coalesce: 0,
            ..Default::default()
        },
        &root,
    );
    let (runs, crashed, invalid, _) = exhaustive_on(&env, &Encrypted::new(&root), 0..4, 24, 4, 1);
    eprintln!(
        "encrypted every-boundary matrix: {runs} runs, {crashed} crashed mid-workload, {invalid} replays cut by a data-crc mismatch"
    );
    assert!(runs > 600 && crashed > 550);
    assert!(
        invalid > 10,
        "parallel-commit crc validation path barely exercised"
    );
}

/// Every cut of a plain run against the same cut of the encrypted run: both stores recover the same lsn, keyspace and
/// acked prefix, and the encrypted crash image holds no plaintext of the payloads written until then. This is the
/// "converges like the plain crash matrix" assertion of adr 0763 step 5 at every IO boundary; the cuts land before
/// encryption, between data and WAL writes, and before completions.
#[test]
fn crash_encrypt_matches_the_plain_matrix_at_every_cut() {
    let root = secret(2);
    let (plain, enc) = ab_env(16, 256, 1, &ShardCfg::default(), &root);
    let encop = Encrypted::new(&root);
    let (mut cut, mut control) = (0u64, 0u64);
    for seed in 0..2u64 {
        let e = count_events_on(&enc, &encop, seed, 16, 4);
        assert_eq!(
            e,
            count_events_on(&plain, &Plain, seed, 16, 4),
            "seed {seed}: the decorator changed the device event trace, so the arms are not cut at the same point"
        );
        for k in 0..e {
            for pol in POLICIES {
                let a = run_arm(&plain, Plain, seed, 16, 4, pol, 0, |h| {
                    h.disk.arm_crash(h.disk.events() + k)
                });
                let b = run_arm(&enc, encop.clone(), seed, 16, 4, pol, 0, |h| {
                    h.disk.arm_crash(h.disk.events() + k)
                });
                assert_eq!(
                    a.lsn, b.lsn,
                    "seed {seed} k {k} {pol:?}: encrypted lsn {} vs plain {}",
                    b.lsn, a.lsn
                );
                assert_eq!(a.acked, b.acked, "seed {seed} k {k} {pol:?}: acked prefix");
                assert_eq!(a.kv, b.kv, "seed {seed} k {k} {pol:?}: keyspace");
                assert_eq!(
                    plaintext_hits(&b.image, &b.payloads),
                    0,
                    "seed {seed} k {k} {pol:?}: a payload is plaintext on the device"
                );
                control += (plaintext_hits(&a.image, &a.payloads) > 0) as u64;
                cut += 1;
            }
        }
    }
    eprintln!(
        "encrypted vs plain: {cut} cuts converged, {control} of them showed the payload on the plain device"
    );
    assert!(cut > 100);
    assert!(
        control > 20,
        "the plaintext scan found nothing on the plain arm either: {control}/{cut}"
    );
}

/// A checkpoint-heavy encrypted store: crashes inside the sliced checkpoint start (bitmap chunks) and its freeze end
/// (tree pages, root slot), like the plain `crash_matrix_checkpoint_heavy`, plus the A/B convergence of every cut.
#[test]
fn crash_encrypt_checkpoint_heavy() {
    let root = secret(3);
    // the plain sliced-checkpoint matrix (`crash_matrix_sliced_ckpt_steps`): one page per slice, a tiny page cache, 4 KiB
    // pages, storms and spread objects, so cuts land inside a checkpoint's start and its freeze end
    let cfg = ShardCfg {
        cache_pages: 8,
        ckpt_slice: 1,
        ..ckpt_heavy()
    };
    let (mut plain, mut enc) = ab_env_ext(256, 256, 1, &cfg, 8, 4096, &root);
    enc.storm_pct = 20;
    plain.storm_pct = 20;
    enc.spread_pct = 40;
    plain.spread_pct = 40;
    let encop = Encrypted::new(&root);
    let (mut starting, mut ending, mut runs) = (0u64, 0u64, 0u64);
    for seed in 10..12u64 {
        let e = count_events_on(&enc, &encop, seed, 24, 4);
        for k in 0..e {
            let b = run_arm(
                &enc,
                encop.clone(),
                seed,
                24,
                4,
                CrashPolicy::MIXED,
                0,
                |h| h.disk.arm_crash(h.disk.events() + k),
            );
            starting += b.crashed_starting as u64;
            ending += b.crashed_ending as u64;
            let a = run_arm(&plain, Plain, seed, 24, 4, CrashPolicy::MIXED, 0, |h| {
                h.disk.arm_crash(h.disk.events() + k)
            });
            assert_eq!(a.lsn, b.lsn, "seed {seed} k {k}: lsn");
            assert_eq!(a.kv, b.kv, "seed {seed} k {k}: keyspace");
            assert_eq!(
                plaintext_hits(&b.image, &b.payloads),
                0,
                "seed {seed} k {k}: plaintext on the device"
            );
            runs += 1;
        }
    }
    eprintln!(
        "encrypted checkpoint-heavy matrix: {runs} runs, {starting} in a checkpoint start, {ending} in its freeze end"
    );
    assert!(
        runs > 60 && starting > 0 && ending > 0,
        "runs {runs}, starting {starting}, ending {ending}"
    );
}

// ---- the write-path stages -------------------------------------------------------------------------------

/// Crash before encrypt (adr 0763 step 5): the cut sits above the decorator, so the write that dies was never
/// transformed. [`Class`] selects the stage within the write path (WAL append, checkpoint write, root slot A/B update,
/// data extent); each cut recovers what the plain store cut at the same command recovers, and no plaintext of the
/// payloads is on the device.
#[test]
fn crash_encrypt_stage_before_encrypt() {
    let root = secret(4);
    let (plain, enc) = ab_env(32, 256, 1, &ckpt_heavy(), &root);
    for class in STAGES {
        let (a, _) = stage_ab(
            &plain,
            &enc,
            CutPlan { class, drop: true },
            CrashPolicy::MIXED,
            0,
            30,
            |armed| CutAbove {
                root: root.clone(),
                armed,
            },
        );
        eprintln!(
            "before encrypt, {}: recovered lsn {} (acked {})",
            class.name(),
            a.lsn,
            a.acked
        );
    }
}

/// Crash after encrypt, before submit: the decorator encrypted the buffer, the submit is the command that dies, so the
/// ciphertext never reaches the media. Same convergence and same plaintext scan as the previous stage.
#[test]
fn crash_encrypt_stage_after_encrypt_before_submit() {
    let root = secret(5);
    let (plain, enc) = ab_env(32, 256, 1, &ckpt_heavy(), &root);
    for class in STAGES {
        let (a, _) = stage_ab(
            &plain,
            &enc,
            CutPlan { class, drop: true },
            CrashPolicy::MIXED,
            0,
            30,
            |armed| CutBelow {
                root: root.clone(),
                armed,
            },
        );
        eprintln!(
            "after encrypt before submit, {}: recovered lsn {} (acked {})",
            class.name(),
            a.lsn,
            a.acked
        );
    }
}

/// Crash after submit, before completion: the encrypted write is on the device, the power fails before its completion,
/// and every crash policy (kept, torn, dropped) must leave a store that recovers like the plain one with no plaintext.
#[test]
fn crash_encrypt_stage_after_submit_before_completion() {
    let root = secret(6);
    let (plain, enc) = ab_env(32, 256, 1, &ckpt_heavy(), &root);
    for class in STAGES {
        for pol in POLICIES {
            let (a, _) = stage_ab(
                &plain,
                &enc,
                CutPlan { class, drop: false },
                pol,
                0,
                30,
                |armed| CutBelow {
                    root: root.clone(),
                    armed,
                },
            );
            eprintln!(
                "after submit before completion, {} {pol:?}: recovered lsn {} (acked {})",
                class.name(),
                a.lsn,
                a.acked
            );
        }
    }
}

/// A checkpoint-heavy store: a checkpoint starts as soon as anything is dirty, so every stage's blocks are written
/// often (the plain matrices' `ckpt_heavy_cfg`).
fn ckpt_heavy() -> ShardCfg {
    ShardCfg {
        dirty_soft_pages: 1,
        ckpt_interval_ns: 20_000,
        ..Default::default()
    }
}

/// The stage classes the cut tests walk (adr 0763 step 5), each cut on the first write of its class after the warm-up.
const STAGES: [Class; 4] = [Class::Wal, Class::Meta, Class::Root, Class::Data];

/// The superblock A/B update stage (adr 0763 step 5): the newest root slot copy of the encrypted store is lost (bit rot,
/// a lost write), so the mount falls back to the older one. Every acked txn is recovered or the mount refuses by a
/// newer-incarnation unit; never a mount with acked txns gone. Slot and replayed units all come through the decorator.
#[test]
fn crash_encrypt_stage_superblock_ab_update() {
    let root = secret(7);
    let (plain, enc) = ab_env(32, 256, 1, &ckpt_heavy(), &root);
    let (p_refused, p_recovered, p_newer) =
        lost_newest_root_matrix_on(&plain, &Plain, 500..504, 40, 4);
    let (refused, recovered, newer) =
        lost_newest_root_matrix_on(&enc, &Encrypted::new(&root), 500..504, 40, 4);
    eprintln!(
        "lost-root matrix: plain {p_refused} refused ({p_newer} by a newer-incarnation unit), {p_recovered} recovered;          encrypted {refused} refused ({newer} by a newer-incarnation unit), {recovered} recovered"
    );
    assert!(p_newer > 0 && p_recovered > 0, "plain matrix vacuous");
    assert!(
        newer > 0 && recovered > 0,
        "encrypted matrix vacuous: {refused} refused ({newer} newer), {recovered} recovered"
    );
    assert_eq!(
        (p_refused, p_recovered),
        (refused, recovered),
        "the encrypted store took a different fallback than the plain one"
    );
}

// ---- wrong key -------------------------------------------------------------------------------------------

/// A remount of a crash image with the wrong key is refused by the key check, before a data block is read: the WAL is
/// not replayed, nothing is written, and the image is byte for byte what the crash left. The right key on the same image
/// does replay, so the refusal is what kept the WAL untouched (adr 0763 points 9 and 13).
#[test]
fn crash_encrypt_wrong_key_is_refused_and_the_wal_is_not_replayed() {
    let root = secret(8);
    let wrong = secret(9);
    let env = make_env_enc(16, 256, 1, ShardCfg::default(), &root);
    let mut replayed = 0;
    for seed in 0..3u64 {
        for pol in POLICIES {
            // a cut mid-workload, so the image holds replayed-but-uncheckpointed WAL units
            let mut h = Harness::encrypted(&env, seed, &root);
            h.disk.arm_crash(h.disk.events() + 20 + 7 * seed);
            h.run(24, 4);
            assert!(h.disk.crashed());
            let img = h.disk.crash_image(pol);

            let disk = SimDisk::from_image(&img, env.sim.clone());
            match mount_on(
                &env,
                &Encrypted::new(&wrong),
                &disk,
                &mut SimClock::default(),
            ) {
                Err(StoreError::Encryption(m)) => {
                    assert!(m.contains("wrong key"), "seed {seed} {pol:?}: {m}");
                    assert!(
                        m.contains(&store::encrypt::key_id_hex(&env.sb.key_id)),
                        "the refusal names the store's key id: {m}"
                    );
                }
                Err(e) => panic!("seed {seed} {pol:?}: expected a wrong-key refusal, got {e:?}"),
                Ok(_) => panic!("seed {seed} {pol:?}: a mount with the wrong key succeeded"),
            }
            // never replayed, never modified: the refused mount wrote nothing and kept the image
            assert_eq!(
                image_bytes(&disk),
                image_bytes_of(&img),
                "seed {seed} {pol:?}: the refused mount changed the device"
            );
            assert_eq!(
                disk.stats().writes + disk.stats().deallocs,
                0,
                "seed {seed} {pol:?}: the refused mount submitted a write"
            );

            // the right key replays what the cut left, so the WAL was not empty and the refusal is what skipped it
            let disk = SimDisk::from_image(&img, env.sim.clone());
            match mount_on(
                &env,
                &Encrypted::new(&root),
                &disk,
                &mut SimClock::default(),
            ) {
                Ok((_, stats)) => {
                    assert!(
                        stats.txns > 0,
                        "seed {seed} {pol:?}: the cut left no WAL to replay, the check is vacuous"
                    );
                    replayed += stats.txns;
                }
                Err(e) => panic!("seed {seed} {pol:?}: the right key was refused: {e:?}"),
            }
        }
    }
    eprintln!("wrong-key refusals: {replayed} WAL txns replayed by the right key");
}

/// Every raw byte of a device's media, in LBA order.
fn image_bytes(disk: &SimDisk) -> Vec<u8> {
    image_bytes_of(&disk.image())
}

fn image_bytes_of(img: &SimImage) -> Vec<u8> {
    (0..img.lba_count)
        .flat_map(|lba| img.read_lba(lba))
        .collect()
}

// ---- soak ------------------------------------------------------------------------------------------------

/// T3 soak: the encrypted exhaustive matrix over many seeds and multi-generation runs, each beside the plain arm.
#[test]
#[ignore = "T3: crash matrix soak"]
fn crash_encrypt_soak() {
    let root = secret(10);
    let encop = Encrypted::new(&root);
    let plain = make_env(64, 512, 1, ShardCfg::default());
    let enc = make_env_enc(64, 512, 1, ShardCfg::default(), &root);
    let (runs, _, _, _) = exhaustive_on(&enc, &encop, 2000..2020, 40, 6, 2);
    let mut total = runs;
    for seed in 0..600u64 {
        let pol = POLICIES[(seed % 3) as usize];
        let k = Some((seed * 53) % 900);
        one_run_on(&enc, &encop, 90_000 + seed, k, pol, 150, 8, 4)
            .unwrap_or_else(|m| panic!("soak seed {seed}: {m}"));
        one_run_on(&plain, &Plain, 90_000 + seed, k, pol, 150, 8, 4)
            .unwrap_or_else(|m| panic!("plain soak seed {seed}: {m}"));
        total += 1;
    }
    eprintln!("encrypted soak: {total} scenarios ok");
}

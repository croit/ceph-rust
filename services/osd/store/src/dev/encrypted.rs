// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! AES-256-XTS at-rest encryption below the [`BlockDev`] trait (adr 0763 points 1 and 2).
//!
//! [`EncryptedDev`] decorates any [`BlockDev`], so the kernel tier, the SPDK tier and both test backends
//! share one implementation: it encrypts on write submission, decrypts on read completion in the poll
//! path and passes deallocate through unchanged (adr 0763 points 2, 3, 6).
//! The cipher is [`xts::Xts256`]; this module never
//! implements cryptography of its own.
//!
//! # Data unit and tweak
//!
//! One data unit is one 4096-byte store block ([`UNIT`], `crate::BLK`). The tweak of a unit is its device
//! byte offset divided by 4096, little-endian in the first eight bytes and zero padded, which is exactly
//! [`Xts256::encrypt_sectors`] with a 4096-byte sector size and the first unit number. Because the tweak
//! is a byte offset and not an LBA, a store decrypts identically on a 512-byte-LBA and a 4096-byte-LBA
//! device (adr 0763 point 3). I/O that is not 4096-byte aligned in device bytes, or not a multiple of
//! 4096 bytes, is refused: the store works in whole blocks.
//!
//! # Write buffers: in place or staged
//!
//! A buffer the caller obtained from [`BlockDev::alloc_buf`] and friends is uniquely owned, so the write
//! is encrypted in place, with no copy and no allocation. A write view ([`BlockDev::view_buf`], adr 0061
//! am. 4) is shared immutable memory that the caller still holds as a `bytes::Bytes`; it must never be
//! transformed in place. [`IoBuf::is_shared`] tells the two apart (the kernel and SPDK view buffers
//! report it; a backend whose view copies the payload does not), and a shared buffer is encrypted
//! straight into a staging buffer in one pass ([`Xts256::encrypt_sectors_into`]: AWS-LC transforms from
//! the shared source into the staging destination), taken from a per-queue pool that gets the buffer back
//! when the write completes: in steady state a staged write neither allocates nor grows its pool. The
//! pool is bounded and released with [`BlockDev::release_pooled`]. A bounded DMA backend recycles its
//! own staging buffers as in-flight IO memory.
//!
//! A rejected in-place write restores the caller's plaintext before returning its buffer. If restoration
//! fails, the queue fail-stops and discards the buffer.
//!
//! # Write zeroes
//!
//! `write zeroes` must leave zeroes *after decryption*, so it cannot pass through: passing it to the
//! device would store plaintext zeroes, which read back as noise. [`EncryptedDev`] writes the ciphertext
//! of zeroes instead (one staging buffer, then an ordinary write), and reports the completion as the
//! `WriteZeroes` the caller submitted.
//!
//! # Reads of blocks the store does not own
//!
//! The object layer resolves holes before submitting physical reads (adr 0763 point 6). Store metadata
//! reads address written structures, including the WAL ring initialized by mkfs.
//!
//! # Errors
//!
//! A failed device completion is returned as it is. A read whose completion carries no buffer, a buffer
//! of another length than submitted (a short read) or a block that does not decrypt is an I/O error
//! ([`IoError::Media`]), never a partially transformed buffer and never a checksum verdict: the store's
//! crc32c is computed over the plaintext and stays the layer that detects a torn or stale block
//! (adr 0763 points 5 and 8).
//!
//! The inner queue sees unique command IDs. A completion carries the original caller tag, which may
//! be shared by multiple commands.

use super::{
    BlockDev, Completion, DeallocLimits, Geometry, IoBuf, IoError, Nanos, OldestIo, Op, Rejected,
    Submit, SubmitError,
};
use xts::Xts256;

/// Bytes per XTS data unit: one store block (adr 0763 point 3).
pub const UNIT: usize = crate::BLK;

/// Free staging buffers one queue handle keeps for reuse.
const POOL_MAX_BUFS: usize = 64;

/// A command in flight, indexed by its private device tag.
struct Command<B> {
    id: u64,
    tag: u64,
    transform: Transform<B>,
}

enum Transform<B> {
    Pass(Op),
    Read { offset: u64, len: usize },
    Staged { op: Op, caller: Option<B> },
}

/// Bytes at the start of a device that are plaintext: the two superblock copies of the store format, and nothing else
/// (adr 0763 point 4). [`EncryptedDev`] refuses every ordinary command in this range, so a call site that misses the
/// plaintext route fails loudly instead of writing a copy as ciphertext (the next mount finds no superblock) or
/// decrypting one (the decode fails and the sticky-bit merge loses a bit another core set).
pub const PLAINTEXT_BYTES: u64 = 2 * UNIT as u64;

/// The plaintext route of a store queue: the two superblock copies, submitted below the at-rest transform (adr 0763
/// point 4).
///
/// The store submits those two blocks on its shard's device queue like any other command - tags `K_SUPER`, one copy
/// per command, completions taken by the shard's poll (adr 0756 step 11) - but their bytes must reach the device as
/// they are. A plain store's device is its own plaintext device; [`EncryptedDev`] implements this to hand the command
/// to the device it decorates and to return its completion untouched (no decrypt, no staging bookkeeping). See
/// [`crate::dev::PlainRoute`] for how a mounted store carries this route.
pub trait PlainSuper {
    /// The queue's buffer type (the decorator keeps the one of the device below it).
    type Buf: IoBuf;

    /// Submit a read of `buf.len()` bytes at device LBA `lba` below the transform.
    fn submit_plain_read(&mut self, lba: u64, buf: Self::Buf, tag: u64) -> Submit<Self::Buf>;

    /// Submit a write of `buf` at device LBA `lba` below the transform.
    fn submit_plain_write(&mut self, lba: u64, buf: Self::Buf, tag: u64) -> Submit<Self::Buf>;
}

/// [`BlockDev`] decorator that keeps every block AES-256-XTS encrypted on the device (adr 0763).
///
/// Construct one per queue handle with the keyed cipher. The two superblock copies are submitted
/// through [`PlainSuper`].
pub struct EncryptedDev<D: BlockDev> {
    inner: D,
    cipher: Xts256,
    lba_size: u32,
    commands: Vec<Option<Command<D::Buf>>>,
    free: Vec<usize>,
    generation: u32,
    /// Free staging buffers on backends without a bounded IO allocator, reused by length.
    pool: Vec<D::Buf>,
    backend_recycles: bool,
    dead: bool,
}

impl<D: BlockDev> EncryptedDev<D> {
    /// Encrypt through `cipher` over `inner`.
    pub fn new(inner: D, cipher: Xts256) -> Self {
        let lba_size = inner.geometry().lba_size;
        let backend_recycles = inner.recycles_io_bufs();
        Self {
            inner,
            cipher,
            lba_size,
            commands: Vec::new(),
            free: Vec::new(),
            generation: 0,
            pool: Vec::new(),
            backend_recycles,
            dead: false,
        }
    }

    fn command_id(&self) -> Option<u64> {
        if self.dead {
            return None;
        }
        let slot = u32::try_from(self.free.last().copied().unwrap_or(self.commands.len())).ok()?;
        Some((u64::from(self.generation) << u32::BITS) | u64::from(slot))
    }

    fn track(&mut self, id: u64, tag: u64, transform: Transform<D::Buf>) {
        // A late completion cannot match a later command that reused its slot.
        self.generation = self.generation.wrapping_add(1);
        let index = id as u32 as usize;
        let command = Some(Command { id, tag, transform });
        if let Some(slot) = self.free.pop() {
            debug_assert_eq!(slot, index);
            self.commands[slot] = command;
        } else {
            debug_assert_eq!(self.commands.len(), index);
            self.commands.push(command);
        }
    }

    /// The keyed cipher, for a caller that also needs it outside the device path.
    pub fn cipher(&self) -> &Xts256 {
        &self.cipher
    }

    /// The device below the decorator.
    pub fn inner(&self) -> &D {
        &self.inner
    }

    /// The device below the decorator, mutable (tests inject faults, the store reaches device state).
    pub fn inner_mut(&mut self) -> &mut D {
        &mut self.inner
    }

    /// Device byte offset of an IO that is a whole number of 4096-byte units and outside the plaintext superblock
    /// copies, or the rejection.
    fn unit_offset(&self, lba: u64, len: usize) -> Result<u64, SubmitError> {
        if len == 0 || !len.is_multiple_of(UNIT) {
            return Err(SubmitError::Invalid);
        }
        let offset = lba
            .checked_mul(u64::from(self.lba_size))
            .ok_or(SubmitError::Invalid)?;
        if !offset.is_multiple_of(UNIT as u64) {
            return Err(SubmitError::Invalid);
        }
        // The two superblock copies are plaintext (adr 0763 point 4) and go through [`PlainSuper`], below this
        // decorator: a range that starts in them is a call site that missed that route.
        if offset < PLAINTEXT_BYTES {
            return Err(SubmitError::Invalid);
        }
        Ok(offset)
    }

    /// First XTS data unit of a device byte offset.
    fn first_unit(offset: u64) -> u64 {
        offset / UNIT as u64
    }

    /// A cipher error as a submit error. The length and alignment checks already passed, so only a tweak
    /// range beyond the device's address space is a caller error; anything else means this queue can no
    /// longer transform data.
    fn cipher_submit_error(error: xts::Error) -> SubmitError {
        match error {
            xts::Error::BadLength | xts::Error::BadSectorSize | xts::Error::TweakOverflow => {
                SubmitError::Invalid
            }
            _ => SubmitError::Dead,
        }
    }

    /// A staging buffer of exactly `len` bytes: reused from the pool, else taken from the device.
    ///
    /// A refusal waits for room in the device's in-flight IO budget (adr 0175 am. 4).
    fn take_staging(&mut self, len: usize) -> Result<D::Buf, Option<u64>> {
        if let Some(index) = self.pool.iter().position(|buf| buf.len() == len) {
            return Ok(self.pool.swap_remove(index));
        }
        self.inner.try_alloc_staging(len)
    }

    /// Let a bounded DMA allocator reclaim completed IO immediately. Other devices reuse the local pool.
    fn put_staging(&mut self, buf: D::Buf) {
        if !self.backend_recycles && self.pool.len() < POOL_MAX_BUFS {
            self.pool.push(buf);
        }
    }

    /// Encrypt `caller` (or `len` zeroes) into a staging buffer and submit that in its place.
    fn stage_write(
        &mut self,
        lba: u64,
        first: u64,
        len: usize,
        caller: Option<D::Buf>,
        tag: u64,
        op: Op,
    ) -> Submit<D::Buf> {
        let Some(id) = self.command_id() else {
            return Err(Rejected::new(SubmitError::Dead, caller));
        };
        let mut staged = match self.take_staging(len) {
            Ok(staged) => staged,
            Err(epoch) => return Err(Rejected::new(SubmitError::NoIoBuffer(epoch), caller)),
        };
        let cipher = &self.cipher;
        let encrypted = match &caller {
            // One pass from the caller's buffer into the staging buffer: the shared payload is never
            // written, and it is never copied before it is transformed.
            Some(buf) => {
                cipher.encrypt_sectors_into(buf.as_slice(), staged.as_mut_slice(), UNIT, first)
            }
            // `write zeroes`: the ciphertext of zeroes.
            None => {
                staged.as_mut_slice().fill(0);
                cipher.encrypt_sectors(staged.as_mut_slice(), UNIT, first)
            }
        };
        if let Err(error) = encrypted {
            self.put_staging(staged);
            return Err(Rejected::new(Self::cipher_submit_error(error), caller));
        }
        match self.inner.submit_write(lba, staged, id) {
            Ok(()) => {
                self.track(id, tag, Transform::Staged { op, caller });
                Ok(())
            }
            Err(mut rejected) => {
                if let Some(staged) = rejected.buf.take() {
                    self.put_staging(staged);
                }
                Err(Rejected::new(rejected.err, caller))
            }
        }
    }

    /// Decrypt a completed read with the tweak and length of its submitted command.
    fn finish_read(&self, completion: &mut Completion<D::Buf>, offset: u64, len: usize) {
        if completion.result.is_err() {
            return;
        }
        let Some(buf) = completion.buf.as_mut() else {
            // A read that lost its buffer has no data to return.
            completion.result = Err(IoError::Media);
            return;
        };
        if buf.len() != len {
            // A short read is an error, never a partially decrypted buffer.
            completion.result = Err(IoError::Media);
            return;
        }
        if self
            .cipher
            .decrypt_sectors(buf.as_mut_slice(), UNIT, Self::first_unit(offset))
            .is_err()
        {
            completion.result = Err(IoError::Media);
        }
    }
}

impl<D: BlockDev> PlainSuper for EncryptedDev<D> {
    type Buf = D::Buf;

    fn submit_plain_read(&mut self, lba: u64, buf: Self::Buf, tag: u64) -> Submit<Self::Buf> {
        let Some(id) = self.command_id() else {
            return Err(Rejected::new(SubmitError::Dead, Some(buf)));
        };
        self.inner.submit_read(lba, buf, id)?;
        self.track(id, tag, Transform::Pass(Op::Read));
        Ok(())
    }

    fn submit_plain_write(&mut self, lba: u64, buf: Self::Buf, tag: u64) -> Submit<Self::Buf> {
        let Some(id) = self.command_id() else {
            return Err(Rejected::new(SubmitError::Dead, Some(buf)));
        };
        self.inner.submit_write(lba, buf, id)?;
        self.track(id, tag, Transform::Pass(Op::Write));
        Ok(())
    }
}

impl<D: BlockDev> BlockDev for EncryptedDev<D> {
    type Buf = D::Buf;

    fn name(&self) -> &str {
        self.inner.name()
    }
    fn rmw_domain(&self) -> u64 {
        self.inner.rmw_domain()
    }
    fn note_pass(&mut self, now: Nanos) {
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
    fn try_alloc_staging(&mut self, len: usize) -> Result<Self::Buf, Option<u64>> {
        self.inner.try_alloc_staging(len)
    }
    fn recycles_io_bufs(&self) -> bool {
        self.backend_recycles
    }
    fn io_buf_release_epoch(&self) -> Option<u64> {
        self.inner.io_buf_release_epoch()
    }
    /// Drop the free staging buffers: another core ran short of the device's bounded memory.
    fn release_pooled(&mut self) {
        self.pool.clear();
        self.inner.release_pooled();
    }
    fn ram_reads(&self) -> bool {
        self.inner.ram_reads()
    }
    fn alloc_buf_ram_uninit(&mut self, len: usize) -> Self::Buf {
        self.inner.alloc_buf_ram_uninit(len)
    }
    fn trim_ram(&mut self, consumer: u32, budget: u64) {
        self.inner.trim_ram(consumer, budget)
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

    fn submit_write(&mut self, lba: u64, mut buf: Self::Buf, tag: u64) -> Submit<Self::Buf> {
        let offset = match self.unit_offset(lba, buf.len()) {
            Ok(offset) => offset,
            Err(err) => return Err(Rejected::new(err, Some(buf))),
        };
        let first = Self::first_unit(offset);
        if buf.is_shared() {
            let len = buf.len();
            return self.stage_write(lba, first, len, Some(buf), tag, Op::Write);
        }
        let Some(id) = self.command_id() else {
            return Err(Rejected::new(SubmitError::Dead, Some(buf)));
        };
        if let Err(error) = self.cipher.encrypt_sectors(buf.as_mut_slice(), UNIT, first) {
            return Err(Rejected::new(Self::cipher_submit_error(error), Some(buf)));
        }
        match self.inner.submit_write(lba, buf, id) {
            Ok(()) => {
                self.track(id, tag, Transform::Pass(Op::Write));
                Ok(())
            }
            Err(mut rejected) => {
                if let Some(buf) = rejected.buf.as_mut()
                    && let Err(error) = self.cipher.decrypt_sectors(buf.as_mut_slice(), UNIT, first)
                {
                    self.dead = true;
                    eprintln!(
                        "WARNING {} encrypted write rollback failed at LBA {lba}: {error:?}",
                        self.name()
                    );
                    return Err(Rejected::new(SubmitError::Dead, None));
                }
                Err(rejected)
            }
        }
    }

    fn submit_read(&mut self, lba: u64, buf: Self::Buf, tag: u64) -> Submit<Self::Buf> {
        let len = buf.len();
        let offset = match self.unit_offset(lba, len) {
            Ok(offset) => offset,
            Err(err) => return Err(Rejected::new(err, Some(buf))),
        };
        let Some(id) = self.command_id() else {
            return Err(Rejected::new(SubmitError::Dead, Some(buf)));
        };
        self.inner.submit_read(lba, buf, id)?;
        self.track(id, tag, Transform::Read { offset, len });
        Ok(())
    }

    fn submits_at_flush(&self) -> bool {
        self.inner.submits_at_flush()
    }
    fn issue(&mut self) {
        self.inner.issue()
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

    /// Deallocate passes through unchanged: residual ciphertext of a trimmed block is useless without the
    /// key, and crypto erase is dropping the key, not rewriting blocks (adr 0763 point 6).
    fn submit_deallocate(&mut self, ranges: &[(u64, u32)], tag: u64) -> Submit<Self::Buf> {
        let Some(id) = self.command_id() else {
            return Err(Rejected::new(SubmitError::Dead, None));
        };
        self.inner.submit_deallocate(ranges, id)?;
        self.track(id, tag, Transform::Pass(Op::Deallocate));
        Ok(())
    }

    fn deallocate_all(&mut self) -> Result<u64, String> {
        self.inner.deallocate_all()
    }

    /// Write the ciphertext of zeroes (see the module docs): zeroes after decryption, noise on the media.
    fn submit_write_zeroes(&mut self, lba: u64, nlba: u32, tag: u64) -> Submit<Self::Buf> {
        let len = match usize::try_from(u64::from(nlba) * u64::from(self.lba_size)) {
            Ok(len) => len,
            Err(_) => return Err(Rejected::new(SubmitError::Invalid, None)),
        };
        let offset = match self.unit_offset(lba, len) {
            Ok(offset) => offset,
            Err(err) => return Err(Rejected::new(err, None)),
        };
        let first = Self::first_unit(offset);
        self.stage_write(lba, first, len, None, tag, Op::WriteZeroes)
    }

    fn poll(&mut self, now: Nanos, out: &mut Vec<Completion<Self::Buf>>) -> usize {
        if self.dead {
            return 0;
        }
        let start = out.len();
        self.inner.poll(now, out);
        for completion in &mut out[start..] {
            let id = completion.tag;
            let slot = id as u32 as usize;
            let command = self.commands.get_mut(slot).and_then(Option::take);
            let command = command.filter(|command| {
                let expected = match &command.transform {
                    Transform::Pass(op) => *op,
                    Transform::Read { .. } => Op::Read,
                    Transform::Staged { .. } => Op::Write,
                };
                command.id == id && completion.op == expected
            });
            let Some(command) = command else {
                self.dead = true;
                eprintln!(
                    "WARNING {} unexpected encrypted-device completion for command {} ({:?})",
                    self.name(),
                    completion.tag,
                    completion.op
                );
                out.truncate(start);
                debug_assert!(
                    false,
                    "unexpected encrypted-device completion for command {id}"
                );
                return 0;
            };
            self.free.push(slot);
            completion.tag = command.tag;
            match command.transform {
                Transform::Pass(_) => {}
                Transform::Read { offset, len } => self.finish_read(completion, offset, len),
                Transform::Staged { op, caller } => {
                    if let Some(buf) = completion.buf.take() {
                        self.put_staging(buf);
                    }
                    completion.op = op;
                    completion.buf = caller;
                }
            }
        }
        out.len() - start
    }

    fn next_deadline(&self) -> Option<Nanos> {
        self.inner.next_deadline()
    }

    fn is_dead(&self) -> bool {
        self.dead || self.inner.is_dead()
    }
}

impl<D: BlockDev> std::fmt::Debug for EncryptedDev<D> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedDev")
            .field("in_flight", &(self.commands.len() - self.free.len()))
            .field("pooled", &self.pool.len())
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::dev::sim::{SimConfig, SimDev, SimDisk};
    use nvme::filedev::FileCtrl;
    use std::os::unix::fs::FileExt;
    use std::time::Instant;

    /// Keyed cipher of the tests, derived from a root secret through adr 0763's derivation.
    fn cipher(seed: u8) -> Xts256 {
        let root: Vec<u8> = (0..128u8)
            .map(|i| i.wrapping_mul(seed | 1).wrapping_add(seed))
            .collect();
        xts::derive::derive_key(&root).unwrap().cipher().unwrap()
    }

    /// `len` bytes of a seed-dependent pattern.
    fn pattern(len: usize, seed: u8) -> Vec<u8> {
        (0..len)
            .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
            .collect()
    }

    /// A 4 KiB-LBA in-memory device of `bytes` bytes.
    fn sim(bytes: u64) -> SimDisk {
        SimDisk::new(SimConfig::new(bytes))
    }

    /// Poll until one completion arrives, advancing the simulated clock as needed.
    fn complete<D: BlockDev>(dev: &mut D, clock: &mut u64) -> Completion<D::Buf> {
        loop {
            let mut out = Vec::new();
            *clock = dev.next_deadline().map_or(*clock + 1, |d| d.max(*clock));
            dev.poll(*clock, &mut out);
            if let Some(completion) = out.pop() {
                assert!(out.is_empty(), "one completion at a time");
                return completion;
            }
        }
    }

    /// Write `plain` at `lba` through `dev` and return the completion.
    fn write<D: BlockDev>(dev: &mut D, lba: u64, plain: &[u8], tag: u64) -> Completion<D::Buf> {
        let mut buf = dev.alloc_buf(plain.len());
        buf.copy_from_slice(plain);
        dev.submit_write(lba, buf, tag)
            .unwrap_or_else(|_| panic!("submit rejected"));
        complete(dev, &mut 0)
    }

    /// Read `len` bytes at `lba` through `dev` and return the completion.
    fn read<D: BlockDev>(dev: &mut D, lba: u64, len: usize, tag: u64) -> Completion<D::Buf> {
        let buf = dev.alloc_buf(len);
        dev.submit_read(lba, buf, tag)
            .unwrap_or_else(|_| panic!("submit rejected"));
        complete(dev, &mut 0)
    }

    /// A nested wrapper catches either missing `note_pass` forwarder. Previously the inner simulator kept the
    /// pre-idle stamp, turning a fast post-idle read into seconds of observed latency. Both evidence fields and
    /// device identity must survive the wrappers and `&mut D` forwarding.
    #[test]
    fn nested_decorators_forward_pass_and_latency_evidence() {
        use crate::dev::{CowDev, Overlay};
        let mut cfg = SimConfig::new(1 << 20);
        cfg.read_ns = 100;
        cfg.xfer_ns_per_lba = 0;
        cfg.jitter_ns = 0;
        let disk = SimDisk::new(cfg);
        let mut dev = EncryptedDev::new(CowDev::new(disk.queue(), Overlay::default()), cipher(7));
        assert_eq!(dev.name(), "sim");
        let mut out = Vec::new();
        dev.poll(1, &mut out);
        let t = 5_000_000_000;
        let forwarded = &mut dev;
        // Explicitly exercise the blanket BlockDev impl for &mut D as well.
        let mut forwarded = forwarded;
        BlockDev::note_pass(&mut forwarded, t);
        assert_eq!(
            forwarded.inner().inner().last_pass(),
            t,
            "the pass reaches the device through both decorators"
        );
        // the simulated disk clock stays on its own polled clock: the read is issued at 1, due at 101
        forwarded.poll(t, &mut out);
        assert!(out.is_empty());
        let buf = forwarded.alloc_buf(4096);
        forwarded.submit_read(12, buf, 7).unwrap();
        assert_eq!(forwarded.next_deadline(), Some(t + 100));
        forwarded.poll(t + 50, &mut out);
        assert!(out.is_empty());
        forwarded.poll(t + 200, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!((out[0].device_latency_ns, out[0].latency_ns), (50, 200));
        assert_eq!((out[0].op, out[0].lba), (Op::Read, 12));
    }

    /// A temporary file path for the file-backend tests (never in the home directory).
    fn temp_path(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!(
            "croit-store-encrypted-{}-{name}.bin",
            std::process::id()
        ))
    }

    #[test]
    fn round_trip_in_memory() {
        let disk = sim(1 << 22);
        let mut dev = EncryptedDev::new(disk.queue(), cipher(1));
        let plain = pattern(3 * UNIT, 7);

        let completion = write(&mut dev, 5, &plain, 1);
        assert_eq!(completion.result, Ok(()));

        let image = disk.image();
        let media: Vec<u8> = (5..8).flat_map(|lba| image.read_lba(lba)).collect();
        assert_ne!(media, plain, "the media holds ciphertext");

        let completion = read(&mut dev, 5, plain.len(), 2);
        assert_eq!(completion.result, Ok(()));
        assert_eq!(completion.buf.unwrap().as_slice(), &plain[..]);
    }

    #[test]
    fn round_trip_file_backend() {
        let path = temp_path("roundtrip");
        let ctrl = FileCtrl::open_or_create(&path, 1 << 20).unwrap();
        let mut dev = EncryptedDev::new(ctrl.open_queue(), cipher(2));
        let plain = pattern(2 * UNIT, 11);

        let completion = write(&mut dev, 2, &plain, 1);
        assert_eq!(completion.result, Ok(()));

        let file = std::fs::File::open(&path).unwrap();
        let mut media = vec![0u8; plain.len()];
        file.read_exact_at(&mut media, 2 * UNIT as u64).unwrap();
        assert_ne!(media, plain, "the file holds ciphertext");

        let completion = read(&mut dev, 2, plain.len(), 2);
        assert_eq!(completion.result, Ok(()));
        assert_eq!(completion.buf.unwrap().as_slice(), &plain[..]);

        // `FileDev` has no native write zeroes: the decorator's encrypted write path serves it.
        dev.submit_write_zeroes(2, 2, 3).unwrap();
        let completion = complete(&mut dev, &mut 0);
        assert_eq!(completion.op, Op::WriteZeroes);
        assert_eq!(completion.result, Ok(()));
        assert!(completion.buf.is_none());
        let completion = read(&mut dev, 2, 2 * UNIT, 4);
        assert!(completion.buf.unwrap().as_slice().iter().all(|&b| b == 0));
        let mut media = vec![0u8; 2 * UNIT];
        file.read_exact_at(&mut media, 2 * UNIT as u64).unwrap();
        assert!(
            media.iter().any(|&b| b != 0),
            "zeroes are ciphertext on the media"
        );

        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn wrong_key_does_not_reproduce_plaintext() {
        let disk = sim(1 << 22);
        let plain = pattern(UNIT, 5);
        let mut writer = EncryptedDev::new(disk.queue(), cipher(3));
        assert_eq!(write(&mut writer, 2, &plain, 1).result, Ok(()));

        let mut reader = EncryptedDev::new(disk.queue(), cipher(4));
        let completion = read(&mut reader, 2, UNIT, 2);
        assert_eq!(completion.result, Ok(()));
        assert_ne!(
            completion.buf.unwrap().as_slice(),
            &plain[..],
            "another key never yields the plaintext"
        );
    }

    /// The tweak is the device byte offset / 4096, so the same block at the same offset yields the same
    /// ciphertext on a 512-byte-LBA and a 4096-byte-LBA device (adr 0763 point 3).
    #[test]
    fn tweak_follows_the_byte_offset_not_the_lba() {
        let plain = pattern(UNIT, 9);
        let offset = 8192u64;
        let mut media = Vec::new();
        for lba_size in [512u32, 4096] {
            let mut cfg = SimConfig::new(1 << 22);
            cfg.lba_size = lba_size;
            cfg.lba_count = (1 << 22) / u64::from(lba_size);
            let disk = SimDisk::new(cfg);
            let mut dev = EncryptedDev::new(disk.queue(), cipher(5));
            let lba = offset / u64::from(lba_size);

            assert_eq!(write(&mut dev, lba, &plain, 1).result, Ok(()));
            let image = disk.image();
            let raw: Vec<u8> = (0..UNIT as u32 / lba_size)
                .flat_map(|i| image.read_lba(lba + u64::from(i)))
                .collect();
            assert_ne!(raw, plain);
            media.push(raw);

            let completion = read(&mut dev, lba, UNIT, 2);
            assert_eq!(completion.result, Ok(()));
            assert_eq!(completion.buf.unwrap().as_slice(), &plain[..]);
        }
        assert_eq!(
            media[0], media[1],
            "the tweak follows the byte offset, not the LBA"
        );
    }

    /// A device failure and a completion that lost or shortened its buffer are errors, never data. A torn
    /// write itself is the store's crc32c layer (adr 0763 point 5): the decorator's job is to never turn a
    /// failed completion into bytes. Data blocks start at 2: blocks 0 and 1 are the plaintext superblock copies
    /// (adr 0763 point 4).
    #[test]
    fn torn_write_and_short_read_surface_as_errors() {
        let disk = sim(1 << 22);
        disk.fail_writes(3, 1);
        let mut dev = EncryptedDev::new(disk.queue(), cipher(6));
        let plain = pattern(UNIT, 3);
        let completion = write(&mut dev, 3, &plain, 1);
        assert_eq!(completion.result, Err(IoError::Media));
        assert!(
            completion.buf.is_some(),
            "a failed write still returns the caller's buffer"
        );
        disk.clear_faults();

        let mut dev = EncryptedDev::new(TestDev::new(&disk), cipher(7));
        assert_eq!(write(&mut dev, 2, &plain, 2).result, Ok(()));
        dev.inner_mut().fault(2, Fault::ShortRead);
        let completion = read(&mut dev, 2, 2 * UNIT, 3);
        assert_eq!(completion.result, Err(IoError::Media), "short read");
        dev.inner_mut().fault(2, Fault::NoBuffer);
        let completion = read(&mut dev, 2, UNIT, 4);
        assert_eq!(
            completion.result,
            Err(IoError::Media),
            "read without buffer"
        );
        dev.inner_mut().fault(2, Fault::Fail);
        let completion = read(&mut dev, 2, UNIT, 5);
        assert_eq!(completion.result, Err(IoError::Media), "failed read");
    }

    /// A uniquely owned buffer is encrypted in place; a write view is encrypted into a staging buffer, so
    /// the caller's shared bytes stay untouched. Both produce the same ciphertext, and the staging pool
    /// does not allocate per write in steady state.
    #[test]
    fn staged_and_in_place_writes_agree() {
        let plain = pattern(UNIT, 11);
        let disk = sim(1 << 22);
        let mut in_place = EncryptedDev::new(disk.queue(), cipher(8));
        assert_eq!(write(&mut in_place, 3, &plain, 1).result, Ok(()));
        let expected = disk.image().read_lba(3);

        let staged_disk = sim(1 << 22);
        let shared = bytes::Bytes::from(plain.clone());
        let mut staged = EncryptedDev::new(TestDev::new(&staged_disk), cipher(8));
        let view = staged
            .view_buf(&shared)
            .expect("the test backend views bytes");
        staged.submit_write(3, view, 2).unwrap();
        let completion = complete(&mut staged, &mut 0);
        assert_eq!(completion.result, Ok(()));
        assert_eq!(
            staged_disk.image().read_lba(3),
            expected,
            "both paths encrypt identically"
        );
        assert_eq!(&shared[..], &plain[..], "the shared bytes are untouched");
        let back = completion.buf.unwrap();
        assert_eq!(
            back.as_slice(),
            &plain[..],
            "the caller's buffer comes back"
        );

        // The staging buffer went back to the pool: the next staged write allocates nothing.
        let allocated = staged.inner().allocations;
        let view = staged.view_buf(&shared).unwrap();
        staged.submit_write(4, view, 3).unwrap();
        assert_eq!(complete(&mut staged, &mut 0).result, Ok(()));
        assert_eq!(
            staged.inner().allocations,
            allocated,
            "the staging pool serves the next write"
        );
        let completion = read(&mut staged, 4, UNIT, 4);
        assert_eq!(completion.buf.unwrap().as_slice(), &plain[..]);
    }

    #[test]
    fn reordered_commands_with_the_same_caller_tag_keep_their_buffers_and_tweaks() {
        let mut cfg = SimConfig::new(1 << 22);
        cfg.jitter_ns = 0;
        let disk = SimDisk::new(cfg);
        let mut dev = EncryptedDev::new(TestDev::new(&disk), cipher(9));
        dev.inner_mut().reverse_completions = true;
        let first = bytes::Bytes::from(pattern(UNIT, 11));
        let second = bytes::Bytes::from(pattern(2 * UNIT, 17));
        for (lba, data) in [(2, &first), (3, &second)] {
            let buf = dev.view_buf(data).unwrap();
            dev.submit_write(lba, buf, 7).unwrap();
        }
        let mut out = Vec::new();
        dev.poll(1_000_000, &mut out);
        assert_eq!(out.len(), 2);
        for (c, (lba, data)) in out.drain(..).zip([(3, &second), (2, &first)]) {
            assert_eq!((c.tag, c.lba, c.result), (7, lba, Ok(())));
            assert_eq!(c.buf.unwrap().as_slice(), data.as_ref());
        }

        for (lba, data) in [(2, &first), (3, &second)] {
            let buf = dev.alloc_buf(data.len());
            dev.submit_read(lba, buf, 7).unwrap();
        }
        dev.poll(2_000_000, &mut out);
        assert_eq!(out.len(), 2);
        for (c, (lba, data)) in out.drain(..).zip([(3, &second), (2, &first)]) {
            assert_eq!((c.tag, c.lba, c.result), (7, lba, Ok(())));
            assert_eq!(c.buf.unwrap().as_slice(), data.as_ref());
        }
    }

    #[test]
    fn stale_read_completion_fail_stops_even_after_slot_reuse() {
        let mut cfg = SimConfig::new(1 << 22);
        cfg.queue_depth = 2;
        cfg.jitter_ns = 0;
        let disk = SimDisk::new(cfg);
        let mut dev = EncryptedDev::new(disk.queue(), cipher(9));
        let stale_id = dev.command_id().unwrap();
        assert_eq!(read(&mut dev, 2, UNIT, 7).result, Ok(()));
        dev.inner_mut()
            .submit_read(2, vec![0; UNIT], stale_id)
            .unwrap();
        let stale_at = dev.next_deadline().unwrap();
        let buf = dev.alloc_buf(2 * UNIT);
        dev.submit_read(3, buf, 8).unwrap();

        let mut out = Vec::new();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            dev.poll(stale_at, &mut out)
        }));
        if cfg!(debug_assertions) {
            assert!(result.is_err());
        } else {
            assert_eq!(result.unwrap(), 0);
        }
        assert!(out.is_empty());
        assert!(dev.is_dead());
        assert_eq!(
            dev.submit_read(3, vec![0; UNIT], 9).unwrap_err().err,
            SubmitError::Dead
        );
    }

    #[test]
    fn rejected_write_returns_the_plaintext_buffer() {
        let mut cfg = SimConfig::new(1 << 22);
        cfg.queue_depth = 1;
        let disk = SimDisk::new(cfg);
        let mut dev = EncryptedDev::new(disk.queue(), cipher(11));
        let plain = pattern(UNIT, 4);
        let mut in_flight = dev.alloc_buf(UNIT);
        in_flight.copy_from_slice(&plain);
        dev.submit_write(2, in_flight, 1)
            .unwrap_or_else(|_| panic!("submit rejected"));

        let mut buf = dev.alloc_buf(UNIT);
        buf.copy_from_slice(&plain);
        let rejected = dev.submit_write(3, buf, 2).unwrap_err();
        assert_eq!(rejected.err, SubmitError::QueueFull);
        assert_eq!(
            rejected.buf.unwrap().as_slice(),
            &plain[..],
            "a retried write must not encrypt twice"
        );
    }

    #[test]
    fn write_zeroes_are_ciphertext_on_the_media() {
        let disk = sim(1 << 22);
        let mut dev = EncryptedDev::new(disk.queue(), cipher(12));
        dev.submit_write_zeroes(4, 2, 1).unwrap();
        let completion = complete(&mut dev, &mut 0);
        assert_eq!(completion.op, Op::WriteZeroes);
        assert_eq!(completion.result, Ok(()));
        assert!(completion.buf.is_none());

        let image = disk.image();
        let media = [image.read_lba(4), image.read_lba(5)].concat();
        assert!(media.iter().any(|&b| b != 0));
        let completion = read(&mut dev, 4, 2 * UNIT, 2);
        assert!(completion.buf.unwrap().as_slice().iter().all(|&b| b == 0));
    }

    #[test]
    fn unaligned_io_is_rejected() {
        let mut cfg = SimConfig::new(1 << 22);
        cfg.lba_size = 512;
        cfg.lba_count = (1 << 22) / 512;
        let disk = SimDisk::new(cfg);
        let mut dev = EncryptedDev::new(disk.queue(), cipher(13));

        let buf = dev.alloc_buf(UNIT);
        let rejected = dev.submit_write(1, buf, 1).unwrap_err();
        assert_eq!(
            rejected.err,
            SubmitError::Invalid,
            "lba 1 is not 4 KiB aligned"
        );
        let buf = dev.alloc_buf(1000);
        assert_eq!(
            dev.submit_write(8, buf, 2).unwrap_err().err,
            SubmitError::Invalid
        );
        let buf = dev.alloc_buf(UNIT);
        assert_eq!(
            dev.submit_read(1, buf, 3).unwrap_err().err,
            SubmitError::Invalid
        );
        assert_eq!(disk.stats().reads + disk.stats().writes, 0);
    }

    #[test]
    fn deallocate_passes_through() {
        let disk = sim(1 << 22);
        let mut dev = EncryptedDev::new(disk.queue(), cipher(14));
        assert_eq!(dev.dealloc_limits(), disk.config().dealloc);
        dev.submit_deallocate(&[(2, 1)], 1).unwrap();
        let completion = complete(&mut dev, &mut 0);
        assert_eq!(completion.op, Op::Deallocate);
        assert_eq!(completion.result, Ok(()));
        assert_eq!(disk.stats().deallocs, 1);
    }

    /// One data unit of a read: the decorator never issues a sub-unit command.
    const _: () = assert!(UNIT == 4096);

    // ---- test backend: aliasing write views and injectable completion faults -------------------------

    /// A completion fault of [`TestDev`], armed by LBA.
    #[derive(Clone, Copy, Debug)]
    enum Fault {
        /// The completed read carries a 4096-byte buffer instead of the submitted one.
        ShortRead,
        /// The completed read carries no buffer.
        NoBuffer,
        /// The command fails with a media error.
        Fail,
    }

    /// Buffer of the test backend: uniquely owned (from the device's allocator) or a view of caller-owned
    /// `bytes::Bytes`, like the kernel tier's registered write views.
    #[derive(Debug)]
    pub(crate) enum TBuf {
        Owned(Vec<u8>),
        View(bytes::Bytes),
    }

    impl IoBuf for TBuf {
        fn len(&self) -> usize {
            match self {
                Self::Owned(buf) => buf.len(),
                Self::View(bytes) => bytes.len(),
            }
        }
        fn is_shared(&self) -> bool {
            matches!(self, Self::View(_))
        }
        fn as_slice(&self) -> &[u8] {
            match self {
                Self::Owned(buf) => buf,
                Self::View(bytes) => bytes,
            }
        }
        fn as_mut_slice(&mut self) -> &mut [u8] {
            match self {
                Self::Owned(buf) => buf,
                // A view aliases caller-owned bytes: only reads (into owned buffers) are ever transformed.
                Self::View(_) => panic!("a write view is never read into"),
            }
        }
    }

    /// In-memory device over a [`SimDisk`] whose write views alias the caller's bytes and whose completions
    /// can be faulted. It counts the buffers it allocates, so a test can prove the staging pool reuses them.
    pub(crate) struct TestDev {
        inner: SimDev,
        faults: Vec<(u64, Fault)>,
        allocations: usize,
        reverse_completions: bool,
        io_epoch: Option<u64>,
        staging_len: usize,
        staging_busy: Option<u64>,
        staging_blocked: bool,
        pub(crate) staging_refusals: usize,
    }

    impl TestDev {
        fn new(disk: &SimDisk) -> Self {
            Self {
                inner: disk.queue(),
                faults: Vec::new(),
                allocations: 0,
                reverse_completions: false,
                io_epoch: None,
                staging_len: 0,
                staging_busy: None,
                staging_blocked: false,
                staging_refusals: 0,
            }
        }

        pub(crate) fn with_epoch(disk: &SimDisk, io_epoch: Option<u64>) -> Self {
            Self {
                io_epoch,
                ..Self::new(disk)
            }
        }

        /// At most one device write of this length can hold an IO buffer at a time.
        pub(crate) fn limit_staging(&mut self, len: usize) {
            self.staging_len = len;
        }

        pub(crate) fn block_staging(&mut self) {
            self.staging_blocked = true;
        }

        pub(crate) fn release_staging(&mut self) {
            self.staging_blocked = false;
            if let Some(epoch) = &mut self.io_epoch {
                *epoch += 1;
            }
        }

        fn fault(&mut self, lba: u64, fault: Fault) {
            self.faults.push((lba, fault));
        }
    }

    impl BlockDev for TestDev {
        type Buf = TBuf;
        fn name(&self) -> &str {
            self.inner.name()
        }
        fn rmw_domain(&self) -> u64 {
            self.inner.rmw_domain()
        }
        fn oldest_in_flight(&self) -> Option<nvme::OldestIo> {
            self.inner.oldest_in_flight()
        }

        fn note_pass(&mut self, now: Nanos) {
            self.inner.note_pass(now);
        }
        fn geometry(&self) -> Geometry {
            self.inner.geometry()
        }
        fn alloc_buf(&mut self, len: usize) -> TBuf {
            self.allocations += 1;
            TBuf::Owned(self.inner.alloc_buf(len))
        }
        fn alloc_buf_uninit(&mut self, len: usize) -> TBuf {
            self.allocations += 1;
            TBuf::Owned(self.inner.alloc_buf(len))
        }
        fn try_alloc_buf_uninit(&mut self, len: usize) -> Option<TBuf> {
            if len == self.staging_len {
                return None;
            }
            self.allocations += 1;
            Some(TBuf::Owned(self.inner.alloc_buf(len)))
        }
        fn try_alloc_io_uninit(&mut self, len: usize) -> Option<TBuf> {
            if len == self.staging_len && (self.staging_busy.is_some() || self.staging_blocked) {
                self.staging_refusals += 1;
                return None;
            }
            Some(self.alloc_buf_uninit(len))
        }
        fn try_alloc_staging(&mut self, len: usize) -> Result<TBuf, Option<u64>> {
            let epoch = self.io_epoch;
            self.try_alloc_io_uninit(len).ok_or(epoch)
        }
        fn recycles_io_bufs(&self) -> bool {
            self.io_epoch.is_some()
        }
        fn io_buf_release_epoch(&self) -> Option<u64> {
            self.io_epoch
        }
        fn view_buf(&mut self, data: &bytes::Bytes) -> Option<TBuf> {
            Some(TBuf::View(data.clone()))
        }
        fn queue_space(&self) -> usize {
            self.inner.queue_space()
        }
        fn queue_depth(&self) -> usize {
            self.inner.queue_depth()
        }
        fn dealloc_limits(&self) -> DeallocLimits {
            self.inner.dealloc_limits()
        }
        fn submit_write(&mut self, lba: u64, buf: TBuf, tag: u64) -> Submit<TBuf> {
            let data = match buf {
                TBuf::Owned(buf) => buf,
                TBuf::View(bytes) => bytes.to_vec(),
            };
            let len = data.len();
            self.inner
                .submit_write(lba, data, tag)
                .map_err(|rejected| Rejected::new(rejected.err, rejected.buf.map(TBuf::Owned)))?;
            if len == self.staging_len {
                assert_eq!(self.staging_busy.replace(lba), None);
            }
            Ok(())
        }
        fn submit_read(&mut self, lba: u64, buf: TBuf, tag: u64) -> Submit<TBuf> {
            match buf {
                TBuf::Owned(buf) => self
                    .inner
                    .submit_read(lba, buf, tag)
                    .map_err(|rejected| Rejected::new(rejected.err, rejected.buf.map(TBuf::Owned))),
                TBuf::View(_) => Err(Rejected::new(SubmitError::Invalid, Some(buf))),
            }
        }
        fn submit_deallocate(&mut self, ranges: &[(u64, u32)], tag: u64) -> Submit<TBuf> {
            self.inner
                .submit_deallocate(ranges, tag)
                .map_err(|rejected| Rejected::new(rejected.err, None))
        }
        fn submit_write_zeroes(&mut self, lba: u64, nlba: u32, tag: u64) -> Submit<TBuf> {
            self.inner
                .submit_write_zeroes(lba, nlba, tag)
                .map_err(|rejected| Rejected::new(rejected.err, None))
        }
        fn poll(&mut self, now: Nanos, out: &mut Vec<Completion<TBuf>>) -> usize {
            let mut done = Vec::new();
            self.inner.poll(now, &mut done);
            if self.reverse_completions {
                done.reverse();
            }
            let count = done.len();
            for mut completion in done {
                if completion.op == Op::Write && self.staging_busy == Some(completion.lba) {
                    self.staging_busy = None;
                    if let Some(epoch) = &mut self.io_epoch {
                        *epoch += 1;
                    }
                }
                if let Some(index) = self
                    .faults
                    .iter()
                    .position(|(lba, _)| *lba == completion.lba)
                {
                    match self.faults.swap_remove(index).1 {
                        Fault::Fail => completion.result = Err(IoError::Media),
                        Fault::ShortRead => {
                            if let Some(buf) = completion.buf.as_mut() {
                                let len = buf.len().saturating_sub(UNIT);
                                buf.truncate(len);
                            }
                        }
                        Fault::NoBuffer => completion.buf = None,
                    }
                }
                out.push(Completion {
                    tag: completion.tag,
                    op: completion.op,
                    lba: completion.lba,
                    result: completion.result,
                    buf: completion.buf.map(TBuf::Owned),
                    latency_ns: completion.latency_ns,
                    device_latency_ns: completion.device_latency_ns,
                });
            }
            count
        }
        fn next_deadline(&self) -> Option<Nanos> {
            self.inner.next_deadline()
        }
        fn is_dead(&self) -> bool {
            self.inner.is_dead()
        }
    }

    // ---- micro benchmark ---------------------------------------------------------------------------

    /// T4 throughput micro benchmark: 4 KiB and 4 MiB write+read through the decorator versus the raw
    /// device. Run with `cargo test -p store --lib --release -- --ignored --nocapture`.
    #[test]
    #[ignore = "T4: 4 KiB and 4 MiB write+read throughput, raw device versus encrypted decorator"]
    fn bench_write_read_throughput() {
        for (label, blocks, iters) in [("4 KiB", 1usize, 2000usize), ("4 MiB", 1024, 64)] {
            let len = blocks * UNIT;
            let mut cfg = SimConfig::new(1 << 26);
            cfg.write_ns = 0;
            cfg.read_ns = 0;
            cfg.xfer_ns_per_lba = 0;
            cfg.jitter_ns = 0;
            cfg.queue_depth = 64;
            cfg.max_xfer_lbas = blocks as u32;
            let disk = SimDisk::new(cfg.clone());
            let mut raw = disk.queue();
            let (write_mbs, write_us) = bench_write(&mut raw, len, iters);
            let (read_mbs, read_us) = bench_read(&mut raw, len, iters);

            let disk = SimDisk::new(cfg.clone());
            let mut enc = EncryptedDev::new(disk.queue(), cipher(15));
            let (enc_write_mbs, enc_write_us) = bench_write(&mut enc, len, iters);
            let (enc_read_mbs, enc_read_us) = bench_read(&mut enc, len, iters);

            // A shared write view (the store's zero-copy path): the decorator stages it.
            let disk = SimDisk::new(cfg);
            let mut staged = EncryptedDev::new(TestDev::new(&disk), cipher(15));
            let (staged_mbs, staged_us) = bench_staged_write(&mut staged, len, iters);

            println!(
                "{label}: raw write {write_mbs:.0} MB/s {write_us:.2} us/op, read {read_mbs:.0} MB/s \
                 {read_us:.2} us/op; encrypted write {enc_write_mbs:.0} MB/s {enc_write_us:.2} us/op, \
                 read {enc_read_mbs:.0} MB/s {enc_read_us:.2} us/op; staged write {staged_mbs:.0} MB/s \
                 {staged_us:.2} us/op"
            );
        }
    }

    fn bench_write<D: BlockDev>(dev: &mut D, len: usize, iters: usize) -> (f64, f64) {
        let source = pattern(len, 1);
        let mut buf = dev.alloc_buf(len);
        let mut clock = 0u64;
        buf = bench_write_once(dev, buf, &source, &mut clock);
        let start = Instant::now();
        for _ in 0..iters {
            buf = bench_write_once(dev, buf, &source, &mut clock);
        }
        let elapsed = start.elapsed().as_secs_f64();
        let _ = std::hint::black_box(buf.as_slice()[0]);
        (
            iters as f64 * len as f64 / elapsed / 1e6,
            elapsed / iters as f64 * 1e6,
        )
    }

    fn bench_write_once<D: BlockDev>(
        dev: &mut D,
        mut buf: D::Buf,
        source: &[u8],
        clock: &mut u64,
    ) -> D::Buf {
        buf.copy_from_slice(source);
        dev.submit_write(0, buf, 1)
            .unwrap_or_else(|_| panic!("submit rejected"));
        complete(dev, clock).buf.unwrap()
    }

    /// A staged write: a shared view of `source` submitted through the decorator.
    fn bench_staged_write<D: BlockDev>(dev: &mut D, len: usize, iters: usize) -> (f64, f64) {
        let source = bytes::Bytes::from(pattern(len, 2));
        let mut clock = 0u64;
        bench_staged_once(dev, &source, &mut clock);
        let start = Instant::now();
        for _ in 0..iters {
            bench_staged_once(dev, &source, &mut clock);
        }
        let elapsed = start.elapsed().as_secs_f64();
        (
            iters as f64 * len as f64 / elapsed / 1e6,
            elapsed / iters as f64 * 1e6,
        )
    }

    fn bench_staged_once<D: BlockDev>(dev: &mut D, source: &bytes::Bytes, clock: &mut u64) {
        let view = dev.view_buf(source).expect("the test backend views bytes");
        dev.submit_write(0, view, 3)
            .unwrap_or_else(|_| panic!("submit rejected"));
        complete(dev, clock);
    }

    fn bench_read<D: BlockDev>(dev: &mut D, len: usize, iters: usize) -> (f64, f64) {
        let mut buf = dev.alloc_buf(len);
        let mut clock = 0u64;
        dev.submit_read(0, buf, 2)
            .unwrap_or_else(|_| panic!("submit rejected"));
        buf = complete(dev, &mut clock).buf.unwrap();
        let start = Instant::now();
        for _ in 0..iters {
            dev.submit_read(0, buf, 2)
                .unwrap_or_else(|_| panic!("submit rejected"));
            buf = complete(dev, &mut clock).buf.unwrap();
        }
        let elapsed = start.elapsed().as_secs_f64();
        let _ = std::hint::black_box(buf.as_slice()[0]);
        (
            iters as f64 * len as f64 / elapsed / 1e6,
            elapsed / iters as f64 * 1e6,
        )
    }
}

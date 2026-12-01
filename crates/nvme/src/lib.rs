// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! nvme: completion-based block device abstraction (L0 of the storage engine, see doc/design/storage-engine.md).
//!
//! One `BlockDev` value = one per-core queue handle. No locks, no threads, no async: the owner calls
//! `submit_*` (buffer ownership moves into the device) and later `poll(now)`, which returns finished IOs
//! together with their buffers. Time is passed in by the caller (sans-IO, adr 0015).
//! Implementations: `store::dev::SimDev` (in-memory, fault injection), `SpdkDev` (feature `spdk`) and `KernelDev`
//! (feature `kernel`, the default tier, adr 0169) in production, and `filedev::FileDev` (regular file / block device via pread/pwrite + fdatasync; DEV/LAB ONLY).

// carries the native DPDK link line (single owner of the archives)
#[cfg(feature = "spdk")]
extern crate dpdk_link as _;

/// Volatile-write-cache policy of the kernel tier (durable acks, adr 0008).
pub mod cache;
pub mod health;

#[cfg(any(feature = "spdk", test))]
pub mod dmapool;
#[cfg(feature = "spdk")]
pub mod spdk;
/// Learned service time of a polled queue: when an idle core may sleep while commands are in flight.
#[cfg(any(feature = "spdk", test))]
pub mod svc;

#[cfg(all(unix, feature = "lab"))]
pub mod filedev;

/// Unit tests that `fork` (children keep every open descriptor, so a `flock` another test owns until they exit) and
/// tests that expect an exclusive open to be released take this lock for their whole scope.
#[cfg(all(test, unix, any(feature = "lab", feature = "spdk", feature = "kernel")))]
pub(crate) mod testlock {
    use std::sync::{Mutex, MutexGuard, PoisonError};

    static FORK_VS_LOCK: Mutex<()> = Mutex::new(());

    pub(crate) fn guard() -> MutexGuard<'static, ()> {
        FORK_VS_LOCK.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// Kernel admin passthrough for identity + SMART of kernel-owned NVMe nodes (`file:` lab devices, `kernel:` devices, hwcheck).
#[cfg(all(unix, any(feature = "lab", feature = "kprobe", feature = "kernel")))]
pub mod kprobe;

/// `kernel:` devices: NVMe namespace on the kernel nvme driver through io_uring (adr 0169). Linux only.
#[cfg(all(feature = "kernel", target_os = "linux"))]
pub mod kdev;
#[cfg(all(feature = "kernel", not(target_os = "linux")))]
#[path = "kdev_stub.rs"]
pub mod kdev;

/// Exclusive admission + driver rebind of one NVMe PCI function to a userspace driver (prep, `nvme-rebind`). Linux only.
#[cfg(all(feature = "kernel", target_os = "linux"))]
pub mod pcibind;

/// The one exclusive admission of a namespace block node (flock + record-lock probe), shared by the kernel-tier open and
/// the rebind path. Linux only.
#[cfg(all(feature = "kernel", target_os = "linux"))]
pub mod devclaim;

/// Write-view guard: in debug and `viewguard` builds the memory under live zero-copy write views, checked on every free
/// by a guarding allocator; a no-op otherwise.
#[cfg(any(
    debug_assertions,
    feature = "viewguard",
    all(feature = "kernel", target_os = "linux")
))]
pub mod viewguard;

/// Format NVM scope check (FNA: does a format of one namespace wipe the others?); no deps, always on.
pub mod fna;

/// PCI allow-list helpers (EAL args, canonical BDF); no deps, always on.
pub mod pciallow;

/// SPDK PCI claim taken before DPDK maps the device (a second opener would stop DMA of the owner on uio hosts).
#[cfg(all(unix, any(feature = "lab", feature = "spdk", feature = "kernel")))]
pub mod pcilock;

/// SPDK multi-process roles and locks: one controller shared by several processes, one namespace each. DEBUG/TESTING
/// ONLY (feature `spdk-mp`, adr 0463): production = one OSD per controller (adr 0103).
#[cfg(all(unix, feature = "spdk-mp"))]
pub mod spdkmp;

#[cfg(any(feature = "lab", feature = "spdk", feature = "kernel"))]
pub mod any;

/// Cross-core return of pooled read buffers handed out as shared data ([`IoBuf::into_shared`]).
#[cfg(any(feature = "spdk", test, all(feature = "kernel", target_os = "linux")))]
mod shelf;

/// Monotonic nanoseconds, caller-supplied.
pub type Nanos = u64;

/// Device/namespace geometry as seen through one queue handle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Geometry {
    /// Logical block size in bytes (512 or 4096 typical).
    pub lba_size: u32,
    /// Namespace capacity in LBAs.
    pub lba_count: u64,
    /// Preferred write granularity, i.e. the indirection unit of the namespace, in bytes: the larger of NVMe Identify
    /// Namespace NPWG (preferred write granularity) and NPWA (preferred write alignment), both 0's based logical-block
    /// counts, while the NSFEAT OPTPERF field (bits 5:4) is `01b` or `10b` (the fields are defined then). `0` = the
    /// namespace reports none (any other encoding, or no Identify: see `kdev::Ident::iu_bytes`): a consumer then treats
    /// it as [`lba_size`](Self::lba_size). Enterprise QLC drives report one indirection unit here (typically 16 KiB).
    pub iu_bytes: u32,
    /// Namespace Optimal Write Size (NOWS) in bytes, same 0's-based / OPTPERF rule as [`iu_bytes`](Self::iu_bytes).
    /// `0` = not reported.
    pub nows_bytes: u32,
    /// Atomic write unit power-fail in LBAs (>= 1). Writes of <= this many LBAs are never torn.
    pub awupf_lbas: u32,
    /// Atomic write unit normal in LBAs (>= awupf_lbas).
    pub awun_lbas: u32,
    /// Volatile write cache present. PLP devices: false (write completion == durable).
    pub vwc: bool,
    /// The volatile-cache state is attested by the device (Identify, or the backend's own contract), not read from an
    /// unproven sysfs attribute: a store that records PLP refuses to run on an unattested device (adr 0008).
    pub cache_attested: bool,
    /// Largest single IO in LBAs accepted by submit_*.
    pub max_xfer_lbas: u32,
    /// Deallocate (DSM) supported.
    pub dealloc: bool,
    /// Write Zeroes supported.
    pub write_zeroes: bool,
}

/// NVMe write-command FUA bit (CDW12 bit 30; SPDK `SPDK_NVME_IO_FLAGS_FORCE_UNIT_ACCESS`, asserted in `csrc/shim.c`).
pub const IO_FLAG_FUA: u32 = 1 << 30;

/// IO flags for every durable write (and write-zeroes): a device with a volatile write cache (lab override
/// `--allow-vwc`, adr 0008) must complete each write to stable media (FUA) before the ack; PLP devices need none.
pub fn write_io_flags(g: &Geometry) -> u32 {
    if g.vwc { IO_FLAG_FUA } else { 0 }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Op {
    Write,
    Read,
    Deallocate,
    WriteZeroes,
}

impl Op {
    /// Lower-case name of the command for log lines (`WARNING SLOW IO <op> ...`).
    pub fn name(self) -> &'static str {
        match self {
            Op::Write => "write",
            Op::Read => "read",
            Op::Deallocate => "deallocate",
            Op::WriteZeroes => "write_zeroes",
        }
    }

    /// Numeric code of the command for machine-readable output (`perf dump` `slow_io_last_op`).
    pub fn code(self) -> u64 {
        match self {
            Op::Write => 0,
            Op::Read => 1,
            Op::Deallocate => 2,
            Op::WriteZeroes => 3,
        }
    }
}

/// Completion-time failure.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoError {
    /// A media / data-integrity failure a retry cannot cure: an unrecovered read (sct 2, sc 0x81), a guard / application
    /// / reference tag mismatch (0x82..=0x84), an end-to-end storage tag check error (0x88) or a deallocated or unwritten
    /// logical block (0x87). Also every kernel errno the kernel reports as a medium error (`ENODATA`, `EILSEQ`), which
    /// carries no NVMe status.
    Media,
    /// The device refused the command's access (sct 2, sc 0x86 Access Denied: a locked range, e.g. an Opal range that
    /// was not unlocked, or a namespace the host may not write). The data is not damaged; the access/key is wrong.
    AccessDenied,
    /// Command aborted / queue torn down.
    Aborted,
    /// Other NVMe status (raw sct<<8 | sc), including sct 2 statuses that are a device fault rather than damaged data
    /// (e.g. sc 0x80 write fault).
    Status(u16),
    /// Kernel errno of a completion (direct mode, or a failed passthrough submit): not an NVMe status.
    Errno(i32),
}

/// NVMe completion status (`sct << 8 | sc`; higher bits are carried through into [`IoError::Status`]) -> store error.
/// sct 2 = media and data integrity: only the statuses that name unreadable or invalid stored data are
/// [`IoError::Media`] (the tag mismatch group 0x82..=0x84, the end-to-end storage tag check 0x88); Access Denied is
/// [`IoError::AccessDenied`] (a lock/key problem), everything else — a write fault, a miscompare, an internal path
/// error — is a device fault and stays [`IoError::Status`]. sct 0 generic sc 7 (abort requested) and 8 (aborted, SQ
/// deleted) = [`IoError::Aborted`].
pub fn nvme_status_err(raw: u16) -> IoError {
    let (sct, sc) = ((raw >> 8) & 7, raw & 0xff);
    if sct == 2 {
        match sc {
            0x81..=0x84 | 0x87..=0x88 => IoError::Media,
            0x86 => IoError::AccessDenied,
            _ => IoError::Status(raw),
        }
    } else if sct == 0 && (sc == 7 || sc == 8) {
        IoError::Aborted
    } else {
        IoError::Status(raw)
    }
}

/// Kernel errno of a failed completion -> store error: a medium / data-integrity errno is [`IoError::Media`], a cancelled,
/// timed-out or interrupted command [`IoError::Aborted`], everything else keeps its errno (a full filesystem `ENOSPC`, a
/// quota `EDQUOT`, an `EIO`): the store must be able to tell "device full" from "device failing".
#[cfg(any(feature = "lab", all(feature = "kernel", target_os = "linux"), test))]
pub(crate) fn errno_err(e: i32) -> IoError {
    match e {
        libc::ENODATA | libc::EILSEQ => IoError::Media,
        libc::ECANCELED | libc::ETIMEDOUT | libc::ENOLINK | libc::EINTR => IoError::Aborted,
        e => IoError::Errno(e),
    }
}

/// Result of a backend's native submit call (`0` = queued, else the driver's negative errno): a rejected submit queued
/// nothing, so it is never a failed controller. `-ENOMEM` = the driver's request pool is exhausted (behaves like a full
/// queue), `-EINVAL` = the driver refused the command shape (a caller bug; the shape checks of [`Geometry::check_io`]
/// catch it first), anything else means the queue is gone.
#[cfg(any(feature = "spdk", test))]
pub(crate) fn submit_errno(r: i32) -> SubmitError {
    match r {
        r if r == -libc::ENOMEM => SubmitError::QueueFull,
        r if r == -libc::EINVAL => SubmitError::Invalid,
        _ => SubmitError::Dead,
    }
}

/// NVM command set opcodes.
#[cfg(any(feature = "spdk", all(feature = "kernel", target_os = "linux")))]
pub(crate) const NVM_WRITE: u8 = 0x01;
#[cfg(any(feature = "spdk", all(feature = "kernel", target_os = "linux")))]
pub(crate) const NVM_READ: u8 = 0x02;
#[cfg(any(feature = "spdk", all(feature = "kernel", target_os = "linux")))]
pub(crate) const NVM_WRITE_ZEROES: u8 = 0x08;
#[cfg(any(feature = "spdk", all(feature = "kernel", target_os = "linux")))]
pub(crate) const NVM_DSM: u8 = 0x09;

#[cfg(any(feature = "spdk", all(feature = "kernel", target_os = "linux")))]
impl Op {
    /// The NVM opcode that carries this operation.
    pub(crate) const fn nvme_opcode(self) -> u8 {
        match self {
            Op::Write => NVM_WRITE,
            Op::Read => NVM_READ,
            Op::Deallocate => NVM_DSM,
            Op::WriteZeroes => NVM_WRITE_ZEROES,
        }
    }
}

/// Text of a completion status for the first-failure log: `sct=.. sc=.. dnr=..` (layout `sct << 8 | sc`, DNR at bit
/// `dnr_shift`: 17 in the SPDK shim, 14 in a passthrough result).
#[cfg(any(feature = "spdk", all(feature = "kernel", target_os = "linux"), test))]
pub(crate) fn status_text(raw: i32, dnr_shift: u32) -> String {
    format!(
        "nvme status raw=0x{raw:x} sct={} sc={} dnr={}",
        (raw >> 8) & 7,
        raw & 0xff,
        (raw >> dnr_shift) & 1
    )
}

/// The loud first-failure line of a device (once per device): `store` names the device, `detail` the backend's view of
/// the failed command.
#[cfg(any(feature = "spdk", all(feature = "kernel", target_os = "linux")))]
pub(crate) fn log_first_failure(
    store: std::fmt::Arguments<'_>,
    op: Op,
    lba: u64,
    detail: std::fmt::Arguments<'_>,
) {
    eprintln!(
        "ERROR {store}: first failed completion: op {op:?} (nvme opcode 0x{:02x}) lba {lba} {detail}",
        op.nvme_opcode()
    );
}

/// Submission-time failure (nothing was queued).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmitError {
    /// Queue depth exhausted; retry after `poll`.
    QueueFull,
    /// The command needs a staging buffer. The allocator can supply a release epoch to wait on.
    NoIoBuffer(Option<u64>),
    /// LBA range beyond capacity.
    OutOfRange,
    /// Zero length, buffer length != nlba * lba_size, or > max_xfer_lbas.
    Invalid,
    /// Op not supported by device.
    Unsupported,
    /// Device is dead (crashed sim, failed controller).
    Dead,
}

/// Rejected submission; the buffer (if any) is handed back to the caller.
#[derive(Debug)]
pub struct Rejected<B> {
    pub err: SubmitError,
    pub buf: Option<B>,
}

/// Logical block size of the emulated (file) and required (kernel) namespace.
pub const LBA: u32 = 4096;

/// Exact-size bin of a 4 KiB-multiple buffer of at most `max_blocks` blocks (`len / 4096`; SPDK dmapool, kdev arena).
#[inline]
#[cfg(any(feature = "spdk", test, all(feature = "kernel", target_os = "linux")))]
pub(crate) fn block_class(len: usize, max_blocks: usize) -> Option<usize> {
    (len != 0 && len.is_multiple_of(4096) && len / 4096 <= max_blocks).then_some(len / 4096)
}

impl Geometry {
    /// Namespace capacity in bytes.
    pub fn capacity_bytes(&self) -> u64 {
        self.lba_count * self.lba_size as u64
    }

    /// Shape of one data IO: `nlba` non-zero LBAs at `lba`, no more than [`Geometry::max_xfer_lbas`]. Every backend
    /// rejects with this one check before it hands the command to its driver.
    pub fn check_io(&self, lba: u64, nlba: u64) -> Result<(), SubmitError> {
        if nlba == 0 || nlba > u64::from(self.max_xfer_lbas) {
            return Err(SubmitError::Invalid);
        }
        self.check_range(lba, nlba)
    }

    /// `[lba, lba + nlba)` is a non-empty range inside the namespace.
    pub fn check_range(&self, lba: u64, nlba: u64) -> Result<(), SubmitError> {
        if nlba == 0 {
            return Err(SubmitError::Invalid);
        }
        match lba.checked_add(nlba) {
            Some(e) if e <= self.lba_count => Ok(()),
            _ => Err(SubmitError::OutOfRange),
        }
    }
}

impl<B> Rejected<B> {
    /// Rejection `err` handing `buf` back.
    pub fn new(err: SubmitError, buf: Option<B>) -> Rejected<B> {
        Rejected { err, buf }
    }
}

pub type Submit<B> = Result<(), Rejected<B>>;

/// Finished IO. `buf` is returned for read/write (write buffers come back untouched, reads filled).
#[derive(Debug)]
pub struct Completion<B> {
    pub tag: u64,
    pub op: Op,
    /// First LBA of the command (deallocate: first LBA of its first range): names a slow command in a log line.
    pub lba: u64,
    pub result: Result<(), IoError>,
    pub buf: Option<B>,
    /// Observed submit-to-reap latency, ns, including time before the reactor reaps the CQE. This alone cannot prove
    /// device slowness. Both endpoints use the backend's clock; 0 = unmeasured.
    pub latency_ns: u64,
    /// Proven lower bound of device latency: previous CQ check minus actual submission, saturating at zero.
    /// Only this bound may trigger a slow-device warning. 0 = no evidence (including unmeasured backends).
    pub device_latency_ns: u64,
}

/// Latency evidence on one backend clock. `submitted` is stamped at the end of the submit call (an upper bound
/// on handoff); `previous` is stamped before the previous CQ check (a lower bound on the last known absence).
/// Never charge the interval between the last CQ check and this reap to the device.
#[inline]
pub fn completion_latencies(submitted: u64, previous: u64, observed: u64) -> (u64, u64) {
    if submitted == 0 {
        return (0, 0);
    }
    (
        previous.saturating_sub(submitted),
        observed.saturating_sub(submitted),
    )
}

/// Shape checks of an [`IoBuf::copy_from_slice_crc32c`]: the buffer and the source have one length, a whole number of blocks.
pub(crate) fn assert_crc_copy(dst_len: usize, src_len: usize, block_bytes: usize, blocks: usize) {
    assert!(block_bytes > 0);
    assert_eq!(dst_len, src_len);
    assert_eq!(
        src_len,
        block_bytes.checked_mul(blocks).expect("size overflow")
    );
}

/// Concatenate `parts` into the front of `dst` and zero the rest (the body of [`IoBuf::copy_from_slices_zero_tail`]; writes
/// only, so `dst` may be uninitialized). Panics if the parts do not fit.
pub(crate) fn copy_parts_zero_tail(dst: &mut [std::mem::MaybeUninit<u8>], parts: &[&[u8]]) {
    let total = parts
        .iter()
        .try_fold(0usize, |n, p| n.checked_add(p.len()))
        .expect("size overflow");
    assert!(total <= dst.len());
    let (head, tail) = dst.split_at_mut(total);
    let mut off = 0;
    for p in parts {
        // SAFETY: `off + p.len() <= total` stays inside `head`; inputs cannot alias the exclusively borrowed `dst`.
        unsafe {
            std::ptr::copy_nonoverlapping(p.as_ptr(), head.as_mut_ptr().add(off).cast(), p.len())
        };
        off += p.len();
    }
    tail.fill(std::mem::MaybeUninit::new(0));
}

/// DMA-able buffer. Length is a multiple of the LBA size when used for IO.
pub trait IoBuf {
    fn len(&self) -> usize;
    fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn as_slice(&self) -> &[u8];
    fn as_mut_slice(&mut self) -> &mut [u8];
    /// Is this buffer a write view of shared, immutable memory ([`BlockDev::view_buf`], adr 0061 am. 4)?
    ///
    /// A transform that changes bytes must not run in place on a shared payload; a backend whose view buffer
    /// copies the bytes (the lab backends) reports `false`, and every owned buffer reports `false`. Used by the
    /// at-rest encryption decorator to decide between in-place encryption and a staged copy (adr 0763 point 2).
    fn is_shared(&self) -> bool {
        false
    }
    /// Completely overwrite the buffer without exposing its previous contents.
    fn copy_from_slice(&mut self, src: &[u8]) {
        assert_eq!(self.len(), src.len());
        self.as_mut_slice().copy_from_slice(src);
    }
    /// Concatenate the supplied initialized parts and zero the remainder of the buffer.
    fn copy_from_slices_zero_tail(&mut self, parts: &[&[u8]]) {
        let dst = self.as_mut_slice();
        // SAFETY: `MaybeUninit<u8>` has the layout of `u8`; the callee only writes.
        let dst = unsafe { &mut *(dst as *mut [u8] as *mut [std::mem::MaybeUninit<u8>]) };
        copy_parts_zero_tail(dst, parts);
    }
    /// Completely overwrite the buffer and checksum each equally sized block in one pass.
    /// Each checksum slot initially contains its seed and is replaced by the resulting CRC32C.
    fn copy_from_slice_crc32c(&mut self, src: &[u8], block_bytes: usize, crcs: &mut [u32]) {
        assert_crc_copy(self.len(), src.len(), block_bytes, crcs.len());
        for ((s, d), c) in src
            .chunks(block_bytes)
            .zip(self.as_mut_slice().chunks_mut(block_bytes))
            .zip(crcs)
        {
            *c = crc::crc32c_copy_dma(*c, s, d);
        }
    }
    /// Hand the buffer (filled: a completed read) to shared immutable ownership without a copy: the bytes stay where the
    /// device put them and nobody can write them again (`Bytes` has no mutable access). The buffer goes back to its pool
    /// when the last reference drops, on whichever thread that is.
    fn into_shared(self) -> bytes::Bytes
    where
        Self: Sized + Send + 'static,
    {
        pin(self.len());
        bytes::Bytes::from_owner(Owned(self))
    }
}

static PINNED_BYTES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
static PINNED_PIECES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// `(pieces, bytes)` of IO buffers held as shared read data now ([`IoBuf::into_shared`]): reply queues, transport
/// sends, retained prefetch runs. The copy path returns the device buffer to its pool at once; these stay out of every
/// pool until the last reference drops, so the process memory envelope reports them (`dump_mempools` `read_shared`).
pub fn shared_pinned() -> (u64, u64) {
    use std::sync::atomic::Ordering::Relaxed;
    (PINNED_PIECES.load(Relaxed), PINNED_BYTES.load(Relaxed))
}

/// A `len`-byte buffer became shared data (every owner of an `into_shared` calls it once and [`unpin`] when it drops).
fn pin(len: usize) {
    use std::sync::atomic::Ordering::Relaxed;
    PINNED_PIECES.fetch_add(1, Relaxed);
    PINNED_BYTES.fetch_add(len as u64, Relaxed);
}

fn unpin(len: usize) {
    use std::sync::atomic::Ordering::Relaxed;
    PINNED_PIECES.fetch_sub(1, Relaxed);
    PINNED_BYTES.fetch_sub(len as u64, Relaxed);
}

/// An [`IoBuf`] as the owner of a `Bytes` ([`IoBuf::into_shared`]).
struct Owned<B: IoBuf>(B);

impl<B: IoBuf> Drop for Owned<B> {
    fn drop(&mut self) {
        unpin(self.0.len());
    }
}

impl<B: IoBuf> AsRef<[u8]> for Owned<B> {
    fn as_ref(&self) -> &[u8] {
        self.0.as_slice()
    }
}

impl IoBuf for Vec<u8> {
    fn len(&self) -> usize {
        Vec::len(self)
    }
    fn as_slice(&self) -> &[u8] {
        self
    }
    fn as_mut_slice(&mut self) -> &mut [u8] {
        self
    }
    fn into_shared(self) -> bytes::Bytes {
        bytes::Bytes::from(self)
    }
}

/// Oldest command still in flight on a device queue ([`BlockDev::oldest_in_flight`]): the diagnostic of a device that
/// stopped completing commands. The age is a duration on the device's own monotonic clock, so a caller may compare it
/// with its own stall bound; the issue stamp names the command for a caller that tracks it across checks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OldestIo {
    /// Index of the device queue the command is in flight on (0 for a backend that keeps one queue per handle and has
    /// no queue index of its own, the SPDK backend).
    pub queue: u32,
    /// The command's operation.
    pub op: Op,
    /// First LBA of the command.
    pub lba: u64,
    /// Proven age through the latest CQ check: `check_time - issued` on the device clock, ns.
    pub age_ns: u64,
    /// Issue stamp of the command on the device clock (the value `age_ns` was taken from). It identifies the command
    /// across checks. This is an upper bound on actual handoff, never a stale pre-submit pass stamp; queued but
    /// unsubmitted commands are excluded. Thus `age_ns` is a conservative device-latency lower bound.
    pub issued_ns: u64,
}

/// Oldest command of the queue `queue` among the stamps `(issued_ns, op, lba)` of every command it holds in flight:
/// `now` (ns) is on the same monotonic clock as the stamps. A stamp of 0 is a command queued but not issued yet (its
/// submit or doorbell is still ahead) and is skipped. The age saturates at 0 (a clock that stepped back reports
/// nothing stalled).
pub fn oldest_in_flight(
    queue: u32,
    now: u64,
    stamps: impl Iterator<Item = (u64, Op, u64)>,
) -> Option<OldestIo> {
    let mut oldest: Option<(u64, Op, u64)> = None;
    for s in stamps {
        if s.0 != 0 && oldest.is_none_or(|o| s.0 < o.0) {
            oldest = Some(s);
        }
    }
    oldest.map(|(issued, op, lba)| OldestIo {
        queue,
        op,
        lba,
        age_ns: now.saturating_sub(issued),
        issued_ns: issued,
    })
}

/// Per-core queue handle to an NVMe namespace.
pub trait BlockDev {
    /// `Send + 'static`: a completed read buffer may leave the core as shared reply data ([`IoBuf::into_shared`]).
    type Buf: IoBuf + Send + 'static;

    /// Name of the device in diagnostics (`WARNING SLOW IO ... (dev <name>)`): the block node's name for the kernel
    /// tier, `spdk` for the SPDK tier, the file name for a lab file device. `-` = the backend names no device.
    fn name(&self) -> &str {
        "-"
    }

    /// The device this handle reaches, as a key of the store's superblock read-modify-write lock: every handle of one
    /// device (the per-core queues, decorators) returns the same value, handles of two devices in one process should
    /// differ. `0` = no identity, the process-wide domain: a daemon claims its device exclusively, so per process is
    /// per device there; a simulator with many disks in one process names each disk. Decorators must forward it.
    fn rmw_domain(&self) -> u64 {
        0
    }

    /// The caller's clock for this pass, refreshed after idle waits and before submission. Virtual backends use
    /// this to advance their submission clock without a per-command clock read. Real backends use their own clock
    /// at batch handoff and CQ checks; caller/driver/store clock origins need not agree. Decorators must forward it.
    fn note_pass(&mut self, now: Nanos) {
        let _ = now;
    }

    fn geometry(&self) -> Geometry;
    /// Zeroed buffer of `len` bytes suitable for IO on this device.
    fn alloc_buf(&mut self, len: usize) -> Self::Buf;
    /// Like [`BlockDev::alloc_buf`] but contents unspecified: the caller overwrites the whole buffer (skips the zeroing).
    fn alloc_buf_uninit(&mut self, len: usize) -> Self::Buf {
        self.alloc_buf(len)
    }
    /// Like [`BlockDev::alloc_buf_uninit`] for deferrable store memory (asynchronous reads, staged write copies: may be
    /// held without IO in flight): `None` when a device whose buffers
    /// come from a bounded DMA budget (SPDK hugepages, adr 0175 am. 4) has none to spare within its read gate now; the
    /// caller postpones the IO and retries at its next progress step (backpressure, never a wait for memory). Memory
    /// comes back as IO in flight completes and its data is released, and with [`BlockDev::release_pooled`] on every
    /// core. The store allocates through this and [`BlockDev::try_alloc_io_uninit`] only.
    fn try_alloc_buf_uninit(&mut self, len: usize) -> Option<Self::Buf> {
        Some(self.alloc_buf_uninit(len))
    }
    /// [`BlockDev::try_alloc_buf_uninit`] for in-flight IO memory: allocated right before a device submit and released
    /// by its completion (WAL records, tree pages, checkpoint, omap runs, store moves, synchronous reads, deferred write
    /// copies); admitted within the whole budget, of which deferrable memory never takes the last quarter.
    fn try_alloc_io_uninit(&mut self, len: usize) -> Option<Self::Buf> {
        Some(self.alloc_buf_uninit(len))
    }
    /// Allocate staging memory, returning the release epoch sampled before the last attempt on refusal.
    /// A refusal without an epoch can be retried on the next poll.
    fn try_alloc_staging(&mut self, len: usize) -> Result<Self::Buf, Option<u64>> {
        self.try_alloc_io_uninit(len).ok_or(None)
    }
    /// The allocator recycles returned IO buffers. Staging callers can drop their buffers on completion.
    fn recycles_io_bufs(&self) -> bool {
        false
    }
    /// Buffer release generation for backpressure on a bounded IO allocator. A change means memory became
    /// reusable locally or was freed to the heap.
    fn io_buf_release_epoch(&self) -> Option<u64> {
        None
    }
    /// Give buffer memory this core keeps for reuse back to a bounded DMA budget when another core ran short (and take
    /// over buffers other cores returned). Called by the store on every core at each sweep; cheap when idle.
    fn release_pooled(&mut self) {}
    /// Can this device read into ordinary process memory ([`BlockDev::alloc_buf_ram_uninit`])? The store sizes its data
    /// cache from the memory envelope only then (adr 0633-data-cache-envelope); a device that reads only into a bounded DMA pool
    /// (SPDK hugepages) keeps the cache at the prefetch floor.
    fn ram_reads(&self) -> bool {
        false
    }
    /// Read buffer (contents unspecified) in ordinary process memory, faulted in on first use, never taken from a bounded
    /// DMA pool: for reads whose bytes may stay in a long-lived cache. Called only when [`BlockDev::ram_reads`].
    fn alloc_buf_ram_uninit(&mut self, len: usize) -> Self::Buf {
        self.alloc_buf_uninit(len)
    }
    /// Hand memory back that [`BlockDev::alloc_buf_ram_uninit`] buffers no longer use: a device that keeps registered
    /// cache memory unregisters and unmaps its unused chunks, and above `budget` — the bytes of cache memory the
    /// consumer (a store shard) may hold now — demotes partially-used chunks back to the kernel (adr 0633 am. 7).
    /// The consumer passes its current caps, so a shrunken one takes effect at this call; cheap (a few field updates)
    /// when nothing is to hand back.
    fn trim_ram(&mut self, consumer: u32, budget: u64) {
        let _ = (consumer, budget);
    }
    /// A write buffer that views `data` in place (zero copy, adr 0061 am. 4) when the device can DMA straight from that
    /// memory; `None` = the caller copies into [`BlockDev::alloc_buf_uninit`]. The buffer keeps `data` alive (immutable
    /// `Bytes`: nobody can change it) until it comes back in a completion; it is never written by the CPU.
    fn view_buf(&mut self, data: &bytes::Bytes) -> Option<Self::Buf> {
        let _ = data;
        None
    }
    /// Free submission slots on this queue.
    fn queue_space(&self) -> usize;
    /// Total submission slots of this queue (a txn needing more can never be admitted).
    fn queue_depth(&self) -> usize;
    /// Device commands of THIS queue in flight. Exact for queues whose free slots are their own (every backend but the
    /// kernel tier, whose `queue_space` also accounts for the SQEs its sibling queues hold on the shared thread ring).
    fn in_flight(&self) -> usize {
        self.queue_depth().saturating_sub(self.queue_space())
    }
    /// Oldest command this queue holds in flight, if it keeps a per-command issue time: `None` when nothing is in
    /// flight or the backend keeps no such time (lab backends). Cheap (one pass over the queue's pending slots), for a
    /// device-stall diagnostic only: a healthy device completes its oldest command quickly, a stalled one keeps it and
    /// its age grows. Default `None`.
    fn oldest_in_flight(&self) -> Option<OldestIo> {
        None
    }

    /// Write `buf` (length = nlba * lba_size) at `lba`.
    fn submit_write(&mut self, lba: u64, buf: Self::Buf, tag: u64) -> Submit<Self::Buf>;
    /// Read `buf.len() / lba_size` LBAs from `lba` into `buf`.
    fn submit_read(&mut self, lba: u64, buf: Self::Buf, tag: u64) -> Submit<Self::Buf>;
    /// Submitted commands reach the device only at the end of the core loop's pass instead of at submit: the thread's
    /// flush ([`kdev::flush`](crate::kdev::flush), kernel tier) or [`BlockDev::issue`] (SPDK doorbell batching, adr 0004
    /// am. 1). The store then seals an idle WAL's unit at the end of the pass (all txns of the pass in one unit at no
    /// latency cost); a device that issues at submit gets it sealed at submit (any later seal adds latency, adr 0021
    /// am. 67). Default false.
    fn submits_at_flush(&self) -> bool {
        false
    }
    /// Hand the commands submitted since the last call to the device (one doorbell write for the whole pass). The store
    /// calls it at the end of the core loop's pass, after its WAL seal. [`BlockDev::poll`] issues as well, so a caller
    /// that only polls (tools, synchronous setup loops) never strands a command. Default: nothing (the device issued at
    /// submit, or the thread's flush does it).
    fn issue(&mut self) {}
    /// Idle core with commands of this queue in flight (polled devices without a completion wake-up): `Some(d)` = the
    /// earliest in-flight command may complete in `d` by the queue's learned service times (zero: it is due, poll),
    /// `None` = no estimate (nothing in flight, or every command is past its learned bound): the caller keeps its
    /// own policy. Default `None`.
    fn wait_hint(&mut self) -> Option<std::time::Duration> {
        None
    }
    /// Block until at least one completion of this queue may be ready, or `max` elapsed (never longer): for a caller
    /// that has nothing else to do than wait for its own completions (setup-time drains such as
    /// [`BlockDev::deallocate_all`]), so the wait costs the core nothing instead of spinning through `poll`. It only
    /// bounds the waiting, not the device: `max` is not a command timeout, the caller keeps its own progress bound.
    /// Completions stay for the next [`BlockDev::poll`]. Default: no-op, which keeps a polled device (SPDK queues are
    /// polled by design) on its current polling policy.
    fn wait_completion(&mut self, max: std::time::Duration) {
        let _ = max;
    }
    /// Runtime deallocate shape of this queue (adr 0642): what one [`BlockDev::submit_deallocate`] may carry.
    /// [`DeallocLimits::NONE`] = no runtime deallocate (the default; setup-time [`BlockDev::deallocate_all`] is separate).
    fn dealloc_limits(&self) -> DeallocLimits {
        DeallocLimits::NONE
    }
    /// Deallocate `ranges` (`(lba, nlba)`, each `nlba >= 1`) in one command: at most
    /// [`DeallocLimits::max_ranges`] ranges and [`DeallocLimits::max_lbas`] LBAs in total, one completion
    /// (`Op::Deallocate`, no buffer). Deallocated LBAs read back undefined: callers never rely on their contents. The
    /// device does not order this command against others in flight: the caller keeps the LBAs out of every other IO until
    /// the completion.
    fn submit_deallocate(&mut self, ranges: &[(u64, u32)], tag: u64) -> Submit<Self::Buf>;
    /// Deallocate the whole namespace (`mkfs`: the FTL forgets every previously mapped LBA, like BlueStore's
    /// `bluestore_discard_on_mkfs`). Synchronous, setup only. Default: DSM via [`dsm_deallocate_all`]; a backend
    /// without `Geometry::dealloc` but with another whole-device discard overrides it. Returns the LBAs deallocated.
    fn deallocate_all(&mut self) -> Result<u64, String> {
        dsm_deallocate_all(self)
    }
    fn submit_write_zeroes(&mut self, lba: u64, nlba: u32, tag: u64) -> Submit<Self::Buf>;

    /// Reap finished IOs into `out`; returns how many were appended. `now` = caller clock.
    fn poll(&mut self, now: Nanos, out: &mut Vec<Completion<Self::Buf>>) -> usize;

    /// Earliest time at which `poll` may produce a completion, if known (simulated devices). Lets callers
    /// that have nothing else to do advance a virtual clock instead of spinning.
    fn next_deadline(&self) -> Option<Nanos> {
        None
    }

    /// Device failed permanently (simulated power loss, dead controller, failed qpair or io_uring submit error):
    /// outstanding IOs may never complete. Latched: once true it stays true.
    fn is_dead(&self) -> bool {
        false
    }
}

/// A borrowed queue handle is a queue handle: a decorator that takes the device by value (the store's
/// `EncryptedDev`, a test wrapper) applies to a `&mut D` without moving the caller's device. Every call forwards to
/// `D`, so a backend's own overrides (kernel deallocate, SPDK buffer pools) stay in effect.
impl<D: BlockDev> BlockDev for &mut D {
    type Buf = D::Buf;

    fn name(&self) -> &str {
        (**self).name()
    }
    fn rmw_domain(&self) -> u64 {
        (**self).rmw_domain()
    }
    fn note_pass(&mut self, now: Nanos) {
        (**self).note_pass(now);
    }
    fn geometry(&self) -> Geometry {
        (**self).geometry()
    }
    fn alloc_buf(&mut self, len: usize) -> Self::Buf {
        (**self).alloc_buf(len)
    }
    fn alloc_buf_uninit(&mut self, len: usize) -> Self::Buf {
        (**self).alloc_buf_uninit(len)
    }
    fn try_alloc_buf_uninit(&mut self, len: usize) -> Option<Self::Buf> {
        (**self).try_alloc_buf_uninit(len)
    }
    fn try_alloc_io_uninit(&mut self, len: usize) -> Option<Self::Buf> {
        (**self).try_alloc_io_uninit(len)
    }
    fn try_alloc_staging(&mut self, len: usize) -> Result<Self::Buf, Option<u64>> {
        (**self).try_alloc_staging(len)
    }
    fn recycles_io_bufs(&self) -> bool {
        (**self).recycles_io_bufs()
    }
    fn io_buf_release_epoch(&self) -> Option<u64> {
        (**self).io_buf_release_epoch()
    }
    fn release_pooled(&mut self) {
        (**self).release_pooled()
    }
    fn ram_reads(&self) -> bool {
        (**self).ram_reads()
    }
    fn alloc_buf_ram_uninit(&mut self, len: usize) -> Self::Buf {
        (**self).alloc_buf_ram_uninit(len)
    }
    fn trim_ram(&mut self, consumer: u32, budget: u64) {
        (**self).trim_ram(consumer, budget)
    }
    fn view_buf(&mut self, data: &bytes::Bytes) -> Option<Self::Buf> {
        (**self).view_buf(data)
    }
    fn queue_space(&self) -> usize {
        (**self).queue_space()
    }
    fn queue_depth(&self) -> usize {
        (**self).queue_depth()
    }
    fn in_flight(&self) -> usize {
        (**self).in_flight()
    }
    fn oldest_in_flight(&self) -> Option<OldestIo> {
        (**self).oldest_in_flight()
    }
    fn submit_write(&mut self, lba: u64, buf: Self::Buf, tag: u64) -> Submit<Self::Buf> {
        (**self).submit_write(lba, buf, tag)
    }
    fn submit_read(&mut self, lba: u64, buf: Self::Buf, tag: u64) -> Submit<Self::Buf> {
        (**self).submit_read(lba, buf, tag)
    }
    fn submits_at_flush(&self) -> bool {
        (**self).submits_at_flush()
    }
    fn issue(&mut self) {
        (**self).issue()
    }
    fn wait_hint(&mut self) -> Option<std::time::Duration> {
        (**self).wait_hint()
    }
    fn wait_completion(&mut self, max: std::time::Duration) {
        (**self).wait_completion(max)
    }
    fn dealloc_limits(&self) -> DeallocLimits {
        (**self).dealloc_limits()
    }
    fn submit_deallocate(&mut self, ranges: &[(u64, u32)], tag: u64) -> Submit<Self::Buf> {
        (**self).submit_deallocate(ranges, tag)
    }
    fn deallocate_all(&mut self) -> Result<u64, String> {
        (**self).deallocate_all()
    }
    fn submit_write_zeroes(&mut self, lba: u64, nlba: u32, tag: u64) -> Submit<Self::Buf> {
        (**self).submit_write_zeroes(lba, nlba, tag)
    }
    fn poll(&mut self, now: Nanos, out: &mut Vec<Completion<Self::Buf>>) -> usize {
        (**self).poll(now, out)
    }
    fn next_deadline(&self) -> Option<Nanos> {
        (**self).next_deadline()
    }
    fn is_dead(&self) -> bool {
        (**self).is_dead()
    }
}

/// Bound of a queue teardown's drain (`Drop` of a device queue). The owner drained its IO before, so this only matters on
/// a hung device. It equals the Linux NVMe driver's default command timeout (`nvme_core.io_timeout`), by which a healthy
/// controller has completed or aborted every command. A command still in flight after it has its buffer leaked (never
/// freed under DMA) and a `WARNING TIMEOUT` line reported.
#[cfg(any(feature = "spdk", all(feature = "kernel", target_os = "linux")))]
pub(crate) const TEARDOWN_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// Teardown drain of a device queue: `reap` until `inflight` is 0 or [`TEARDOWN_WAIT`] passed. On the timeout the
/// `WARNING TIMEOUT` line is printed and `leak` forgets the buffers of the commands still in flight (the device may
/// still DMA into them). Returns whether the queue drained.
#[cfg(any(feature = "spdk", all(feature = "kernel", target_os = "linux")))]
pub(crate) fn drain_or_leak<Q>(
    q: &mut Q,
    inflight: impl Fn(&Q) -> usize,
    mut reap: impl FnMut(&mut Q),
    leak: impl FnOnce(&mut Q),
) -> bool {
    let t0 = std::time::Instant::now();
    while inflight(q) > 0 {
        if t0.elapsed() >= TEARDOWN_WAIT {
            eprintln!(
                "{}",
                deadline::timeout_line(
                    "nvme queue teardown",
                    TEARDOWN_WAIT,
                    &format!(
                        "{} commands in flight: their buffers are leaked",
                        inflight(q)
                    )
                )
            );
            leak(q);
            return false;
        }
        reap(q);
        std::hint::spin_loop();
    }
    true
}

/// Latched device failure (failed submit ring or qpair, a completion for a slot that holds no command): tripped once,
/// loud once, never cleared. [`BlockDev::is_dead`] reads it.
#[cfg(any(feature = "spdk", all(feature = "kernel", target_os = "linux")))]
#[derive(Debug, Default)]
pub(crate) struct DeadLatch(bool);

#[cfg(any(feature = "spdk", all(feature = "kernel", target_os = "linux")))]
impl DeadLatch {
    /// Latch dead; the first trip prints `ERROR <who>: <why>, device latched dead`.
    pub(crate) fn trip(&mut self, who: impl std::fmt::Display, why: std::fmt::Arguments) {
        if !self.0 {
            eprintln!("ERROR {who}: {why}, device latched dead");
        }
        self.0 = true;
    }

    /// A completion named a slot that holds no command: the slot table is out of sync with the device; never guess,
    /// fail-stop.
    pub(crate) fn empty_slot(&mut self, who: impl std::fmt::Display, slot: u32) {
        self.trip(who, format_args!("completion for empty slot {slot}"));
    }

    pub(crate) fn get(&self) -> bool {
        self.0
    }
}

/// Largest range one deallocate (DSM) command may carry: the range length field (NVMe NVM command set, Dataset
/// Management range, dword 1) is 32 bits of LBAs.
pub const DSM_MAX_LBAS: u64 = u32::MAX as u64;
/// Most ranges of one Dataset Management command (NR, 8 bits, zero-based).
pub const DSM_MAX_RANGES: u32 = 256;
/// Bytes of one Dataset Management range descriptor (context attributes, length, starting LBA).
pub const DSM_RANGE_BYTES: usize = 16;
/// Largest LBA count one NVMe command's NLB field can carry (16 bits, zero-based): write zeroes, and the passthrough
/// read/write of the kernel tier. Larger IO is split by the caller (the store works in [`Geometry::max_xfer_lbas`]).
pub const NLB_MAX: u32 = 65536;

/// What one runtime deallocate command of a queue may carry ([`BlockDev::dealloc_limits`], adr 0642).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DeallocLimits {
    /// Ranges per command; 0 = no runtime deallocate.
    pub max_ranges: u32,
    /// LBAs per range.
    pub range_lbas: u32,
    /// LBAs per command, all ranges together.
    pub max_lbas: u64,
    /// Deallocation granularity in LBAs (>= 1): ranges should start and end on its multiples; the device may ignore what
    /// it cannot deallocate whole.
    pub gran_lbas: u64,
    /// Command path for the startup line (`dsm`, `uring-discard`, ...), or `off(<why>)`.
    pub via: &'static str,
}

impl DeallocLimits {
    /// No runtime deallocate.
    pub const NONE: DeallocLimits = DeallocLimits {
        max_ranges: 0,
        range_lbas: 0,
        max_lbas: 0,
        gran_lbas: 1,
        via: "off(device)",
    };
    /// One NVMe Dataset Management command: [`DSM_MAX_RANGES`] ranges of at most [`DSM_MAX_LBAS`] each, granularity 1.
    pub const DSM: DeallocLimits = DeallocLimits {
        max_ranges: DSM_MAX_RANGES,
        range_lbas: u32::MAX,
        max_lbas: DSM_MAX_LBAS * DSM_MAX_RANGES as u64,
        gran_lbas: 1,
        via: "dsm",
    };

    /// One NVMe Dataset Management command under the controller's reported limits (`0` = none reported): ranges per
    /// command (DMRL), LBAs per range (DMRSL), LBAs per command (DMSL), deallocate granularity in LBAs.
    pub fn nvme(ranges: u32, range_lbas: u32, total_lbas: u64, gran_lbas: u64) -> DeallocLimits {
        let max_ranges = if ranges == 0 {
            DSM_MAX_RANGES
        } else {
            ranges.min(DSM_MAX_RANGES)
        };
        let range_lbas = if range_lbas == 0 {
            u32::MAX
        } else {
            range_lbas
        };
        let all = u64::from(range_lbas) * u64::from(max_ranges);
        DeallocLimits {
            max_ranges,
            range_lbas,
            max_lbas: if total_lbas == 0 {
                all
            } else {
                total_lbas.min(all)
            },
            gran_lbas: gran_lbas.max(1),
            via: "dsm",
        }
    }

    /// The same shape, off: `via` says why.
    pub fn off(why: &'static str) -> DeallocLimits {
        DeallocLimits {
            via: why,
            ..DeallocLimits::NONE
        }
    }

    pub fn is_on(&self) -> bool {
        self.max_ranges > 0
    }

    /// Ranges that fit one command: count, per-range length and total.
    pub fn check(&self, ranges: &[(u64, u32)]) -> Result<(), SubmitError> {
        if self.max_ranges == 0 {
            return Err(SubmitError::Unsupported);
        }
        if ranges.is_empty() || ranges.len() > self.max_ranges as usize {
            return Err(SubmitError::Invalid);
        }
        let mut total = 0u64;
        for &(_, n) in ranges {
            if n == 0 || n > self.range_lbas {
                return Err(SubmitError::Invalid);
            }
            total += u64::from(n);
        }
        if total > self.max_lbas {
            return Err(SubmitError::Invalid);
        }
        Ok(())
    }
}

/// Dataset Management range list (deallocate): 16 bytes per range (context attributes 0, length, starting LBA) into
/// `out` (at least `ranges.len() * 16` bytes).
pub fn dsm_ranges_into(ranges: &[(u64, u32)], out: &mut [u8]) {
    for (i, &(lba, nlba)) in ranges.iter().enumerate() {
        let d = &mut out[i * DSM_RANGE_BYTES..(i + 1) * DSM_RANGE_BYTES];
        d[0..4].fill(0);
        d[4..8].copy_from_slice(&nlba.to_le_bytes());
        d[8..16].copy_from_slice(&lba.to_le_bytes());
    }
}

/// Split `[0, lba_count)` into `(lba, nlba)` deallocate ranges of at most `max` LBAs (clamped to `1..=`[`DSM_MAX_LBAS`]).
pub fn dsm_chunks(lba_count: u64, max: u64) -> impl Iterator<Item = (u64, u32)> {
    let max = max.clamp(1, DSM_MAX_LBAS);
    (0..lba_count.div_ceil(max)).map(move |i| {
        let lba = i * max;
        (lba, (lba_count - lba).min(max) as u32)
    })
}

/// Largest single-range deallocate one command of `l` carries, rounded down to the deallocate granularity
/// ([`DSM_MAX_LBAS`] when `l` reports no limit).
fn dsm_chunk_lbas(l: &DeallocLimits) -> u64 {
    if !l.is_on() {
        return DSM_MAX_LBAS;
    }
    let max = u64::from(l.range_lbas).min(l.max_lbas).min(DSM_MAX_LBAS);
    if max >= l.gran_lbas {
        max / l.gran_lbas * l.gran_lbas
    } else {
        max
    }
}

/// [`BlockDev::deallocate_all`] by DSM deallocate: one range per command, sized to the device's
/// [`BlockDev::dealloc_limits`] (per-range and per-command LBAs, granularity; e.g. the queue's discard_max_hw_bytes on
/// the kernel tier), kept outstanding up to the queue depth. A device without deallocate or any failed range is an
/// error. Returns the number of LBAs deallocated.
pub fn dsm_deallocate_all<D: BlockDev + ?Sized>(dev: &mut D) -> Result<u64, String> {
    dsm_deallocate_all_within(dev, DEALLOCATE_ALL_WAIT)
}

/// Bound of the wait for the next completion of a whole-namespace deallocate (mkfs, setup only). A device that stops
/// completing fails the format with a loud `WARNING TIMEOUT` instead of hanging it; a healthy controller has finished every command well before the Linux NVMe
/// driver's command timeout, which bounds a command that hangs it.
const DEALLOCATE_ALL_WAIT: std::time::Duration = std::time::Duration::from_secs(30);

/// [`dsm_deallocate_all`] with an explicit drain bound (unit tests use a short one). The progress clock of that bound
/// is the wall clock here; a test that needs an exact timeline injects its own through [`dsm_deallocate_all_clocked`].
fn dsm_deallocate_all_within<D: BlockDev + ?Sized>(
    dev: &mut D,
    wait: std::time::Duration,
) -> Result<u64, String> {
    let started = std::time::Instant::now();
    dsm_deallocate_all_clocked(dev, wait, || started.elapsed())
}

/// [`dsm_deallocate_all_within`] with the progress clock injected: `since` is the time since the drain started, read
/// once per loop step — the live path passes the wall clock ([`dsm_deallocate_all_within`]); the bounds test injects
/// a fake one that steps a fixed slice per read, because its timeline ("longer than the bound in total, never the
/// bound without a completion") is exact only on a clock the machine's load cannot stretch: the loop used to read the
/// wall clock while the test's device paced itself on real sleeps, and a sleep stretched past the bound by the
/// parallel test load failed a drain the device was making progress on (the test passed alone).
fn dsm_deallocate_all_clocked<D: BlockDev + ?Sized>(
    dev: &mut D,
    wait: std::time::Duration,
    mut since: impl FnMut() -> std::time::Duration,
) -> Result<u64, String> {
    let g = dev.geometry();
    if !g.dealloc {
        return Err("device does not support deallocate".into());
    }
    let mut chunks = dsm_chunks(g.lba_count, dsm_chunk_lbas(&dev.dealloc_limits())).peekable();
    let mut out = Vec::new();
    let mut inflight = 0usize;
    // a simulated device completes at its own clock: poll at its next deadline so the queue progresses
    let mut now = 0;
    // the bound is on progress, not on the whole drain: a large namespace may take longer than `wait` in total
    let mut last = since();
    while chunks.peek().is_some() || inflight > 0 {
        while let Some(&(lba, nlba)) = chunks.peek() {
            if dev.queue_space() == 0 {
                break;
            }
            dev.submit_deallocate(&[(lba, nlba)], lba)
                .map_err(|e| format!("deallocate lba {lba} +{nlba}: {:?}", e.err))?;
            chunks.next();
            inflight += 1;
        }
        if let Some(d) = dev.next_deadline() {
            now = now.max(d);
        }
        out.clear();
        dev.poll(now, &mut out);
        // one clock read per loop step: the time of this poll, for the progress reset, the bound and the wait's
        // budget alike
        let t = since();
        if !out.is_empty() {
            last = t;
        } else if t.saturating_sub(last) >= wait {
            eprintln!(
                "{}",
                deadline::timeout_line(
                    "deallocate-all",
                    wait,
                    &format!("{inflight} deallocate commands in flight, device stopped completing")
                )
            );
            return Err(format!(
                "deallocate-all did not complete: no completion within {}s, {inflight} commands in flight",
                wait.as_secs_f64()
            ));
        } else {
            // nothing completed this pass: give the core to the device instead of polling again at once, bounded by
            // what is left of the same progress budget (so the bound above still fires at the same point)
            dev.wait_completion(wait.saturating_sub(t.saturating_sub(last)));
        }
        for c in out.drain(..) {
            inflight -= 1;
            c.result
                .map_err(|e| format!("deallocate lba {}: {e:?}", c.tag))?;
        }
    }
    Ok(g.lba_count)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_text_decodes_layout() {
        // sct 2 (media), sc 0x81, error bit 16, DNR bit 17
        assert_eq!(
            status_text(0x10000 | 0x20000 | (2 << 8) | 0x81, 17),
            "nvme status raw=0x30281 sct=2 sc=129 dnr=1"
        );
        assert!(status_text(0x10000 | 0x0007, 17).ends_with("dnr=0"));
    }

    fn geo(vwc: bool) -> Geometry {
        Geometry {
            lba_size: 4096,
            lba_count: 1,
            iu_bytes: 0,
            nows_bytes: 0,
            awupf_lbas: 1,
            awun_lbas: 1,
            vwc,
            cache_attested: true,
            max_xfer_lbas: 1,
            dealloc: true,
            write_zeroes: true,
        }
    }

    #[test]
    fn volatile_cache_forces_fua_on_writes() {
        assert_eq!(write_io_flags(&geo(true)), 1 << 30);
        assert_eq!(
            write_io_flags(&geo(false)),
            0,
            "PLP device: no flag, no cost"
        );
    }

    #[test]
    fn the_oldest_in_flight_command_reports_its_age() {
        // NVME-5: the age is `now - issued` on the device's clock, and the queue's oldest issued command wins.
        let stamps = [
            (0u64, Op::Read, 7u64),
            (900, Op::Write, 4096),
            (300, Op::Read, 8),
        ];
        let o = oldest_in_flight(2, 1_000, stamps.into_iter()).unwrap();
        assert_eq!(
            (o.queue, o.op, o.lba, o.age_ns, o.issued_ns),
            (2, Op::Read, 8, 700, 300)
        );
        // a command queued but not issued yet (stamp 0) is skipped, and an empty queue reports nothing
        assert_eq!(oldest_in_flight(0, 5, [(0, Op::Read, 1)].into_iter()), None);
        assert_eq!(oldest_in_flight(0, 5, std::iter::empty()), None);
    }

    #[test]
    fn a_device_without_issue_times_reports_no_oldest_command() {
        let dev = ClockDev {
            geo: geo(false),
            inflight: Vec::new(),
            now: 0,
            completes: true,
            chunk: None,
            poll_sleep: std::time::Duration::ZERO,
            polls: 0,
            blocks: false,
            waits: 0,
        };
        assert_eq!(dev.oldest_in_flight(), None);
    }

    #[test]
    fn dsm_chunks_cover_range_at_the_32_bit_limit() {
        let m = DSM_MAX_LBAS;
        assert_eq!(dsm_chunks(0, m).count(), 0);
        assert_eq!(dsm_chunks(10, m).collect::<Vec<_>>(), [(0, 10)]);
        assert_eq!(dsm_chunks(m, m).collect::<Vec<_>>(), [(0, u32::MAX)]);
        assert_eq!(
            dsm_chunks(m + 1, u64::MAX).collect::<Vec<_>>(),
            [(0, u32::MAX), (m, 1)]
        );
        // five full chunks + a tail: contiguous, no gap, no overlap
        let n = 5 * m + 7;
        let v: Vec<_> = dsm_chunks(n, m).collect();
        assert_eq!(v.len(), 6);
        let mut next = 0;
        for (l, c) in v {
            assert_eq!(l, next);
            next += u64::from(c);
        }
        assert_eq!(next, n);
    }

    #[test]
    fn whole_device_chunks_fit_the_device_limits() {
        // PM1743 15.36 TB on the kernel tier: discard_max_hw_bytes 2^41 - 4096, 256 segments, granularity 32 MiB,
        // 4 KiB LBA; one 2^32-1 LBA range was rejected as Invalid by the limit check (croit-flashstore-tool prepare, 2026-11-03)
        let hw = ((1u64 << 41) - 4096) / 4096;
        let l = DeallocLimits::nvme(256, hw as u32, hw, 8192);
        let n = 3_750_232_064u64;
        let v: Vec<_> = dsm_chunks(n, dsm_chunk_lbas(&l)).collect();
        assert!(v.iter().all(|&(_, c)| l.check(&[(0, c)]).is_ok()));
        assert!(
            v.iter().all(|&(lba, _)| lba % 8192 == 0),
            "every range starts on the granularity"
        );
        assert_eq!(v.len(), 7);
        assert_eq!(v.iter().map(|&(_, c)| u64::from(c)).sum::<u64>(), n);
        // granularity rounds the chunk down, no limit = the 32-bit range maximum
        assert_eq!(dsm_chunk_lbas(&DeallocLimits::nvme(1, 1000, 1000, 64)), 960);
        assert_eq!(dsm_chunk_lbas(&DeallocLimits::DSM), DSM_MAX_LBAS);
        assert_eq!(dsm_chunk_lbas(&DeallocLimits::NONE), DSM_MAX_LBAS);
    }

    #[test]
    fn status_decode_is_one_policy() {
        assert_eq!(nvme_status_err(0x0281), IoError::Media);
        // the whole sct 2 group that names unreadable / unusable stored data is media damage
        for sc in 0x82..=0x84 {
            assert_eq!(nvme_status_err(0x0200 | sc), IoError::Media, "sc {sc:#x}");
        }
        assert_eq!(nvme_status_err(0x0287), IoError::Media, "deallocated block");
        assert_eq!(
            nvme_status_err(0x0288),
            IoError::Media,
            "end-to-end storage tag check"
        );
        // a locked range / access refusal is not damaged data: a key/access problem, classified apart at the boot
        assert_eq!(nvme_status_err(0x0286), IoError::AccessDenied);
        // write fault and every other sct 2 status are a device fault, not damage (restart, never a permanent stop)
        assert_eq!(nvme_status_err(0x0280), IoError::Status(0x0280));
        assert_eq!(nvme_status_err(0x0285), IoError::Status(0x0285));
        assert_eq!(nvme_status_err(0x0007), IoError::Aborted);
        assert_eq!(
            nvme_status_err(0x0008),
            IoError::Aborted,
            "aborted by SQ deletion"
        );
        assert_eq!(nvme_status_err(0x0107), IoError::Status(0x0107));
        assert_eq!(nvme_status_err(0x0002), IoError::Status(2));
    }

    #[test]
    fn errno_mapping_keeps_fs_errors_apart_from_media() {
        assert_eq!(errno_err(libc::ENOSPC), IoError::Errno(libc::ENOSPC));
        assert_eq!(errno_err(libc::EDQUOT), IoError::Errno(libc::EDQUOT));
        assert_eq!(errno_err(libc::EIO), IoError::Errno(libc::EIO));
        assert_eq!(errno_err(libc::EILSEQ), IoError::Media);
        assert_eq!(errno_err(libc::ETIMEDOUT), IoError::Aborted);
    }

    #[test]
    fn submit_errno_separates_shape_from_a_dead_queue() {
        assert_eq!(submit_errno(-12), SubmitError::QueueFull);
        assert_eq!(submit_errno(-22), SubmitError::Invalid);
        assert_eq!(submit_errno(-5), SubmitError::Dead);
    }

    #[test]
    fn check_io_enforces_the_one_shape_every_backend_shares() {
        let mut g = geo(false);
        g.lba_count = 16;
        g.max_xfer_lbas = 4;
        assert_eq!(g.check_io(0, 4), Ok(()));
        assert_eq!(g.check_io(12, 4), Ok(()));
        assert_eq!(g.check_io(13, 4), Err(SubmitError::OutOfRange));
        assert_eq!(g.check_io(0, 0), Err(SubmitError::Invalid));
        assert_eq!(
            g.check_io(0, 5),
            Err(SubmitError::Invalid),
            "above max_xfer_lbas"
        );
    }

    /// A device that completes only when the polled clock reaches a command's simulated deadline (the shape of the store's
    /// `SimDev`), and that can be told to never complete at all.
    struct ClockDev {
        geo: Geometry,
        inflight: Vec<(u64, u64)>,
        now: u64,
        completes: bool,
        /// LBAs per deallocate command (`None` = one DSM command covers the namespace).
        chunk: Option<u32>,
        /// Wall time each poll takes; non-zero = a slow but healthy device whose every other poll finds nothing.
        poll_sleep: std::time::Duration,
        polls: u32,
        /// Completions become available only through `wait_completion` (`poll` alone never reaches a deadline: a device
        /// with no virtual clock of its own).
        blocks: bool,
        /// `wait_completion` calls.
        waits: u32,
    }

    impl BlockDev for ClockDev {
        type Buf = Vec<u8>;
        fn geometry(&self) -> Geometry {
            self.geo
        }
        fn alloc_buf(&mut self, len: usize) -> Vec<u8> {
            vec![0; len]
        }
        fn queue_space(&self) -> usize {
            8 - self.inflight.len()
        }
        fn queue_depth(&self) -> usize {
            8
        }
        fn submit_write(&mut self, _lba: u64, buf: Vec<u8>, _tag: u64) -> Submit<Vec<u8>> {
            Err(Rejected::new(SubmitError::Unsupported, Some(buf)))
        }
        fn submit_read(&mut self, _lba: u64, buf: Vec<u8>, _tag: u64) -> Submit<Vec<u8>> {
            Err(Rejected::new(SubmitError::Unsupported, Some(buf)))
        }
        fn dealloc_limits(&self) -> DeallocLimits {
            match self.chunk {
                None => DeallocLimits::DSM,
                Some(n) => DeallocLimits {
                    max_ranges: 1,
                    range_lbas: n,
                    max_lbas: u64::from(n),
                    gran_lbas: 1,
                    via: "test",
                },
            }
        }
        fn submit_deallocate(&mut self, ranges: &[(u64, u32)], tag: u64) -> Submit<Vec<u8>> {
            let lba = ranges[0].0;
            self.inflight.push((tag, lba + 100));
            Ok(())
        }
        fn submit_write_zeroes(&mut self, _lba: u64, _nlba: u32, _tag: u64) -> Submit<Vec<u8>> {
            Err(Rejected::new(SubmitError::Unsupported, None))
        }
        fn poll(&mut self, now: Nanos, out: &mut Vec<Completion<Vec<u8>>>) -> usize {
            self.now = self.now.max(now);
            self.polls += 1;
            if !self.poll_sleep.is_zero() {
                std::thread::sleep(self.poll_sleep);
                if self.polls.is_multiple_of(2) {
                    return 0;
                }
            }
            let due = if self.completes { self.now } else { 0 };
            let n0 = out.len();
            self.inflight.retain(|&(tag, deadline)| {
                if deadline <= due {
                    out.push(Completion {
                        tag,
                        op: Op::Deallocate,
                        lba: 0,
                        result: Ok(()),
                        buf: None,
                        latency_ns: 0,
                        device_latency_ns: 0,
                    });
                    false
                } else {
                    true
                }
            });
            out.len() - n0
        }
        fn next_deadline(&self) -> Option<Nanos> {
            if self.blocks {
                return None; // no clock of its own: only the wait lets this device complete
            }
            self.inflight.iter().map(|&(_, d)| d).min()
        }
        fn wait_completion(&mut self, _max: std::time::Duration) {
            self.waits += 1;
            if self.blocks
                && let Some(d) = self.inflight.iter().map(|&(_, d)| d).min()
            {
                // the blocking wait is what lets the device reach its next completion
                self.now = self.now.max(d);
            }
        }
    }

    /// Run `f` on a worker thread: a hang fails the test instead of wedging the suite (the pre-fix behaviour).
    fn within<T: Send + 'static>(
        wait: std::time::Duration,
        f: impl FnOnce() -> T + Send + 'static,
    ) -> T {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(f());
        });
        rx.recv_timeout(wait)
            .unwrap_or_else(|_| panic!("no result within {wait:?}"))
    }

    #[test]
    fn deallocate_all_drives_a_virtual_clock() {
        let mut d = ClockDev {
            geo: geo(true),
            inflight: Vec::new(),
            now: 0,
            completes: true,
            chunk: None,
            poll_sleep: std::time::Duration::ZERO,
            polls: 0,
            blocks: false,
            waits: 0,
        };
        d.geo.lba_count = 4096;
        let n = within(std::time::Duration::from_secs(10), move || {
            dsm_deallocate_all(&mut d)
        });
        assert_eq!(n, Ok(4096));
    }

    #[test]
    fn deallocate_all_times_out_on_a_device_that_stops_completing() {
        let mut d = ClockDev {
            geo: geo(true),
            inflight: Vec::new(),
            now: 0,
            completes: false,
            chunk: None,
            poll_sleep: std::time::Duration::ZERO,
            polls: 0,
            blocks: false,
            waits: 0,
        };
        d.geo.lba_count = 4096;
        let e = within(std::time::Duration::from_secs(10), move || {
            dsm_deallocate_all_within(&mut d, std::time::Duration::from_millis(50)).unwrap_err()
        });
        assert!(e.contains("did not complete"), "{e}");
    }

    #[test]
    fn deallocate_all_bounds_progress_not_the_whole_drain() {
        // 8 commands completing one per second poll, every poll takes 20 ms: ~320 ms in total, longer than the 50 ms bound,
        // yet the device never stalls for 50 ms
        let mut d = ClockDev {
            geo: geo(true),
            inflight: Vec::new(),
            now: 0,
            completes: true,
            chunk: Some(512),
            poll_sleep: std::time::Duration::from_millis(20),
            polls: 0,
            blocks: false,
            waits: 0,
        };
        d.geo.lba_count = 4096;
        // the bound's clock is the injected one: one read per loop step, 40 ms per read (the two 20 ms polls between
        // two completions), so the drain spans 640 ms of it (16 reads: the initial one and one per step) — longer
        // than the 50 ms bound — while the gap the bound checks is one 40 ms step since the last completion, never
        // 50 ms. The sleeps only make the slow device real in wall time; the wall clock the live path reads would
        // stretch them under the parallel test load past the bound and fail a drain that keeps completing — the
        // injected clock cannot be stretched.
        let mut t = std::time::Duration::ZERO;
        let n = within(std::time::Duration::from_secs(10), move || {
            dsm_deallocate_all_clocked(&mut d, std::time::Duration::from_millis(50), || {
                t += std::time::Duration::from_millis(40);
                t
            })
        });
        assert_eq!(n, Ok(4096));
    }

    #[test]
    fn deallocate_all_waits_for_a_completion_instead_of_polling_again() {
        // NVME-6: a device whose completions only arrive while the caller blocks (`wait_completion`) must not be polled
        // in a spin. Every command costs one poll that finds nothing (the wait that follows takes the core off the CPU)
        // and one poll that takes the completion, so the poll count stays at two per command; without the wait the loop
        // polls the same device until the 2 s bound and returns the timeout error.
        let mut d = ClockDev {
            geo: geo(true),
            inflight: Vec::new(),
            now: 0,
            completes: true,
            chunk: Some(512), // 4096 LBAs = 8 commands
            poll_sleep: std::time::Duration::ZERO,
            polls: 0,
            blocks: true,
            waits: 0,
        };
        d.geo.lba_count = 4096;
        let (n, polls, waits, inflight) = within(std::time::Duration::from_secs(10), move || {
            let n = dsm_deallocate_all_within(&mut d, std::time::Duration::from_secs(2));
            (n, d.polls, d.waits, d.inflight.len())
        });
        assert_eq!(n, Ok(4096));
        assert_eq!(inflight, 0, "every completion consumed");
        assert!(waits > 0, "the loop waited for a completion");
        assert!(polls <= 16, "two polls per command at most, got {polls}");
    }
}

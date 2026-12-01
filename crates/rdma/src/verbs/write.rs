// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Signalled host RDMA WRITE on the existing RC SQ. The remote grant is supplied by the caller.
use super::{
    Core, Device, ReadReceipt, RetirementKind, RetirementRecord, WindowDescriptor, ZcMem, ffi,
    post_failure, wr_id,
};
use crate::completion::{self, Marker};
use crate::memory::MemoryRange;
use crate::ring::NO_SLOT;
use bytes::Bytes;
use std::sync::{
    Arc,
    atomic::{AtomicU8, Ordering},
};
use std::{cell::Cell, fmt, io};

/// WRITE sources kept for the rest of the process by an uncertain teardown of their QP.
pub fn quarantined_write_sources() -> u64 {
    completion::QUARANTINED_WRITE_SOURCES.load(Ordering::Relaxed)
}

/// A checked remote address and opaque provider key. Construction requires a live peer grant.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RemoteWriteTarget {
    range: MemoryRange,
    rkey: u32,
}

impl RemoteWriteTarget {
    /// # Safety
    /// The caller must obtain `rkey` and `range` from the authenticated peer for the same RC
    /// connection and attempt, and keep that grant live until WRITE completion or QP retirement.
    /// Numeric bounds alone do not establish that the remote memory is registered or authorized.
    pub unsafe fn from_raw_parts(address: u64, length: u64, rkey: u32) -> io::Result<Self> {
        Ok(Self {
            range: MemoryRange::new(address, length)?,
            rkey,
        })
    }

    pub fn range(self) -> MemoryRange {
        self.range
    }

    /// A checked portion of the same peer grant; the provider key stays opaque.
    pub fn subrange(self, offset: u64, length: u64) -> io::Result<Self> {
        Ok(Self {
            range: self.range.subrange(offset, length)?,
            rkey: self.rkey,
        })
    }
}

/// Registration rejection returns the exact immutable input without publishing an MR.
#[derive(Debug)]
pub struct WriteSourceRegistrationError {
    pub error: io::Error,
    pub data: Bytes,
}

/// Preflight rejection returns every original piece before any WRITE has been posted.
#[derive(Debug)]
pub struct WriteSourcesRegistrationError {
    pub error: io::Error,
    pub parts: Vec<Bytes>,
}

/// The registration that holds `data` exactly, or `None` when the piece must be staged through the send
/// arena (no payload heap in this process, or the bytes lie outside the registration).
fn piece_registration(registration: &Option<Arc<ZcMem>>, data: &Bytes) -> Option<Arc<ZcMem>> {
    let registration = registration.as_ref()?;
    registration
        .lkey(data.as_ptr() as u64, data.len())
        .map(|_| Arc::clone(registration))
}

/// Whether both owners name the same registration (`None` = both are staged).
fn same_registration(a: &Option<Arc<ZcMem>>, b: &Option<Arc<ZcMem>>) -> bool {
    match (a, b) {
        (Some(a), Some(b)) => Arc::ptr_eq(a, b),
        (None, None) => true,
        _ => false,
    }
}

/// Immutable owned host bytes and their local-only MR. Construction is a control-thread operation.
pub struct WriteSource {
    /// Registration the bytes lie in; `None` = they are staged in a send-arena slot when posted.
    registration: Option<Arc<ZcMem>>,
    /// Staging slot owned by this source until the WRITE is recorded on the SQ.
    slot: Option<u32>,
    data: Bytes,
    range: MemoryRange,
    completion: Arc<AtomicU8>,
}

impl fmt::Debug for WriteSource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WriteSource")
            .field("range", &self.range)
            .finish_non_exhaustive()
    }
}

impl WriteSource {
    /// Register immutable host storage once; moving this handle never moves its allocation.
    pub fn register(dev: &Arc<Device>, data: Bytes) -> Result<Self, WriteSourceRegistrationError> {
        let range = match MemoryRange::new(data.as_ptr() as u64, data.len() as u64) {
            Ok(range) => range,
            Err(error) => {
                return Err(WriteSourceRegistrationError {
                    error: error.into(),
                    data,
                });
            }
        };
        let registration = match ZcMem::register_owned(dev, data.clone()) {
            Ok(registration) => registration,
            Err(error) => return Err(WriteSourceRegistrationError { error, data }),
        };
        Ok(Self {
            registration: Some(registration),
            slot: None,
            data,
            range,
            completion: Arc::new(AtomicU8::new(completion::IDLE)),
        })
    }

    pub fn range(&self) -> MemoryRange {
        self.range
    }

    pub fn data(&self) -> &[u8] {
        &self.data
    }

    fn take_stage(&mut self) -> Option<u32> {
        let slot = self.slot.take()?;
        self.range = MemoryRange::new(self.data.as_ptr() as u64, self.data.len() as u64)
            .expect("staged source has a valid payload range");
        Some(slot)
    }
}

/// No WRITE was accepted; the source is still owned by the caller.
#[derive(Debug)]
pub struct WritePostError {
    pub error: io::Error,
    pub source: WriteSource,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WriteState {
    Pending,
    Complete,
    Failed,
}

/// One posted WRITE. Completion proves local provider retirement, not remote application acceptance or integrity.
/// Dropping the handle frees nothing: the CQ marker owns the exact payload block and the registration
/// ([`crate::completion::Marker`]) and releases them with the successful completion, or keeps them in the QP's retained
/// set until its destroy is proven.
#[derive(Debug)]
pub struct WriteHandle {
    source: Option<WriteSource>,
}

impl WriteHandle {
    fn data(&self) -> &[u8] {
        self.source.as_ref().expect("write owns source").data()
    }
    pub fn state(&self) -> WriteState {
        match self
            .source
            .as_ref()
            .expect("write owns source")
            .completion
            .load(Ordering::Acquire)
        {
            completion::WRITE_PENDING => WriteState::Pending,
            completion::WRITE_DONE => WriteState::Complete,
            _ => WriteState::Failed,
        }
    }

    /// Return the source after successful CQ retirement. A recovered staged source refers to its original payload
    /// and must be staged again before posting.
    pub fn into_source(mut self) -> Result<WriteSource, Self> {
        if self.state() == WriteState::Complete {
            Ok(self.source.take().expect("completed write owns source"))
        } else {
            Err(self)
        }
    }
}

/// Ordered WRITEs for one placed READ on an authenticated RC connection. Consuming this owner
/// before a terminal reply prevents a later WRITE from following that reply.
#[derive(Debug)]
pub struct PlacedReadWrite {
    descriptor: WindowDescriptor,
    qpn: u32,
    writes: Vec<WriteHandle>,
    retired_prefix: Cell<usize>,
    accepted: usize,
    pieces: usize,
    written_len: u64,
    cancelled: bool,
    faulted: bool,
}

impl PlacedReadWrite {
    /// The caller validates the descriptor's live attempt, peer identity, negotiated placement
    /// and matching RC QP before constructing this owner.
    pub fn new(descriptor: WindowDescriptor, qpn: u32) -> Self {
        Self {
            descriptor,
            qpn,
            writes: Vec::new(),
            retired_prefix: Cell::new(0),
            accepted: 0,
            pieces: 0,
            written_len: 0,
            cancelled: false,
            faulted: false,
        }
    }

    /// Post the next immutable source directly after previously accepted pieces. A queue-full
    /// refusal returns the source and leaves this attempt open for another posting attempt.
    ///
    /// # Safety
    /// The caller must have authenticated the descriptor on this live QP and must retain the
    /// peer's grant until a terminal reply or QP retirement. A numeric descriptor alone is not
    /// proof that its address and key are authorized.
    pub unsafe fn post(
        &mut self,
        core: &mut Core,
        source: WriteSource,
    ) -> Result<(), WritePostError> {
        if self.cancelled
            || self.faulted
            || self.accepted != self.pieces
            || self.writes.len() != self.accepted
        {
            return Err(WritePostError {
                error: io::ErrorKind::InvalidInput.into(),
                source,
            });
        }
        let range = source.range();
        let target_range = match self
            .descriptor
            .range
            .subrange(self.written_len, range.length())
        {
            Ok(range) => range,
            Err(error) => {
                return Err(WritePostError {
                    error: error.into(),
                    source,
                });
            }
        };
        if let Err(error) = self.writes.try_reserve(1) {
            return Err(WritePostError {
                error: io::Error::other(error),
                source,
            });
        }
        // SAFETY: the caller established the live same-QP grant; this subrange stays within it.
        let target = match unsafe {
            RemoteWriteTarget::from_raw_parts(
                target_range.address(),
                target_range.length(),
                self.descriptor.rkey,
            )
        } {
            Ok(target) => target,
            Err(error) => return Err(WritePostError { error, source }),
        };
        match core.write(self.qpn, source, range, target) {
            Ok(write) => {
                self.writes.push(write);
                self.accepted += 1;
                self.pieces += 1;
                self.written_len += range.length();
            }
            Err(error) => {
                self.faulted = error.error.kind() != io::ErrorKind::WouldBlock;
                return Err(error);
            }
        }
        Ok(())
    }

    /// Prepare all source pieces before posting any WRITE. Reusing a terminal
    /// owner retains its metadata capacity and per-piece markers. The method
    /// touches descriptors only; it neither reads nor copies payloads. A piece
    /// outside the zero-copy registration (or any piece on a core without a
    /// registered payload heap) becomes slot-sized entries that [`Self::post_next`]
    /// stages, its original bytes staying the receipt's source.
    /// Rejection returns the original pieces before any RMA can begin.
    pub fn prepare(
        &mut self,
        core: &Core,
        descriptor: WindowDescriptor,
        qpn: u32,
        parts: Vec<Bytes>,
        expected_len: u64,
    ) -> Result<(), WriteSourcesRegistrationError> {
        if !self.cancelled || self.accepted != 0 {
            return Err(WriteSourcesRegistrationError {
                error: io::ErrorKind::InvalidInput.into(),
                parts,
            });
        }
        let registration =
            match core.preflight_write_parts(&parts, expected_len, descriptor.range.length()) {
                Ok(registration) => registration,
                Err(error) => return Err(WriteSourcesRegistrationError { error, parts }),
            };
        let chunk = core.stage_chunk();
        let entries: usize = parts
            .iter()
            .map(|data| match piece_registration(&registration, data) {
                Some(_) => 1,
                None => data.len().div_ceil(chunk),
            })
            .sum();
        if let Err(error) = self
            .writes
            .try_reserve(entries.saturating_sub(self.writes.len()))
        {
            return Err(WriteSourcesRegistrationError {
                error: io::Error::other(error),
                parts,
            });
        }
        let mut pieces = 0;
        for data in parts {
            match piece_registration(&registration, &data) {
                Some(registered) => {
                    // Preflight checked the address and length.
                    let range = MemoryRange::new(data.as_ptr() as u64, data.len() as u64)
                        .expect("preflight range");
                    self.set_source(pieces, data, range, Some(registered));
                    pieces += 1;
                }
                None => {
                    let mut off = 0;
                    while off < data.len() {
                        let end = (off + chunk).min(data.len());
                        let piece = data.slice(off..end);
                        let range = MemoryRange::new(piece.as_ptr() as u64, piece.len() as u64)
                            .expect("preflight range");
                        self.set_source(pieces, piece, range, None);
                        pieces += 1;
                        off = end;
                    }
                }
            }
        }
        self.descriptor = descriptor;
        self.qpn = qpn;
        self.pieces = pieces;
        self.cancelled = false;
        self.faulted = false;
        self.written_len = 0;
        self.retired_prefix.set(0);
        Ok(())
    }

    /// Fill entry `i` (reusing a recycled source slot) with one WRITE's immutable source.
    fn set_source(
        &mut self,
        i: usize,
        data: Bytes,
        range: MemoryRange,
        registration: Option<Arc<ZcMem>>,
    ) {
        if let Some(handle) = self.writes.get_mut(i) {
            let source = handle.source.as_mut().expect("reusable source slot");
            source.data = data;
            source.range = range;
            source.slot = None;
            if !same_registration(&source.registration, &registration) {
                source.registration = registration;
            }
        } else {
            self.writes.push(WriteHandle {
                source: Some(WriteSource {
                    registration,
                    slot: None,
                    data,
                    range,
                    completion: Arc::new(AtomicU8::new(completion::IDLE)),
                }),
            });
        }
    }

    /// Whether this owner still has unposted pieces. A completed prefix alone
    /// never qualifies as success while this returns true.
    pub fn has_pending(&self) -> bool {
        self.accepted < self.pieces
    }

    /// Post one prepared source. An SQ-full refusal leaves the piece ready to retry.
    ///
    /// # Safety
    /// The descriptor passed to `prepare` must be an authenticated grant for
    /// this live QP and remain owned until retirement of this attempt.
    pub unsafe fn post_next(&mut self, core: &mut Core) -> io::Result<()> {
        if self.cancelled || self.faulted || !self.has_pending() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let i = self.accepted;
        let mut source = self.writes[i].source.take().expect("unposted source");
        let range = if source.registration.is_some() {
            source.range()
        } else {
            // No registration covers these bytes (a core without a payload heap, or a piece outside it):
            // copy them into a free send-arena slot and post the WRITE from there. The slot returns with
            // the WRITE's completion (or the QP's drain), through the send-queue slot accounting.
            match core.stage(&source.data) {
                Ok(Some((slot, range))) => {
                    source.slot = Some(slot);
                    source.range = range;
                    range
                }
                // No free slot now: stay pending, the next pass retries after a WRITE retires.
                Ok(None) => {
                    self.writes[i].source = Some(source);
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                Err(error) => {
                    self.writes[i].source = Some(source);
                    return Err(error);
                }
            }
        };
        let target_range = self
            .descriptor
            .range
            .subrange(self.written_len, range.length())
            .expect("preflight extent");
        let target = RemoteWriteTarget {
            range: target_range,
            rkey: self.descriptor.rkey,
        };
        match core.write(self.qpn, source, range, target) {
            Ok(write) => {
                self.writes[i] = write;
                self.accepted += 1;
                self.written_len += range.length();
                Ok(())
            }
            Err(mut error) => {
                // Only a refusal before SQ recording returns a source that still owns a slot.
                if let Some(slot) = error.source.take_stage() {
                    core.release_stage(slot);
                }
                self.writes[i].source = Some(error.source);
                self.faulted = error.error.kind() != io::ErrorKind::WouldBlock;
                Err(error.error)
            }
        }
    }

    /// Encode a terminal successful receipt without consuming reusable metadata.
    pub fn receipt_verified(&self, block_crcs: &[u32]) -> io::Result<Vec<u8>> {
        let written = self.success_len().ok_or(io::ErrorKind::WouldBlock)?;
        ReadReceipt::encode(self.descriptor, written, block_crcs)
    }

    /// Return retired source slots to the owner cache. Provider registration and
    /// completion markers stay live; payload owners are released only after
    /// every accepted WRITE completed successfully. A fault cannot be recycled.
    pub fn recycle(&mut self) -> io::Result<()> {
        if self.faulted || matches!(self.state(), Some(WriteState::Pending | WriteState::Failed)) {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        for write in &mut self.writes[..self.pieces] {
            let source = write.source.as_mut().expect("retired source slot");
            source.data = Bytes::new();
            source.completion.store(completion::IDLE, Ordering::Release);
        }
        self.accepted = 0;
        self.pieces = 0;
        self.retired_prefix.set(0);
        self.written_len = 0;
        self.cancelled = true;
        Ok(())
    }

    /// Stop admission before any terminal proof. Pending WRs still need successful CQEs.
    pub fn cancel(&mut self) {
        self.cancelled = true;
    }

    pub fn state(&self) -> Option<WriteState> {
        let mut retired = self.retired_prefix.get();
        let mut state = (self.accepted != 0).then_some(WriteState::Complete);
        for (i, write) in self.writes[..self.accepted]
            .iter()
            .enumerate()
            .skip(retired)
        {
            match write.state() {
                WriteState::Failed => return Some(WriteState::Failed),
                WriteState::Pending => state = Some(WriteState::Pending),
                WriteState::Complete if i == retired => retired += 1,
                WriteState::Complete => {}
            }
        }
        // Complete is terminal for an individual WRITE; its marker cannot be
        // rebound while this handle owns it. Inspect each retired prefix once.
        self.retired_prefix.set(retired);
        state
    }

    fn success_len(&self) -> Option<usize> {
        if self.cancelled
            || self.faulted
            || self.accepted != self.pieces
            || matches!(self.state(), Some(WriteState::Pending | WriteState::Failed))
        {
            return None;
        }
        usize::try_from(self.written_len).ok()
    }

    /// Build the exact success receipt only after the WRITE CQE. The caller must send it as a
    /// successful MOSDOpReply on this same RC QP; this method cannot authenticate that frame.
    /// Rejection returns the owner unchanged, including a pending or failed WRITE. When the
    /// store has verified block CRCs, use [`Self::finish_success_verified`] to avoid this byte pass.
    pub fn finish_success(mut self) -> Result<(Vec<u8>, Vec<WriteHandle>), Self> {
        let Some(written_len) = self.success_len() else {
            return Err(self);
        };
        let Ok(receipt) = ReadReceipt::encode_parts(
            self.descriptor,
            written_len,
            self.writes.iter().map(WriteHandle::data),
        ) else {
            return Err(self);
        };
        self.writes.truncate(self.accepted);
        Ok((receipt, std::mem::take(&mut self.writes)))
    }

    /// Build the receipt from source-bound seed-0 CRCs already verified by the store, without
    /// rereading the payload. The slice covers the concatenated WRITE bytes on the logical
    /// 4096-byte grid, including a final partial block. A wrong count or an unfinished WRITE
    /// returns the entire owner unchanged. The client still verifies the placed bytes.
    pub fn finish_success_verified(
        mut self,
        block_crcs: &[u32],
    ) -> Result<(Vec<u8>, Vec<WriteHandle>), Self> {
        let Some(written_len) = self.success_len() else {
            return Err(self);
        };
        let Ok(receipt) = ReadReceipt::encode(self.descriptor, written_len, block_crcs) else {
            return Err(self);
        };
        self.writes.truncate(self.accepted);
        Ok((receipt, std::mem::take(&mut self.writes)))
    }

    /// Build an error/cancel retirement record only after every accepted WRITE completed.
    /// A failed CQE cannot prove peer retirement and must be handled by QP retirement/quarantine.
    pub fn finish_cancel(mut self) -> Result<(RetirementRecord, Vec<WriteHandle>), Self> {
        if !self.cancelled
            || self.faulted
            || matches!(self.state(), Some(WriteState::Pending | WriteState::Failed))
        {
            return Err(self);
        }
        self.writes.truncate(self.accepted);
        Ok((
            RetirementRecord {
                kind: RetirementKind::Retired,
                descriptor: self.descriptor,
            },
            std::mem::take(&mut self.writes),
        ))
    }
}

impl Core {
    /// Check the numeric shape of every piece and the exact reply length against the destination window,
    /// before the first WRITE. Returns the zero-copy registration the pieces may lie in (also the one
    /// [`Self::stage`] falls back from); pieces outside it are staged when they are posted, so this never
    /// rejects a piece for its address. No provider call, registration or WRITE occurs.
    fn preflight_write_parts(
        &self,
        parts: &[Bytes],
        expected_len: u64,
        capacity: u64,
    ) -> io::Result<Option<Arc<ZcMem>>> {
        let invalid = |what: std::fmt::Arguments<'_>| {
            io::Error::new(io::ErrorKind::InvalidInput, what.to_string())
        };
        if expected_len > capacity {
            return Err(invalid(format_args!(
                "{expected_len} reply bytes exceed the {capacity}-byte destination window"
            )));
        }
        if parts.is_empty() && expected_len == 0 {
            return Ok(None);
        }
        let registration = self
            .zc
            .as_ref()
            .map(|(registration, _)| Arc::clone(registration));
        let mut total = 0u64;
        for (i, data) in parts.iter().enumerate() {
            let range = MemoryRange::new(data.as_ptr() as u64, data.len() as u64)?;
            total = total
                .checked_add(range.length())
                .ok_or_else(|| invalid(format_args!("piece {i} length overflows the reply")))?;
            if total > capacity {
                return Err(invalid(format_args!(
                    "pieces reach {total} bytes, beyond the {capacity}-byte destination window"
                )));
            }
            if range.length() > u32::MAX as u64 {
                return Err(invalid(format_args!(
                    "piece {i} is {} bytes (one SGE holds at most {} bytes)",
                    range.length(),
                    u32::MAX
                )));
            }
        }
        if total != expected_len {
            return Err(invalid(format_args!(
                "source pieces total {total} bytes, reply length {expected_len}"
            )));
        }
        Ok(registration)
    }

    /// Bytes one send-arena slot holds: the largest piece [`Self::stage`] copies whole.
    fn stage_chunk(&self) -> usize {
        self.cfg.tx_slot as usize
    }

    /// True when `[addr, addr + len)` lies inside one slot of this core's registered send arena.
    fn send_arena_holds(&self, addr: u64, len: u64) -> bool {
        let slot = u64::from(self.cfg.tx_slot);
        let base = self.tx.addr(0);
        addr >= base
            && addr - base < slot * u64::from(self.cfg.tx_slots)
            && (addr - base) % slot + len <= slot
    }

    /// Copy `data` (at most [`Self::stage_chunk`] bytes) into a free send-arena slot and return the slot
    /// with its exact range. The source registration does not cover the piece (no payload heap in this
    /// process, or the bytes are not in it), and the HCA can only RMA from registered memory. `Ok(None)` =
    /// no free slot now: the caller stays pending and retries when a WRITE retires. Pieces are prepared
    /// slot-sized, so a larger one is a programming error, never a refusal.
    fn stage(&mut self, data: &[u8]) -> io::Result<Option<(u32, MemoryRange)>> {
        if data.is_empty() || data.len() > self.stage_chunk() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let Some(slot) = self.txq.claim() else {
            return Ok(None);
        };
        // SAFETY: a slot claimed from the pool is neither posted nor owned by the HCA.
        unsafe { self.tx.slice_mut(slot, data.len()) }.copy_from_slice(data);
        match MemoryRange::new(self.tx.addr(slot), data.len() as u64) {
            Ok(range) => Ok(Some((slot, range))),
            Err(_) => {
                self.txq.reclaim(&[slot]);
                Ok(None)
            }
        }
    }

    /// A staging slot whose WRITE was refused before any post goes back unused.
    fn release_stage(&mut self, slot: u32) {
        self.txq.reclaim(&[slot]);
    }

    /// Check every source piece against this core's registered payload arena, the exact
    /// reply length and the offered destination capacity before the first WRITE. Empty
    /// input represents a successful EOF only when the reply length is also zero.
    /// No provider registration or WRITE occurs. On rejection every original `Bytes` is returned
    /// in order, so the caller can use the ordinary SEND path while no RMA has begun.
    pub fn prepare_write_sources(
        &self,
        mut parts: Vec<Bytes>,
        expected_len: u64,
        capacity: u64,
    ) -> Result<Vec<WriteSource>, WriteSourcesRegistrationError> {
        let reject = |error, mut parts: Vec<Bytes>, sources: Vec<WriteSource>| {
            for (part, source) in parts.iter_mut().zip(sources) {
                *part = source.data;
            }
            Err(WriteSourcesRegistrationError { error, parts })
        };
        if expected_len > capacity {
            return reject(io::ErrorKind::InvalidInput.into(), parts, Vec::new());
        }
        if parts.is_empty() && expected_len == 0 {
            return Ok(Vec::new());
        }
        let Some((registration, _)) = &self.zc else {
            return reject(io::ErrorKind::Unsupported.into(), parts, Vec::new());
        };
        let mut sources = Vec::new();
        if let Err(error) = sources.try_reserve_exact(parts.len()) {
            return reject(io::Error::other(error), parts, sources);
        }
        let mut total = 0u64;
        for i in 0..parts.len() {
            let part = &parts[i];
            let range = match MemoryRange::new(part.as_ptr() as u64, part.len() as u64) {
                Ok(range) => range,
                Err(error) => return reject(error.into(), parts, sources),
            };
            total = match total.checked_add(range.length()) {
                Some(total) if total <= capacity && range.length() <= u32::MAX as u64 => total,
                _ => return reject(io::ErrorKind::InvalidInput.into(), parts, sources),
            };
            if registration
                .lkey(range.address(), range.length() as usize)
                .is_none()
            {
                return reject(io::ErrorKind::InvalidInput.into(), parts, sources);
            }
            sources.push(WriteSource {
                registration: Some(registration.clone()),
                slot: None,
                data: std::mem::take(&mut parts[i]),
                range,
                completion: Arc::new(AtomicU8::new(completion::IDLE)),
            });
        }
        if total != expected_len {
            return reject(io::ErrorKind::InvalidInput.into(), parts, sources);
        }
        Ok(sources)
    }

    /// Post one signalled WRITE on the same RC SQ as SEND and local window operations. Takes no SEND credit.
    /// Local admission refusal returns the unchanged source. The caller supplies an authenticated remote grant;
    /// this primitive does not send, parse or retire descriptors.
    pub fn write(
        &mut self,
        qpn: u32,
        mut source: WriteSource,
        source_range: MemoryRange,
        target: RemoteWriteTarget,
    ) -> Result<WriteHandle, WritePostError> {
        let reject = |error, source| Err(WritePostError { error, source });
        if !source
            .range
            .contains(source_range.address(), source_range.length())
            || source_range.length() != target.range.length()
            || source_range.length() > u32::MAX as u64
        {
            return reject(io::ErrorKind::InvalidInput.into(), source);
        }
        if self.broken.is_some() {
            return reject(io::ErrorKind::ConnectionAborted.into(), source);
        }
        // Read the arena identity before the connection borrow: a staged piece posts from this core's send arena.
        let arena = (
            self.tx.local_key(),
            self.send_arena_holds(source_range.address(), source_range.length()),
        );
        let Some(c) = self.conns.get_mut(&qpn) else {
            return reject(io::ErrorKind::NotConnected.into(), source);
        };
        // A registered source must belong to this QP's protection domain; a staged one already lies in this
        // core's send arena, which is registered on the same device.
        if let Some(registration) = &source.registration
            && !Arc::ptr_eq(&c.qp.dev, &registration._dev)
        {
            return reject(io::ErrorKind::InvalidInput.into(), source);
        }
        if c.faulted || !c.qp.connected.get() {
            return reject(io::ErrorKind::NotConnected.into(), source);
        }
        if c.tx.sq.full() {
            self.stats.tx_write_sq_stalls += 1;
            return reject(io::ErrorKind::WouldBlock.into(), source);
        }
        let lkey = match &source.registration {
            Some(registration) => {
                registration.lkey(source_range.address(), source_range.length() as usize)
            }
            // The staged piece lies in this core's send arena; its slot leaves the pool with this WRITE.
            None => (source.slot.is_some() && arena.1).then_some(arena.0),
        };
        let Some(lkey) = lkey else {
            return reject(io::ErrorKind::InvalidInput.into(), source);
        };
        // Transfer the slot to the SQ and restore the source's original payload range.
        let slot = source.take_stage().unwrap_or(NO_SLOT);
        let seq = c.tx.sq.push_signaled(slot);
        // SAFETY: exact owned immutable source range and same PD; caller obtained the live remote grant.
        let post = || unsafe {
            ffi::rv_post_write(
                c.qp.p,
                wr_id(c.epoch, seq),
                source_range.address(),
                source_range.length() as u32,
                lkey,
                target.range.address(),
                target.rkey,
            )
        };
        #[cfg(test)]
        let rc = self.write_post_error.take().unwrap_or_else(post);
        #[cfg(not(test))]
        let rc = post();
        self.stats.tx_doorbells += 1;
        self.stats.tx_write_doorbells += 1;
        if rc != 0 {
            c.fail();
            self.stats.faults += 1;
            self.post_failed.push(qpn);
            // A provider error is fatal, including EAGAIN.
            return reject(post_failure(rc), source);
        }
        self.stats.tx_write_wrs += 1;
        self.stats.tx_write_bytes += source_range.length();
        source
            .completion
            .store(completion::WRITE_PENDING, Ordering::Release);
        // The CQ marker owns what the HCA may still read: the exact payload block (the arena registration pins memory,
        // not the owner's lease) and the registration. A failed completion moves both into the QP's retained set, so a
        // dropped handle cannot free DMA backing; the success path releases them with the CQE. A staged WRITE's slot
        // goes back to the pool through the send-queue slot accounting of this WRITE.
        let hold: Option<Arc<dyn Send + Sync>> = source
            .registration
            .clone()
            .map(|registration| registration as Arc<dyn Send + Sync>);
        let payload = source.data.clone();
        let sink = Arc::downgrade(&c.qp.retained().writes);
        c.tx.sq.mark(Marker {
            state: source.completion.clone(),
            ready: completion::WRITE_DONE,
            retire_qp: None,
            source: hold,
            data: Some(payload),
            sink: Some(sink),
        });
        #[cfg(feature = "fault-inject")]
        if crate::fault::take_write_qp_err() {
            let result = c.qp.to_err();
            crate::fault::record_write_qp_err(result.is_ok());
            diag::diag!("rdma: fault-inject: accepted WRITE seq={seq} QP={qpn} to ERR: {result:?}");
            // Preserve all NIC access owners. Even a WRITE that wins the ERR
            // race must not yield an ordinary successful placement receipt.
            c.fail();
            self.stats.faults += 1;
            self.post_failed.push(qpn);
        }
        Ok(WriteHandle {
            source: Some(source),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::verbs::WindowAttempt;

    fn t3_device() -> Arc<Device> {
        let ip = std::env::var("FLASHSTORE_TEST_RDMA_ADDR")
            .expect("FLASHSTORE_TEST_RDMA_ADDR (local IP of a RoCEv2 device)")
            .parse()
            .expect("FLASHSTORE_TEST_RDMA_ADDR is an IP address");
        Device::open(crate::gid_of(ip)).expect("device")
    }

    /// A soft-RoCE device this test process creates and removes again (`rdma link add … type rxe` on the IPv4 netdev
    /// `FLASHSTORE_TEST_RXE_NETDEV`, default `eth0`). The placement path needs a verbs device, so the test brings its
    /// own instead of waiting for an `#[ignore]`d hardware job, and it runs in every feature-enabled `cargo test`.
    /// Root, the `rdma` tool and the `rdma_rxe` module are required (test VMs provide them); a host that cannot
    /// create the device fails the test loudly here instead of passing it silently.
    struct Rxe {
        name: String,
        gid: [u8; 16],
    }

    impl Rxe {
        fn create() -> Rxe {
            use std::process::Command;
            let iface =
                std::env::var("FLASHSTORE_TEST_RXE_NETDEV").unwrap_or_else(|_| "eth0".into());
            let name = format!("rxe{}", std::process::id() % 100_000);
            let add = Command::new("rdma")
                .args(["link", "add", &name, "type", "rxe", "netdev", &iface])
                .output()
                .unwrap_or_else(|error| {
                    panic!("rdma link add (root and the rdma tool are required): {error}")
                });
            assert!(
                add.status.success(),
                "rdma link add {name} on {iface} failed: {} (root, the rdma tool and rdma_rxe are required)",
                String::from_utf8_lossy(&add.stderr).trim()
            );
            let addr = Command::new("ip")
                .args(["-4", "-o", "addr", "show", "dev", &iface, "scope", "global"])
                .output()
                .expect("iproute2 `ip` for the rxe netdev address");
            let ip = String::from_utf8_lossy(&addr.stdout)
                .split_whitespace()
                .find_map(|token| {
                    let (address, _) = token.split_once('/')?;
                    address.parse::<std::net::Ipv4Addr>().ok()
                })
                .unwrap_or_else(|| {
                    panic!("{iface} has no IPv4 address (set FLASHSTORE_TEST_RXE_NETDEV)")
                });
            Rxe {
                name,
                gid: crate::gid_of(std::net::IpAddr::V4(ip)),
            }
        }

        /// Open the device; its GID entry appears shortly after the link was added.
        fn device(&self) -> Arc<Device> {
            let limit = std::time::Instant::now() + std::time::Duration::from_secs(10);
            loop {
                match Device::open(self.gid) {
                    Ok(device) => return device,
                    Err(error) => {
                        assert!(
                            std::time::Instant::now() < limit,
                            "WARNING TIMEOUT rxe {} (gid {:02x?}) not openable in 10s: {error}",
                            self.name,
                            self.gid
                        );
                        std::thread::sleep(std::time::Duration::from_millis(100));
                    }
                }
            }
        }
    }

    impl Drop for Rxe {
        fn drop(&mut self) {
            let _ = std::process::Command::new("rdma")
                .args(["link", "del", &self.name])
                .output();
        }
    }

    #[test]
    fn provider_post_errors_are_fatal_and_keep_the_errno_cause() {
        for errno in [1, 5, 11, 12, 22] {
            let error = post_failure(-errno);
            assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
            assert_eq!(
                error
                    .get_ref()
                    .unwrap()
                    .downcast_ref::<io::Error>()
                    .unwrap()
                    .raw_os_error(),
                Some(errno)
            );
        }
    }

    #[test]
    fn recording_staged_write_leaves_the_slot_with_the_sq() {
        let mut tx = crate::tx::Tx::new(1, 1);
        let mut sq = crate::ring::SendQueue::new(2);
        let slot = tx.claim().unwrap();
        let data = Bytes::from_static(b"payload");
        let range = MemoryRange::new(data.as_ptr() as u64, data.len() as u64).unwrap();
        let mut source = WriteSource {
            registration: None,
            slot: Some(slot),
            range: MemoryRange::new(0x1000, data.len() as u64).unwrap(),
            data,
            completion: Arc::new(AtomicU8::new(completion::IDLE)),
        };
        sq.push_signaled(source.take_stage().unwrap());
        assert_eq!(source.take_stage(), None);
        assert_eq!(source.range(), range);
        assert_eq!(tx.free(), 0);
        sq.drain(|s| tx.reclaim(&[s]), drop);
        assert_eq!(tx.free(), 1);
        assert_eq!(tx.claim(), Some(slot));
        assert_eq!(tx.claim(), None);
    }

    /// A provider EAGAIN is fatal after an earlier accepted WRITE: it is
    /// not an SQ-room refusal and cannot leave the prepared owner retryable.
    #[test]
    #[ignore = "T3: needs a RoCEv2 device: FLASHSTORE_TEST_RDMA_ADDR"]
    fn rxe_prepared_write_post_failure_retains_earlier_source() {
        use crate::verbs::{HostDestination, UnboundWindow, WindowState};
        use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
        struct Lease {
            data: Bytes,
            released: Arc<AtomicUsize>,
        }
        impl AsRef<[u8]> for Lease {
            fn as_ref(&self) -> &[u8] {
                &self.data
            }
        }
        impl Drop for Lease {
            fn drop(&mut self) {
                self.released.fetch_add(1, Relaxed);
            }
        }
        let dev = t3_device();
        let (mut sender, mut receiver, qs, qr) = super::super::rxe_tests::linked(&dev);
        let destination = HostDestination::register(&dev, vec![0; 4096]).unwrap();
        let range = destination.range();
        let local = receiver
            .bind_window(qr, UnboundWindow::allocate(destination).unwrap(), range)
            .unwrap();
        let start = std::time::Instant::now();
        while local.state() != WindowState::Bound {
            assert!(
                start.elapsed() < std::time::Duration::from_secs(10),
                "WARNING TIMEOUT WRITE failure BIND exceeded 10s"
            );
            receiver.poll(|_, _| {});
        }
        let grant = local
            .advertise(
                &receiver,
                WindowAttempt {
                    connection: 3,
                    tid: 7,
                    retry: 0,
                },
            )
            .unwrap();
        let descriptor = grant.descriptor();
        let data = Bytes::from(vec![0xa3; 4096]);
        sender
            .set_zero_copy(ZcMem::register_owned(&dev, data.clone()).unwrap(), 4096)
            .unwrap();
        let released: Vec<_> = (0..2).map(|_| Arc::new(AtomicUsize::new(0))).collect();
        let parts = (0..2)
            .map(|i| {
                Bytes::from_owner(Lease {
                    data: data.slice(i * 2048..(i + 1) * 2048),
                    released: released[i].clone(),
                })
            })
            .collect();
        let mut owner = PlacedReadWrite::new(descriptor, qs);
        owner.recycle().unwrap();
        owner.prepare(&sender, descriptor, qs, parts, 4096).unwrap();
        // Leave the first WRITE's CQE unconsumed when the next post fails.
        // SAFETY: the fixture owns this authenticated grant on the same live QP.
        unsafe { owner.post_next(&mut sender) }.unwrap();
        const EAGAIN: i32 = 11; // Linux provider errno ABI; no extra test dependency.
        assert_eq!(
            io::Error::from_raw_os_error(EAGAIN).kind(),
            io::ErrorKind::WouldBlock
        );
        sender.inject_write_post_error(-EAGAIN);
        // SAFETY: the fixture still owns the original same-QP grant.
        let error = unsafe { owner.post_next(&mut sender) }.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(sender.stats.tx_write_wrs, 1);
        assert_eq!(sender.stats.tx_write_doorbells, 2);
        assert_eq!(owner.state(), Some(WriteState::Failed));
        assert!(owner.receipt_verified(&[0]).is_err());
        owner.cancel();
        let owner = owner.finish_cancel().unwrap_err();
        drop(owner);
        assert_eq!(
            released[0].load(Relaxed),
            0,
            "accepted source stays pinned without a consumed CQE"
        );
        assert_eq!(
            released[1].load(Relaxed),
            1,
            "rejected piece was never accepted"
        );
        let detached = sender.detach(qs).expect("attached sender");
        assert_eq!(
            released[0].load(Relaxed),
            0,
            "detach keeps the accepted source until destroy"
        );
        detached.qp.destroy().expect("destroy sender QP");
        assert_eq!(
            released[0].load(Relaxed),
            1,
            "sender QP destroy releases the accepted source"
        );
        receiver.abandon_published_window(grant, None);
        receiver
            .detach(qr)
            .expect("attached receiver")
            .qp
            .destroy()
            .expect("destroy receiver QP after retiring its window");
    }

    /// A provider refusal leaves the recorded staging slot for QP teardown.
    #[test]
    #[ignore = "T3: needs a RoCEv2 device: FLASHSTORE_TEST_RDMA_ADDR"]
    fn rxe_failed_write_post_returns_its_staging_slot_once() {
        let dev = t3_device();
        let (mut sender, mut receiver, qs, qr) = super::super::rxe_tests::linked(&dev);
        // No zero-copy registration on the sender: the piece is staged into a send-arena slot when it is posted.
        let descriptor = WindowDescriptor {
            attempt: WindowAttempt {
                connection: 1,
                tid: 11,
                retry: 0,
            },
            range: MemoryRange::new(0x1000, 1024).unwrap(),
            rkey: 1,
        };
        let slots = sender.cfg.tx_slots as usize;
        assert_eq!(sender.txq.free(), slots);
        let mut owner = PlacedReadWrite::new(descriptor, qs);
        owner.recycle().unwrap();
        owner
            .prepare(
                &sender,
                descriptor,
                qs,
                vec![Bytes::from(vec![0x5a; 1024])],
                1024,
            )
            .unwrap();
        const EAGAIN: i32 = 11; // Linux provider errno ABI; no extra test dependency.
        sender.inject_write_post_error(-EAGAIN);
        // SAFETY: the fixture's QP is live and the injected refusal posts no WRITE at all.
        let error = unsafe { owner.post_next(&mut sender) }.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::ConnectionAborted);
        assert_eq!(sender.stats.tx_write_doorbells, 1);
        let rejected_slot = owner.writes[0].source.as_ref().unwrap().slot;
        let free_before_drain = sender.txq.free();
        let detached = sender.detach(qs).expect("attached sender");
        assert_eq!(detached.held.slots.len(), 1);
        detached.qp.destroy().unwrap();
        sender.reclaim(&detached.held);
        assert_eq!(
            sender.txq.free(),
            slots,
            "the drain returns the staged slot exactly once"
        );
        assert_eq!(free_before_drain, slots - 1);
        assert_eq!(rejected_slot, None);
        drop(receiver.detach(qr));
    }

    /// Warmed source slots retain the same markers across differing fragment
    /// counts. CPU payload access happens only after final window retirement.
    #[test]
    #[ignore = "T3: needs a RoCEv2 device: FLASHSTORE_TEST_RDMA_ADDR"]
    fn rxe_reusable_placed_read_keeps_markers_and_copies_no_payload() {
        use crate::verbs::{Event, HostDestination, UnboundWindow, WindowState};
        let dev = t3_device();
        let (mut sender, mut receiver, qs, qr) = super::super::rxe_tests::linked(&dev);
        let destination = HostDestination::register(&dev, vec![0; 4096]).unwrap();
        let range = destination.range();
        let local = receiver
            .bind_window(qr, UnboundWindow::allocate(destination).unwrap(), range)
            .unwrap();
        let wait = |core: &mut Core, done: &mut dyn FnMut() -> bool| {
            let start = std::time::Instant::now();
            while !done() {
                assert!(
                    start.elapsed() < std::time::Duration::from_secs(10),
                    "WARNING TIMEOUT reusable READ completion exceeded 10s"
                );
                core.poll(|_, event| assert!(!matches!(event, Event::Fault(_)), "{event:?}"));
            }
        };
        wait(&mut receiver, &mut || local.state() == WindowState::Bound);
        let attempt = WindowAttempt {
            connection: 1,
            tid: 2,
            retry: 0,
        };
        let mut grant = local.advertise(&receiver, attempt).unwrap();
        let descriptor = grant.descriptor();
        let data = Bytes::from((0..4096).map(|i| (i % 251) as u8).collect::<Vec<_>>());
        let original = data.as_ptr();
        sender
            .set_zero_copy(ZcMem::register_owned(&dev, data.clone()).unwrap(), 4096)
            .unwrap();
        let mut owner = PlacedReadWrite::new(descriptor, qs);
        owner.recycle().unwrap();
        let mut markers = Vec::new();
        let mut last_receipt = Vec::new();
        for (round, count) in [8, 2, 8, 8, 8].into_iter().enumerate() {
            let width = data.len() / count;
            let parts = (0..count)
                .map(|i| data.slice(i * width..(i + 1) * width))
                .collect();
            let (prepared, allocations) =
                crate::test_alloc::count(|| owner.prepare(&sender, descriptor, qs, parts, 4096));
            prepared.unwrap();
            if round > 0 {
                assert_eq!(
                    allocations, 0,
                    "warmed preflight allocates no markers or source Vec"
                );
            }
            if round == 0 {
                markers = owner
                    .writes
                    .iter()
                    .map(|w| Arc::as_ptr(&w.source.as_ref().unwrap().completion))
                    .collect();
            }
            assert_eq!(
                owner.writes.len(),
                8,
                "smaller READ retains spare marker slots"
            );
            for (i, slot) in owner.writes.iter().enumerate() {
                assert_eq!(
                    Arc::as_ptr(&slot.source.as_ref().unwrap().completion),
                    markers[i]
                );
            }
            assert_eq!(
                owner.writes[0].source.as_ref().unwrap().data.as_ptr(),
                original
            );
            if round == 3 {
                // Leave unposted pieces behind a single accepted WRITE. CANCEL
                // must wait for its CQE; none of those source slots may escape.
                // SAFETY: the fixture retains this exact live peer grant.
                unsafe { owner.post_next(&mut sender) }.unwrap();
                owner.cancel();
                assert!(owner.has_pending());
                assert_eq!(
                    owner.recycle().unwrap_err().kind(),
                    io::ErrorKind::WouldBlock
                );
                wait(&mut sender, &mut || {
                    owner.state() == Some(WriteState::Complete)
                });
                assert!(owner.receipt_verified(&[crc::crc32c(0, &data)]).is_err());
                let (recycled, allocations) = crate::test_alloc::count(|| owner.recycle());
                recycled.unwrap();
                assert_eq!(allocations, 0);
                continue;
            }
            while owner.has_pending() {
                // SAFETY: the fixture retains this exact live remote grant on both endpoints.
                let (posted, allocations) =
                    crate::test_alloc::count(|| unsafe { owner.post_next(&mut sender) });
                assert_eq!(allocations, 0);
                posted.unwrap();
            }
            wait(&mut sender, &mut || {
                owner.state() == Some(WriteState::Complete)
            });
            last_receipt = owner.receipt_verified(&[crc::crc32c(0, &data)]).unwrap();
            let (recycled, allocations) = crate::test_alloc::count(|| owner.recycle());
            recycled.unwrap();
            assert_eq!(allocations, 0);
        }
        // The unregistered-piece case, which this test used to refuse before the staging rule, has its own test:
        // `rxe_placed_read_stages_pieces_outside_the_registration`. Everything here stays the zero-copy path.
        assert!(!owner.has_pending());
        assert_eq!(owner.state(), None);
        // SAFETY: both endpoints are owned here, every posted WRITE completed,
        // and the sender owner was recycled so it cannot post another WRITE.
        assert!(unsafe { grant.confirm_peer_retired_unchecked(attempt, descriptor.rkey) });
        grant.invalidate(&mut receiver).unwrap();
        wait(&mut receiver, &mut || grant.state() == WindowState::Retired);
        let buffer = grant
            .into_unbound()
            .unwrap()
            .into_destination()
            .unwrap()
            .into_buffer()
            .unwrap();
        ReadReceipt::decode(&last_receipt, descriptor)
            .unwrap()
            .verify(&buffer)
            .unwrap();
        assert_eq!(&buffer, data.as_ref());
        drop(sender.detach(qs));
        drop(receiver.detach(qr));
    }

    /// The file tier: a core without a registered payload heap (`set_zero_copy` never called) still serves a placed
    /// READ. A piece no registration covers is copied into a send-arena slot and its WRITE posts from there, one
    /// slot-sized WRITE per chunk, so the destination receives the bytes and the receipt — built from the original
    /// pieces — verifies. Before the staging rule the preflight refused such a piece (Unsupported) and the client got
    /// no data.
    ///
    /// Runs wherever the host has userspace verbs; a runner without `/dev/infiniband` can create the rxe device over
    /// netlink but never open it (`ibv_open_device`/`ibv_alloc_pd`), and says so instead of failing opaquely. The
    /// slot lifecycle this staging relies on is gated hardware-free by
    /// [`crate::tx`]'s `a_staging_slot_returns_with_the_write_that_holds_it`.
    #[test]
    fn rxe_placed_read_stages_pieces_outside_the_registration() {
        use crate::verbs::{Event, HostDestination, UnboundWindow, WindowState};
        if !std::path::Path::new("/dev/infiniband").exists() {
            eprintln!(
                "skipped rxe staging test: this host has no /dev/infiniband (userspace verbs), so an rxe device \
                 cannot be opened"
            );
            return;
        }

        /// Store-sized pieces, the middle one longer than one send-arena slot: staging splits it.
        const PIECE: usize = 3 * crate::DEFAULT_SLOT as usize / 2;
        const PIECES: usize = 3;
        const TOTAL: usize = PIECE * PIECES;

        let rxe = Rxe::create();
        let dev = rxe.device();
        let (mut sender, mut receiver, qs, qr) = super::super::rxe_tests::linked(&dev);
        let wait = |core: &mut Core, done: &mut dyn FnMut() -> bool| {
            let start = std::time::Instant::now();
            while !done() {
                assert!(
                    start.elapsed() < std::time::Duration::from_secs(10),
                    "WARNING TIMEOUT staging completion exceeded 10s"
                );
                core.poll(|_, event| assert!(!matches!(event, Event::Fault(_)), "{event:?}"));
            }
        };
        let destination = HostDestination::register(&dev, vec![0u8; TOTAL + 1024]).unwrap();
        let range = destination.range().subrange(1024, TOTAL as u64).unwrap();
        let local = receiver
            .bind_window(qr, UnboundWindow::allocate(destination).unwrap(), range)
            .unwrap();
        wait(&mut receiver, &mut || local.state() == WindowState::Bound);
        let attempt = WindowAttempt {
            connection: 1,
            tid: 3,
            retry: 0,
        };
        let mut grant = local.advertise(&receiver, attempt).unwrap();
        let descriptor = grant.descriptor();
        let payload: Vec<u8> = (0..TOTAL).map(|i| (i % 251) as u8).collect();
        let parts: Vec<Bytes> = payload.chunks(PIECE).map(Bytes::copy_from_slice).collect();
        let mut owner = PlacedReadWrite::new(descriptor, qs);
        owner.recycle().unwrap();
        // A reply length that does not match the pieces is still a preflight refusal, with the pieces returned.
        let rejected = owner
            .prepare(
                &sender,
                descriptor,
                qs,
                vec![Bytes::from(vec![0u8; 4096])],
                4095,
            )
            .unwrap_err();
        assert_eq!(rejected.parts[0].len(), 4096);
        owner
            .prepare(&sender, descriptor, qs, parts, TOTAL as u64)
            .unwrap();
        assert_eq!(
            owner.pieces,
            PIECES * PIECE.div_ceil(sender.stage_chunk()),
            "one WRITE per send-arena slot, chunks in order"
        );
        while owner.has_pending() {
            // SAFETY: the fixture holds this exact live peer grant on the same QP.
            unsafe { owner.post_next(&mut sender) }.unwrap();
        }
        wait(&mut sender, &mut || {
            owner.state() == Some(WriteState::Complete)
        });
        let (receipt, writes) = owner.finish_success().expect("staged WRITEs retired");
        assert_eq!(writes.len(), PIECES * PIECE.div_ceil(sender.stage_chunk()));
        // SAFETY: both endpoints are owned here and every posted WRITE completed.
        assert!(unsafe { grant.confirm_peer_retired_unchecked(attempt, descriptor.rkey) });
        grant.invalidate(&mut receiver).unwrap();
        wait(&mut receiver, &mut || grant.state() == WindowState::Retired);
        let buffer = grant
            .into_unbound()
            .unwrap()
            .into_destination()
            .unwrap()
            .into_buffer()
            .unwrap();
        assert_eq!(
            &buffer[1024..1024 + TOTAL],
            &payload[..],
            "the staged copies reached the destination"
        );
        ReadReceipt::decode(&receipt, descriptor)
            .unwrap()
            .verify(&buffer[1024..1024 + TOTAL])
            .expect("receipt of the original pieces verifies the staged bytes");
        drop(sender.detach(qs));
        drop(receiver.detach(qr));
    }

    /// A completed staged WRITE releases its slot and returns the original payload range.
    #[test]
    #[ignore = "T3: needs a RoCEv2 device: FLASHSTORE_TEST_RDMA_ADDR"]
    fn rxe_completed_staged_source_is_not_reposted_from_its_returned_slot() {
        use crate::verbs::{Event, HostDestination, UnboundWindow, WindowState};
        let dev = t3_device();
        let (mut sender, mut receiver, qs, qr) = super::super::rxe_tests::linked(&dev);
        let wait = |core: &mut Core, done: &mut dyn FnMut() -> bool| {
            let start = std::time::Instant::now();
            while !done() {
                assert!(
                    start.elapsed() < std::time::Duration::from_secs(10),
                    "WARNING TIMEOUT staged WRITE completion exceeded 10s"
                );
                core.poll(|_, event| assert!(!matches!(event, Event::Fault(_)), "{event:?}"));
            }
        };
        let destination = HostDestination::register(&dev, vec![0u8; 4096]).unwrap();
        let range = destination.range();
        let local = receiver
            .bind_window(qr, UnboundWindow::allocate(destination).unwrap(), range)
            .unwrap();
        wait(&mut receiver, &mut || local.state() == WindowState::Bound);
        let attempt = WindowAttempt {
            connection: 1,
            tid: 12,
            retry: 0,
        };
        let mut grant = local.advertise(&receiver, attempt).unwrap();
        let descriptor = grant.descriptor();
        // No zero-copy registration on the sender: the piece is staged into a send-arena slot.
        let mut owner = PlacedReadWrite::new(descriptor, qs);
        owner.recycle().unwrap();
        owner
            .prepare(
                &sender,
                descriptor,
                qs,
                vec![Bytes::from(vec![0x3c; 1024])],
                1024,
            )
            .unwrap();
        // SAFETY: the fixture holds this exact live peer grant on the same QP.
        unsafe { owner.post_next(&mut sender) }.unwrap();
        wait(&mut sender, &mut || {
            owner.state() == Some(WriteState::Complete)
        });
        let slots = sender.cfg.tx_slots as usize;
        assert_eq!(
            sender.txq.free(),
            slots,
            "the WRITE's completion returned the staged slot"
        );
        let (_, writes) = owner.finish_success().expect("staged WRITE retired");
        let source = writes
            .into_iter()
            .next()
            .expect("one staged WRITE")
            .into_source()
            .expect("completed WRITE returns its source");
        // The next staging allocation reuses the returned slot.
        let (reused_slot, _) = sender.stage(&[0xa5; 1024]).unwrap().unwrap();
        let slot = source.slot;
        let range = source.range();
        let payload_range =
            MemoryRange::new(source.data().as_ptr() as u64, source.data().len() as u64).unwrap();
        let target_range = descriptor.range.subrange(0, range.length()).unwrap();
        // SAFETY: the advertised window is still live on this same RC QP; the target is its first bytes.
        let target = unsafe {
            RemoteWriteTarget::from_raw_parts(
                target_range.address(),
                target_range.length(),
                descriptor.rkey,
            )
            .unwrap()
        };
        let repost = sender.write(qs, source, range, target);
        let rejected = match &repost {
            Ok(_) => None,
            Err(error) => Some(error.error.kind()),
        };
        wait(&mut sender, &mut || match &repost {
            Ok(handle) => handle.state() == WriteState::Complete,
            Err(_) => true,
        });
        let free_after = sender.txq.free();
        drop(repost);
        sender.release_stage(reused_slot);
        // SAFETY: both endpoints are owned here and every accepted WRITE completed.
        assert!(unsafe { grant.confirm_peer_retired_unchecked(attempt, descriptor.rkey) });
        grant.invalidate(&mut receiver).unwrap();
        wait(&mut receiver, &mut || grant.state() == WindowState::Retired);
        let buffer = grant
            .into_unbound()
            .unwrap()
            .into_destination()
            .unwrap()
            .into_buffer()
            .unwrap();
        drop(sender.detach(qs));
        drop(receiver.detach(qr));
        assert_eq!(
            rejected,
            Some(io::ErrorKind::InvalidInput),
            "a completed staged source is not reposted from its returned slot"
        );
        assert_eq!(slot, None);
        assert_eq!(range, payload_range);
        assert_eq!(free_after, slots - 1, "the reused slot is still claimed");
        assert!(buffer[..1024].iter().all(|b| *b == 0x3c));
    }

    #[test]
    fn zero_byte_read_and_cancel_have_terminal_records_without_a_write() {
        let descriptor = WindowDescriptor {
            attempt: WindowAttempt {
                connection: 7,
                tid: 9,
                retry: 2,
            },
            range: MemoryRange::new(0x1000, 8192).unwrap(),
            rkey: 11,
        };
        let (wire, writes) = PlacedReadWrite::new(descriptor, 3)
            .finish_success()
            .expect("EOF needs no WRITE");
        assert!(writes.is_empty());
        ReadReceipt::decode(&wire, descriptor)
            .unwrap()
            .verify(&[])
            .unwrap();
        let (verified, writes) = PlacedReadWrite::new(descriptor, 3)
            .finish_success_verified(&[])
            .expect("verified EOF needs no WRITE or CRC");
        assert_eq!(wire, verified);
        assert!(writes.is_empty());
        let mut cancelled = PlacedReadWrite::new(descriptor, 3);
        cancelled.cancel();
        let (retired, writes) = cancelled.finish_cancel().expect("empty cancel");
        assert!(writes.is_empty());
        assert_eq!(retired.kind, RetirementKind::Retired);
    }
}

// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Event-driven image reads over the loaded librados C AIO ABI.

use super::{CallbackPin, ImageHandle, ReadPermit, read_missing_parent_span};
#[cfg(feature = "experimental-write")]
use crate::rados_context::WritePermit;
use crate::{
    aio_completion::Ticket,
    rados_context::{RadosAioFns, RadosAioReadRequest},
};
use rustyrbd::ImageLayout;
use std::{
    ffi::{c_char, c_int, c_void},
    ptr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
};

#[repr(C)]
#[derive(Debug)]
pub struct Iovec {
    pub iov_base: *mut c_void,
    pub iov_len: usize,
}

struct OutputSpan {
    base: *mut c_char,
    length: usize,
}

enum ReadDestination {
    Contiguous(*mut c_char),
    Vector {
        spans: Box<[OutputSpan]>,
        index: usize,
        used: usize,
    },
}

impl ReadDestination {
    fn current(&mut self, completed: usize) -> Option<(*mut c_char, usize)> {
        match self {
            Self::Contiguous(base) => Some((unsafe { base.add(completed) }, usize::MAX)),
            Self::Vector { spans, index, used } => loop {
                let span = spans.get(*index)?;
                if *used < span.length {
                    return Some((unsafe { span.base.add(*used) }, span.length - *used));
                }
                *index += 1;
                *used = 0;
            },
        }
    }

    /// Move the position `length` bytes on, across span ends.
    fn advance(&mut self, mut length: usize) {
        if let Self::Vector { spans, index, used } = self {
            while length != 0 {
                let Some(span) = spans.get(*index) else {
                    return;
                };
                let take = (span.length - *used).min(length);
                *used += take;
                length -= take;
                if *used == span.length {
                    (*index, *used) = (*index + 1, 0);
                }
            }
        }
    }

    /// The vector pieces of the `length` bytes from the current position,
    /// each `(base, length)` in output order (a scatter list).
    fn pieces(&self, length: usize) -> impl Iterator<Item = (*mut c_char, usize)> + '_ {
        let (spans, index, used): (&[OutputSpan], usize, usize) = match self {
            Self::Vector { spans, index, used } => (spans, *index, *used),
            Self::Contiguous(_) => (&[], 0, 0),
        };
        let mut left = length;
        let mut skip = used;
        spans[index.min(spans.len())..]
            .iter()
            .map_while(move |span| {
                let take = (span.length - skip).min(left);
                let base = unsafe { span.base.add(skip) };
                (skip, left) = (0, left - take);
                (take != 0).then_some((base, take))
            })
    }

    /// Whether two of a vectored call's output spans write the same memory.
    ///
    /// The fan-out fills every extent's own span without an order between
    /// them, so only disjoint spans may use it; overlapping ones must be
    /// filled in vector order by the serial engine, where the later entry wins
    /// over an earlier one. Zero-length entries are absent (the caller drops
    /// them), so only positive lengths are compared, in base order after one
    /// sort. A range that wraps the address space counts as reaching every
    /// higher span.
    fn has_overlapping_spans(&self) -> bool {
        let Self::Vector { spans, .. } = self else {
            return false;
        };
        if spans.len() < 2 {
            return false;
        }
        let mut ranges: Vec<(usize, usize)> = spans
            .iter()
            .map(|span| (span.base as usize, span.length))
            .collect();
        ranges.sort_unstable();
        ranges
            .windows(2)
            .any(|pair| pair[0].0.saturating_add(pair[0].1) > pair[1].0)
    }
}

/// Publish one staged crypto segment to the caller's spans.
///
/// A crypto segment covers whole ciphertext units and may start before the
/// requested range (`output_skip`) and end after its last published byte
/// (`output_length`), so the copy is trimmed at both ends and walks the
/// destination's spans, which may each end inside the segment.
fn publish_crypto_segment(
    destination: &mut ReadDestination,
    buffer: &[u8],
    completed: u64,
    segment: usize,
    output_skip: u64,
    output_length: u64,
    published: &mut u64,
) -> Result<(), c_int> {
    let skip = output_skip.saturating_sub(completed).min(segment as u64) as usize;
    let count = (segment - skip).min((output_length - *published) as usize);
    let mut copied = 0;
    while copied < count {
        let (target, capacity) = destination.current(*published as usize).ok_or(-libc::EIO)?;
        let length = (count - copied).min(capacity);
        let source = buffer
            .get(skip + copied..skip + copied + length)
            .ok_or(-libc::EIO)?;
        // SAFETY: the permit and caller contract keep the destination writable
        // until the operation completes; only this job writes to it.
        unsafe { ptr::copy_nonoverlapping(source.as_ptr().cast(), target, length) };
        destination.advance(length);
        *published += length as u64;
        copied += length;
    }
    Ok(())
}

struct ReadJob {
    image: *mut ImageHandle,
    _selected_view: Option<Arc<ImageHandle>>,
    source: ReadSource,
    extended_layout: Option<ImageLayout>,
    io: *mut c_void,
    destination: ReadDestination,
    offset: u64,
    total: u64,
    completed: u64,
    segment: usize,
    logical: u64,
    /// NUL-terminated name of the data object in flight. The job owns it until
    /// its callback consumed the job, so a provider may borrow it that long.
    name: Vec<u8>,
    scratch: Vec<u8>,
    crypto_buffer: Vec<u8>,
    #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
    sparse: Option<Arc<crate::rados_context::sparse_read::AsyncSparse>>,
    #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
    parent: Option<ParentRead>,
    #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
    parent_resolved: bool,
    cryptor: Option<std::sync::Arc<rustyrbd::luks::Cryptor>>,
    output_skip: u64,
    output_length: u64,
    published: u64,
    rados: RadosAioFns,
    completion: Arc<crate::aio_completion::Completion>,
    permit: ReadPermit,
    callback_pin: Option<CallbackPin>,
    #[cfg(feature = "experimental-write")]
    migration_state: Option<u8>,
    #[cfg(feature = "experimental-write")]
    native_import_history_complete: Option<bool>,
}

#[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
struct ParentRead {
    resolver: crate::parent_read::ParentResolver,
    active: Option<ParentRequest>,
}

#[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
struct ParentRequest {
    span: crate::parent_read::Span,
    // The provider borrows the name until completion, including callbacks
    // that arrive after the submission function has returned.
    _object: Arc<std::ffi::CString>,
    length: usize,
    skip: usize,
    logical: u64,
    object_offset: u64,
    overlap: u64,
    request_length: usize,
    buffer: Option<Arc<ParentBuffer>>,
    crypto: Option<Arc<rustyrbd::luks::Cryptor>>,
    sparse: Option<Arc<crate::rados_context::sparse_read::AsyncSparse>>,
    rados: RadosAioFns,
}

#[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
struct ParentBuffer(std::cell::UnsafeCell<Vec<u8>>);

// SAFETY: the provider writes until the callback; the callback alone accesses
// the buffer afterwards. A separate Arc keeps storage alive through submit.
#[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
unsafe impl Send for ParentBuffer {}
#[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
unsafe impl Sync for ParentBuffer {}

/// A provider may invoke its callback before submission returns. Defer that
/// completion to the submitting loop, so an inline chain of missing ancestors
/// does not consume one stack frame per layer.
#[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
struct ParentSubmission {
    state: std::sync::atomic::AtomicU8,
    completion: std::cell::UnsafeCell<*mut c_void>,
    job: *mut ReadJob,
}

// SAFETY: state transfers the unique job and callback completion between the
// submitting thread and the one provider callback, with acquire/release order.
#[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
unsafe impl Send for ParentSubmission {}
#[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
unsafe impl Sync for ParentSubmission {}

#[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
const PARENT_SUBMITTING: u8 = 0;
#[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
const PARENT_DEFERRED: u8 = 1;
#[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
const PARENT_SUBMITTED: u8 = 2;

#[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
impl ParentSubmission {
    /// Returns true when the submitting thread owns a deferred callback.
    fn submitted(&self) -> bool {
        use std::sync::atomic::Ordering;
        match self.state.compare_exchange(
            PARENT_SUBMITTING,
            PARENT_SUBMITTED,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => false,
            Err(PARENT_DEFERRED) => true,
            Err(_) => unreachable!("invalid parent submission state"),
        }
    }

    /// Returns true when the callback owns the completed operation.
    unsafe fn completed(&self, completion: *mut c_void) -> bool {
        use std::sync::atomic::Ordering;
        unsafe { *self.completion.get() = completion };
        match self.state.compare_exchange(
            PARENT_SUBMITTING,
            PARENT_DEFERRED,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => false,
            Err(PARENT_SUBMITTED) => true,
            Err(_) => unreachable!("invalid parent callback state"),
        }
    }
}

enum ReadSource {
    ReadOnly,
    #[cfg(feature = "experimental-write")]
    Layered {
        layout: Arc<ImageLayout>,
        watch: Option<WritePermit>,
    },
    #[cfg(feature = "experimental-write")]
    Writable {
        layout: Arc<ImageLayout>,
        watch: Option<WritePermit>,
        cryptor: Option<std::sync::Arc<rustyrbd::luks::Cryptor>>,
    },
}

impl ReadSource {
    fn release_watch(&mut self) {
        #[cfg(feature = "experimental-write")]
        if let Self::Writable { watch, .. } | Self::Layered { watch, .. } = self {
            // Release the metadata ACK gate before user code can mutate the image.
            drop(watch.take());
        }
    }

    /// Whether a missing object below the parent overlap resolves through the
    /// parent image. A writable head inherits nothing (that range is its own
    /// data); read-only and layered reads do.
    fn inherits_parent(&self) -> bool {
        match self {
            Self::ReadOnly => true,
            #[cfg(feature = "experimental-write")]
            Self::Layered { .. } => true,
            #[cfg(feature = "experimental-write")]
            Self::Writable { .. } => false,
        }
    }
}

// SAFETY: the permit pins the image; the caller owns the output until the
// image completion finishes; one RADOS callback owns the job at a time.
unsafe impl Send for ReadJob {}

/// One planned plain (unencrypted) object segment of [`ReadJob::submit_next`]
/// or [`ReadJob::submit_extents`].
struct PlannedSegment {
    /// Object-local start of the request.
    object_offset: u64,
    /// Destination of the segment's payload (the output span's base).
    buffer: *mut c_char,
    /// Request length: the whole extent for a scatter read, else the
    /// output span.
    segment: usize,
    /// Scatter pieces covering `segment` bytes; empty for one span.
    pieces: Vec<libc::iovec>,
    /// NUL-terminated data-object name.
    object: Vec<u8>,
}

impl ReadJob {
    #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
    fn parent_target(&mut self, start: usize, length: usize) -> Result<&mut [u8], i32> {
        let end = start.checked_add(length).ok_or(-libc::EIO)?;
        if end > self.segment {
            return Err(-libc::EIO);
        }
        if self.cryptor.is_some() {
            return self.crypto_buffer.get_mut(start..end).ok_or(-libc::EIO);
        }
        let (destination, capacity) = self
            .destination
            .current(self.completed as usize)
            .ok_or(-libc::EIO)?;
        if end > capacity {
            return Err(-libc::EIO);
        }
        // SAFETY: the read permit and caller contract keep the destination
        // writable until the operation completes; only this job accesses it.
        Ok(unsafe { std::slice::from_raw_parts_mut(destination.add(start).cast(), length) })
    }

    #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
    fn plan_parent(
        &self,
        span: crate::parent_read::Span,
        crypto: Option<Arc<rustyrbd::luks::Cryptor>>,
    ) -> Result<(ParentRequest, Arc<std::ffi::CString>, *mut c_void), i32> {
        let image = unsafe { &*self.image };
        let parent = image.parents.get(span.layer).ok_or(-libc::EIO)?;
        let limit = span.overlap.min(crate::parent_read::parent_logical_size(
            &parent.layout,
            crypto.as_deref(),
        )?);
        let available = (span.length as u64).min(limit.checked_sub(span.offset).ok_or(-libc::EIO)?);
        let (extent, logical, skip, length) = if let Some(crypto) = &crypto {
            let padded = crate::parent_read::padded_crypto_layout(&parent.layout, crypto)?;
            let fragment = padded
                .crypto_object_range(
                    crypto
                        .raw_offset(span.offset)
                        .map_err(|_| -libc::EOVERFLOW)?,
                    crypto.data_offset(),
                    crypto.sector_size() as u64,
                    available,
                    i32::MAX as u64,
                )
                .ok_or(-libc::EIO)?;
            let request = usize::try_from(fragment.extent.length).map_err(|_| -libc::EOVERFLOW)?;
            let skip = usize::try_from(fragment.skip).map_err(|_| -libc::EOVERFLOW)?;
            let length = (available as usize).min(request.checked_sub(skip).ok_or(-libc::EIO)?);
            if length == 0 || !request.is_multiple_of(16) {
                return Err(-libc::EIO);
            }
            (fragment.extent, fragment.logical_offset, skip, length)
        } else {
            let extent = parent
                .layout
                .first_extent(span.offset, available.min(i32::MAX as u64))
                .ok_or(-libc::EIO)?;
            let length = usize::try_from(extent.length).map_err(|_| -libc::EOVERFLOW)?;
            if length == 0 {
                return Err(-libc::EIO);
            }
            (extent, span.offset, 0, length)
        };
        let request = usize::try_from(extent.length).map_err(|_| -libc::EOVERFLOW)?;
        let mut name = Vec::new();
        parent
            .layout
            .write_object_name(extent.object_number, &mut name);
        let object = Arc::new(std::ffi::CString::new(name).map_err(|_| -libc::EIO)?);
        let io = parent.contexts.data_handle();
        let sparse = if crypto.is_some() {
            Some(
                parent
                    .contexts
                    .prepare_sparse_read(io, &object, extent.object_offset, request)?,
            )
        } else {
            None
        };
        let buffer = if crypto.is_some() {
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(request)
                .map_err(|_| -libc::ENOMEM)?;
            bytes.resize(request, 0);
            Some(Arc::new(ParentBuffer(std::cell::UnsafeCell::new(bytes))))
        } else {
            None
        };
        Ok((
            ParentRequest {
                span,
                _object: Arc::clone(&object),
                length,
                skip,
                logical,
                object_offset: extent.object_offset,
                overlap: crate::parent_read::data_area_overlap(
                    parent.parent_overlap,
                    crypto.as_deref(),
                ),
                request_length: request,
                buffer,
                crypto,
                sparse,
                rados: parent.contexts.aio_fns(),
            },
            object,
            io,
        ))
    }

    #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
    fn submit_parent(mut self: Box<Self>) -> Result<(), (Box<Self>, i32)> {
        loop {
            let span = match self
                .parent
                .as_mut()
                .and_then(|parent| parent.resolver.next())
            {
                Some(span) => span,
                None => {
                    self.parent = None;
                    self.parent_resolved = true;
                    let accepted = unsafe {
                        self.accept_segment(
                            -libc::ENOENT,
                            self.cryptor.as_ref().map(|_| (0, Err(-libc::ENOENT))),
                        )
                    };
                    if let Err(error) = accepted {
                        return Err((self, error));
                    }
                    if self.completed == self.total {
                        let result = self.output_length as isize;
                        self.finish(result);
                        return Ok(());
                    }
                    return self.submit_next();
                }
            };
            let image = unsafe { &*self.image };
            let (limit, crypto) = match image.parents.get(span.layer) {
                Some(parent) => {
                    let crypto = parent.crypto.load_full();
                    match crate::parent_read::parent_logical_size(&parent.layout, crypto.as_deref())
                    {
                        Ok(size) => (span.overlap.min(size), crypto),
                        Err(error) => return Err((self, error)),
                    }
                }
                None => (0, None),
            };
            if span.offset >= limit {
                if let Err(error) = self
                    .parent_target(span.start, span.length)
                    .map(|target| target.fill(0))
                {
                    return Err((self, error));
                }
                let length = span.length;
                let accepted = self.parent.as_mut().unwrap().resolver.accept(
                    span,
                    crate::parent_read::LayerRead::Present {
                        length,
                        data_bytes: 0,
                        object_present: false,
                    },
                );
                if let Err(error) = accepted {
                    return Err((self, error));
                }
                continue;
            }
            // A live destination layer serves revisions it does not hold yet
            // from its migration source, through the same synchronous source
            // read the destination's own handle uses.
            #[cfg(feature = "experimental-write")]
            if let Some(source) = image
                .parents
                .get(span.layer)
                .and_then(|parent| parent.migration_source.as_deref())
            {
                let parent = &image.parents[span.layer];
                let available = (span.length as u64).min(limit - span.offset);
                let mut object = Vec::new();
                let served = self
                    .parent_target(span.start, span.length)
                    .and_then(|target| {
                        crate::parent_read::read_migration_source(
                            source,
                            &parent.layout,
                            crypto.is_some(),
                            span.offset,
                            available,
                            target,
                            &mut object,
                        )
                    });
                match served {
                    Ok(Some(read)) => {
                        let accepted = self.parent.as_mut().unwrap().resolver.accept(span, read);
                        if let Err(error) = accepted {
                            return Err((self, error));
                        }
                        continue;
                    }
                    Ok(None) => {}
                    Err(error) => return Err((self, error)),
                }
            }
            let (request, object, io) = match self.plan_parent(span, crypto) {
                Ok(value) => value,
                Err(error) => return Err((self, error)),
            };
            let submission_guard = match self.permit.retain() {
                Ok(guard) => guard,
                Err(error) => return Err((self, error)),
            };
            let sparse_guard = request.sparse.clone();
            let buffer_guard = request.buffer.clone();
            let destination = if let Some(buffer) = &buffer_guard {
                unsafe { (&mut *buffer.0.get()).as_mut_ptr() }
            } else {
                match self.parent_target(request.span.start, request.length) {
                    Ok(target) => target.as_mut_ptr(),
                    Err(error) => return Err((self, error)),
                }
            };
            let rados = request.rados;
            let aio = RadosAioReadRequest {
                io,
                object: object.as_ptr(),
                buffer: destination.cast(),
                length: request.request_length,
                offset: request.object_offset,
            };
            self.parent.as_mut().unwrap().active = Some(request);
            let raw = Box::into_raw(self);
            let submission = Arc::new(ParentSubmission {
                state: std::sync::atomic::AtomicU8::new(PARENT_SUBMITTING),
                completion: std::cell::UnsafeCell::new(ptr::null_mut()),
                job: raw,
            });
            let callback_arg = Arc::into_raw(Arc::clone(&submission));
            let status = unsafe {
                if let Some(sparse) = &sparse_guard {
                    rados.submit_sparse(
                        aio,
                        sparse,
                        callback_arg.cast_mut().cast(),
                        parent_read_callback,
                    )
                } else {
                    rados.submit_read(aio, callback_arg.cast_mut().cast(), parent_read_callback)
                }
            };
            drop(submission_guard);
            drop(object);
            drop(buffer_guard);
            if status != 0 {
                // Rejected submissions do not invoke their callback.
                unsafe { drop(Arc::from_raw(callback_arg)) };
                return Err((unsafe { Box::from_raw(raw) }, status));
            }
            if submission.submitted() {
                let completion = unsafe { *submission.completion.get() };
                self = unsafe { Box::from_raw(raw) };
                if let Err(error) = unsafe { accept_parent_completion(&mut self, completion) } {
                    return Err((self, error));
                }
            } else {
                return Ok(());
            }
        }
    }

    fn layout(&self) -> &ImageLayout {
        if let Some(layout) = &self.extended_layout {
            return layout;
        }
        match &self.source {
            ReadSource::ReadOnly => &unsafe { &*self.image }.layout,
            #[cfg(feature = "experimental-write")]
            ReadSource::Writable { layout, .. } | ReadSource::Layered { layout, .. } => layout,
        }
    }

    fn finish(&mut self, result: isize) {
        self.source.release_watch();
        // The data operation is finished. Release it before user code runs, so
        // a callback that closes the image does not wait for its own read.
        self.permit.release();
        let callback_pin = self.callback_pin.take();
        self.completion.finish(result, callback_pin);
    }

    /// A segment may cover several output spans (one scatter read) only when
    /// the object alone fills it: the provider has a scatter read, and there
    /// is no decryption, no import source and no parent byte from `logical` on.
    fn scatter_allowed(&self, logical: u64) -> bool {
        let image = unsafe { &*self.image };
        #[cfg(feature = "experimental-write")]
        if image.native_import_view.is_some() {
            return false;
        }
        self.rados.has_readv() && self.cryptor.is_none() && image.parent_overlap <= logical
    }

    /// Plan the next plain object segment at `logical`, with `position` output
    /// bytes already filled: the extent, the output span at that position,
    /// the scatter decision, its iovec list and the NUL-terminated object
    /// name. The serial engine [`Self::submit_next`] and the fan-out
    /// [`Self::submit_extents`] share this planning so a segment is cut the
    /// same way however it is submitted.
    fn plan_plain_segment(
        &mut self,
        logical: u64,
        position: usize,
    ) -> Result<PlannedSegment, c_int> {
        let remaining = (self.offset + self.total).saturating_sub(logical);
        let extent = self
            .layout()
            .first_extent(logical, remaining.min(i32::MAX as u64))
            .ok_or(-libc::EIO)?;
        let (buffer, span_remaining) = self.destination.current(position).ok_or(-libc::EIO)?;
        // One object read for the whole extent, scattered over the
        // application's iovecs: a guest's scatter list must not turn one
        // read into serial round trips (doc/perf/kvm-reference_host-20261111.md K2).
        let length = extent.length.min(i32::MAX as u64) as usize;
        let scatter = span_remaining < length && self.scatter_allowed(logical);
        let segment = if scatter {
            length
        } else {
            length.min(span_remaining)
        };
        if segment == 0 {
            return Err(-libc::EIO);
        }
        let pieces: Vec<libc::iovec> = if scatter {
            self.destination
                .pieces(segment)
                .map(|(base, length)| libc::iovec {
                    iov_base: base.cast(),
                    iov_len: length,
                })
                .collect()
        } else {
            Vec::new()
        };
        let mut object = std::mem::take(&mut self.name);
        self.layout()
            .write_object_name(extent.object_number, &mut object);
        if object.contains(&0) {
            return Err(-libc::EIO);
        }
        object.push(0);
        Ok(PlannedSegment {
            object_offset: extent.object_offset,
            buffer,
            segment,
            pieces,
            object,
        })
    }

    /// Plan the next encrypted object segment at `logical`: the whole crypto
    /// units of the raw (ciphertext) extent, staged in `crypto_buffer`, and
    /// the NUL-terminated object name. A trailing fragment may contain only
    /// padding after all caller bytes have already been published, so it has
    /// no output span.
    fn plan_crypto_segment(&mut self, logical: u64) -> Result<(u64, *mut c_char, usize), c_int> {
        let Some(crypto) = self.cryptor.as_ref() else {
            return Err(-libc::EIO);
        };
        let raw_offset = crypto.raw_offset(logical).map_err(|_| -libc::EOVERFLOW)?;
        // Whole crypto units, capped by the wire length field.
        let request_limit =
            (i32::MAX as u64 / crypto.sector_size() as u64) * crypto.sector_size() as u64;
        let extent = self
            .layout()
            .first_extent(raw_offset, (self.total - self.completed).min(request_limit))
            .ok_or(-libc::EIO)?;
        let Some(segment) = super::crypto_segment_length(extent.length.min(usize::MAX as u64), 16)
        else {
            return Err(-libc::EIO);
        };
        if segment == 0 || !segment.is_multiple_of(16) {
            return Err(-libc::EIO);
        }
        if self
            .crypto_buffer
            .try_reserve(segment.saturating_sub(self.crypto_buffer.len()))
            .is_err()
        {
            return Err(-libc::ENOMEM);
        }
        self.crypto_buffer.resize(segment, 0);
        let mut name = std::mem::take(&mut self.name);
        self.layout()
            .write_object_name(extent.object_number, &mut name);
        if name.contains(&0) {
            return Err(-libc::EIO);
        }
        name.push(0);
        self.name = name;
        Ok((
            extent.object_offset,
            self.crypto_buffer.as_mut_ptr().cast(),
            segment,
        ))
    }

    /// Hand ownership to the next RADOS callback after its submission is
    /// accepted. A second permit and object-name Arc keep both inputs alive
    /// if the callback races the return from the submission function.
    fn submit_next(mut self: Box<Self>) -> Result<(), (Box<Self>, c_int)> {
        let logical = self.offset + self.completed;
        let (object_offset, destination, segment, pieces) = if self.cryptor.is_none() {
            let planned = match self.plan_plain_segment(logical, self.completed as usize) {
                Ok(planned) => planned,
                Err(error) => return Err((self, error)),
            };
            self.name = planned.object;
            (
                planned.object_offset,
                planned.buffer,
                planned.segment,
                planned.pieces,
            )
        } else {
            match self.plan_crypto_segment(logical) {
                Ok((object_offset, buffer, segment)) => {
                    (object_offset, buffer, segment, Vec::new())
                }
                Err(error) => return Err((self, error)),
            }
        };
        let object_ptr = self.name.as_ptr().cast::<c_char>();
        // SAFETY: NUL-terminated just above (no interior NUL). The buffer is
        // not touched again before the next `submit_next`, which runs only
        // after this segment's callback.
        let object = unsafe { std::ffi::CStr::from_ptr(object_ptr) };
        #[cfg(feature = "experimental-write")]
        {
            let image = unsafe { &*self.image };
            self.native_import_history_complete = match image.native_import_view.as_deref() {
                Some(view)
                    if self.migration_state
                        != Some(crate::image_api::migration::MIGRATION_STATE_EXECUTED) =>
                {
                    match view.object_revision_complete(object) {
                        Ok(complete) => Some(complete),
                        Err(error) => return Err((self, error)),
                    }
                }
                _ => None,
            };
        }
        let submission_guard = match self.permit.retain() {
            Ok(guard) => guard,
            Err(error) => return Err((self, error)),
        };
        self.logical = logical;
        self.segment = segment;
        let io = self.io;
        let rados = self.rados;
        #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
        let sparse_guard = if self.cryptor.is_some() {
            let image = unsafe { &*self.image };
            let state =
                match image
                    ._contexts
                    .prepare_sparse_read(io, object, object_offset, segment)
                {
                    Ok(state) => state,
                    Err(error) => return Err((self, error)),
                };
            self.sparse = Some(Arc::clone(&state));
            Some(state)
        } else {
            None
        };
        let raw = Box::into_raw(self);
        let request = RadosAioReadRequest {
            io,
            object: object_ptr,
            buffer: destination,
            length: segment,
            offset: object_offset,
        };
        // `pieces` is the scatter list of a plain guest read; it is empty for
        // one contiguous span and for a crypto staging read.
        #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
        let status = unsafe {
            if let Some(sparse) = &sparse_guard {
                rados.submit_sparse(request, sparse, raw.cast(), read_callback)
            } else if !pieces.is_empty() {
                rados.submit_readv(request, &pieces, raw.cast(), read_callback)
            } else {
                rados.submit_read(request, raw.cast(), read_callback)
            }
        };
        #[cfg(not(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64")))]
        let status = unsafe {
            if pieces.is_empty() {
                rados.submit_read(request, raw.cast(), read_callback)
            } else {
                rados.submit_readv(request, &pieces, raw.cast(), read_callback)
            }
        };
        drop(submission_guard);
        if status == 0 {
            Ok(())
        } else {
            // Rejected RADOS submissions do not invoke their callback.
            Err((unsafe { Box::from_raw(raw) }, status))
        }
    }

    /// Whether this read may submit every object extent at once.
    ///
    /// A plain extent read fills its own destination span (or zeroes it), so
    /// one object read per extent is independent of every other extent. Four
    /// read classes are not and keep the serial engine:
    /// - an encrypted read stages and decrypts whole crypto units in order
    ///   (`crypto_buffer`, `segment`),
    /// - a read with a parent byte in its range may resolve it through
    ///   `submit_parent`, which walks the layer spans in order,
    /// - an import destination reads an object the migration has not installed
    ///   yet from its source (`native_import_history_complete`),
    /// - a vectored read whose spans write the same memory applies them in
    ///   vector order, where a later entry wins over an earlier one.
    fn extents_parallel(&self) -> bool {
        if self.destination.has_overlapping_spans() {
            return false;
        }
        if self.cryptor.is_some() {
            return false;
        }
        let image = unsafe { &*self.image };
        #[cfg(feature = "experimental-write")]
        if image.native_import_view.is_some() {
            return false;
        }
        let inherits = self.source.inherits_parent();
        // A missing object at or after the parent overlap inherits nothing:
        // every extent of this read is zero-filled or served by the head.
        !inherits || image.parent_overlap <= self.offset
    }

    /// Submit every object extent of a plain read at once, the fan-out the
    /// pipelined write uses (`flat_writer::submit_pipelined_write`): one
    /// asynchronous object read per extent, each into its own destination
    /// span, with no in-flight cap. Replies arrive in any order; each extent
    /// publishes only into its own span, and the last reference settles the
    /// read with the lowest failing extent's error or the byte count.
    ///
    /// The job is handed back only while nothing was submitted, so the caller
    /// owns it for a planning error. Once an extent is in flight the error
    /// reaches the caller through the completion, after the extents that were
    /// already submitted have returned.
    fn submit_extents(mut self: Box<Self>) -> Result<(), (Box<Self>, c_int)> {
        let fanout = ReadFanout::new(self.rados);
        let end = match self.offset.checked_add(self.total) {
            Some(end) => end,
            None => return Err((self, -libc::EOVERFLOW)),
        };
        let mut logical = self.offset;
        let mut position = 0usize;
        let mut status = 0;
        while status == 0 && logical < end {
            let planned = match self.plan_plain_segment(logical, position) {
                Ok(planned) => planned,
                Err(error) => {
                    status = error;
                    break;
                }
            };
            self.destination.advance(planned.segment);
            let submission_guard = match self.permit.retain() {
                Ok(guard) => guard,
                Err(error) => {
                    status = error;
                    break;
                }
            };
            fanout.begin();
            let extent = ReadExtent {
                fanout: Arc::clone(&fanout),
                logical,
                object: planned.object,
                buffer: planned.buffer,
                length: planned.segment,
                pieces: planned.pieces,
            };
            // The submission call must not borrow the request: a provider may
            // complete (and free) it inside that call, so the scatter list is
            // held by a local reference of its own.
            let pieces = extent.pieces.clone();
            let raw = Box::into_raw(Box::new(extent));
            // SAFETY: `raw` is the uniquely owned request; the provider copies
            // the name at submission and the callback consumes the request.
            let request = RadosAioReadRequest {
                io: self.io,
                object: unsafe { (*raw).object.as_ptr().cast() },
                buffer: planned.buffer,
                length: planned.segment,
                offset: planned.object_offset,
            };
            let submitted = unsafe {
                if pieces.is_empty() {
                    self.rados
                        .submit_read(request, raw.cast(), read_extent_callback)
                } else {
                    self.rados
                        .submit_readv(request, &pieces, raw.cast(), read_extent_callback)
                }
            };
            drop(submission_guard);
            if submitted != 0 {
                // A rejected submission invokes no callback: consume the
                // request's fan-in reference with the refusal.
                unsafe { (*Box::from_raw(raw)).settle(submitted) };
                status = submitted;
                break;
            }
            logical += planned.segment as u64;
            position += planned.segment;
        }
        let mut job = self;
        let done: ReadDone = Box::new(move |status| {
            // The read settles once every submitted extent returned, so no
            // callback writes into the caller's output after this point.
            let result = if status == 0 {
                job.output_length as isize
            } else {
                status as isize
            };
            job.finish(result);
        });
        fanout.finish_submission(logical, status, done);
        Ok(())
    }

    /// Publish the decrypted `crypto_buffer` segment to the caller's spans,
    /// trimmed to the requested range.
    fn publish_crypto_segment(&mut self) -> Result<(), c_int> {
        publish_crypto_segment(
            &mut self.destination,
            &self.crypto_buffer,
            self.completed,
            self.segment,
            self.output_skip,
            self.output_length,
            &mut self.published,
        )
    }

    unsafe fn accept_segment(
        &mut self,
        read: c_int,
        #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
        sparse: Option<(
            u64,
            Result<crate::rados_context::sparse_read::SparseReply, i32>,
        )>,
    ) -> Result<(), c_int> {
        if self.cryptor.is_some() {
            #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
            return self.accept_crypto_segment(read, sparse);
            #[cfg(not(all(
                target_os = "linux",
                target_env = "gnu",
                target_pointer_width = "64"
            )))]
            return self.accept_crypto_segment(read);
        }
        #[cfg(feature = "experimental-write")]
        if let Some(complete) = self.native_import_history_complete {
            if read < 0 && read != -libc::ENOENT {
                return Err(read);
            }
            let image = unsafe { &*self.image };
            let source = image.native_import_view.as_deref().ok_or(-libc::EIO)?;
            let destination = self
                .destination
                .current(self.completed as usize)
                .ok_or(-libc::EIO)?
                .0;
            if complete {
                if read == -libc::ENOENT {
                    unsafe { ptr::write_bytes(destination, 0, self.segment) };
                } else if read as usize > self.segment {
                    return Err(-libc::EIO);
                } else {
                    unsafe {
                        ptr::write_bytes(
                            destination.add(read as usize),
                            0,
                            self.segment - read as usize,
                        )
                    };
                }
            } else {
                let state = self
                    .migration_state
                    .unwrap_or_else(|| source.migration_state());
                unsafe {
                    source.read_into_for_state(state, self.logical, self.segment, destination)?
                };
            }
            self.completed += self.segment as u64;
            self.destination.advance(self.segment);
            return Ok(());
        }
        let image = unsafe { &*self.image };
        let (destination, span_remaining) = self
            .destination
            .current(self.completed as usize)
            .ok_or(-libc::EIO)?;
        if self.segment > span_remaining {
            // A scatter segment (`scatter_allowed`): the object alone fills
            // it, an absent object or a short read with zeros.
            let filled = match read {
                read if read == -libc::ENOENT => 0,
                read if read < 0 => return Err(read),
                read if read as usize > self.segment => return Err(-libc::EIO),
                read => read as usize,
            };
            let mut at = 0;
            for (base, length) in self.destination.pieces(self.segment) {
                let from = filled.saturating_sub(at).min(length);
                unsafe { ptr::write_bytes(base.add(from), 0, length - from) };
                at += length;
            }
            self.completed += self.segment as u64;
            self.destination.advance(self.segment);
            return Ok(());
        }
        if read == -libc::ENOENT {
            #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
            if self.parent_resolved {
                self.parent_resolved = false;
                self.completed += self.segment as u64;
                self.destination.advance(self.segment);
                return Ok(());
            }
            #[cfg(feature = "experimental-write")]
            let from_native_import = match (
                &image.native_import_view,
                self.migration_state.or_else(|| {
                    image
                        .native_import_view
                        .as_deref()
                        .map(crate::migration_api::ImportView::migration_state)
                }),
            ) {
                (Some(source), Some(state))
                    if state != crate::image_api::migration::MIGRATION_STATE_EXECUTED =>
                {
                    unsafe {
                        source.read_into_for_state(
                            state,
                            self.logical,
                            self.segment,
                            destination,
                        )?
                    };
                    true
                }
                _ => false,
            };
            #[cfg(not(feature = "experimental-write"))]
            let from_native_import = false;
            if !from_native_import {
                let overlap = image.parent_overlap;
                let inherited = if self.source.inherits_parent() {
                    overlap
                        .saturating_sub(self.logical)
                        .min(self.segment as u64)
                } else {
                    0
                };
                if inherited != 0 {
                    unsafe {
                        read_missing_parent_span(
                            image,
                            overlap,
                            self.logical,
                            inherited,
                            destination,
                            &mut self.scratch,
                        )?
                    };
                }
                unsafe {
                    ptr::write_bytes(
                        destination.add(inherited as usize),
                        0,
                        self.segment - inherited as usize,
                    )
                };
            }
        } else if read < 0 {
            return Err(read);
        } else if read as usize > self.segment {
            return Err(-libc::EIO);
        } else {
            unsafe {
                ptr::write_bytes(
                    destination.add(read as usize),
                    0,
                    self.segment - read as usize,
                )
            };
        }
        self.completed += self.segment as u64;
        self.destination.advance(self.segment);
        Ok(())
    }

    /// Accept one reply of an encrypted read: decrypt the destination
    /// object, or serve a migration source's plaintext for an object the
    /// import has not installed yet (spec ffi-encryption "Read").
    fn accept_crypto_segment(
        &mut self,
        read: c_int,
        #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
        sparse: Option<(
            u64,
            Result<crate::rados_context::sparse_read::SparseReply, i32>,
        )>,
    ) -> Result<(), c_int> {
        let Some(crypto) = &self.cryptor else {
            return Err(-libc::EIO);
        };
        // A loaded destination format reads an object the migration has not
        // installed yet as the source's plaintext, through the same view read
        // the synchronous path uses (`read_native_import_units` above); the
        // source serves DATA-area offsets and the bytes are not decrypted
        // again. An installed object takes the decrypted read below.
        #[cfg(feature = "experimental-write")]
        if self.native_import_history_complete == Some(false) {
            if read < 0 && read != -libc::ENOENT {
                return Err(read);
            }
            let image = unsafe { &*self.image };
            let source = image.native_import_view.as_deref().ok_or(-libc::EIO)?;
            let state = self
                .migration_state
                .unwrap_or_else(|| source.migration_state());
            unsafe {
                source.read_into_for_state(
                    state,
                    self.logical,
                    self.segment,
                    self.crypto_buffer.as_mut_ptr().cast(),
                )?
            };
            self.publish_crypto_segment()?;
            self.completed += self.segment as u64;
            return Ok(());
        }
        #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
        {
            let (object_offset, reply) = sparse.ok_or(-libc::EIO)?;
            match reply {
                Ok(reply) => crate::rados_context::sparse_read::decrypt_reply(
                    reply,
                    object_offset,
                    self.logical,
                    &mut self.crypto_buffer,
                    crypto,
                )?,
                Err(status) if status == -libc::ENOENT => {
                    if self.parent_resolved {
                        self.parent_resolved = false;
                    } else {
                        let image = unsafe { &*self.image };
                        let overlap = crate::parent_read::data_area_overlap(
                            image.parent_overlap,
                            Some(crypto),
                        );
                        let inherited = overlap
                            .saturating_sub(self.logical)
                            .min(self.segment as u64);
                        if inherited != 0 {
                            unsafe {
                                read_missing_parent_span(
                                    image,
                                    overlap,
                                    self.logical,
                                    inherited,
                                    self.crypto_buffer.as_mut_ptr().cast(),
                                    &mut self.scratch,
                                )?
                            };
                        }
                        self.crypto_buffer[inherited as usize..].fill(0);
                    }
                }
                Err(status) => return Err(status),
            }
        }
        #[cfg(not(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64")))]
        {
            let absent = read == -libc::ENOENT;
            if absent {
                let image = unsafe { &*self.image };
                let overlap =
                    crate::parent_read::data_area_overlap(image.parent_overlap, Some(crypto));
                let inherited = overlap
                    .saturating_sub(self.logical)
                    .min(self.segment as u64);
                if inherited != 0 {
                    unsafe {
                        read_missing_parent_span(
                            image,
                            overlap,
                            self.logical,
                            inherited,
                            self.crypto_buffer.as_mut_ptr().cast(),
                            &mut self.scratch,
                        )?
                    };
                }
                self.crypto_buffer[inherited as usize..].fill(0);
            } else if read < 0 {
                return Err(read);
            } else {
                let length = read as usize;
                if length > self.segment || !length.is_multiple_of(16) {
                    return Err(-libc::EIO);
                }
                crypto
                    .crypt_blocks(&mut self.crypto_buffer[..length], self.logical, true)
                    .map_err(|_| -libc::EIO)?;
                self.crypto_buffer[length..].fill(0);
            }
        }
        self.publish_crypto_segment()?;
        self.completed += self.segment as u64;
        Ok(())
    }
}

/// Completion fan-in of one fanned-out plain image read: one reference per
/// object extent plus one for the submitting thread, the shape of the
/// pipelined write's fan-in (`crate::pipelined_write::WriteFanout`). Like the
/// write fan-out it has no in-flight cap: every extent of the read is
/// submitted at once.
///
/// Unlike the write fan-out it keeps the error of the lowest failing logical
/// offset, not the first error that arrives: the serial engine stops at the
/// first failing extent in logical order, so the reported error must not
/// depend on the completion order.
struct ReadFanout {
    /// Extents in flight plus the submitting thread's reference, so a provider
    /// that completes inside its submission call cannot settle the read before
    /// every extent was submitted.
    remaining: AtomicUsize,
    /// Error selection and the completion that settles the read.
    settle: Mutex<Settle>,
    rados: RadosAioFns,
}

/// Error selection and settlement of one fanned-out image read.
struct Settle {
    /// Logical offset of the lowest failing extent so far, and its error: the
    /// serial engine stops at the first failing extent in logical order, so a
    /// read reports that extent's error however its replies arrive.
    failure: Option<(u64, c_int)>,
    /// Installed when submission ends; runs once, after the last reference.
    done: Option<ReadDone>,
}

/// Settles a fanned-out image read with its first error in logical order or
/// its byte count. It runs on a provider callback thread or inside the
/// submission call: it must not wait for I/O.
type ReadDone = Box<dyn FnOnce(c_int) + Send>;

impl ReadFanout {
    fn new(rados: RadosAioFns) -> Arc<Self> {
        Arc::new(Self {
            remaining: AtomicUsize::new(1),
            settle: Mutex::new(Settle {
                failure: None,
                done: None,
            }),
            rados,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Settle> {
        self.settle
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
    }

    /// Account one object extent before its submission.
    fn begin(&self) {
        self.remaining.fetch_add(1, Ordering::AcqRel);
    }

    /// Consume one extent's reference with its result at its logical offset.
    fn complete(&self, logical: u64, status: c_int) {
        self.record(logical, status);
        self.release();
    }

    /// End submission: keep the error at the position where submission
    /// stopped, install `done` and drop the submitter's reference.
    ///
    /// That position is greater than the logical offset of every extent that
    /// was submitted, so a failing extent always outranks the reason
    /// submission stopped.
    fn finish_submission(&self, stopped_at: u64, status: c_int, done: ReadDone) {
        self.record(stopped_at, status);
        {
            let mut settle = self.lock();
            settle.done = Some(done);
        }
        self.release();
    }

    /// Keep the error of the lowest failing extent; successes and higher
    /// offsets do not replace a recorded failure.
    fn record(&self, logical: u64, status: c_int) {
        if status >= 0 {
            return;
        }
        let mut settle = self.lock();
        let lower = match settle.failure {
            Some((at, _)) => logical < at,
            None => true,
        };
        if lower {
            settle.failure = Some((logical, status));
        }
    }

    fn release(&self) {
        if self.remaining.fetch_sub(1, Ordering::AcqRel) != 1 {
            return;
        }
        // The last reference: no other thread changes the selection now.
        let (done, status) = {
            let mut settle = self.lock();
            let status = match settle.failure {
                Some((_, status)) => status,
                None => 0,
            };
            (settle.done.take(), status)
        };
        if let Some(done) = done {
            done(status);
        }
    }
}

/// One asynchronous object read of a fanned-out image read: its own
/// destination span, object name and fan-in reference.
struct ReadExtent {
    /// Fan-in state of the image read; this request holds one reference.
    fanout: Arc<ReadFanout>,
    /// Logical image offset of the extent's first byte: the error-order key of
    /// the fan-in.
    logical: u64,
    /// NUL-terminated data-object name. The provider may borrow it through the
    /// callback, which consumes this request.
    object: Vec<u8>,
    /// Destination of the extent: `length` payload bytes at `buffer`, cut
    /// across `pieces` when the extent fills several output spans.
    buffer: *mut c_char,
    length: usize,
    /// Scatter pieces covering `length` bytes at `buffer`; empty for one
    /// contiguous span.
    pieces: Vec<libc::iovec>,
}

// SAFETY: the submitting thread hands the request to the provider and its
// callback alone touches it afterwards; the destination is the caller's
// output, writable until the completion fires.
unsafe impl Send for ReadExtent {}

impl ReadExtent {
    /// Publish this extent's reply into its own destination span and return
    /// its error: a missing object or the tail of a short read is zero-filled,
    /// and more bytes than the span holds are refused as `-EIO`, as the serial
    /// engine does.
    ///
    /// # Safety
    /// The destination stays writable until this extent's completion fires.
    unsafe fn publish(&self, read: c_int) -> c_int {
        let filled = match read {
            read if read == -libc::ENOENT => 0,
            read if read < 0 => return read,
            read => read as usize,
        };
        if filled > self.length {
            return -libc::EIO;
        }
        if self.pieces.is_empty() {
            // SAFETY: the caller keeps this span writable until the
            // completion fires, and only this extent writes it.
            unsafe { ptr::write_bytes(self.buffer.add(filled), 0, self.length - filled) };
        } else {
            let mut at = 0usize;
            for piece in &self.pieces {
                let length = piece.iov_len;
                let from = filled.saturating_sub(at).min(length);
                // SAFETY: each piece points into the caller's output, writable
                // until the completion fires; the pieces do not overlap.
                unsafe {
                    ptr::write_bytes(piece.iov_base.cast::<u8>().add(from), 0, length - from)
                };
                at += length;
            }
        }
        0
    }

    /// Consume this extent's fan-in reference with `status`, when the provider
    /// refused the submission and invokes no callback.
    fn settle(self, status: c_int) {
        self.fanout.complete(self.logical, status);
    }
}

/// RADOS completion callback of one extent of a fanned-out image read.
///
/// # Safety
/// `completion` is the callback's live RADOS completion; `arg` comes from this
/// extent's submission and is consumed here exactly once.
unsafe extern "C" fn read_extent_callback(completion: *mut c_void, arg: *mut c_void) {
    let extent = unsafe { Box::from_raw(arg.cast::<ReadExtent>()) };
    let read = unsafe { extent.fanout.rados.take_result(completion) };
    let status = unsafe { extent.publish(read) };
    // Consuming the request releases its fan-in reference; the last one
    // settles the image read.
    extent.settle(status);
}

#[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
unsafe extern "C" fn parent_read_callback(completion: *mut c_void, arg: *mut c_void) {
    let submission = unsafe { Arc::from_raw(arg.cast::<ParentSubmission>()) };
    if !unsafe { submission.completed(completion) } {
        return;
    }
    let mut job = unsafe { Box::from_raw(submission.job) };
    if let Err(error) = unsafe { accept_parent_completion(&mut job, completion) } {
        job.finish(error as isize);
    } else if let Err((mut job, error)) = job.submit_parent() {
        job.finish(error as isize);
    }
}

#[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
unsafe fn accept_parent_completion(job: &mut ReadJob, completion: *mut c_void) -> Result<(), i32> {
    let request = job
        .parent
        .as_mut()
        .and_then(|parent| parent.active.take())
        .ok_or(-libc::EIO)?;
    let result = unsafe { request.rados.take_result(completion) };
    let sparse = request
        .sparse
        .as_ref()
        .map(|state| unsafe { state.finish(result) });
    (|| -> Result<(), i32> {
        let status = match sparse {
            Some(Ok(reply)) => {
                let buffer = request.buffer.as_ref().ok_or(-libc::EIO)?;
                // SAFETY: the provider has completed and this callback owns the result.
                let buffer = unsafe { &mut *buffer.0.get() };
                crate::rados_context::sparse_read::decrypt_reply(
                    reply,
                    request.object_offset,
                    request.logical,
                    buffer,
                    request.crypto.as_ref().ok_or(-libc::EIO)?,
                )?;
                0
            }
            Some(Err(error)) => error,
            None => result,
        };
        let outcome = if status == -libc::ENOENT {
            crate::parent_read::LayerRead::Missing {
                length: request.length,
                overlap: request.overlap,
            }
        } else {
            if status < 0 {
                return Err(status);
            }
            if request.crypto.is_none() {
                let read = status as usize;
                if read > request.length {
                    return Err(-libc::EIO);
                }
                job.parent_target(request.span.start, request.length)?[read..].fill(0);
            } else {
                let buffer = request.buffer.as_ref().ok_or(-libc::EIO)?;
                // SAFETY: the completed request exclusively owns the buffer.
                let buffer = unsafe { &*buffer.0.get() };
                let end = request.skip.checked_add(request.length).ok_or(-libc::EIO)?;
                let bytes = buffer.get(request.skip..end).ok_or(-libc::EIO)?;
                job.parent_target(request.span.start, request.length)?
                    .copy_from_slice(bytes);
            }
            crate::parent_read::LayerRead::Present {
                length: request.length,
                data_bytes: request.length,
                object_present: true,
            }
        };
        job.parent
            .as_mut()
            .ok_or(-libc::EIO)?
            .resolver
            .accept(request.span, outcome)
    })()
}

unsafe extern "C" fn read_callback(rados_completion: *mut c_void, arg: *mut c_void) {
    let mut job = unsafe { Box::from_raw(arg.cast::<ReadJob>()) };
    let result = unsafe { job.rados.take_result(rados_completion) };
    #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
    let sparse_guard = job.sparse.take();
    #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
    let sparse = sparse_guard
        .as_ref()
        .map(|state| (state.offset(), unsafe { state.finish(result) }));
    #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
    {
        let missing = match &sparse {
            Some((_, Err(error))) => *error == -libc::ENOENT,
            Some(_) => false,
            None => result == -libc::ENOENT,
        };
        let image = unsafe { &*job.image };
        #[cfg(feature = "experimental-write")]
        let native_import = job.native_import_history_complete.is_some()
            || image.native_import_view.as_deref().is_some_and(|source| {
                job.migration_state
                    .unwrap_or_else(|| source.migration_state())
                    != crate::image_api::migration::MIGRATION_STATE_EXECUTED
            });
        #[cfg(not(feature = "experimental-write"))]
        let native_import = false;
        let inherits = job.cryptor.is_some() || job.source.inherits_parent();
        let overlap =
            crate::parent_read::data_area_overlap(image.parent_overlap, job.cryptor.as_deref());
        let inherited = if missing && !native_import && inherits {
            overlap.saturating_sub(job.logical).min(job.segment as u64) as usize
        } else {
            0
        };
        if inherited != 0 {
            if let Err(error) = job
                .parent_target(inherited, job.segment - inherited)
                .map(|tail| tail.fill(0))
            {
                job.finish(error as isize);
                return;
            }
            job.parent = Some(ParentRead {
                resolver: crate::parent_read::ParentResolver::new(
                    0,
                    overlap,
                    job.logical,
                    inherited,
                ),
                active: None,
            });
            if let Err((mut job, error)) = job.submit_parent() {
                job.finish(error as isize);
            }
            return;
        }
    }
    #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
    let accepted = unsafe { job.accept_segment(result, sparse) };
    #[cfg(not(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64")))]
    let accepted = unsafe { job.accept_segment(result) };
    if let Err(error) = accepted {
        job.finish(error as isize);
        return;
    }
    if job.completed == job.total {
        let result = job.output_length as isize;
        job.finish(result);
        return;
    }
    if let Err((mut job, error)) = job.submit_next() {
        job.finish(error as isize);
    }
}

/// Submit an image read without blocking on its data-object replies.
///
/// # Safety
/// `image` must be a live image. For positive `length`, `buffer`
/// remains writable for that many bytes until completion; the caller must
/// not access it concurrently. `completion` is live and unsubmitted. Closing
/// the image after acceptance waits for the read and callback to finish.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_aio_read(
    image: *mut c_void,
    offset: u64,
    length: usize,
    buffer: *mut c_char,
    completion: *mut c_void,
) -> c_int {
    if length != 0 && buffer.is_null() {
        return -libc::EINVAL;
    }
    unsafe {
        submit_image_read(
            image,
            offset,
            length,
            ReadDestination::Contiguous(buffer),
            completion,
        )
    }
}

/// Submit an image read with RADOS operation flags.
///
/// # Safety
/// The buffer and completion lifetime requirements are those of `rbd_aio_read`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_aio_read2(
    image: *mut c_void,
    offset: u64,
    length: usize,
    buffer: *mut c_char,
    completion: *mut c_void,
    _op_flags: c_int,
) -> c_int {
    unsafe { rbd_aio_read(image, offset, length, buffer, completion) }
}

/// Submit a vectored read using copied descriptors and the scalar image read engine.
///
/// Two entries that write the same memory are applied in vector order: the
/// later entry wins over an earlier one, as the serial engine fills them.
/// Disjoint entries are filled by the parallel per-extent fan-out.
///
/// # Safety
/// `iov` must point to `iovcnt` readable descriptors. Every positive-length
/// destination remains writable and stable through completion. The image and
/// completion obey the same ownership contract as `rbd_aio_read`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_aio_readv(
    image: *mut c_void,
    iov: *const Iovec,
    iovcnt: c_int,
    offset: u64,
    completion: *mut c_void,
) -> c_int {
    if iovcnt <= 0 || iov.is_null() {
        return -libc::EINVAL;
    }
    let descriptors = unsafe { std::slice::from_raw_parts(iov, iovcnt as usize) };
    let mut total = 0usize;
    let mut spans = Vec::new();
    if spans.try_reserve_exact(descriptors.len()).is_err() {
        return -libc::ENOMEM;
    }
    for entry in descriptors {
        if entry.iov_len != 0 && entry.iov_base.is_null() {
            return -libc::EINVAL;
        }
        total = match total.checked_add(entry.iov_len) {
            Some(total) if total <= isize::MAX as usize => total,
            _ => return -libc::EINVAL,
        };
        if entry.iov_len != 0 {
            spans.push(OutputSpan {
                base: entry.iov_base.cast(),
                length: entry.iov_len,
            });
        }
    }
    unsafe {
        submit_image_read(
            image,
            offset,
            total,
            ReadDestination::Vector {
                spans: spans.into_boxed_slice(),
                index: 0,
                used: 0,
            },
            completion,
        )
    }
}

unsafe fn submit_image_read(
    image: *mut c_void,
    offset: u64,
    length: usize,
    destination: ReadDestination,
    completion: *mut c_void,
) -> c_int {
    let ticket = match unsafe { Ticket::claim(completion) } {
        Ok(ticket) => ticket,
        Err(error) => return error,
    };
    if image.is_null() || length > isize::MAX as usize {
        return ticket.fail(-libc::EINVAL, None);
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    if let Err(status) = ticket.bind_image_strand(image, &handle.strand) {
        return ticket.fail(status, None);
    }
    ticket.bind_image_events(handle);
    let permit = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(error) => return ticket.fail(error, None),
    };
    // The read owns the image until its callback returns.
    let callback_pin = match CallbackPin::reserve(&handle.activity) {
        Ok(pin) => pin,
        Err(error) => {
            drop(permit);
            return ticket.fail(error, None);
        }
    };
    let selected_view = match handle.current_read_view() {
        Ok(view) => view,
        Err(error) => {
            drop(permit);
            return ticket.fail(error, Some(callback_pin));
        }
    };
    #[cfg(feature = "experimental-write")]
    let (admission, selected_view, migration_state) = {
        let base = selected_view.as_deref().unwrap_or(handle);
        if let Some(writer) = &base.writer {
            // Steady state: the writer's published admission is current, so
            // this thread never waits for a serial write that holds the
            // writer mutex. Only a newer watch generation (or no publication
            // yet) takes the mutex and refreshes.
            let published = base
                .read_admission
                .as_ref()
                .and_then(|store| store.current())
                .map(|snapshot| snapshot.admit());
            let admitted = match published {
                Some(Ok(admitted)) => admitted,
                Some(Err(Some(error))) => {
                    drop(selected_view);
                    drop(permit);
                    return ticket.fail(error, Some(callback_pin));
                }
                Some(Err(None)) | None => {
                    let mut writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
                    match writer.admit_aio_read() {
                        Ok(admitted) => admitted,
                        Err(error) => {
                            drop(writer);
                            drop(selected_view);
                            drop(permit);
                            return ticket.fail(error, Some(callback_pin));
                        }
                    }
                }
            };
            let migration_state = admitted.migration_state;
            let (layered, epoch) = (admitted.layered, admitted.view_epoch);
            if layered {
                let current = match base.layered_head_view(epoch) {
                    Ok(view) => view,
                    Err(error) => {
                        drop(admitted);
                        drop(selected_view);
                        drop(permit);
                        return ticket.fail(error, Some(callback_pin));
                    }
                };
                (Some((admitted, true)), Some(current), migration_state)
            } else {
                (Some((admitted, false)), selected_view, migration_state)
            }
        } else {
            (None, selected_view, None)
        }
    };
    let read_handle = selected_view.as_deref().unwrap_or(handle);
    #[cfg(feature = "experimental-write")]
    let (source, io, rados, image_size) = if let Some((admitted, layered)) = admission {
        let size = admitted.layout.image_size();
        let source = if layered {
            ReadSource::Layered {
                layout: admitted.layout,
                watch: Some(admitted.permit),
            }
        } else {
            ReadSource::Writable {
                layout: admitted.layout,
                watch: Some(admitted.permit),
                cryptor: admitted.cryptor,
            }
        };
        (source, admitted.io, admitted.rados, size)
    } else {
        (
            ReadSource::ReadOnly,
            read_handle._contexts.data_handle(),
            read_handle._contexts.aio_fns(),
            read_handle.layout.image_size(),
        )
    };
    #[cfg(feature = "experimental-write")]
    let migration_state = migration_state.or_else(|| {
        read_handle
            .native_import_view
            .as_deref()
            .map(crate::migration_api::ImportView::migration_state)
    });
    #[cfg(not(feature = "experimental-write"))]
    let (source, io, rados, image_size) = (
        ReadSource::ReadOnly,
        read_handle._contexts.data_handle(),
        read_handle._contexts.aio_fns(),
        read_handle.layout.image_size(),
    );
    #[cfg(feature = "experimental-write")]
    let cryptor = match &source {
        ReadSource::Writable { cryptor, .. } => cryptor.clone(),
        _ => read_handle.read_only_cryptor.load_full(),
    };
    #[cfg(not(feature = "experimental-write"))]
    let cryptor = read_handle.read_only_cryptor.load_full();
    let size = image_size.saturating_sub(cryptor.as_ref().map_or(0, |crypto| crypto.data_offset()));
    let output_length = size.saturating_sub(offset).min(length as u64);
    let (offset, output_skip, total) = if output_length == 0 {
        (offset, 0, 0)
    } else if let Some(crypto) = &cryptor {
        let sector = crypto.sector_size() as u64;
        let aligned = offset / sector * sector;
        let end = match offset
            .checked_add(output_length)
            .and_then(|end| end.checked_next_multiple_of(sector))
        {
            Some(end) => end,
            _ => {
                let mut source = source;
                source.release_watch();
                drop(selected_view);
                drop(permit);
                return ticket.fail(-libc::EINVAL, Some(callback_pin));
            }
        };
        (aligned, offset - aligned, end - aligned)
    } else {
        (offset, 0, output_length)
    };
    if total == 0 {
        let retained = Arc::clone(&ticket.completion);
        let mut source = source;
        let mut permit = permit;
        let result = if length != 0 {
            -libc::EINVAL as isize
        } else {
            0
        };
        crate::aio_dispatch::submit(move || {
            source.release_watch();
            permit.release();
            retained.finish(result, Some(callback_pin));
        });
        ticket.commit();
        return 0;
    }
    let extended_layout = if let Some(crypto) = &cryptor {
        let raw_end = offset
            .checked_add(total)
            .and_then(|end| end.checked_add(crypto.data_offset()));
        let raw_end = match raw_end {
            Some(end) => end,
            None => {
                let mut source = source;
                source.release_watch();
                drop(selected_view);
                drop(permit);
                return ticket.fail(-libc::EOVERFLOW, Some(callback_pin));
            }
        };
        let layout = match &source {
            ReadSource::ReadOnly => &read_handle.layout,
            #[cfg(feature = "experimental-write")]
            ReadSource::Writable { layout, .. } | ReadSource::Layered { layout, .. } => layout,
        };
        (raw_end > layout.image_size()).then(|| layout.clone().with_image_size(raw_end))
    } else {
        None
    };
    let job = Box::new(ReadJob {
        image: (read_handle as *const ImageHandle).cast_mut(),
        _selected_view: selected_view,
        source,
        extended_layout,
        io,
        destination,
        offset,
        total,
        completed: 0,
        segment: 0,
        logical: offset,
        name: Vec::new(),
        scratch: Vec::new(),
        crypto_buffer: Vec::new(),
        #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
        sparse: None,
        #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
        parent: None,
        #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
        parent_resolved: false,
        cryptor,
        output_skip,
        output_length,
        published: 0,
        rados,
        completion: Arc::clone(&ticket.completion),
        permit,
        callback_pin: Some(callback_pin),
        #[cfg(feature = "experimental-write")]
        migration_state,
        #[cfg(feature = "experimental-write")]
        native_import_history_complete: None,
    });
    let outcome = if job.extents_parallel() {
        job.submit_extents()
    } else {
        job.submit_next()
    };
    if let Err((job, error)) = outcome {
        // The failed job still owns the image until the error reaches the
        // caller, so deliver the error first and drop the job afterwards.
        let pin = job.callback_pin.clone();
        let status = ticket.fail(error, pin);
        drop(job);
        return status;
    }
    ticket.commit();
    0
}

#[cfg(all(test, feature = "experimental-write"))]
mod import_view_tests;

#[cfg(all(test, feature = "experimental-write"))]
mod admission_tests;

#[cfg(all(test, feature = "experimental-write"))]
mod parallel_tests;

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
    use std::thread;

    /// One segment of a crypto read (`submit_next`) publishes its decrypted
    /// unit-aligned bytes into the caller's spans, trimmed to the requested
    /// range at the head and at the tail, across span ends.
    #[test]
    fn crypto_segment_publishes_trimmed_bytes_across_span_ends() {
        let mut memory = [0u8; 64];
        let base = memory.as_mut_ptr().cast::<c_char>();
        let span = |at: usize, length: usize| OutputSpan {
            base: unsafe { base.add(at) },
            length,
        };
        // 7 + 9 + 13 = 29 caller bytes over three spans.
        let mut destination = ReadDestination::Vector {
            spans: vec![span(0, 7), span(16, 9), span(32, 13)].into_boxed_slice(),
            index: 0,
            used: 0,
        };
        // A 32-byte unit-aligned segment whose first 5 bytes precede the
        // requested range (`output_skip`), for a 29-byte request.
        let segment: Vec<u8> = (0..32u8).collect();
        let mut published = 0u64;
        publish_crypto_segment(&mut destination, &segment, 0, 32, 5, 29, &mut published).unwrap();
        assert_eq!(published, 27, "32-byte segment minus the 5 skipped bytes");
        let mut written = [0u8; 64];
        written.copy_from_slice(&memory);
        let flat: Vec<u8> = (0..27u8).map(|at| segment[5 + at as usize]).collect();
        assert_eq!(&written[..7], &flat[..7]);
        assert_eq!(&written[16..25], &flat[7..16]);
        assert_eq!(&written[32..43], &flat[16..27], "span ends inside the copy");
        assert_eq!(&written[43..48], &[0; 5], "the third span is not overrun");

        // The next segment continues after the first and fills the rest.
        let next: Vec<u8> = (32..48).collect();
        publish_crypto_segment(&mut destination, &next, 32, 16, 5, 29, &mut published).unwrap();
        assert_eq!(published, 29);
        written.copy_from_slice(&memory);
        assert_eq!(&written[43..45], &next[..2], "the last two caller bytes");
        assert_eq!(&written[45..48], &[0; 3]);
    }

    /// The requested length bounds the publication, not the crypto unit: a
    /// trailing segment that is padding only publishes nothing.
    #[test]
    fn crypto_publish_stops_at_the_requested_length() {
        let mut memory = [0u8; 8];
        let mut destination = ReadDestination::Contiguous(memory.as_mut_ptr().cast());
        let segment = [0xa5u8; 16];
        let mut published = 0u64;
        publish_crypto_segment(
            &mut destination,
            &segment,
            0,
            segment.len(),
            0,
            8,
            &mut published,
        )
        .unwrap();
        assert_eq!(published, 8);
        assert_eq!(memory, [0xa5; 8]);
        // A padded trailing unit after all caller bytes have been published.
        publish_crypto_segment(
            &mut destination,
            &segment,
            16,
            segment.len(),
            0,
            8,
            &mut published,
        )
        .unwrap();
        assert_eq!(published, 8);
        assert_eq!(memory, [0xa5; 8]);
    }

    /// A staged buffer shorter than the segment is refused instead of copied
    /// out of bounds.
    #[test]
    fn crypto_publish_refuses_a_short_staged_buffer() {
        let mut memory = [0u8; 16];
        let mut destination = ReadDestination::Contiguous(memory.as_mut_ptr().cast());
        let mut published = 0u64;
        assert_eq!(
            publish_crypto_segment(&mut destination, &[1u8; 8], 0, 16, 0, 16, &mut published),
            Err(-libc::EIO)
        );
        assert_eq!(published, 0);
        assert_eq!(memory, [0; 16]);
    }

    /// The scatter list of a segment starts at the current position, spans
    /// span ends, and `advance` walks across them (a scatter segment moves
    /// several spans at once).
    #[test]
    fn vector_destination_pieces_and_advance_cross_spans() {
        let mut memory = [0u8; 32];
        let base = memory.as_mut_ptr().cast::<c_char>();
        let span = |at: usize, length: usize| OutputSpan {
            base: unsafe { base.add(at) },
            length,
        };
        let mut destination = ReadDestination::Vector {
            spans: vec![span(0, 4), span(8, 6), span(20, 10)].into_boxed_slice(),
            index: 0,
            used: 0,
        };
        let offsets = |destination: &ReadDestination, length| {
            destination
                .pieces(length)
                .map(|(piece, length)| (piece as usize - base as usize, length))
                .collect::<Vec<_>>()
        };
        assert_eq!(offsets(&destination, 12), [(0, 4), (8, 6), (20, 2)]);
        destination.advance(5);
        assert_eq!(offsets(&destination, 20), [(9, 5), (20, 10)]);
        destination.advance(7);
        assert_eq!(
            destination
                .current(0)
                .map(|(piece, left)| (piece as usize - base as usize, left)),
            Some((22, 8))
        );
        assert_eq!(offsets(&destination, 8), [(22, 8)]);
        destination.advance(8);
        assert!(destination.current(0).is_none());
    }

    #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
    #[test]
    #[ignore = "T4: prints the size of one read job"]
    fn read_job_size() {
        println!("size_of ReadJob = {} bytes", std::mem::size_of::<ReadJob>());
    }

    #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
    #[test]
    fn inline_parent_completions_are_deferred_to_the_submission_loop() {
        use std::sync::atomic::AtomicU8;
        for token in 1..10_001usize {
            let submission = Arc::new(ParentSubmission {
                state: AtomicU8::new(PARENT_SUBMITTING),
                completion: std::cell::UnsafeCell::new(ptr::null_mut()),
                job: ptr::null_mut(),
            });
            let callback_arg = Arc::into_raw(Arc::clone(&submission));
            unsafe {
                parent_read_callback(
                    ptr::without_provenance_mut::<c_void>(token),
                    callback_arg.cast_mut().cast(),
                )
            };
            assert!(submission.submitted());
            assert_eq!(
                unsafe { *submission.completion.get() },
                ptr::without_provenance_mut::<c_void>(token)
            );
        }
    }

    #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
    #[test]
    fn parent_submit_and_callback_race_transfers_ownership_once() {
        use std::sync::{Barrier, atomic::AtomicU8};
        for _ in 0..500 {
            let submission = Arc::new(ParentSubmission {
                state: AtomicU8::new(PARENT_SUBMITTING),
                completion: std::cell::UnsafeCell::new(ptr::null_mut()),
                job: ptr::null_mut(),
            });
            let barrier = Arc::new(Barrier::new(2));
            let callback_submission = Arc::clone(&submission);
            let callback_barrier = Arc::clone(&barrier);
            let callback = thread::spawn(move || {
                callback_barrier.wait();
                unsafe { callback_submission.completed(ptr::without_provenance_mut::<c_void>(1)) }
            });
            barrier.wait();
            let submit_owns = submission.submitted();
            let callback_owns = callback.join().unwrap();
            assert_ne!(submit_owns, callback_owns);
            assert_eq!(
                unsafe { *submission.completion.get() },
                ptr::without_provenance_mut::<c_void>(1)
            );
        }
    }

    #[test]
    fn vectored_readv_rejects_invalid_shapes_before_touching_caller_memory() {
        // Matched reference contract (`get_iovec_length`): a nonpositive
        // count and an aggregate-length wrap return -EINVAL as the direct
        // submission status, leaving the completion untouched. The null-array
        // and null-base refusals are safe divergences: the pinned reference
        // dereferences both without validation. The isize::MAX aggregate cap
        // is this adapter's stricter slice bound; the reference would submit
        // such a shape and fail later through the completion.
        let entry = Iovec {
            iov_base: std::ptr::NonNull::<u8>::dangling().as_ptr().cast(),
            iov_len: 4,
        };
        assert_eq!(
            unsafe { rbd_aio_readv(ptr::null_mut(), &entry, 0, 0, ptr::null_mut()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_aio_readv(ptr::null_mut(), &entry, -1, 0, ptr::null_mut()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_aio_readv(ptr::null_mut(), ptr::null(), 1, 0, ptr::null_mut()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_aio_readv(ptr::null_mut(), &entry, 1, 0, ptr::null_mut()) },
            -libc::EINVAL
        );
        let chunk = usize::MAX / 2 + 1;
        let halves = [
            Iovec {
                iov_base: std::ptr::NonNull::<u8>::dangling().as_ptr().cast(),
                iov_len: chunk,
            },
            Iovec {
                iov_base: std::ptr::NonNull::<u8>::dangling().as_ptr().cast(),
                iov_len: chunk,
            },
        ];
        assert_eq!(
            unsafe { rbd_aio_readv(ptr::null_mut(), halves.as_ptr(), 2, 0, ptr::null_mut()) },
            -libc::EINVAL
        );
        let large = isize::MAX as usize;
        let dangling = std::ptr::NonNull::<u8>::dangling().as_ptr().cast();
        let wrap = [
            Iovec {
                iov_base: dangling,
                iov_len: large,
            },
            Iovec {
                iov_base: dangling,
                iov_len: large,
            },
            Iovec {
                iov_base: dangling,
                iov_len: large,
            },
        ];
        assert_eq!(
            unsafe { rbd_aio_readv(ptr::null_mut(), wrap.as_ptr(), 3, 0, ptr::null_mut()) },
            -libc::EINVAL
        );
    }
}

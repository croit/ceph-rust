// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Abort B5: revert the destination HEAD delta into the source HEAD.
//!
//! The spec ("Abort", "Revert semantics") copies the destination interval
//! `(boundary, HEAD]` into the source HEAD under the source's full snapshot
//! context and leaves the source size unchanged. Own drives that from the
//! existing diff machinery instead of a second object copier:
//!
//! * the destination HEAD view is walked against the boundary snapshot (or
//!   against the beginning of time when the record has no snap map), reporting
//!   coalesced extents and excluding inherited parent data — the destination's
//!   migration parent is the source itself;
//! * a present extent is read from the destination HEAD in object-sized pieces
//!   (one read per piece) and written through a [`FlatImageWriter`] opened for
//!   [`WritePurpose::MigrationSource`](crate::flat_writer), so every write
//!   carries the source's own snap context and its snapshots keep their
//!   revisions;
//! * an extent deleted after the boundary is discarded on the source through
//!   the writer's sparse path (never written as zeros);
//! * without a boundary the destination never owned the range, so absent
//!   extents write nothing (spec D9) and only own destination data is copied.
//!
//! Progress is reported per object of every copied extent. A failed read or
//! write is returned as its errno, so D1 stops the abort in ABORTING.

use super::{context_errno, diff_iterate::DiffCallback, head_errno};
use crate::FlatImageWriter;
use crate::flat_writer::OpenRefusal;
use crate::rados_context::RadosContextPair;
use rustyrbd::ImageLayout;
use rustyrbd::migration_revert::source_write_context;
use rustyrbd::migration_terminal::ImageRef;
use std::ffi::c_int;

/// The revert's I/O surface: destination reads and source writes.
trait RevertIo {
    /// Fill `buffer` from the destination HEAD at `offset`. A short reply ends
    /// the object's stored bytes; the rest of the piece reads as zeros.
    fn read_piece(&self, offset: u64, buffer: &mut [u8]) -> Result<(), c_int>;
    fn write(&mut self, offset: u64, data: &[u8]) -> Result<usize, c_int>;
    fn discard(&mut self, offset: u64, length: u64) -> Result<(), c_int>;
}

/// One read-only destination view at the HEAD revision.
struct DestinationView {
    handle: Box<crate::image_api::ImageHandle>,
    layout: ImageLayout,
}

impl DestinationView {
    fn open(contexts: &RadosContextPair, image: &ImageRef) -> Result<Self, c_int> {
        let pair = contexts
            .for_pool_namespace(image.pool_id, &image.namespace)
            .map_err(context_errno)?;
        let handle = crate::image_api::open_read_only_image_with_pair(pair, &image.id, true, None)?;
        let layout = (*handle.layout()).clone();
        Ok(Self { handle, layout })
    }

    fn read_piece(&self, offset: u64, buffer: &mut [u8]) -> Result<(), c_int> {
        if buffer.is_empty() {
            return Ok(());
        }
        buffer.fill(0);
        let read = unsafe {
            crate::image_api::rbd_read(
                (&*self.handle as *const crate::image_api::ImageHandle)
                    .cast_mut()
                    .cast(),
                offset,
                buffer.len(),
                buffer.as_mut_ptr().cast(),
            )
        };
        if read < 0 {
            return Err(read as c_int);
        }
        let received = usize::try_from(read).map_err(|_| -libc::EIO)?;
        if received > buffer.len() {
            return Err(-libc::EIO);
        }
        if received < buffer.len() {
            buffer[received..].fill(0);
        }
        Ok(())
    }
}

/// The production I/O: destination reads, source writes and discards.
struct SourceIo<'a> {
    head: &'a DestinationView,
    writer: &'a mut FlatImageWriter,
}

impl RevertIo for SourceIo<'_> {
    fn read_piece(&self, offset: u64, buffer: &mut [u8]) -> Result<(), c_int> {
        self.head.read_piece(offset, buffer)
    }

    fn write(&mut self, offset: u64, data: &[u8]) -> Result<usize, c_int> {
        self.writer.write(offset, data)
    }

    fn discard(&mut self, offset: u64, length: u64) -> Result<(), c_int> {
        self.writer.sparse(offset, length, None).map(|_| ())
    }
}

/// One diff extent applied to the source.
struct Revert<'a> {
    io: &'a mut dyn RevertIo,
    object_size: u64,
    object_count: u64,
    /// A boundary exists, so an absent extent is a real destination deletion.
    deletes: bool,
    buffer: Vec<u8>,
    progress: &'a mut dyn FnMut(u64, u64),
}

impl Revert<'_> {
    fn apply(&mut self, offset: u64, length: u64, exists: bool) -> Result<(), c_int> {
        if !exists {
            if self.deletes {
                self.io.discard(offset, length)?;
            }
            return Ok(());
        }
        let end = offset.checked_add(length).ok_or(-libc::EOVERFLOW)?;
        let mut cursor = offset;
        while cursor < end {
            let piece = (end - cursor).min(self.object_size);
            let piece = usize::try_from(piece).map_err(|_| -libc::EOVERFLOW)?;
            self.buffer.clear();
            self.buffer.resize(piece, 0);
            self.io.read_piece(cursor, &mut self.buffer)?;
            let written = self.io.write(cursor, &self.buffer)?;
            if written != piece {
                return Err(-libc::EIO);
            }
            (self.progress)(cursor / self.object_size, self.object_count);
            cursor += piece as u64;
        }
        Ok(())
    }
}

unsafe extern "C" fn revert_extent(
    offset: u64,
    length: usize,
    exists: c_int,
    argument: *mut std::ffi::c_void,
) -> c_int {
    let revert = unsafe { &mut *argument.cast::<Revert<'_>>() };
    let Ok(length) = u64::try_from(length) else {
        return -libc::EOVERFLOW;
    };
    match revert.apply(offset, length, exists != 0) {
        Ok(()) => 0,
        Err(status) => status,
    }
}

/// The source HEAD as B5 needs it: the write SnapContext ids (newest first, as
/// stored) and the layout whose object names the copier writes. A format-1
/// source reads `<name>.rbd` (the legacy head, `snap_list`) and writes its
/// 12-hex object names; a format-2 source reads its by-ID header.
fn source_head(
    source_pair: &mut RadosContextPair,
    source: &ImageRef,
) -> Result<(Vec<u64>, ImageLayout), c_int> {
    if source.is_v1() {
        let legacy = source_pair
            .observe_legacy_head(&source.name)
            .map_err(crate::image_api::legacy_errno)?;
        let layout = ImageLayout::from_header_with_stripe(legacy.head.header(), None)
            .map_err(|_| -libc::EIO)?
            .with_legacy_object_names();
        return Ok((legacy.head.snap_context().ids.clone(), layout));
    }
    let observed = source_pair
        .observe_read_only_head_by_id_allocated(source.id.clone())
        .map_err(head_errno)?;
    let layout =
        ImageLayout::from_header_with_stripe(observed.head.header(), observed.head.stripe())
            .map_err(|_| -libc::EIO)?;
    Ok((observed.head.snap_context().ids.clone(), layout))
}

/// B5: copy the destination `(boundary, HEAD]` delta into the source HEAD.
///
/// `boundary` is the destination snapshot the delta starts after
/// ([`rustyrbd::migration_revert::revert_boundary`]); `None` walks from the
/// beginning of time, i.e. it copies the destination's own data and deletes
/// nothing. The callback return is ignored (spec "Terminal progress
/// callbacks"); a read or write failure is returned as its errno so D1 stops
/// the abort in the ABORTING state.
pub(super) fn revert_data(
    contexts: &RadosContextPair,
    source: &ImageRef,
    destination: &ImageRef,
    boundary: Option<u64>,
    progress: &mut dyn FnMut(u64, u64),
) -> Result<(), c_int> {
    let head = DestinationView::open(contexts, destination)?;
    let layout = head.layout.clone();

    // The revert writes with the source's own snap context, so the source
    // snapshots keep their revisions. Refuse a header whose snapshot list and
    // snap context disagree before the first write.
    let mut source_pair = contexts
        .for_pool_namespace(source.pool_id, &source.namespace)
        .map_err(context_errno)?;
    let (source_context_ids, source_layout) = source_head(&mut source_pair, source)?;
    let ascending: Vec<u64> = source_context_ids.iter().rev().copied().collect();
    if source_write_context(&ascending)?.ids != source_context_ids {
        return Err(-libc::ESTALE);
    }
    if source_layout.image_size() != layout.image_size()
        || source_layout.object_size() != layout.object_size()
        || source_layout.stripe_unit() != layout.stripe_unit()
        || source_layout.stripe_count() != layout.stripe_count()
    {
        // A revert never resizes the source and needs identical geometry.
        return Err(-libc::ESTALE);
    }

    let mut writer = FlatImageWriter::open_migration_source(
        contexts
            .for_pool_namespace(source.pool_id, &source.namespace)
            .map_err(context_errno)?,
        source,
    )
    .map_err(OpenRefusal::errno)?;
    if writer.logical_size()? != layout.image_size() {
        let status = writer.close();
        return if status != 0 {
            Err(status)
        } else {
            Err(-libc::ESTALE)
        };
    }

    let status = {
        let mut io = SourceIo {
            head: &head,
            writer: &mut writer,
        };
        let mut revert = Revert {
            io: &mut io,
            object_size: layout.object_size(),
            object_count: layout.object_count(),
            deletes: boundary.is_some(),
            buffer: Vec::new(),
            progress,
        };
        let callback: DiffCallback = revert_extent;
        // Safety: `revert` outlives the call and the callback only touches it.
        unsafe {
            super::diff_iterate::walk(
                &head.handle,
                boundary.unwrap_or(0),
                0,
                layout.image_size(),
                callback,
                std::ptr::from_mut(&mut revert).cast(),
            )
        }
    };
    let close = writer.close();
    if status != 0 {
        return Err(status);
    }
    if close != 0 {
        return Err(close);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A recording I/O surface: reads return a byte pattern, writes and
    /// discards are logged.
    #[derive(Default)]
    struct Fake {
        // The read half is `&self`, so its log uses interior mutability.
        reads: std::cell::RefCell<Vec<(u64, usize)>>,
        writes: Vec<(u64, Vec<u8>)>,
        discards: Vec<(u64, u64)>,
        fail_write: Option<c_int>,
    }

    impl RevertIo for Fake {
        fn read_piece(&self, offset: u64, buffer: &mut [u8]) -> Result<(), c_int> {
            self.reads.borrow_mut().push((offset, buffer.len()));
            for (index, byte) in buffer.iter_mut().enumerate() {
                *byte = (offset as usize + index) as u8;
            }
            Ok(())
        }

        fn write(&mut self, offset: u64, data: &[u8]) -> Result<usize, c_int> {
            if let Some(status) = self.fail_write {
                return Err(status);
            }
            self.writes.push((offset, data.to_vec()));
            Ok(data.len())
        }

        fn discard(&mut self, offset: u64, length: u64) -> Result<(), c_int> {
            self.discards.push((offset, length));
            Ok(())
        }
    }

    fn run(
        io: &mut Fake,
        object_size: u64,
        deletes: bool,
        extents: &[(u64, u64, bool)],
    ) -> Result<Vec<(u64, u64)>, c_int> {
        let mut progress = Vec::new();
        {
            let mut revert = Revert {
                io,
                object_size,
                object_count: 4,
                deletes,
                buffer: Vec::new(),
                progress: &mut |object, total| progress.push((object, total)),
            };
            for &(offset, length, exists) in extents {
                revert.apply(offset, length, exists)?;
            }
        }
        Ok(progress)
    }

    #[test]
    fn only_changed_extents_are_read_and_written() {
        let mut io = Fake::default();
        let progress = run(
            &mut io,
            1 << 20,
            true,
            &[(1 << 20, 1 << 20, true), (3 << 20, 1 << 20, false)],
        )
        .unwrap();
        assert_eq!(*io.reads.borrow(), [(1 << 20, 1 << 20)]);
        assert_eq!(io.writes.len(), 1);
        assert_eq!(io.writes[0].0, 1 << 20);
        assert_eq!(io.writes[0].1.len(), 1 << 20);
        assert_eq!(progress, [(1, 4)]);
    }

    #[test]
    fn a_deleted_extent_becomes_a_discard() {
        let mut io = Fake::default();
        run(&mut io, 1 << 20, true, &[(2 << 20, 1 << 20, false)]).unwrap();
        assert!(io.reads.borrow().is_empty() && io.writes.is_empty());
        assert_eq!(io.discards, [(2 << 20, 1 << 20)]);
    }

    #[test]
    fn without_a_boundary_absent_extents_write_nothing() {
        let mut io = Fake::default();
        run(
            &mut io,
            1 << 20,
            false,
            &[(0, 1 << 20, false), (1 << 20, 1 << 20, true)],
        )
        .unwrap();
        assert!(io.discards.is_empty());
        assert_eq!(io.writes.len(), 1);
        assert_eq!(io.writes[0].0, 1 << 20);
    }

    #[test]
    fn a_coalesced_extent_is_copied_in_object_sized_pieces() {
        let mut io = Fake::default();
        let progress = run(&mut io, 1 << 20, true, &[(0, 3 << 20, true)]).unwrap();
        assert_eq!(
            *io.reads.borrow(),
            [(0, 1 << 20), (1 << 20, 1 << 20), (2 << 20, 1 << 20)]
        );
        assert_eq!(
            io.writes.iter().map(|write| write.0).collect::<Vec<_>>(),
            [0, 1 << 20, 2 << 20]
        );
        assert_eq!(progress, [(0, 4), (1, 4), (2, 4)]);
    }

    #[test]
    fn a_write_failure_is_the_extents_errno() {
        let mut io = Fake {
            fail_write: Some(-libc::EIO),
            ..Fake::default()
        };
        assert_eq!(
            run(&mut io, 1 << 20, true, &[(0, 1 << 20, true)]),
            Err(-libc::EIO)
        );
    }
}

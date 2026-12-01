// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Logical inherited reads with layer-local crypto and explicit continuations.

use crate::rados_context::RadosContextPair;
use rustyrbd::{ImageLayout, luks::Cryptor};
use std::{borrow::Cow, ffi::CString, sync::Arc};

pub(crate) struct ParentDataLayer<'a> {
    pub(crate) contexts: &'a RadosContextPair,
    pub(crate) layout: &'a ImageLayout,
    pub(crate) crypto: Option<Arc<Cryptor>>,
    pub(crate) next_overlap: u64,
    /// The migration source of a live destination layer (spec
    /// migration-lifecycle "Clone child reads through a live destination
    /// parent"). Such a layer ends the chain: the source brings its ancestry.
    #[cfg(feature = "experimental-write")]
    pub(crate) migration_source: Option<&'a dyn MigrationSource>,
}

/// The source fallback of a live migration destination, shared by the
/// destination's own reads and every clone child reading through it.
#[cfg(feature = "experimental-write")]
pub(crate) trait MigrationSource {
    /// Whether this destination object already holds the imported revision.
    fn revision_complete(&self, object: &std::ffi::CStr) -> Result<bool, i32>;
    /// Whether `read_source` returns plaintext: a codec source always does, a
    /// native source once its format chain is loaded.
    fn source_plaintext(&self) -> bool;
    /// Read the bound source revision at a DATA offset, zero past its EOF.
    fn read_source(&self, offset: u64, output: &mut [u8]) -> Result<(), i32>;
}

/// Serve one span of a live destination layer from its migration source when
/// the destination object does not hold the revision yet. `None` leaves the
/// span to the ordinary object read (whose absence ends the chain). The span
/// is clipped to one destination object; `available` is already clipped by
/// the reader's overlap and the layer size.
#[cfg(feature = "experimental-write")]
pub(crate) fn read_migration_source(
    source: &dyn MigrationSource,
    layout: &ImageLayout,
    encrypted: bool,
    logical: u64,
    available: u64,
    output: &mut [u8],
    object: &mut Vec<u8>,
) -> Result<Option<LayerRead>, i32> {
    // An encrypted destination layer serves the source revision's plaintext:
    // the source's own loaded format decrypts it. Its chain is published before
    // the layer's format; never return undecrypted source bytes.
    if encrypted && !source.source_plaintext() {
        return Err(-libc::EIO);
    }
    let extent = layout
        .first_extent(logical, available.min(i32::MAX as u64))
        .ok_or(-libc::EIO)?;
    let length = usize::try_from(extent.length).map_err(|_| -libc::EOVERFLOW)?;
    let target = output.get_mut(..length).ok_or(-libc::EIO)?;
    if length == 0 {
        return Err(-libc::EIO);
    }
    object.clear();
    layout.write_object_name(extent.object_number, object);
    let name = CString::new(object.as_slice()).map_err(|_| -libc::EIO)?;
    if source.revision_complete(&name)? {
        return Ok(None);
    }
    source.read_source(logical, target)?;
    // Zero bytes need no copy-up payload; only the nonzero prefix is data.
    let data_bytes = target
        .iter()
        .rposition(|byte| *byte != 0)
        .map_or(0, |at| at + 1);
    Ok(Some(LayerRead::Present {
        length,
        data_bytes,
        object_present: data_bytes != 0,
    }))
}

/// Include the physical ciphertext of the last partial logical crypto unit.
/// The parent overlap still limits which plaintext is returned to the child.
pub(crate) fn padded_crypto_layout<'a>(
    layout: &'a ImageLayout,
    crypto: &Cryptor,
) -> Result<Cow<'a, ImageLayout>, i32> {
    let payload = crypto.data_offset();
    let size = layout.image_size().checked_sub(payload).ok_or(-libc::EIO)?;
    let end = size
        .checked_next_multiple_of(crypto.sector_size() as u64)
        .and_then(|size| payload.checked_add(size))
        .ok_or(-libc::EOVERFLOW)?;
    if end == layout.image_size() {
        Ok(Cow::Borrowed(layout))
    } else {
        Ok(Cow::Owned(layout.clone().with_image_size(end)))
    }
}

/// Convert a raw parent overlap (stored in the child's raw image bytes) into
/// the child's data-area offset space. The crypto header area `[0, data_offset)`
/// is never inherited, so the inherited plaintext prefix ends `data_offset`
/// bytes earlier; an overlap inside the header leaves nothing to inherit.
/// Every child-side read, copy-up and flatten predicate compares application
/// offsets against this value, never against the raw overlap.
pub(crate) fn data_area_overlap(raw_overlap: u64, crypto: Option<&Cryptor>) -> u64 {
    raw_overlap.saturating_sub(crypto.map_or(0, Cryptor::data_offset))
}

pub(crate) fn parent_logical_size(
    layout: &ImageLayout,
    crypto: Option<&Cryptor>,
) -> Result<u64, i32> {
    layout
        .image_size()
        .checked_sub(crypto.map_or(0, Cryptor::data_offset))
        .ok_or(-libc::EIO)
}

pub(crate) struct Span {
    pub(crate) layer: usize,
    pub(crate) overlap: u64,
    pub(crate) offset: u64,
    pub(crate) start: usize,
    pub(crate) length: usize,
}

/// End of output that can contain decrypted data from occupied units. Sparse
/// gaps outside those units are plaintext zero and need no copy-up payload.
#[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
fn crypto_sparse_coverage(
    extents: &[(u64, u64)],
    object_offset: u64,
    logical_start: u64,
    unit: u64,
    skip: usize,
    length: usize,
) -> Result<usize, i32> {
    if unit == 0 {
        return Err(-libc::EIO);
    }
    let wanted_start = logical_start.checked_add(skip as u64).ok_or(-libc::EIO)?;
    let wanted_end = wanted_start.checked_add(length as u64).ok_or(-libc::EIO)?;
    let mut coverage = 0;
    for &(at, size) in extents {
        let start = logical_start
            .checked_add(at.checked_sub(object_offset).ok_or(-libc::EIO)?)
            .ok_or(-libc::EIO)?;
        let end = start.checked_add(size).ok_or(-libc::EIO)?;
        if size == 0 {
            return Err(-libc::EIO);
        }
        let unit_start = start / unit * unit;
        let unit_end = end.checked_next_multiple_of(unit).ok_or(-libc::EIO)?;
        if unit_start < wanted_end && unit_end > wanted_start {
            coverage = coverage.max((unit_end.min(wanted_end) - wanted_start) as usize);
        }
    }
    Ok(coverage)
}

#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub(crate) struct ParentCoverage {
    /// End of bytes backed by a physical ancestor object's readable prefix.
    pub(crate) data_end: usize,
    /// An existing empty object is a mask, distinct from absent ancestry.
    pub(crate) object_present: bool,
}

#[derive(Clone, Copy)]
pub(crate) enum LayerRead {
    Present {
        length: usize,
        data_bytes: usize,
        object_present: bool,
    },
    Missing {
        length: usize,
        overlap: u64,
    },
}

/// Explicit continuation stack shared by synchronous and asynchronous parent
/// reads. One accepted result advances exactly one object-local span.
pub(crate) struct ParentResolver {
    pending: Vec<Span>,
    coverage: ParentCoverage,
}

impl ParentResolver {
    pub(crate) fn new(layer: usize, overlap: u64, offset: u64, length: usize) -> Self {
        Self {
            pending: if length == 0 {
                Vec::new()
            } else {
                vec![Span {
                    layer,
                    overlap,
                    offset,
                    start: 0,
                    length,
                }]
            },
            coverage: ParentCoverage::default(),
        }
    }

    pub(crate) fn next(&mut self) -> Option<Span> {
        self.pending.pop()
    }

    pub(crate) fn accept(&mut self, span: Span, next: LayerRead) -> Result<(), i32> {
        let length = match next {
            LayerRead::Present { length, .. } | LayerRead::Missing { length, .. } => length,
        };
        if length == 0 || length > span.length {
            return Err(-libc::EIO);
        }
        if let LayerRead::Present {
            data_bytes,
            object_present,
            ..
        } = next
        {
            if data_bytes > length || (!object_present && data_bytes != 0) {
                return Err(-libc::EIO);
            }
            if data_bytes != 0 {
                self.coverage.data_end = self
                    .coverage
                    .data_end
                    .max(span.start.checked_add(data_bytes).ok_or(-libc::EIO)?);
            }
            self.coverage.object_present |= object_present;
        }
        if length < span.length {
            self.pending.push(Span {
                layer: span.layer,
                overlap: span.overlap,
                offset: span.offset.checked_add(length as u64).ok_or(-libc::EIO)?,
                start: span.start.checked_add(length).ok_or(-libc::EIO)?,
                length: span.length - length,
            });
        }
        if let LayerRead::Missing { overlap, .. } = next {
            self.pending.push(Span {
                layer: span.layer.checked_add(1).ok_or(-libc::EIO)?,
                overlap,
                offset: span.offset,
                start: span.start,
                length,
            });
        }
        Ok(())
    }

    pub(crate) fn coverage(self) -> ParentCoverage {
        self.coverage
    }
}

/// A missing object falls through; an existing short or empty object masks
/// deeper ancestry. Continuations bound stack use independently of depth.
fn resolve(
    layer: usize,
    overlap: u64,
    offset: u64,
    output: &mut [u8],
    mut read: impl FnMut(usize, u64, u64, &mut [u8]) -> Result<LayerRead, i32>,
) -> Result<ParentCoverage, i32> {
    let mut resolver = ParentResolver::new(layer, overlap, offset, output.len());
    while let Some(span) = resolver.next() {
        let end = span.start.checked_add(span.length).ok_or(-libc::EIO)?;
        let target = output.get_mut(span.start..end).ok_or(-libc::EIO)?;
        let next = read(span.layer, span.overlap, span.offset, target)?;
        resolver.accept(span, next)?;
    }
    Ok(resolver.coverage())
}

pub(crate) fn read_parent_layers<'a>(
    layer: impl Fn(usize) -> Option<ParentDataLayer<'a>>,
    layer_index: usize,
    overlap: u64,
    offset: u64,
    output: &mut [u8],
    object: &mut Vec<u8>,
) -> Result<(), i32> {
    read_parent_layers_with_coverage(layer, layer_index, overlap, offset, output, object)
        .map(|_| ())
}

pub(crate) fn read_parent_layers_with_coverage<'a>(
    layer: impl Fn(usize) -> Option<ParentDataLayer<'a>>,
    layer_index: usize,
    overlap: u64,
    offset: u64,
    output: &mut [u8],
    object: &mut Vec<u8>,
) -> Result<ParentCoverage, i32> {
    let mut ciphertext = Vec::new();
    resolve(
        layer_index,
        overlap,
        offset,
        output,
        |index, overlap, logical, output| {
            let Some(parent) = layer(index) else {
                output.fill(0);
                return Ok(LayerRead::Present {
                    length: output.len(),
                    data_bytes: 0,
                    object_present: false,
                });
            };
            let limit = overlap.min(parent_logical_size(
                parent.layout,
                parent.crypto.as_deref(),
            )?);
            if logical >= limit {
                output.fill(0);
                return Ok(LayerRead::Present {
                    length: output.len(),
                    data_bytes: 0,
                    object_present: false,
                });
            }
            let available = (output.len() as u64).min(limit - logical);
            #[cfg(feature = "experimental-write")]
            if let Some(source) = parent.migration_source
                && let Some(read) = read_migration_source(
                    source,
                    parent.layout,
                    parent.crypto.is_some(),
                    logical,
                    available,
                    output,
                    object,
                )?
            {
                return Ok(read);
            }
            let padded = parent
                .crypto
                .as_ref()
                .map(|crypto| padded_crypto_layout(parent.layout, crypto))
                .transpose()?;
            let layout = padded.as_deref().unwrap_or(parent.layout);
            #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
            if let Some(crypto) = &parent.crypto {
                let raw = crypto.raw_offset(logical).map_err(|_| -libc::EOVERFLOW)?;
                let fragment = layout
                    .crypto_object_range(
                        raw,
                        crypto.data_offset(),
                        crypto.sector_size() as u64,
                        available,
                        i32::MAX as u64,
                    )
                    .ok_or(-libc::EIO)?;
                let request =
                    usize::try_from(fragment.extent.length).map_err(|_| -libc::EOVERFLOW)?;
                let skip = usize::try_from(fragment.skip).map_err(|_| -libc::EOVERFLOW)?;
                let length = (available as usize).min(request.checked_sub(skip).ok_or(-libc::EIO)?);
                if length == 0 || !request.is_multiple_of(16) {
                    return Err(-libc::EIO);
                }
                object.clear();
                parent
                    .layout
                    .write_object_name(fragment.extent.object_number, object);
                let name = CString::new(object.as_slice()).map_err(|_| -libc::EIO)?;
                let reply = match parent.contexts.read_sparse_data_object(
                    &name,
                    request,
                    fragment.extent.object_offset,
                ) {
                    Ok(reply) => reply,
                    Err(status) if status == -libc::ENOENT => {
                        return Ok(LayerRead::Missing {
                            length,
                            overlap: parent.next_overlap,
                        });
                    }
                    Err(status) => return Err(status),
                };
                let data_bytes = crypto_sparse_coverage(
                    &reply.0,
                    fragment.extent.object_offset,
                    fragment.logical_offset,
                    crypto.sector_size() as u64,
                    skip,
                    length,
                )?;
                if ciphertext.len() < request {
                    ciphertext
                        .try_reserve_exact(request - ciphertext.len())
                        .map_err(|_| -libc::ENOMEM)?;
                }
                ciphertext.resize(request, 0);
                crate::rados_context::sparse_read::decrypt_reply(
                    reply,
                    fragment.extent.object_offset,
                    fragment.logical_offset,
                    &mut ciphertext,
                    crypto,
                )?;
                output[..length].copy_from_slice(&ciphertext[skip..skip + length]);
                return Ok(LayerRead::Present {
                    length,
                    data_bytes,
                    object_present: true,
                });
            }
            let (raw, request, skip) = match &parent.crypto {
                Some(crypto) => {
                    let sector = 16u64;
                    let start = logical / sector * sector;
                    let skip = logical - start;
                    // Stage only a partial edge unit. Complete interior units
                    // are read and decrypted directly in the caller's output.
                    let aligned = if skip != 0 || available < sector {
                        sector
                    } else {
                        available / sector * sector
                    };
                    let maximum = (i32::MAX as u64 / sector) * sector;
                    (
                        crypto.raw_offset(start).map_err(|_| -libc::EOVERFLOW)?,
                        aligned.min(maximum),
                        skip as usize,
                    )
                }
                None => (logical, available.min(i32::MAX as u64), 0),
            };
            let extent = layout.first_extent(raw, request).ok_or(-libc::EIO)?;
            let request = match &parent.crypto {
                Some(_) => {
                    let sector = 16u64;
                    let aligned = extent.length.min(request) / sector * sector;
                    if aligned == 0 {
                        return Err(-libc::EIO);
                    }
                    aligned as usize
                }
                None => extent.length.min(request) as usize,
            };
            let length = (available as usize).min(request - skip);
            object.clear();
            parent
                .layout
                .write_object_name(extent.object_number, object);
            let name = CString::new(object.as_slice()).map_err(|_| -libc::EIO)?;
            let staging = parent.crypto.is_some() && (skip != 0 || request != length);
            let read = if staging {
                if ciphertext.len() < request {
                    ciphertext
                        .try_reserve_exact(request - ciphertext.len())
                        .map_err(|_| -libc::ENOMEM)?;
                }
                ciphertext.resize(request, 0);
                unsafe {
                    parent.contexts.read_data_object(
                        name.as_ptr(),
                        ciphertext.as_mut_ptr().cast(),
                        request,
                        extent.object_offset,
                    )
                }
            } else {
                unsafe {
                    parent.contexts.read_data_object(
                        name.as_ptr(),
                        output.as_mut_ptr().cast(),
                        request,
                        extent.object_offset,
                    )
                }
            };
            if read == -libc::ENOENT {
                return Ok(LayerRead::Missing {
                    length,
                    overlap: parent.next_overlap,
                });
            }
            if read < 0 || read as usize > request {
                return Err(if read < 0 { read } else { -libc::EIO });
            }
            let read = read as usize;
            match parent.crypto {
                Some(crypto) => {
                    if !read.is_multiple_of(16) {
                        return Err(-libc::EIO);
                    }
                    let target = if staging {
                        &mut ciphertext[..request]
                    } else {
                        &mut output[..request]
                    };
                    if read != 0 {
                        crypto
                            .crypt_blocks(&mut target[..read], logical - skip as u64, true)
                            .map_err(|_| -libc::EIO)?;
                    }
                    target[read..].fill(0);
                    if staging {
                        output[..length].copy_from_slice(&ciphertext[skip..skip + length]);
                    }
                }
                None => output[read..length].fill(0),
            }
            Ok(LayerRead::Present {
                length,
                data_bytes: read.saturating_sub(skip).min(length),
                object_present: true,
            })
        },
    )
}

#[cfg(test)]
mod tests {
    use super::{LayerRead, resolve};

    /// A live destination layer over the fake provider (every destination
    /// object absent) with a recording fake migration source.
    #[cfg(feature = "experimental-write")]
    mod migration_source {
        use super::super::{MigrationSource, ParentDataLayer, read_parent_layers_with_coverage};
        use std::cell::RefCell;
        use std::ffi::CStr;

        const MIB: u64 = 1 << 20;

        struct FakeSource {
            /// Whether the destination object already holds the revision.
            complete: bool,
            /// Source revision size; bytes past it read as zero.
            size: u64,
            /// Whether the source's own format chain is loaded.
            plaintext: bool,
            reads: RefCell<Vec<(u64, usize)>>,
            probes: RefCell<Vec<Vec<u8>>>,
        }

        impl FakeSource {
            fn new(complete: bool, size: u64) -> Self {
                Self {
                    complete,
                    size,
                    plaintext: true,
                    reads: RefCell::new(Vec::new()),
                    probes: RefCell::new(Vec::new()),
                }
            }
        }

        fn source_byte(offset: u64) -> u8 {
            (offset % 251) as u8 + 1
        }

        impl MigrationSource for FakeSource {
            fn revision_complete(&self, object: &CStr) -> Result<bool, i32> {
                self.probes.borrow_mut().push(object.to_bytes().to_vec());
                Ok(self.complete)
            }

            fn source_plaintext(&self) -> bool {
                self.plaintext
            }

            fn read_source(&self, offset: u64, output: &mut [u8]) -> Result<(), i32> {
                assert!(
                    !self.complete,
                    "a holding destination object masks the source"
                );
                self.reads.borrow_mut().push((offset, output.len()));
                for (at, byte) in output.iter_mut().enumerate() {
                    let logical = offset + at as u64;
                    *byte = if logical < self.size {
                        source_byte(logical)
                    } else {
                        0
                    };
                }
                Ok(())
            }
        }

        /// Destination snapshot X: 8 MiB, 4 MiB objects.
        fn snapshot_layout() -> rustyrbd::ImageLayout {
            rustyrbd::ImageLayout::from_header(&rustyrbd::ImageHeader {
                order: 22,
                size: 8 * MIB,
                features: 0x3d,
                incompatible_features: 0x3d,
                object_prefix: b"rbd_data.dst".to_vec(),
                data_pool_id: -1,
            })
            .unwrap()
        }

        fn read(
            source: &FakeSource,
            layout: &rustyrbd::ImageLayout,
            crypto: Option<std::sync::Arc<rustyrbd::luks::Cryptor>>,
            child_overlap: u64,
            output: &mut [u8],
        ) -> Result<super::super::ParentCoverage, i32> {
            let pair = crate::rados_context::non_primary_fake::pair();
            read_parent_layers_with_coverage(
                |index| {
                    (index == 0).then(|| ParentDataLayer {
                        contexts: &pair,
                        layout,
                        crypto: crypto.clone(),
                        next_overlap: layout.image_size(),
                        migration_source: Some(source as &dyn MigrationSource),
                    })
                },
                0,
                child_overlap,
                0,
                output,
                &mut Vec::new(),
            )
        }

        /// The clone format (v1 or v2 registration) does not enter the read
        /// chain: both children name destination snapshot X in their header
        /// parent record and read through the same layer. Absent destination
        /// objects serve the source revision; the child overlap clips first,
        /// the source revision size second, and each source read stays inside
        /// one destination object.
        #[test]
        fn child_of_prepared_destination_reads_source_inside_both_clips() {
            let layout = snapshot_layout();
            let source = FakeSource::new(false, 5 * MIB);
            let child_overlap = 6 * MIB + 100;
            let mut output = vec![0xAA; (8 * MIB) as usize];
            let coverage = read(&source, &layout, None, child_overlap, &mut output).unwrap();
            for (at, byte) in output.iter().enumerate() {
                let expected = if (at as u64) < 5 * MIB {
                    source_byte(at as u64)
                } else {
                    0
                };
                assert_eq!(*byte, expected, "offset {at}");
            }
            assert_eq!(
                *source.reads.borrow(),
                vec![(0, (4 * MIB) as usize), (4 * MIB, (2 * MIB + 100) as usize)]
            );
            assert_eq!(
                *source.probes.borrow(),
                vec![
                    b"rbd_data.dst.0000000000000000".to_vec(),
                    b"rbd_data.dst.0000000000000001".to_vec()
                ]
            );
            // Copy-up materializes only the nonzero source prefix.
            assert_eq!(coverage.data_end, (5 * MIB) as usize);
        }

        /// A destination object that already holds X's revision is the
        /// layer's answer; its absence then ends the chain with zeros instead
        /// of reaching the destination's own header parent.
        #[test]
        fn destination_object_holding_the_revision_masks_the_source() {
            let layout = snapshot_layout();
            let source = FakeSource::new(true, 8 * MIB);
            let mut output = vec![0xAA; 4096];
            let coverage = read(&source, &layout, None, 8 * MIB, &mut output).unwrap();
            assert_eq!(output, vec![0; 4096]);
            assert_eq!(coverage.data_end, 0);
            assert_eq!(source.probes.borrow().len(), 1);
        }

        /// An encrypted destination layer serves the source revision's
        /// plaintext: the source's own loaded format decrypts it, the
        /// destination format never interprets source bytes (spec
        /// migration-lifecycle "Clone child reads through a live destination
        /// parent").
        #[test]
        fn encrypted_live_destination_layer_serves_source_plaintext() {
            let layout = snapshot_layout();
            let crypto =
                std::sync::Arc::new(rustyrbd::luks::Cryptor::new(&[7; 32], 4 * MIB, 4096).unwrap());
            let source = FakeSource::new(false, 8 * MIB);
            let mut output = vec![0; 4096];
            let coverage = read(&source, &layout, Some(crypto), 4 * MIB, &mut output).unwrap();
            for (at, byte) in output.iter().enumerate() {
                assert_eq!(*byte, source_byte(at as u64), "offset {at}");
            }
            assert_eq!(*source.reads.borrow(), vec![(0, 4096)]);
            assert_eq!(coverage.data_end, 4096);
            assert!(coverage.object_present);
        }

        /// An encrypted destination layer whose source format is not loaded
        /// never returns undecrypted source bytes.
        #[test]
        fn encrypted_layer_without_source_format_is_refused() {
            let layout = snapshot_layout();
            let crypto =
                std::sync::Arc::new(rustyrbd::luks::Cryptor::new(&[7; 32], 4 * MIB, 4096).unwrap());
            let mut source = FakeSource::new(false, 8 * MIB);
            source.plaintext = false;
            let mut output = vec![0; 4096];
            assert_eq!(
                read(&source, &layout, Some(crypto), 4 * MIB, &mut output),
                Err(-libc::EIO)
            );
            assert!(source.reads.borrow().is_empty());
        }
    }

    /// NT-rbdio-01: the raw overlap of a LUKS clone grown past its parent ends
    /// `data_offset` bytes earlier in application coordinates; the header area
    /// is never inherited, so plaintext at or beyond that end reads as zeros.
    #[test]
    fn encrypted_child_overlap_is_data_area_relative() {
        use super::data_area_overlap;
        let child = rustyrbd::luks::Cryptor::new(&[7; 32], 8 << 20, 4096).unwrap();
        let raw = 32 << 20;
        assert_eq!(data_area_overlap(raw, None), raw);
        assert_eq!(data_area_overlap(raw, Some(&child)), raw - (8 << 20));
        // Overlap inside the crypto header: nothing inherits into the data area.
        assert_eq!(data_area_overlap(4 << 20, Some(&child)), 0);
        // The application range the bug inherited from the parent tail.
        let inherited = |logical: u64, segment: u64| {
            data_area_overlap(raw, Some(&child))
                .saturating_sub(logical)
                .min(segment)
        };
        assert_eq!(inherited(raw - (8 << 20), 4096), 0);
        assert_eq!(inherited(raw - (8 << 20) - 4096, 8192), 4096);
    }

    #[test]
    fn empty_parent_read_does_not_access_a_layer() {
        let coverage = resolve(0, 0, 0, &mut [], |_, _, _, _| {
            panic!("empty read must not access a parent")
        })
        .unwrap();
        assert_eq!(coverage, super::ParentCoverage::default());
    }

    #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
    #[test]
    fn sparse_crypto_coverage_expands_only_occupied_units() {
        use super::crypto_sparse_coverage;
        assert_eq!(crypto_sparse_coverage(&[], 100, 0, 4096, 0, 12288), Ok(0));
        assert_eq!(
            crypto_sparse_coverage(&[(100 + 4096 + 16, 16)], 100, 0, 4096, 0, 12288),
            Ok(8192)
        );
        assert_eq!(
            crypto_sparse_coverage(&[(100 + 4096 + 16, 16)], 100, 0, 4096, 4096 + 1024, 256),
            Ok(256)
        );
        assert_eq!(
            crypto_sparse_coverage(&[(100 + 4096 + 16, 16)], 100, 0, 4096, 8192, 256),
            Ok(0)
        );
        assert_eq!(
            crypto_sparse_coverage(&[(99, 1)], 100, 0, 4096, 0, 1),
            Err(-libc::EIO)
        );
    }

    #[test]
    fn coverage_distinguishes_physical_prefix_from_the_logical_zero_tail() {
        let mut bytes = [99; 12];
        let coverage = resolve(0, 12, 0, &mut bytes, |_, _, _, output| {
            output.fill(0);
            output[..2].copy_from_slice(&[7, 8]);
            Ok(LayerRead::Present {
                length: output.len(),
                data_bytes: 2,
                object_present: true,
            })
        })
        .unwrap();
        assert_eq!(coverage.data_end, 2);
        assert!(coverage.object_present);
        assert_eq!(bytes, [7, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn deep_missing_ancestry_does_not_use_the_call_stack() {
        let mut bytes = [99; 37];
        let mut calls = 0;
        resolve(0, 37, 0, &mut bytes, |layer, _, _, output| {
            calls += 1;
            if layer < 100_000 {
                Ok(LayerRead::Missing {
                    length: output.len(),
                    overlap: 37,
                })
            } else {
                output.fill(0);
                Ok(LayerRead::Present {
                    length: output.len(),
                    data_bytes: 0,
                    object_present: false,
                })
            }
        })
        .unwrap();
        assert_eq!(calls, 100_001);
        assert_eq!(bytes, [0; 37]);
    }

    #[test]
    fn missing_prefix_resumes_current_layer_and_existing_zero_masks_ancestors() {
        let mut bytes = [99; 12];
        resolve(0, 12, 0, &mut bytes, |layer, _, offset, output| {
            match (layer, offset) {
                (0, 0) => Ok(LayerRead::Missing {
                    length: 4,
                    overlap: 12,
                }),
                (1, 0) => {
                    output.fill(0);
                    Ok(LayerRead::Present {
                        length: output.len(),
                        data_bytes: 0,
                        object_present: true,
                    })
                }
                (0, 4) => {
                    output.fill(7);
                    Ok(LayerRead::Present {
                        length: output.len(),
                        data_bytes: output.len(),
                        object_present: true,
                    })
                }
                _ => panic!("existing zero object must mask the next ancestor"),
            }
        })
        .unwrap();
        assert_eq!(bytes, [0, 0, 0, 0, 7, 7, 7, 7, 7, 7, 7, 7]);
    }

    #[test]
    fn ancestor_error_propagates_before_later_spans() {
        let mut bytes = [99; 12];
        let error = resolve(0, 12, 0, &mut bytes, |layer, _, _, _| {
            if layer == 0 {
                Ok(LayerRead::Missing {
                    length: 4,
                    overlap: 12,
                })
            } else {
                Err(-libc::EACCES)
            }
        });
        assert_eq!(error, Err(-libc::EACCES));
        assert_eq!(bytes, [99; 12]);
    }
}

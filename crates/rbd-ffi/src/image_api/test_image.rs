// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! One format-2 image over the NON_PRIMARY fake provider, shared by the
//! read-path test matrices: its head observation, a read-only handle and a
//! writable writer, each with the size and feature word a test controls.

use super::*;
use crate::flat_writer::FlatImageWriter;
use crate::rados_context::{HeadSource, HeaderWatch, WriteLane, non_primary_fake};
use rustyrbd::{
    HeadInputs, HeadObservation, ImageHeader, ImageLayout, ImageSnapContext, Versioned,
};

const ORDER: u8 = 22;

/// The head observation of the fake image: `size` bytes and `features`.
pub(super) fn head(size: u64, features: u64) -> HeadObservation {
    head_with(size, features, ORDER, b"data.img")
}

/// The head observation of an explicit geometry: object `order` and data
/// object `prefix`, so a read-path test can reach object boundaries with
/// small objects.
pub(super) fn head_with(size: u64, features: u64, order: u8, prefix: &[u8]) -> HeadObservation {
    HeadObservation::assemble(HeadInputs {
        header: Versioned {
            value: ImageHeader {
                order,
                size,
                features,
                incompatible_features: features & 2179,
                object_prefix: prefix.to_vec(),
                data_pool_id: -1,
            },
            user_version: 1,
        },
        snap_context: Versioned {
            value: ImageSnapContext {
                sequence: 0,
                ids: Vec::new(),
            },
            user_version: 1,
        },
        flags: Versioned {
            value: 0,
            user_version: 1,
        },
        parent: Versioned {
            value: None,
            user_version: 1,
        },
        parent_overlap: Versioned {
            value: None,
            user_version: 1,
        },
        group: Versioned {
            value: None,
            user_version: 1,
        },
        stripe: None,
        op_features: None,
    })
    .expect("head observation")
}

/// A writer over the fake provider, built through the same derivation the
/// writable open uses. The served header reports `features`.
pub(crate) fn writer(size: u64, features: u64) -> Arc<Mutex<FlatImageWriter>> {
    non_primary_fake::reset(features);
    let contexts = non_primary_fake::pair();
    let watch = HeaderWatch::for_test_healthy(&contexts, "rbd_header.image1", HeadSource::V2, 1);
    let lane = WriteLane::for_test(non_primary_fake::write_context, 1);
    let observed = ImageHeadObservation {
        image_id: b"image1".to_vec(),
        head: head(size, features),
    };
    let layout =
        ImageLayout::from_header_with_stripe(observed.head.header(), observed.head.stripe())
            .expect("layout");
    let writer = FlatImageWriter::for_test_head(contexts, watch, lane, observed, Arc::new(layout))
        .expect("writer");
    // The pinned global default: an unowned handle may acquire automatically.
    writer
        .managed_owner()
        .set_policy(crate::rados_context::LockPolicy::Automatic);
    Arc::new(Mutex::new(writer))
}

/// A read-only handle of the fake image: `size` bytes, `overlap` bytes of
/// parent overlap, the served `features`, and `writer` for a writable handle.
pub(super) fn image(
    size: u64,
    overlap: u64,
    writer: Option<Arc<Mutex<FlatImageWriter>>>,
    features: u64,
) -> Box<ImageHandle> {
    handle(
        head(size, features),
        overlap,
        writer,
        non_primary_fake::pair(),
    )
}

/// A read-only handle of an explicit geometry (`order`, data object `prefix`,
/// `size`) over the fake provider, for read-path tests that must reach object
/// boundaries with small objects.
pub(super) fn read_handle(size: u64, order: u8, prefix: &[u8]) -> Box<ImageHandle> {
    handle(
        head_with(size, 0, order, prefix),
        0,
        None,
        non_primary_fake::pair(),
    )
}

/// One read-only image handle over `contexts` with `observed` as its head.
fn handle(
    observed_head: HeadObservation,
    overlap: u64,
    writer: Option<Arc<Mutex<FlatImageWriter>>>,
    contexts: crate::rados_context::RadosContextPair,
) -> Box<ImageHandle> {
    let observed = ImageHeadObservation {
        image_id: b"image1".to_vec(),
        head: observed_head,
    };
    let layout =
        ImageLayout::from_header_with_stripe(observed.head.header(), observed.head.stripe())
            .expect("layout");
    Box::new(ImageHandle {
        _contexts: contexts,
        observed,
        image_name: b"disk".to_vec(),
        old_format: false,
        timestamps: rustyrbd::ImageTimestamps {
            create: rustyrbd::ImageTimestamp {
                seconds: 0,
                nanoseconds: 0,
            },
            access: rustyrbd::ImageTimestamp {
                seconds: 0,
                nanoseconds: 0,
            },
            modify: rustyrbd::ImageTimestamp {
                seconds: 0,
                nanoseconds: 0,
            },
        },
        selected_snapshot: None,
        legacy_snapshots: None,
        layout,
        parent_overlap: overlap,
        parents: Vec::new(),
        read_only_cryptor: Arc::new(arc_swap::ArcSwapOption::empty()),
        selected_view: Mutex::new(None),
        head_view: Mutex::new((0, None)),
        selected_generation: std::sync::atomic::AtomicU64::new(0),
        open_kind: ImageOpenKind::UserReadOnly,
        updates: None,
        update_watch: None,
        event_socket: Arc::new(quiesce::ImageEvents::default()),
        quiesce_watchers: crate::rados_context::QuiesceWatchers::new(0),
        #[cfg(feature = "experimental-aio")]
        read_admission: writer.as_ref().map(|writer| {
            writer
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .read_admission()
        }),
        writer,
        native_import_view: None,
        native_source_chain: None,
        activity: Arc::new(ImageActivity::default()),
        #[cfg(feature = "experimental-aio")]
        strand: Default::default(),
    })
}

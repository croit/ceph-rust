// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The read-view accessor matrix. One handle can serve a selected snapshot
//! view, a writer's coherent view or its own captured head; every accessor
//! class (`image_scalar`/`rbd_stat`/`rbd_get_overlap`, `rbd_read`,
//! `rbd_read_iterate`) must serve the value of the branch it resolved.

use super::test_image;
use super::*;
use std::mem::size_of;

const HEAD_SIZE: u64 = crate::rados_context::non_primary_fake::IMAGE_SIZE;
/// A size the handle's own layout reports but the served view does not.
const VIEW_SIZE: u64 = 123;

/// The scalar accessor values of one handle: stat size, size and overlap.
fn scalars(handle: Box<ImageHandle>) -> (u64, u64, u64) {
    let image = Box::into_raw(handle).cast::<c_void>();
    unsafe {
        let mut stat: RbdImageInfo = std::mem::zeroed();
        assert_eq!(
            rbd_stat(image, &mut stat, size_of::<RbdImageInfo>()),
            0,
            "rbd_stat"
        );
        let mut size = 0u64;
        assert_eq!(rbd_get_size(image, &mut size), 0, "rbd_get_size");
        let mut overlap = 0u64;
        assert_eq!(rbd_get_overlap(image, &mut overlap), 0, "rbd_get_overlap");
        assert_eq!(rbd_close(image), 0, "rbd_close");
        (stat.size, size, overlap)
    }
}

#[test]
fn the_scalar_accessors_serve_the_selected_view_the_writer_and_the_head() {
    // Head fallback: the handle's own captured layout and overlap.
    assert_eq!(
        scalars(test_image::image(HEAD_SIZE, 42, None, 0)),
        (HEAD_SIZE, HEAD_SIZE, 42)
    );

    // Selected snapshot view: the view's layout and overlap win over the
    // handle's captured head.
    let outer = test_image::image(HEAD_SIZE, 42, None, 0);
    *outer.selected_view.lock().unwrap() =
        Some(Arc::from(test_image::image(VIEW_SIZE, 7, None, 0)));
    assert_eq!(scalars(outer), (VIEW_SIZE, VIEW_SIZE, 7));

    // Writer: the writer's coherent view wins over the handle's captured head.
    let writer = test_image::writer(HEAD_SIZE, 0);
    assert_eq!(
        scalars(test_image::image(VIEW_SIZE, 42, Some(writer), 0)),
        (HEAD_SIZE, HEAD_SIZE, 0)
    );
}

/// The bytes one `rbd_read` delivers, or its negative errno.
fn read(handle: *mut c_void, offset: u64, length: usize) -> Result<Vec<u8>, isize> {
    let mut buffer = vec![0xffu8; length];
    let read = unsafe { rbd_read(handle, offset, length, buffer.as_mut_ptr().cast()) };
    if read < 0 {
        return Err(read);
    }
    buffer.truncate(read as usize);
    Ok(buffer)
}

#[test]
fn the_read_accessors_serve_the_selected_view_the_writer_and_the_head() {
    // Head: the handle's own layout bounds the read.
    let image = Box::into_raw(test_image::image(HEAD_SIZE, 0, None, 0)).cast::<c_void>();
    assert_eq!(
        read(image, 0, 8),
        Ok(vec![0; 8]),
        "an absent object reads zero"
    );
    assert_eq!(read(image, HEAD_SIZE, 8), Err(-libc::EINVAL as isize));
    unsafe { assert_eq!(rbd_close(image), 0) };

    // Selected snapshot view: the view's layout bounds the read.
    let outer = test_image::image(HEAD_SIZE, 0, None, 0);
    *outer.selected_view.lock().unwrap() =
        Some(Arc::from(test_image::image(VIEW_SIZE, 0, None, 0)));
    let image = Box::into_raw(outer).cast::<c_void>();
    assert_eq!(read(image, 0, 8), Ok(vec![0; 8]));
    assert_eq!(read(image, VIEW_SIZE, 8), Err(-libc::EINVAL as isize));
    unsafe { assert_eq!(rbd_close(image), 0) };

    // Writer: the writer's layout bounds the read, not the handle's.
    let writer = test_image::writer(HEAD_SIZE, 0);
    let image = Box::into_raw(test_image::image(VIEW_SIZE, 0, Some(writer), 0)).cast::<c_void>();
    assert_eq!(read(image, 0, 8), Ok(vec![0; 8]));
    assert_eq!(read(image, VIEW_SIZE, 8), Ok(vec![0; 8]));
    unsafe { assert_eq!(rbd_close(image), 0) };
}

unsafe extern "C" fn collect_chunk(
    _offset: u64,
    length: usize,
    buffer: *const c_char,
    arg: *mut c_void,
) -> c_int {
    let collected = unsafe { &mut *arg.cast::<Vec<u8>>() };
    collected.extend_from_slice(unsafe { std::slice::from_raw_parts(buffer.cast::<u8>(), length) });
    0
}

/// The bytes one iterate delivers, or its negative errno.
fn iterate(handle: *mut c_void, offset: u64, length: u64) -> Result<Vec<u8>, i64> {
    let mut collected: Vec<u8> = Vec::new();
    let total = unsafe {
        rbd_read_iterate(
            handle,
            offset,
            length as usize,
            collect_chunk,
            std::ptr::from_mut(&mut collected).cast(),
        )
    };
    if total < 0 {
        return Err(total);
    }
    assert_eq!(
        total as usize,
        collected.len(),
        "the callback got every byte"
    );
    Ok(collected)
}

#[test]
fn the_iterate_accessors_serve_the_selected_view_the_writer_and_the_head() {
    // Head: the handle's own layout bounds the iteration.
    let image = Box::into_raw(test_image::image(HEAD_SIZE, 0, None, 0)).cast::<c_void>();
    assert_eq!(
        iterate(image, 0, HEAD_SIZE),
        Ok(vec![0; HEAD_SIZE as usize])
    );
    assert_eq!(iterate(image, HEAD_SIZE, 8), Err(-libc::EINVAL as i64));
    unsafe { assert_eq!(rbd_close(image), 0) };

    // Selected snapshot view: the view's layout bounds the iteration.
    let outer = test_image::image(HEAD_SIZE, 0, None, 0);
    *outer.selected_view.lock().unwrap() =
        Some(Arc::from(test_image::image(VIEW_SIZE, 0, None, 0)));
    let image = Box::into_raw(outer).cast::<c_void>();
    assert_eq!(
        iterate(image, 0, HEAD_SIZE),
        Ok(vec![0; VIEW_SIZE as usize])
    );
    assert_eq!(iterate(image, VIEW_SIZE, 8), Err(-libc::EINVAL as i64));
    unsafe { assert_eq!(rbd_close(image), 0) };

    // Writer: the writer's layout bounds the iteration, not the handle's.
    let writer = test_image::writer(HEAD_SIZE, 0);
    let image = Box::into_raw(test_image::image(VIEW_SIZE, 0, Some(writer), 0)).cast::<c_void>();
    assert_eq!(
        iterate(image, 0, HEAD_SIZE),
        Ok(vec![0; HEAD_SIZE as usize])
    );
    assert_eq!(iterate(image, VIEW_SIZE, 8), Ok(vec![0; 8]));
    unsafe { assert_eq!(rbd_close(image), 0) };
}

/// One `rbd_aio_read` admission of the writable clone path: refresh when a
/// notification is pending, then the writer epoch the layered view is keyed on.
fn admitted_epoch(writer: &Mutex<FlatImageWriter>) -> u64 {
    let mut writer = writer.lock().unwrap();
    drop(writer.admit_aio_read().expect("admission"));
    writer.view_epoch()
}

/// A peer's committed header change: notification delivered and refreshed.
fn peer_change(writer: &Mutex<FlatImageWriter>) {
    let mut writer = writer.lock().unwrap();
    writer.for_test_deliver_notification().unwrap();
}

/// RBDIO-1: the layered read view of a writable clone is observed once per
/// writer metadata epoch, not per read, and every invalidation edge (peer
/// resize, snapshot create, parent attach/flatten, cryptor installation,
/// lock release) makes the next read observe the new head. The builder is a
/// real head observation through the fake provider, as the view build is.
#[test]
fn the_layered_read_view_is_reobserved_exactly_when_the_writer_epoch_moves() {
    use crate::rados_context::non_primary_fake;
    // LAYERING: the served header may carry a parent.
    let writer = test_image::writer(HEAD_SIZE, 1);
    let slot = Mutex::new((0u64, None));
    let builds = std::cell::Cell::new(0u32);
    let view_size = |writer: &Mutex<FlatImageWriter>| -> u64 {
        let epoch = admitted_epoch(writer);
        *cached_view(&slot, epoch, || {
            builds.set(builds.get() + 1);
            let mut contexts = non_primary_fake::pair();
            let observed = contexts
                .observe_read_only_head_by_id_allocated(b"image1".to_vec())
                .map_err(|_| -libc::EIO)?;
            Ok(Arc::new(observed.head.header().size))
        })
        .expect("view")
    };
    // Unchanged image: N reads, one observation.
    for _ in 0..8 {
        assert_eq!(view_size(&writer), HEAD_SIZE);
    }
    assert_eq!(builds.get(), 1);

    // Peer resize: the notification moves the epoch at the next admission.
    non_primary_fake::set_size(2 * HEAD_SIZE);
    peer_change(&writer);
    assert_eq!(view_size(&writer), 2 * HEAD_SIZE);
    assert_eq!(view_size(&writer), 2 * HEAD_SIZE);
    assert_eq!(builds.get(), 2);

    // Peer snapshot create, parent attach, then flatten: each one rebuilds.
    let parent = rustyrbd::ParentSpec {
        pool: 7,
        namespace: b"ns".to_vec(),
        image_id: b"parent1".to_vec(),
        snapshot_id: 3,
    };
    non_primary_fake::set_snapshots(vec![4]);
    peer_change(&writer);
    view_size(&writer);
    assert_eq!(builds.get(), 3);
    non_primary_fake::set_parent(Some((parent, HEAD_SIZE)));
    peer_change(&writer);
    view_size(&writer);
    assert!(writer.lock().unwrap().has_parent());
    assert_eq!(builds.get(), 4);
    non_primary_fake::set_parent(None);
    peer_change(&writer);
    view_size(&writer);
    assert!(!writer.lock().unwrap().has_parent());
    assert_eq!(builds.get(), 5);

    // Local edges: encryption load/format and an exclusive-lock release.
    let cryptor = rustyrbd::luks::Cryptor::new(&[7; 32], 4096, 4096).unwrap();
    writer.lock().unwrap().set_cryptor(cryptor);
    view_size(&writer);
    assert_eq!(builds.get(), 6);
    writer.lock().unwrap().clear_cryptor();
    view_size(&writer);
    assert_eq!(builds.get(), 7);
    writer.lock().unwrap().set_parent_cryptors(Vec::new());
    view_size(&writer);
    assert_eq!(builds.get(), 8);
    assert_eq!(writer.lock().unwrap().release_owner(), 0);
    view_size(&writer);
    assert_eq!(builds.get(), 9);
    non_primary_fake::reset(0);
}

/// A reader that admitted under an older epoch builds its own view but never
/// replaces the cache entry of a newer epoch.
#[test]
fn an_older_epoch_never_replaces_a_newer_cached_view() {
    let slot = Mutex::new((0u64, None));
    assert_eq!(*cached_view(&slot, 5, || Ok(Arc::new(5u64))).unwrap(), 5);
    assert_eq!(*cached_view(&slot, 4, || Ok(Arc::new(4u64))).unwrap(), 4);
    assert_eq!(*cached_view(&slot, 5, || Ok(Arc::new(0u64))).unwrap(), 5);
    // A failed build caches nothing.
    assert_eq!(cached_view(&slot, 6, || Err(-libc::EIO)), Err(-libc::EIO));
    assert_eq!(*cached_view(&slot, 6, || Ok(Arc::new(6u64))).unwrap(), 6);
}

// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The AIO read admission of a writable head (RBDIO-8): the submitting
//! thread reuses the writer's published admission instead of taking the
//! writer mutex that whole serial operations hold across their synchronous
//! RADOS I/O.

use super::import_view_tests::{Completion, image_ptr};
use crate::image_api::test_image;
use crate::rados_context::non_primary_fake;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// How long a read that must not wait for the writer mutex may take before
/// the test fails it instead of hanging; the read-path test matrix bounds its
/// completion waits with the same limit.
pub(super) const ADMISSION_WAIT: Duration = Duration::from_secs(10);

#[test]
fn aio_read_admits_without_the_writer_mutex_while_the_admission_is_current() {
    let writer = test_image::writer(4096, 0);
    let mut handle = test_image::image(4096, 0, Some(std::sync::Arc::clone(&writer)), 0);
    let image = image_ptr(&mut handle);

    // The first read publishes the admission under the writer mutex.
    let mut buffer = vec![0u8; 8];
    let completion = Completion::new();
    assert_eq!(
        unsafe { crate::rbd_aio_read(image, 0, 8, buffer.as_mut_ptr().cast(), completion.raw) },
        0
    );
    assert_eq!(completion.finish().0, 8);

    // Hold the writer mutex the way a serial write does across its RADOS
    // round trips, then submit a read from another thread.
    let guard = writer.lock().unwrap_or_else(|poison| poison.into_inner());
    let address = image as usize;
    let completed = std::sync::Arc::new(AtomicBool::new(false));
    let completion = Completion::new();
    let raw = completion.raw as usize;
    let signal = std::sync::Arc::clone(&completed);
    let reader = std::thread::spawn(move || {
        let mut buffer = vec![0u8; 8];
        let submitted = unsafe {
            crate::rbd_aio_read(
                address as *mut std::ffi::c_void,
                0,
                8,
                buffer.as_mut_ptr().cast(),
                raw as *mut std::ffi::c_void,
            )
        };
        assert_eq!(submitted, 0);
        assert_eq!(
            unsafe { crate::rbd_aio_wait_for_complete(raw as *mut std::ffi::c_void) },
            0
        );
        signal.store(true, Ordering::SeqCst);
        unsafe { crate::rbd_aio_get_return_value(raw as *mut std::ffi::c_void) }
    });

    let deadline = Instant::now() + ADMISSION_WAIT;
    while !completed.load(Ordering::SeqCst) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(1));
    }
    let admitted_without_the_mutex = completed.load(Ordering::SeqCst);
    drop(guard);
    let result = reader.join().expect("reader thread");
    unsafe { crate::rbd_aio_release(completion.raw) };
    assert!(
        admitted_without_the_mutex,
        "aio_read waited for the writer mutex"
    );
    assert_eq!(result, 8);
    // The handle owns the writer; this test's extra share would make the
    // image's own close report EBUSY.
    drop(writer);
}

/// RBDIO-8 (RBD-5): an edge that marks the cached head stale withdraws the
/// publication at once, so a concurrent read takes the writer mutex instead of
/// reusing the superseded head. The next read refreshes and publishes again.
#[test]
fn a_refresh_edge_withdraws_the_published_admission() {
    let writer = test_image::writer(4096, 0);
    let mut writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
    let store = writer.read_admission();
    assert!(writer.admit_aio_read().is_ok(), "initial admission");
    assert!(store.current().is_some());

    writer.publish_forwarded_admin_result();
    assert!(
        store.current().is_none(),
        "a forwarded admin result must withdraw the admission"
    );

    assert!(writer.admit_aio_read().is_ok(), "refresh after the edge");
    assert!(store.current().is_some());
}

/// RBDIO-8 (RBD-5): a refresh that fails publishes nothing, so no reader can
/// reuse the head the writer failed to re-observe.
#[test]
fn a_failed_refresh_leaves_no_current_admission() {
    let writer = test_image::writer(4096, 0);
    let mut writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
    let store = writer.read_admission();
    assert!(writer.admit_aio_read().is_ok(), "initial admission");
    assert!(store.current().is_some());

    // A provider failure: the refresh cannot re-observe the head.
    non_primary_fake::set_failure(-libc::EIO);
    writer.publish_forwarded_admin_result();
    assert!(store.current().is_none());
    assert_eq!(writer.admit_aio_read().map(|_| ()), Err(-libc::EIO));
    assert!(
        store.current().is_none(),
        "a failed refresh must not publish"
    );
}

/// RBDIO-8 (RBD-5): a successful refresh publishes its complete new head
/// state exactly once (one publication counter step), never a half-updated
/// admission with the new head and the old migration state.
#[test]
fn a_refresh_publishes_the_new_head_state_once() {
    let writer = test_image::writer(4096, 1);
    let mut writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
    let store = writer.read_admission();
    assert!(writer.admit_aio_read().is_ok(), "initial admission");
    assert!(
        !store.current().unwrap().admit().unwrap().layered,
        "no parent yet"
    );
    let before = store.version();

    // A peer creates the clone's parent: the next refresh observes it.
    non_primary_fake::set_parent(Some((
        rustyrbd::ParentSpec {
            pool: 7,
            namespace: b"ns".to_vec(),
            image_id: b"parent1".to_vec(),
            snapshot_id: 3,
        },
        4096,
    )));
    writer.publish_forwarded_admin_result();
    assert_eq!(store.version(), before + 1, "the edge withdraws once");
    assert!(store.current().is_none());

    writer.refresh().expect("refresh after the edge");
    assert_eq!(
        store.version(),
        before + 2,
        "a refresh publishes its new state once"
    );
    assert!(
        store.current().unwrap().admit().unwrap().layered,
        "the published head carries the refreshed parent"
    );
}

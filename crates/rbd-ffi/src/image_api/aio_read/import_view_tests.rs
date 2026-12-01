// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The aio read of an encrypted native-import (migration) destination
//! (WP-9 step 4) against the synchronous reference read.
//!
//! One destination image over the fake provider holds a loaded LUKS format and
//! a bound import view: objects the import has installed carry destination
//! ciphertext, an object it has not installed carries foreign bytes and must
//! read the source's plaintext instead (spec ffi-encryption "Migration
//! destination with a loaded format", "Read"). Every aio entry point must
//! deliver exactly the bytes and count of `rbd_read` on the same range, once.

use super::*;
use crate::image_api::{ImageHandle, test_image};
use crate::migration_api::ImportView;
use crate::rados_context::non_primary_fake;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Object order of both images: 4 KiB objects, so a read crosses boundaries.
const ORDER: u8 = 12;
/// The destination's LUKS payload area starts after one header object.
const DATA_OFFSET: u64 = 4096;
/// The DATA area: three objects.
const DATA_SIZE: usize = 3 * 4096;
/// The raw destination image: header object plus DATA area.
const RAW_SIZE: u64 = DATA_OFFSET + DATA_SIZE as u64;

fn pattern() -> Vec<u8> {
    (0..DATA_SIZE)
        .map(|index| (index * 13 % 251 + 1) as u8)
        .collect()
}

fn cryptor() -> rustyrbd::luks::Cryptor {
    rustyrbd::luks::Cryptor::new(&[7u8; 32], DATA_OFFSET, 512).expect("cryptor")
}

/// The object names of the destination DATA area, ascending.
fn destination_objects() -> Vec<Vec<u8>> {
    let handle = test_image::read_handle(RAW_SIZE, ORDER, b"data.img");
    let mut names = Vec::new();
    for number in 1..handle.layout.object_count() {
        let mut name = Vec::new();
        handle.layout.write_object_name(number, &mut name);
        names.push(name);
    }
    names
}

/// A destination handle with a loaded format and a bound import view whose
/// source holds the plaintext of the whole DATA area. Object 0 and 2 of the
/// DATA area are installed (destination ciphertext), object 1 is present with
/// foreign bytes but not installed.
fn encrypted_import_destination() -> (Box<ImageHandle>, Vec<u8>) {
    let plaintext = pattern();
    let crypto = cryptor();
    non_primary_fake::clear_objects();
    let names = destination_objects();
    for (index, name) in names.iter().enumerate() {
        let start = index * 4096;
        if index == 1 {
            // A present object from an earlier revision: the import has not
            // installed this revision, so its bytes must not be returned.
            non_primary_fake::set_object(name, vec![0xee; 4096]);
            continue;
        }
        let mut ciphertext = plaintext[start..start + 4096].to_vec();
        crypto
            .crypt_blocks(&mut ciphertext, start as u64, false)
            .expect("encrypt");
        non_primary_fake::set_object(name, ciphertext);
    }
    let source = test_image::read_handle(DATA_SIZE as u64, ORDER, b"data.src");
    for number in 0..source.layout.object_count() {
        let mut name = Vec::new();
        source.layout.write_object_name(number, &mut name);
        let start = number as usize * 4096;
        non_primary_fake::set_object(&name, plaintext[start..start + 4096].to_vec());
    }
    let revision = test_image::read_handle(DATA_SIZE as u64, ORDER, b"data.src");
    let installed = vec![names[0].clone(), names[2].clone()];
    let view = ImportView::for_test(
        non_primary_fake::pair(),
        source,
        revision,
        DATA_SIZE as u64,
        installed,
    );
    let mut handle = test_image::read_handle(RAW_SIZE, ORDER, b"data.img");
    handle
        .read_only_cryptor
        .store(Some(std::sync::Arc::new(crypto)));
    handle.native_import_view = Some(view);
    (handle, plaintext)
}

/// The callback count of one aio operation.
#[derive(Default)]
struct Calls(AtomicUsize);

unsafe extern "C" fn count_calls(_: *mut c_void, arg: *mut c_void) {
    unsafe { (*(arg as *const Calls)).0.fetch_add(1, Ordering::SeqCst) };
}

/// One submitted completion: its callback count and its result after the wait.
pub(super) struct Completion {
    pub(super) raw: *mut c_void,
    calls: *mut Calls,
}

impl Completion {
    pub(super) fn new() -> Self {
        let calls = Box::into_raw(Box::new(Calls::default()));
        let mut raw = std::ptr::null_mut();
        assert_eq!(
            unsafe { crate::rbd_aio_create_completion(calls.cast(), Some(count_calls), &mut raw) },
            0
        );
        Self { raw, calls }
    }

    /// Wait, take the result and the callback count, then release.
    pub(super) fn finish(self) -> (isize, usize) {
        assert_eq!(unsafe { crate::rbd_aio_wait_for_complete(self.raw) }, 0);
        let result = unsafe { crate::rbd_aio_get_return_value(self.raw) };
        unsafe { crate::rbd_aio_release(self.raw) };
        let calls = unsafe { Box::from_raw(self.calls) };
        (result, calls.0.load(Ordering::SeqCst))
    }
}

/// The synchronous reference answer for one range.
fn synchronous(image: *mut c_void, offset: u64, length: usize) -> (isize, Vec<u8>) {
    let mut buffer = vec![0xa5; length];
    let result = unsafe { crate::rbd_read(image, offset, length, buffer.as_mut_ptr().cast()) };
    (result, buffer)
}

pub(super) fn image_ptr(handle: &mut ImageHandle) -> *mut c_void {
    (handle as *mut ImageHandle).cast()
}

/// Scalar and flagged aio reads equal the synchronous read, and each callback
/// fires once, on an installed object and across the not-installed one.
#[test]
fn aio_scalar_reads_match_the_synchronous_read_of_an_encrypted_import_view() {
    let (mut handle, plaintext) = encrypted_import_destination();
    let image = image_ptr(&mut handle);
    for (offset, length) in [(0u64, 4096usize), (2048, 6144), (4096, 4096)] {
        let (expected, expected_bytes) = synchronous(image, offset, length);
        assert_eq!(expected, length as isize, "rbd_read at {offset}");

        let mut scalar = vec![0u8; length];
        let completion = Completion::new();
        assert_eq!(
            unsafe {
                crate::rbd_aio_read(
                    image,
                    offset,
                    length,
                    scalar.as_mut_ptr().cast(),
                    completion.raw,
                )
            },
            0
        );
        let (result, calls) = completion.finish();
        assert_eq!(calls, 1, "one callback for rbd_aio_read at {offset}");
        assert_eq!(result, expected, "rbd_aio_read result at {offset}");
        assert_eq!(scalar, expected_bytes, "rbd_aio_read bytes at {offset}");

        let mut flagged = vec![0u8; length];
        let completion = Completion::new();
        assert_eq!(
            unsafe {
                crate::rbd_aio_read2(
                    image,
                    offset,
                    length,
                    flagged.as_mut_ptr().cast(),
                    completion.raw,
                    0,
                )
            },
            0
        );
        let (result, calls) = completion.finish();
        assert_eq!(calls, 1, "one callback for rbd_aio_read2 at {offset}");
        assert_eq!(result, expected, "rbd_aio_read2 result at {offset}");
        assert_eq!(flagged, expected_bytes, "rbd_aio_read2 bytes at {offset}");
    }
    // The not-installed object returns the source's plaintext, never the
    // foreign bytes the destination object holds.
    assert_eq!(
        &plaintext[4096..8192],
        &synchronous(image, 4096, 4096).1[..]
    );
    assert_ne!(&plaintext[4096..8192], &[0xee; 4096][..]);
}

/// A multi-span `rbd_aio_readv` over the whole DATA area equals the
/// synchronous read; every span receives its bytes and the callback fires once.
#[test]
fn aio_readv_scatters_an_encrypted_import_view_over_uneven_spans() {
    let (mut handle, plaintext) = encrypted_import_destination();
    let image = image_ptr(&mut handle);
    let lengths = [1000usize, 5000, 6288];
    assert_eq!(lengths.iter().sum::<usize>(), DATA_SIZE);
    let (expected, expected_bytes) = synchronous(image, 0, DATA_SIZE);
    assert_eq!(expected, DATA_SIZE as isize);

    let mut first = vec![0u8; lengths[0]];
    let mut second = vec![0u8; lengths[1]];
    let mut third = vec![0u8; lengths[2]];
    let vectors = [
        Iovec {
            iov_base: first.as_mut_ptr().cast(),
            iov_len: first.len(),
        },
        Iovec {
            iov_base: second.as_mut_ptr().cast(),
            iov_len: second.len(),
        },
        Iovec {
            iov_base: third.as_mut_ptr().cast(),
            iov_len: third.len(),
        },
    ];
    let completion = Completion::new();
    assert_eq!(
        unsafe { crate::rbd_aio_readv(image, vectors.as_ptr(), 3, 0, completion.raw) },
        0
    );
    let (result, calls) = completion.finish();
    assert_eq!(calls, 1);
    assert_eq!(result, expected);
    let scattered: Vec<u8> = [&first[..], &second[..], &third[..]].concat();
    assert_eq!(scattered, expected_bytes);
    assert_eq!(scattered, plaintext);
}

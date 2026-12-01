// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The fanned-out aio read (review finding R1): an image read that spans
//! several data objects submits one object read per extent at once, and the
//! replies are assembled by extent offset in whatever order they complete.
//!
//! The fake provider holds its completions on the submitting thread, so a test
//! delivers them in reverse submission order: the serial engine would still
//! have exactly one read in flight at that point.

use super::admission_tests::ADMISSION_WAIT;
use super::import_view_tests::{Completion, image_ptr};
use super::{Iovec, ReadExtent, ReadFanout};
use crate::image_api::{ImageHandle, test_image};
use crate::rados_context::non_primary_fake;
use std::time::{Duration, Instant};

/// Object order of the fake image: 4 KiB objects, so a read crosses them.
const ORDER: u8 = 12;
/// The object size of [`ORDER`].
const OBJECT_SIZE: usize = 4096;
/// The image: three data objects.
const SIZE: usize = 3 * OBJECT_SIZE;
/// The data-object prefix of the fake image.
const PREFIX: &[u8] = b"data.par";

/// Distinct nonzero bytes per image offset, so a displaced extent is visible.
fn pattern() -> Vec<u8> {
    (0..SIZE)
        .map(|index| (index * 29 % 251 + 1) as u8)
        .collect()
}

/// The data-object names of `handle`, ascending.
fn object_names(handle: &ImageHandle) -> Vec<Vec<u8>> {
    (0..handle.layout.object_count())
        .map(|number| {
            let mut name = Vec::new();
            handle.layout.write_object_name(number, &mut name);
            name
        })
        .collect()
}

/// Serve `pattern` as the image's three data objects and return their names.
fn serve(pattern: &[u8]) -> Vec<Vec<u8>> {
    non_primary_fake::clear_objects();
    let handle = test_image::read_handle(SIZE as u64, ORDER, PREFIX);
    let names = object_names(&handle);
    for (index, name) in names.iter().enumerate() {
        non_primary_fake::set_object(
            name,
            pattern[index * OBJECT_SIZE..(index + 1) * OBJECT_SIZE].to_vec(),
        );
    }
    names
}

/// Wait for `completion` within [`ADMISSION_WAIT`], then take its result and
/// callback count. A read that never settles fails the test instead of
/// hanging it.
fn wait(completion: Completion) -> (isize, usize) {
    let deadline = Instant::now() + ADMISSION_WAIT;
    while unsafe { crate::rbd_aio_is_complete(completion.raw) } == 0 {
        assert!(
            Instant::now() < deadline,
            "the read did not complete within {ADMISSION_WAIT:?}"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
    completion.finish()
}

/// The synchronous read of the whole image: the byte reference of every test.
fn synchronous(image: *mut std::ffi::c_void) -> Vec<u8> {
    let mut buffer = vec![0xa5u8; SIZE];
    let read = unsafe { crate::rbd_read(image, 0, SIZE, buffer.as_mut_ptr().cast()) };
    assert_eq!(read, SIZE as isize, "the synchronous reference read");
    buffer
}

/// Every object extent is in flight at once and the bytes land at their
/// extent's offset, delivered in reverse completion order.
#[test]
fn a_fanned_out_read_assembles_out_of_order_object_completions() {
    let pattern = pattern();
    let names = serve(&pattern);
    let mut handle = test_image::read_handle(SIZE as u64, ORDER, PREFIX);
    let image = image_ptr(&mut handle);
    let expected = synchronous(image);
    assert_eq!(expected, pattern, "the served bytes");

    let mut buffer = vec![0xa5u8; SIZE];
    let completion = Completion::new();
    let held = non_primary_fake::hold_completions();
    assert_eq!(
        unsafe { crate::rbd_aio_read(image, 0, SIZE, buffer.as_mut_ptr().cast(), completion.raw,) },
        0
    );
    assert_eq!(
        held.count(),
        names.len(),
        "one object read per extent, all submitted at once"
    );
    held.deliver_reversed();
    drop(held);
    let (result, calls) = wait(completion);
    assert_eq!(result, SIZE as isize, "the byte count of the image read");
    assert_eq!(calls, 1, "one callback for the whole image read");
    assert_eq!(buffer, expected, "assembled by extent offset");
}

/// An error on a middle extent is the error of the read; it matches what the
/// serial engine reports for the same request and still completes once.
#[test]
fn an_error_on_a_middle_extent_matches_the_serial_read() {
    let pattern = pattern();
    let names = serve(&pattern);
    non_primary_fake::set_object_failure(&names[1], -libc::EIO);

    // The serial engine: a parent overlap inside the read range keeps this
    // read on `submit_next`, the engine the fan-out replaces. The failing
    // object's -EIO is a provider error, not a missing object, so no parent
    // byte is consulted.
    let mut serial_handle = test_image::read_handle(SIZE as u64, ORDER, PREFIX);
    serial_handle.parent_overlap = SIZE as u64;
    let serial_image = image_ptr(&mut serial_handle);
    let mut serial_buffer = vec![0u8; SIZE];
    let serial = Completion::new();
    assert_eq!(
        unsafe {
            crate::rbd_aio_read(
                serial_image,
                0,
                SIZE,
                serial_buffer.as_mut_ptr().cast(),
                serial.raw,
            )
        },
        0
    );
    let (serial_result, serial_calls) = wait(serial);
    assert_eq!(
        serial_result,
        -libc::EIO as isize,
        "the serial read's error"
    );
    assert_eq!(serial_calls, 1);

    let mut handle = test_image::read_handle(SIZE as u64, ORDER, PREFIX);
    let image = image_ptr(&mut handle);
    let mut buffer = vec![0u8; SIZE];
    let completion = Completion::new();
    let held = non_primary_fake::hold_completions();
    assert_eq!(
        unsafe { crate::rbd_aio_read(image, 0, SIZE, buffer.as_mut_ptr().cast(), completion.raw,) },
        0
    );
    assert_eq!(held.count(), names.len(), "every extent is in flight");
    held.deliver_reversed();
    drop(held);
    let (result, calls) = wait(completion);
    assert_eq!(result, serial_result, "the same error as the serial engine");
    assert_eq!(calls, 1, "one callback for the failing image read");
}

/// A missing object is zero-filled, a short object's tail is zeroed, and the
/// assembled bytes equal the synchronous read in any completion order.
#[test]
fn missing_and_short_objects_are_zero_filled_in_any_completion_order() {
    let pattern = pattern();
    non_primary_fake::clear_objects();
    let names = object_names(&test_image::read_handle(SIZE as u64, ORDER, PREFIX));
    non_primary_fake::set_object(&names[0], pattern[..OBJECT_SIZE].to_vec());
    // Object 1 stays absent (a sparse extent); object 2 holds its first
    // 1000 bytes only.
    non_primary_fake::set_object(
        &names[2],
        pattern[2 * OBJECT_SIZE..2 * OBJECT_SIZE + 1000].to_vec(),
    );

    let mut handle = test_image::read_handle(SIZE as u64, ORDER, PREFIX);
    let image = image_ptr(&mut handle);
    let expected = synchronous(image);
    assert_eq!(&expected[..OBJECT_SIZE], &pattern[..OBJECT_SIZE]);
    assert_eq!(
        &expected[OBJECT_SIZE..2 * OBJECT_SIZE],
        &[0u8; OBJECT_SIZE][..],
        "the missing object is zero-filled"
    );
    assert_eq!(
        &expected[2 * OBJECT_SIZE..2 * OBJECT_SIZE + 1000],
        &pattern[2 * OBJECT_SIZE..2 * OBJECT_SIZE + 1000]
    );
    assert_eq!(
        &expected[2 * OBJECT_SIZE + 1000..],
        &[0u8; OBJECT_SIZE - 1000][..],
        "the short object's tail is zeroed"
    );

    let mut buffer = vec![0xa5u8; SIZE];
    let completion = Completion::new();
    let held = non_primary_fake::hold_completions();
    assert_eq!(
        unsafe { crate::rbd_aio_read(image, 0, SIZE, buffer.as_mut_ptr().cast(), completion.raw,) },
        0
    );
    assert_eq!(held.count(), names.len(), "every extent is in flight");
    held.deliver_reversed();
    drop(held);
    let (result, calls) = wait(completion);
    assert_eq!(result, SIZE as isize);
    assert_eq!(calls, 1);
    assert_eq!(buffer, expected, "missing and short extents zero-filled");
}

/// Two failing extents: the lowest logical offset decides the error, exactly
/// as the serial engine does, even though the higher offset's reply arrives
/// first.
#[test]
fn the_lowest_failing_extent_decides_the_error_as_the_serial_read() {
    let pattern = pattern();
    let names = serve(&pattern);
    non_primary_fake::set_object_failure(&names[1], -libc::EIO);
    non_primary_fake::set_object_failure(&names[2], -libc::EACCES);

    // The serial engine stops at the first failing extent in logical order.
    let mut serial_handle = test_image::read_handle(SIZE as u64, ORDER, PREFIX);
    serial_handle.parent_overlap = SIZE as u64;
    let serial_image = image_ptr(&mut serial_handle);
    let mut serial_buffer = vec![0u8; SIZE];
    let serial = Completion::new();
    assert_eq!(
        unsafe {
            crate::rbd_aio_read(
                serial_image,
                0,
                SIZE,
                serial_buffer.as_mut_ptr().cast(),
                serial.raw,
            )
        },
        0
    );
    let (serial_result, serial_calls) = wait(serial);
    assert_eq!(
        serial_result,
        -libc::EIO as isize,
        "the serial read's error"
    );
    assert_eq!(serial_calls, 1);

    // Reversed delivery: the higher offset (-EACCES) completes first.
    let mut handle = test_image::read_handle(SIZE as u64, ORDER, PREFIX);
    let image = image_ptr(&mut handle);
    let mut buffer = vec![0u8; SIZE];
    let completion = Completion::new();
    let held = non_primary_fake::hold_completions();
    assert_eq!(
        unsafe { crate::rbd_aio_read(image, 0, SIZE, buffer.as_mut_ptr().cast(), completion.raw,) },
        0
    );
    assert_eq!(held.count(), names.len(), "every extent is in flight");
    held.deliver_reversed();
    drop(held);
    let (result, calls) = wait(completion);
    assert_eq!(
        result, serial_result,
        "the lowest failing extent decides the error"
    );
    assert_eq!(calls, 1, "one callback for the failing image read");
}

/// A scatter extent zero-fills a missing object and the tail of a short reply
/// across its pieces, exactly like the serial scatter segment. No fake
/// provider has a scatter read, so this piece accounting is exercised here
/// directly.
#[test]
fn a_scatter_extent_zero_fills_across_its_pieces() {
    let mut memory = [0xa5u8; 16];
    let base = memory.as_mut_ptr().cast::<std::ffi::c_char>();
    let pieces = vec![
        libc::iovec {
            iov_base: base.cast(),
            iov_len: 7,
        },
        libc::iovec {
            iov_base: unsafe { base.add(9) }.cast(),
            iov_len: 7,
        },
    ];
    let extent = ReadExtent {
        fanout: ReadFanout::new(crate::rados_context::unsupported_aio_fns()),
        logical: 0,
        object: Vec::new(),
        buffer: base,
        length: 14,
        pieces,
    };

    // Five served bytes: the prefix stays, both pieces lose their rest.
    assert_eq!(unsafe { extent.publish(5) }, 0);
    assert_eq!(&memory[..5], &[0xa5; 5], "the served prefix is kept");
    assert_eq!(
        &memory[5..7],
        &[0; 2],
        "the first piece is zeroed to its end"
    );
    assert_eq!(&memory[7..9], &[0xa5; 2], "the gap between the pieces");
    assert_eq!(&memory[9..], &[0; 7], "the second piece is zeroed");

    // A missing object zero-fills every piece.
    assert_eq!(unsafe { extent.publish(-libc::ENOENT) }, 0);
    assert_eq!(&memory[..7], &[0; 7]);
    assert_eq!(&memory[9..], &[0; 7]);
}

/// Two `readv` entries that write the same memory are applied in vector order:
/// the later entry wins, as the serial engine applies them. The fan-out fills
/// each extent's own span in completion order, so the missing first object's
/// zero-fill would erase the second object's bytes.
#[test]
fn overlapping_readv_destinations_keep_vector_order() {
    let pattern = pattern();
    non_primary_fake::clear_objects();
    let names = object_names(&test_image::read_handle(SIZE as u64, ORDER, PREFIX));
    // Object 0 stays absent, object 1 serves known bytes.
    non_primary_fake::set_object(&names[1], pattern[OBJECT_SIZE..2 * OBJECT_SIZE].to_vec());

    let mut handle = test_image::read_handle(SIZE as u64, ORDER, PREFIX);
    let image = image_ptr(&mut handle);
    let mut buffer = vec![0xa5u8; OBJECT_SIZE];
    let base = buffer.as_mut_ptr().cast();
    let vectors = [
        Iovec {
            iov_base: base,
            iov_len: OBJECT_SIZE,
        },
        Iovec {
            iov_base: base,
            iov_len: OBJECT_SIZE,
        },
    ];
    let completion = Completion::new();
    let held = non_primary_fake::hold_completions();
    assert_eq!(
        unsafe { crate::rbd_aio_readv(image, vectors.as_ptr(), 2, 0, completion.raw) },
        0
    );
    held.deliver_reversed();
    drop(held);
    let (result, calls) = wait(completion);
    assert_eq!(
        result,
        (2 * OBJECT_SIZE) as isize,
        "the byte count of the vector read"
    );
    assert_eq!(calls, 1, "one callback for the whole vector read");
    assert_eq!(
        buffer.as_slice(),
        &pattern[OBJECT_SIZE..2 * OBJECT_SIZE],
        "the later vector entry wins over the earlier one"
    );
}

/// A partial overlap (the second entry starts 1 KiB into the first) is also
/// applied in vector order: the shared bytes carry the later entry's object
/// bytes, the head only the first entry covers stays zero-filled.
#[test]
fn partially_overlapping_readv_destinations_keep_vector_order() {
    const SHIFT: usize = 1024;
    let pattern = pattern();
    non_primary_fake::clear_objects();
    let names = object_names(&test_image::read_handle(SIZE as u64, ORDER, PREFIX));
    non_primary_fake::set_object(&names[1], pattern[OBJECT_SIZE..2 * OBJECT_SIZE].to_vec());

    let mut handle = test_image::read_handle(SIZE as u64, ORDER, PREFIX);
    let image = image_ptr(&mut handle);
    let mut buffer = vec![0xa5u8; OBJECT_SIZE + SHIFT];
    let base = buffer.as_mut_ptr().cast::<std::ffi::c_char>();
    let vectors = [
        Iovec {
            iov_base: base.cast(),
            iov_len: OBJECT_SIZE,
        },
        Iovec {
            iov_base: unsafe { base.add(SHIFT) }.cast(),
            iov_len: OBJECT_SIZE,
        },
    ];
    let completion = Completion::new();
    let held = non_primary_fake::hold_completions();
    assert_eq!(
        unsafe { crate::rbd_aio_readv(image, vectors.as_ptr(), 2, 0, completion.raw) },
        0
    );
    held.deliver_reversed();
    drop(held);
    let (result, calls) = wait(completion);
    assert_eq!(result, (2 * OBJECT_SIZE) as isize);
    assert_eq!(calls, 1);
    assert_eq!(
        &buffer[..SHIFT],
        &[0u8; SHIFT][..],
        "the first entry's head is the zero-filled missing object"
    );
    assert_eq!(
        &buffer[SHIFT..],
        &pattern[OBJECT_SIZE..2 * OBJECT_SIZE],
        "the later entry wins where the two overlap"
    );
}

/// Disjoint `readv` destinations keep the fan-out: one object read per extent,
/// every one in flight at once, each into its own span.
#[test]
fn disjoint_readv_destinations_keep_the_fanout() {
    let pattern = pattern();
    let names = serve(&pattern);
    let mut handle = test_image::read_handle(SIZE as u64, ORDER, PREFIX);
    let image = image_ptr(&mut handle);
    let mut buffers = [
        vec![0xa5u8; OBJECT_SIZE],
        vec![0xa5u8; OBJECT_SIZE],
        vec![0xa5u8; OBJECT_SIZE],
    ];
    let vectors: Vec<Iovec> = buffers
        .iter_mut()
        .map(|buffer| Iovec {
            iov_base: buffer.as_mut_ptr().cast(),
            iov_len: buffer.len(),
        })
        .collect();
    let completion = Completion::new();
    let held = non_primary_fake::hold_completions();
    assert_eq!(
        unsafe {
            crate::rbd_aio_readv(
                image,
                vectors.as_ptr(),
                vectors.len() as i32,
                0,
                completion.raw,
            )
        },
        0
    );
    assert_eq!(
        held.count(),
        names.len(),
        "one object read per extent, all submitted at once"
    );
    held.deliver_reversed();
    drop(held);
    let (result, calls) = wait(completion);
    assert_eq!(result, SIZE as isize, "the byte count of the vector read");
    assert_eq!(calls, 1, "one callback for the whole vector read");
    for (index, buffer) in buffers.iter().enumerate() {
        assert_eq!(
            buffer.as_slice(),
            &pattern[index * OBJECT_SIZE..(index + 1) * OBJECT_SIZE],
            "extent {index} lands in its own span"
        );
    }
}

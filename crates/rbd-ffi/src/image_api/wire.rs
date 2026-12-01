// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The shared length-prefixed wire codec of the pinned class-object
//! transports (spec section 11): a `u32` little-endian length followed by
//! that many bytes, plus the paged `metadata_list` decoder. It also owns the
//! fixed-width little-endian decoders and the allocation helpers every
//! class-reply reader needs.

use std::ffi::{CString, c_char, c_int};

/// Define the fixed-width little-endian decoders: one field, -EIO when the
/// input is short.
macro_rules! le_decoder {
    ($($name:ident: $ty:ty),+ $(,)?) => {$(
        /// Decode one little-endian field, advancing `input` past it.
        pub(crate) fn $name(input: &mut &[u8]) -> Result<$ty, c_int> {
            const WIDTH: usize = std::mem::size_of::<$ty>();
            let Some(bytes) = input.get(..WIDTH) else {
                return Err(-libc::EIO);
            };
            let value = <$ty>::from_le_bytes(bytes.try_into().map_err(|_| -libc::EIO)?);
            *input = &input[WIDTH..];
            Ok(value)
        }
    )+};
}

le_decoder!(dec_u8: u8, dec_u32: u32, dec_u64: u64, dec_i32: i32, dec_i64: i64);

/// Allocate one NUL-terminated copy of `bytes` for a caller-owned output slot.
/// An interior NUL is refused so the C string is never silently truncated.
pub(crate) fn alloc_string(bytes: &[u8]) -> Result<*mut c_char, c_int> {
    if bytes.contains(&0) {
        return Err(-libc::EINVAL);
    }
    let length = bytes.len().checked_add(1).ok_or(-libc::EOVERFLOW)?;
    let pointer = unsafe { libc::malloc(length) }.cast::<c_char>();
    if pointer.is_null() {
        return Err(-libc::ENOMEM);
    }
    unsafe {
        std::ptr::copy_nonoverlapping(bytes.as_ptr(), pointer.cast::<u8>(), bytes.len());
        pointer.add(bytes.len()).write(0);
    }
    Ok(pointer)
}

/// Copy wire bytes into an owned buffer without an aborting allocation.
pub(crate) fn copy_bytes(bytes: &[u8]) -> Result<Vec<u8>, c_int> {
    let mut value = Vec::new();
    value
        .try_reserve_exact(bytes.len())
        .map_err(|_| -libc::ENOMEM)?;
    value.extend_from_slice(bytes);
    Ok(value)
}

/// Copy a wire string into an owned C string without an aborting allocation.
pub(crate) fn c_string(bytes: &[u8]) -> Result<CString, c_int> {
    if bytes.contains(&0) {
        return Err(-libc::EINVAL);
    }
    let mut value = Vec::new();
    value
        .try_reserve_exact(bytes.len().saturating_add(1))
        .map_err(|_| -libc::ENOMEM)?;
    value.extend_from_slice(bytes);
    value.push(0);
    Ok(unsafe { CString::from_vec_unchecked(value) })
}

/// One paged batch of metadata entries: length-prefixed key/value byte pairs.
pub(crate) type MetadataEntries = Vec<(Vec<u8>, Vec<u8>)>;

/// Append one length-prefixed byte field to `out`.
pub(crate) fn enc(bytes: &[u8], out: &mut Vec<u8>) -> Result<(), c_int> {
    let len = u32::try_from(bytes.len()).map_err(|_| -libc::E2BIG)?;
    out.try_reserve(bytes.len().saturating_add(4))
        .map_err(|_| -libc::ENOMEM)?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(bytes);
    Ok(())
}

/// Encode a byte string as a fresh class-method input buffer
/// (`u32` length + bytes).
pub(crate) fn enc_string_input(bytes: &[u8]) -> Result<Vec<u8>, c_int> {
    let mut input = Vec::new();
    enc(bytes, &mut input)?;
    Ok(input)
}

/// Read one length-prefixed byte field from `input`.
pub(crate) fn dec(input: &mut &[u8]) -> Result<Vec<u8>, c_int> {
    let Some(prefix) = input.get(..4) else {
        return Err(-libc::EIO);
    };
    let len = u32::from_le_bytes(prefix.try_into().map_err(|_| -libc::EIO)?) as usize;
    let end = 4usize.checked_add(len).ok_or(-libc::EIO)?;
    let Some(bytes) = input.get(4..end) else {
        return Err(-libc::EIO);
    };
    let mut result = Vec::new();
    result
        .try_reserve_exact(bytes.len())
        .map_err(|_| -libc::ENOMEM)?;
    result.extend_from_slice(bytes);
    *input = &input[end..];
    Ok(result)
}

/// Decode one `metadata_list` page: a count of at most 64 key/value pairs.
/// Keys and values keep interior NUL bytes; only the C transport that cannot
/// represent them checks.
pub(crate) fn page(reply: &[u8]) -> Result<MetadataEntries, c_int> {
    let Some(prefix) = reply.get(..4) else {
        return Err(-libc::EIO);
    };
    let count = u32::from_le_bytes(prefix.try_into().map_err(|_| -libc::EIO)?) as usize;
    if count > 64 {
        return Err(-libc::EIO);
    }
    let mut rest = &reply[4..];
    let mut result = Vec::with_capacity(count);
    for _ in 0..count {
        let key = dec(&mut rest)?;
        let val = dec(&mut rest)?;
        result.push((key, val));
    }
    if !rest.is_empty() {
        return Err(-libc::EIO);
    }
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_width_decoders_read_little_endian_and_advance() {
        let mut rest = [0x07u8, 0x04, 0x03, 0x02, 0x01].as_slice();
        assert_eq!(dec_u8(&mut rest), Ok(7));
        assert_eq!(dec_u32(&mut rest), Ok(0x0102_0304));
        assert!(rest.is_empty());

        let i32_bytes = (-2i32).to_le_bytes();
        let mut rest = i32_bytes.as_slice();
        assert_eq!(dec_i32(&mut rest), Ok(-2));
        assert!(rest.is_empty());

        let u64_bytes = 0x0102_0304_0506_0708u64.to_le_bytes();
        let mut rest = u64_bytes.as_slice();
        assert_eq!(dec_u64(&mut rest), Ok(0x0102_0304_0506_0708));
        assert!(rest.is_empty());

        let i64_bytes = (-5i64).to_le_bytes();
        let mut rest = i64_bytes.as_slice();
        assert_eq!(dec_i64(&mut rest), Ok(-5));
        assert!(rest.is_empty());
    }

    #[test]
    fn fixed_width_decoders_reject_short_input_without_advancing() {
        let mut empty = b"".as_slice();
        assert_eq!(dec_u8(&mut empty), Err(-libc::EIO));
        assert!(empty.is_empty());

        let mut three = [1u8, 2, 3].as_slice();
        assert_eq!(dec_u32(&mut three), Err(-libc::EIO));
        assert_eq!(dec_i32(&mut three), Err(-libc::EIO));
        assert_eq!(three.len(), 3);

        let mut seven = [0u8; 7].as_slice();
        assert_eq!(dec_u64(&mut seven), Err(-libc::EIO));
        assert_eq!(dec_i64(&mut seven), Err(-libc::EIO));
        assert_eq!(seven.len(), 7);
    }

    #[test]
    fn copy_helpers_refuse_nul_and_copy_exactly() {
        assert_eq!(copy_bytes(b"ab"), Ok(b"ab".to_vec()));
        assert_eq!(c_string(b"a\0b").map(|_| ()), Err(-libc::EINVAL));
        assert_eq!(
            c_string(b"ab").map(CString::into_bytes),
            Ok(b"ab\0".to_vec())
        );
    }

    #[test]
    fn alloc_string_refuses_nul_and_terminates() {
        assert_eq!(alloc_string(b"a\0b"), Err(-libc::EINVAL));
        let pointer = alloc_string(b"ab").expect("allocates");
        unsafe {
            assert_eq!(std::slice::from_raw_parts(pointer.cast::<u8>(), 3), b"ab\0");
            libc::free(pointer.cast());
        }
    }

    #[test]
    fn enc_appends_a_le_length_prefix() {
        let mut out = Vec::new();
        assert_eq!(enc(b"key", &mut out), Ok(()));
        assert_eq!(out, vec![3, 0, 0, 0, b'k', b'e', b'y']);
        assert_eq!(enc(b"", &mut out), Ok(()));
        assert_eq!(out, vec![3, 0, 0, 0, b'k', b'e', b'y', 0, 0, 0, 0]);
    }

    #[test]
    fn enc_rejects_a_field_larger_than_u32() {
        let big = vec![0u8; (u32::MAX as usize) + 1];
        let mut out = Vec::new();
        assert_eq!(enc(&big, &mut out), Err(-libc::E2BIG));
        assert!(out.is_empty());
    }

    #[test]
    fn dec_round_trips_and_keeps_interior_nul_bytes() {
        let mut out = Vec::new();
        enc(b"k\0x", &mut out).unwrap();
        enc(b"", &mut out).unwrap();
        let mut rest = out.as_slice();
        assert_eq!(dec(&mut rest), Ok(b"k\0x".to_vec()));
        assert_eq!(dec(&mut rest), Ok(Vec::new()));
        assert!(rest.is_empty());
    }

    #[test]
    fn dec_reports_short_and_truncated_input() {
        for input in [b"" as &[u8], b"\x03", b"\x03\x00\x00"] {
            let mut rest = input;
            assert_eq!(dec(&mut rest), Err(-libc::EIO));
        }
        // A declared length the input cannot carry.
        let mut rest = [5u8, 0, 0, 0, b'a', b'b'].as_slice();
        assert_eq!(dec(&mut rest), Err(-libc::EIO));
    }

    #[test]
    fn dec_rejects_a_huge_length_prefix_without_panicking() {
        // The largest length a u32 prefix can declare: far beyond the input
        // on 64-bit, an end overflow on 32-bit.
        let prefix = u32::MAX.to_le_bytes();
        let mut rest = prefix.as_slice();
        assert_eq!(dec(&mut rest), Err(-libc::EIO));
    }

    #[test]
    fn page_decodes_pairs_and_keeps_interior_nul_bytes() {
        let mut body = Vec::new();
        enc(b"pk\0x", &mut body).unwrap();
        enc(b"v\0w", &mut body).unwrap();
        let mut reply = 1u32.to_le_bytes().to_vec();
        reply.extend_from_slice(&body);
        assert_eq!(
            page(&reply),
            Ok(vec![(b"pk\0x".to_vec(), b"v\0w".to_vec())])
        );
    }

    #[test]
    fn page_decodes_an_empty_count() {
        assert_eq!(page(&0u32.to_le_bytes()), Ok(Vec::new()));
    }

    #[test]
    fn page_rejects_a_count_above_64() {
        let reply = 65u32.to_le_bytes();
        assert_eq!(page(&reply), Err(-libc::EIO));
    }

    #[test]
    fn page_reports_short_and_trailing_bytes() {
        // No count at all, and a declared pair the input cannot carry.
        assert_eq!(page(b""), Err(-libc::EIO));
        let mut reply = 1u32.to_le_bytes().to_vec();
        reply.extend_from_slice(&2u32.to_le_bytes());
        reply.push(b'a');
        assert_eq!(page(&reply), Err(-libc::EIO));
        // Trailing bytes after the last pair.
        let mut reply = 1u32.to_le_bytes().to_vec();
        enc(b"k", &mut reply).unwrap();
        enc(b"v", &mut reply).unwrap();
        reply.push(0);
        assert_eq!(page(&reply), Err(-libc::EIO));
    }
}

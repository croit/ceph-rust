// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! C feature-mask conversion for the pinned librbd ABI.

use std::{
    ffi::CStr,
    os::raw::{c_char, c_int},
    ptr,
};

const FEATURES: [(&[u8], u64); 12] = [
    (b"data-pool", 1 << 7),
    (b"deep-flatten", 1 << 5),
    (b"dirty-cache", 1 << 11),
    (b"exclusive-lock", 1 << 2),
    (b"fast-diff", 1 << 4),
    (b"journaling", 1 << 6),
    (b"layering", 1 << 0),
    (b"migrating", 1 << 9),
    (b"non-primary", 1 << 10),
    (b"object-map", 1 << 3),
    (b"operations", 1 << 8),
    (b"striping", 1 << 1),
];

/// The twelve named feature bits. The C++ layer reports bits beyond this
/// mask (spec section 13, S4 internal symbols).
pub(crate) const FEATURES_ALL: u64 = (1 << 12) - 1;
const FEATURES_INTERNAL: u64 = 0xf00;
const FEATURES_DEFAULT: u64 = 61;

/// The known names of `features` in canonical order, plus `-EINVAL` when
/// `features` carries bits beyond the twelve named feature bits.
///
/// Unlike [feature_string], the names are returned on the error too, so the
/// C++ `set-any` rows (spec section 13, S4) can assign them before the error
/// check.
pub(crate) fn feature_string_partial(features: u64) -> (Vec<u8>, c_int) {
    let error = if features & !FEATURES_ALL != 0 {
        -libc::EINVAL
    } else {
        0
    };
    let mut output = Vec::new();
    for (name, bit) in FEATURES {
        if features & bit == 0 {
            continue;
        }
        if !output.is_empty() {
            output.push(b',');
        }
        output.extend_from_slice(name);
    }
    (output, error)
}

fn feature_string(features: u64) -> Result<Vec<u8>, c_int> {
    let (output, error) = feature_string_partial(features);
    if error != 0 { Err(error) } else { Ok(output) }
}

fn trim_ascii(bytes: &[u8]) -> &[u8] {
    let start = bytes
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|byte| !byte.is_ascii_whitespace())
        .map_or(start, |index| index + 1);
    &bytes[start..end]
}

/// Parse a feature name list or numeric feature mask.
///
/// The pinned reference always returns the mask it could parse: unknown mask
/// bits and internal-only bits are dropped, unknown names are skipped, and the
/// caller reports the problem separately.
fn parse_feature_string(bytes: &[u8]) -> (u64, bool) {
    let bytes = trim_ascii(bytes);
    if bytes.is_empty() {
        return (FEATURES_DEFAULT, false);
    }
    if let Ok(text) = std::str::from_utf8(bytes)
        && let Ok(parsed) = text.parse::<u64>()
    {
        // The reference drops unknown bits and internal-only bits and keeps
        // the rest.
        let mut features = parsed & FEATURES_ALL;
        let mut error = features != parsed;
        if parsed & FEATURES_INTERNAL != 0 {
            features &= !FEATURES_INTERNAL;
            error = true;
        }
        return (features, error);
    }

    // A feature name list skips the names it does not know.
    let mut features = 0u64;
    let mut error = false;
    for item in bytes.split(|byte| *byte == b',') {
        let name = trim_ascii(item);
        match FEATURES.iter().find(|(candidate, _)| *candidate == name) {
            Some((_, bit)) => features |= bit,
            None => error = true,
        }
    }
    (features, error)
}

#[cfg(feature = "experimental-write")]
pub(crate) fn parse_feature_mask(bytes: &[u8]) -> Result<u64, c_int> {
    let (features, error) = parse_feature_string(bytes);
    if error {
        Err(-libc::EINVAL)
    } else {
        Ok(features)
    }
}

/// Convert a feature mask to its canonical comma-separated name list.
///
/// `size` is the caller's capacity on entry and the required byte count,
/// including NUL, on success or `-ERANGE`. Known names are sorted by bytewise
/// order. Unknown mask bits return `-EINVAL`.
///
/// # Safety
/// `size` must point to a writable `usize`. When the supplied capacity is
/// sufficient, `output` must point to that many writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_features_to_string(
    features: u64,
    output: *mut c_char,
    size: *mut usize,
) -> c_int {
    if size.is_null() {
        return -libc::EINVAL;
    }
    let names = match feature_string(features) {
        Ok(names) => names,
        Err(status) => return status,
    };
    let required = names.len() + 1;
    let capacity = unsafe { size.read() };
    if capacity < required {
        unsafe { size.write(required) };
        return -libc::ERANGE;
    }
    if output.is_null() {
        return -libc::EINVAL;
    }
    unsafe {
        ptr::copy_nonoverlapping(names.as_ptr(), output.cast(), names.len());
        output.add(names.len()).write(0);
        size.write(required);
    }
    0
}

/// Parse a feature name list or numeric feature mask.
///
/// Empty or ASCII-whitespace-only input selects the default mask. Numeric
/// masks drop unknown and internal-only bits. Name lists accept the twelve
/// named feature bits and skip the names they do not know. The parsed mask is
/// always written; an unknown bit or name is reported as `-EINVAL`.
///
/// # Safety
/// `input` must point to a NUL-terminated string and `features` to one
/// writable `u64`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_features_from_string(
    input: *const c_char,
    features: *mut u64,
) -> c_int {
    if input.is_null() || features.is_null() {
        return -libc::EINVAL;
    }
    let input = unsafe { CStr::from_ptr(input.cast()) };
    let (parsed, error) = parse_feature_string(input.to_bytes());
    unsafe { features.write(parsed) };
    if error { -libc::EINVAL } else { 0 }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    #[test]
    fn canonical_name_order_and_capacity_contract() {
        let mut size = 0;
        assert_eq!(
            unsafe { rbd_features_to_string(61, ptr::null_mut(), &mut size) },
            -libc::ERANGE
        );
        assert_eq!(
            size,
            b"deep-flatten,exclusive-lock,fast-diff,layering,object-map\0".len()
        );
        let mut buffer = vec![0 as c_char; size];
        assert_eq!(
            unsafe { rbd_features_to_string(61, buffer.as_mut_ptr(), &mut size) },
            0
        );
        assert_eq!(
            unsafe { CStr::from_ptr(buffer.as_ptr()) }.to_bytes(),
            b"deep-flatten,exclusive-lock,fast-diff,layering,object-map"
        );
    }

    #[test]
    fn empty_numeric_and_named_inputs_follow_the_pinned_contract() {
        for (input, expected) in [
            ("", FEATURES_DEFAULT),
            ("  \t", FEATURES_DEFAULT),
            (" 61 ", FEATURES_DEFAULT),
            ("layering, exclusive-lock, layering", 5),
            ("operations,dirty-cache", (1 << 8) | (1 << 11)),
        ] {
            let input = CString::new(input).unwrap();
            let mut actual = u64::MAX;
            assert_eq!(
                unsafe { rbd_features_from_string(input.as_ptr(), &mut actual) },
                0
            );
            assert_eq!(actual, expected);
        }
    }

    #[test]
    fn unknown_names_and_numeric_internal_bits_are_reported_and_sanitised() {
        // The pinned reference writes the mask it could parse and then reports
        // the problem, so the caller sees what was understood.
        for (input, expected) in [
            ("unknown", 0),
            ("layering,,exclusive-lock", 5),
            ("256", 0),
            ("4096", 0),
        ] {
            let input = CString::new(input).unwrap();
            let mut actual = u64::MAX;
            assert_eq!(
                unsafe { rbd_features_from_string(input.as_ptr(), &mut actual) },
                -libc::EINVAL
            );
            assert_eq!(actual, expected);
        }
        // A known name beside an unknown one keeps the known bit.
        let input = CString::new("layering,bogus").unwrap();
        let mut actual = u64::MAX;
        assert_eq!(
            unsafe { rbd_features_from_string(input.as_ptr(), &mut actual) },
            -libc::EINVAL
        );
        assert_eq!(actual, 1);
        // Internal-only bits are dropped from a numeric mask.
        let input = CString::new("3072").unwrap();
        let mut actual = u64::MAX;
        assert_eq!(
            unsafe { rbd_features_from_string(input.as_ptr(), &mut actual) },
            -libc::EINVAL
        );
        assert_eq!(actual, (1 << 8) & !FEATURES_INTERNAL);
        assert_eq!(feature_string(1 << 12), Err(-libc::EINVAL));
    }
}

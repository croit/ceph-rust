// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned C image metadata calls, their byte-slice cores (binary-safe keys and
//! values, spec section 11) and caller-owned output buffers.

use super::{
    ImageHandle, context_errno, read_errno,
    wire::{MetadataEntries, dec, enc, page},
};
use std::{
    ffi::{CStr, c_char, c_int, c_void},
    ptr,
};

fn value(handle: &ImageHandle, key: &[u8]) -> Result<Vec<u8>, c_int> {
    let contexts = handle
        ._contexts
        .duplicate_metadata_pair()
        .map_err(context_errno)?;
    let object = handle.header_object_name()?;
    let mut input = Vec::new();
    enc(key, &mut input)?;
    let reply = contexts
        .read_class_object_in(&object, c"rbd", c"metadata_get", &input)
        .map_err(read_errno)?;
    let mut reply = reply.as_slice();
    let result = dec(&mut reply)?;
    if !reply.is_empty() {
        return Err(-libc::EIO);
    }
    Ok(result)
}

fn validate_config_override(key: &[u8], value: &[u8]) -> Result<(), c_int> {
    let Some(name) = key.strip_prefix(b"conf_") else {
        return Ok(());
    };
    let name = std::str::from_utf8(name).map_err(|_| -libc::EINVAL)?;
    if !name.starts_with("rbd_") || super::config::config_option_is_excluded(name) {
        return Err(-libc::EINVAL);
    }
    super::config::validate_config_option_value(name, value)
}

fn prepare_mutation(
    key: &[u8],
    value: Option<&[u8]>,
    refresh_and_check_read_only: impl FnOnce() -> Result<(), c_int>,
    remove_preflight: impl FnOnce(&[u8]) -> Result<(), c_int>,
) -> Result<(), c_int> {
    if let Some(value) = value {
        validate_config_override(key, value)?;
    }
    refresh_and_check_read_only()?;
    if value.is_none() {
        remove_preflight(key)?;
    }
    Ok(())
}

fn list(handle: &ImageHandle, start: &[u8], max: u64) -> Result<MetadataEntries, c_int> {
    let contexts = handle
        ._contexts
        .duplicate_metadata_pair()
        .map_err(context_errno)?;
    let object = handle.header_object_name()?;
    let mut after = start.to_vec();
    let mut result = Vec::new();
    loop {
        let remaining = if max == 0 {
            64
        } else {
            (max - result.len() as u64).min(64)
        };
        if remaining == 0 {
            break;
        }
        let mut input = Vec::new();
        enc(&after, &mut input)?;
        input.extend_from_slice(&remaining.to_le_bytes());
        let reply = contexts
            .read_class_object_in(&object, c"rbd", c"metadata_list", &input)
            .map_err(read_errno)?;
        let entries = page(&reply)?;
        if entries.is_empty() {
            break;
        }
        if entries
            .iter()
            .any(|(key, _)| key.as_slice() <= after.as_slice())
            || entries.windows(2).any(|pair| pair[0].0 >= pair[1].0)
        {
            return Err(-libc::EIO);
        }
        after = entries.last().ok_or(-libc::EIO)?.0.clone();
        let full = entries.len() as u64 == remaining;
        result.extend(entries);
        if !full {
            break;
        }
    }
    Ok(result)
}

/// Read one metadata value by byte key: the C++ adapter's binary-safe path
/// (spec section 11). The key reaches the object class unchanged, interior NUL
/// included.
///
/// # Safety
/// `image` is a live handle.
pub(crate) unsafe fn metadata_get_bytes(image: *mut c_void, key: &[u8]) -> Result<Vec<u8>, c_int> {
    if image.is_null() {
        return Err(-libc::EINVAL);
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _pin = handle.activity.reserve()?;
    value(handle, key)
}

/// Copy one metadata value, including a terminating NUL when it fits.
///
/// # Safety
/// The image is live, key is NUL-terminated, length is writable and value
/// is writable for its input capacity when sufficient.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_metadata_get(
    image: *mut c_void,
    key: *const c_char,
    value_out: *mut c_char,
    length: *mut usize,
) -> c_int {
    if image.is_null() || key.is_null() || length.is_null() {
        return -libc::EINVAL;
    }
    let bytes = match unsafe { metadata_get_bytes(image, CStr::from_ptr(key).to_bytes()) } {
        Ok(bytes) => bytes,
        Err(status) => return status,
    };
    let Some(needed) = bytes.len().checked_add(1) else {
        return -libc::EOVERFLOW;
    };
    if unsafe { *length } < needed {
        unsafe { length.write(needed) };
        return -libc::ERANGE;
    }
    if value_out.is_null() {
        return -libc::EINVAL;
    }
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr().cast(), value_out, bytes.len());
        value_out.add(bytes.len()).write(0);
    }
    0
}

/// Set or remove one metadata entry by byte key: the C++ adapter's binary-safe
/// path (spec section 11). The key reaches the object class unchanged.
unsafe fn mutate(image: *mut c_void, key: &[u8], value: Option<&[u8]>) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _pin = match handle.activity.reserve() {
        Ok(pin) => pin,
        Err(status) => return status,
    };
    // Both slices are bytes, so embedded NULs survive in the key and the value
    // (spec section 11: image metadata keys and values are binary-safe).
    let refresh_config = key.starts_with(b"conf_");
    if let Some(value) = value
        && let Err(status) = validate_config_override(key, value)
    {
        return status;
    }
    if let Err(status) = handle.admin_writer(if value.is_some() {
        super::AdminOp::MetadataSet
    } else {
        super::AdminOp::MetadataRemove
    }) {
        return status;
    }
    let mut input = Vec::new();
    let method = if let Some(value) = value {
        input.extend_from_slice(&1u32.to_le_bytes());
        if let Err(status) = enc(key, &mut input) {
            return status;
        }
        if let Err(status) = enc(value, &mut input) {
            return status;
        }
        c"metadata_set"
    } else {
        if let Err(status) = enc(key, &mut input) {
            return status;
        }
        c"metadata_remove"
    };
    super::drive_forwardable_admin(
        handle,
        |activity| activity.reserve_write(),
        |writer| {
            writer.current()?;
            if writer.operations_disabled() {
                return Err(-libc::EROFS);
            }
            if handle.selected_snapshot.is_some() {
                return Err(-libc::EROFS);
            }
            // The read-only gate follows the refresh (gate table
            // `rbd_metadata_set/remove`).
            writer.refuse_read_only()
        },
        || {
            prepare_mutation(
                key,
                value,
                || {
                    if handle.selected_snapshot.is_some() {
                        Err(-libc::EROFS)
                    } else {
                        Ok(())
                    }
                },
                |key| value_for_remove(handle, key),
            )
        },
        super::AdminForwardSpec {
            operation: Some(&rustyrbd::AdminOperation::MetadataUpdate { key, value }),
            label: "metadata update",
            admission: if value.is_some() {
                super::AdminOp::MetadataSet
            } else {
                super::AdminOp::MetadataRemove
            },
            forward_if_features: 0,
            rebuild: false,
            disabled_journal_policy: false,
        },
        |_, _| {},
        |writer, _turn| {
            let committed = writer
                .lock()
                .unwrap_or_else(|poison| poison.into_inner())
                .commit_metadata_mutation(method, &input, refresh_config);
            match committed {
                Ok(committed) if refresh_config => {
                    super::AdminLocal::Settled(committed.finish_after_notify(
                        || handle.notify_committed_update(),
                        || {
                            writer
                                .lock()
                                .unwrap_or_else(|poison| poison.into_inner())
                                .refresh_after_metadata_notify()
                        },
                    ))
                }
                Ok(committed) => super::AdminLocal::Settled(
                    committed.finish(|| handle.notify_committed_update()),
                ),
                Err(status) if status == -crate::ERESTART => super::AdminLocal::Restart,
                Err(status) => super::AdminLocal::Settled(status),
            }
        },
    )
}

fn value_for_remove(handle: &ImageHandle, key: &[u8]) -> Result<(), c_int> {
    value(handle, key).map(|_| ())
}

/// Set one string value on a writable head.
/// # Safety
/// Image is live; key and value are NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_metadata_set(
    image: *mut c_void,
    key: *const c_char,
    value: *const c_char,
) -> c_int {
    if image.is_null() || key.is_null() || value.is_null() {
        return -libc::EINVAL;
    }
    let key = unsafe { CStr::from_ptr(key) }.to_bytes();
    let value = unsafe { CStr::from_ptr(value) }.to_bytes();
    unsafe { metadata_set_bytes(image, key, value) }
}

/// Set one metadata value by byte key: the C++ adapter's binary-safe path
/// (spec section 11).
///
/// # Safety
/// `image` is a live handle.
pub(crate) unsafe fn metadata_set_bytes(image: *mut c_void, key: &[u8], value: &[u8]) -> c_int {
    unsafe { mutate(image, key, Some(value)) }
}

/// Remove one existing metadata key.
/// # Safety
/// Image is live and key is NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_metadata_remove(image: *mut c_void, key: *const c_char) -> c_int {
    if image.is_null() || key.is_null() {
        return -libc::EINVAL;
    }
    unsafe { metadata_remove_bytes(image, CStr::from_ptr(key).to_bytes()) }
}

/// Remove one metadata entry by byte key: the C++ adapter's binary-safe path
/// (spec section 11).
///
/// # Safety
/// `image` is a live handle.
pub(crate) unsafe fn metadata_remove_bytes(image: *mut c_void, key: &[u8]) -> c_int {
    unsafe { mutate(image, key, None) }
}

/// List metadata entries from a byte start key as byte pairs: the C++
/// adapter's binary-safe path (spec section 11).
///
/// # Safety
/// `image` is a live handle.
pub(crate) unsafe fn metadata_list_bytes(
    image: *mut c_void,
    start: &[u8],
    max: u64,
) -> Result<MetadataEntries, c_int> {
    if image.is_null() {
        return Err(-libc::EINVAL);
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _pin = handle.activity.reserve()?;
    list(handle, start, max)
}

/// List parallel NUL-separated key and value strings.
/// # Safety
/// Image is live; start is NUL-terminated; lengths are writable; buffers
/// are writable for their input capacities when sufficient.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_metadata_list(
    image: *mut c_void,
    start: *const c_char,
    max: u64,
    keys: *mut c_char,
    key_len: *mut usize,
    values: *mut c_char,
    val_len: *mut usize,
) -> c_int {
    if image.is_null() || start.is_null() || key_len.is_null() || val_len.is_null() {
        return -libc::EINVAL;
    }
    let start = unsafe { CStr::from_ptr(start) }.to_bytes();
    let entries = match unsafe { metadata_list_bytes(image, start, max) } {
        Ok(entries) => entries,
        Err(status) => return status,
    };
    // This C transport separates keys and values by NUL, so an entry with an
    // interior NUL cannot be represented: -EIO, as before (the C++ map path is
    // binary-safe and reads the entries directly).
    if entries
        .iter()
        .any(|(key, value)| key.contains(&0) || value.contains(&0))
    {
        return -libc::EIO;
    }
    let mut needed_keys = 0usize;
    let mut needed_values = 0usize;
    for (key, val) in &entries {
        let Some(key_len) = key.len().checked_add(1) else {
            return -libc::EOVERFLOW;
        };
        let Some(val_len) = val.len().checked_add(1) else {
            return -libc::EOVERFLOW;
        };
        let Some(next_keys) = needed_keys.checked_add(key_len) else {
            return -libc::EOVERFLOW;
        };
        let Some(next_values) = needed_values.checked_add(val_len) else {
            return -libc::EOVERFLOW;
        };
        needed_keys = next_keys;
        needed_values = next_values;
    }
    if unsafe { *key_len } < needed_keys || unsafe { *val_len } < needed_values {
        unsafe {
            key_len.write(needed_keys);
            val_len.write(needed_values)
        };
        return -libc::ERANGE;
    }
    if (needed_keys != 0 && keys.is_null()) || (needed_values != 0 && values.is_null()) {
        return -libc::EINVAL;
    }
    let mut key_at = 0usize;
    let mut value_at = 0usize;
    for (key, val) in entries {
        unsafe {
            ptr::copy_nonoverlapping(key.as_ptr().cast(), keys.add(key_at), key.len());
            keys.add(key_at + key.len()).write(0);
            ptr::copy_nonoverlapping(val.as_ptr().cast(), values.add(value_at), val.len());
            values.add(value_at + val.len()).write(0);
        }
        key_at += key.len() + 1;
        value_at += val.len() + 1;
    }
    unsafe {
        key_len.write(needed_keys);
        val_len.write(needed_values)
    };
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn metadata_set_preflights_only_image_config_overrides() {
        assert_eq!(validate_config_override(b"ordinary", b"arbitrary"), Ok(()));
        assert_eq!(
            validate_config_override(b"conf_rbd_cache", b"false"),
            Ok(())
        );
        assert_eq!(
            validate_config_override(b"conf_rbd_cache", b"unknown"),
            Err(-libc::EINVAL)
        );
        assert_eq!(
            validate_config_override(b"conf_rbd_unknown", b"value"),
            Err(-libc::EINVAL)
        );
    }

    /// A key with an interior NUL is an ordinary key: it reaches the object
    /// class byte for byte (spec section 11), and only the config-override
    /// preflight still refuses one that carries the `conf_` prefix, because the
    /// config name after it is not a pinned option.
    #[test]
    fn binary_keys_reach_the_mutation_path_unchanged() {
        let preflight = std::cell::RefCell::new(Vec::new());
        assert_eq!(
            prepare_mutation(
                b"k\0x",
                None,
                || Ok(()),
                |key| {
                    preflight.borrow_mut().extend_from_slice(key);
                    Ok(())
                },
            ),
            Ok(())
        );
        assert_eq!(preflight.into_inner(), b"k\0x".to_vec());
        assert_eq!(validate_config_override(b"k\0x", b"v"), Ok(()));
        assert_eq!(
            validate_config_override(b"conf_rbd_cache\0x", b"v"),
            Err(-libc::EINVAL)
        );
    }

    /// The byte-key cores refuse a null handle before touching it; the C
    /// entries keep their own null checks.
    #[test]
    fn byte_key_cores_and_c_entries_reject_a_null_handle() {
        assert_eq!(
            unsafe { metadata_get_bytes(ptr::null_mut(), b"k") },
            Err(-libc::EINVAL)
        );
        assert_eq!(
            unsafe { metadata_set_bytes(ptr::null_mut(), b"k", b"v") },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { metadata_remove_bytes(ptr::null_mut(), b"k") },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { metadata_list_bytes(ptr::null_mut(), b"", 0) },
            Err(-libc::EINVAL)
        );
        let mut length = 0usize;
        let mut value_length = 0usize;
        let mut buffer = [0 as c_char; 1];
        assert_eq!(
            unsafe {
                rbd_metadata_get(
                    ptr::null_mut(),
                    c"k".as_ptr(),
                    buffer.as_mut_ptr(),
                    &mut length,
                )
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_metadata_set(ptr::null_mut(), c"k".as_ptr(), c"v".as_ptr()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_metadata_remove(ptr::null_mut(), c"k".as_ptr()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_metadata_list(
                    ptr::null_mut(),
                    c"".as_ptr(),
                    0,
                    buffer.as_mut_ptr(),
                    &mut length,
                    buffer.as_mut_ptr(),
                    &mut value_length,
                )
            },
            -libc::EINVAL
        );
    }

    #[test]
    fn selected_snapshot_rejects_remove_before_provider_metadata_get() {
        let metadata_get_calls = AtomicUsize::new(0);
        let status = prepare_mutation(
            b"absent",
            None,
            || Err(-libc::EROFS),
            |_| {
                metadata_get_calls.fetch_add(1, Ordering::SeqCst);
                Err(-libc::ENOENT)
            },
        )
        .err();
        assert_eq!(status, Some(-libc::EROFS));
        assert_eq!(metadata_get_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn read_only_image_rejects_remove_before_provider_metadata_get() {
        let metadata_get_calls = AtomicUsize::new(0);
        let status = prepare_mutation(
            b"absent",
            None,
            || Err(-libc::EROFS),
            |_| {
                metadata_get_calls.fetch_add(1, Ordering::SeqCst);
                Err(-libc::ENOENT)
            },
        )
        .err();
        assert_eq!(status, Some(-libc::EROFS));
        assert_eq!(metadata_get_calls.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn invalid_config_set_precedes_read_only_and_snapshot_admission() {
        let read_only_checks = AtomicUsize::new(0);
        let status = prepare_mutation(
            b"conf_rbd_cache",
            Some(b"invalid"),
            || {
                read_only_checks.fetch_add(1, Ordering::SeqCst);
                Err(-libc::EROFS)
            },
            |_| panic!("set mutation must not perform remove preflight"),
        )
        .err();
        assert_eq!(status, Some(-libc::EINVAL));
        assert_eq!(read_only_checks.load(Ordering::SeqCst), 0);
    }
}

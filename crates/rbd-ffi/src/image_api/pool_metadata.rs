// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned C pool metadata calls on the `rbd_info` object and their byte-slice
//! cores (spec section 11): the C++ `RBD::pool_metadata_*` family passes keys
//! and values as bytes, the C entries stay NUL-terminated.

#[cfg(feature = "experimental-write")]
use super::config;
use super::{
    open_contexts, read_errno,
    wire::{MetadataEntries, dec, enc, page},
};
use crate::rados_context::{ClassReadError, RadosContextPair};
#[cfg(feature = "experimental-write")]
use std::ffi::CString;
use std::{
    ffi::{CStr, c_char, c_int, c_void},
    ptr,
};

#[cfg(feature = "experimental-write")]
const CONFIG_OVERRIDE_PREFIX: &[u8] = b"conf_";

#[cfg(feature = "experimental-write")]
pub(crate) type MetadataOverrides = MetadataEntries;

/// Return the configuration name encoded by a `conf_*` metadata key.
#[cfg(feature = "experimental-write")]
fn config_override_name(key: &[u8]) -> Option<&[u8]> {
    key.strip_prefix(CONFIG_OVERRIDE_PREFIX)
        .filter(|name| !name.is_empty())
}

/// Validate the option name and value of a pool configuration override.
#[cfg(feature = "experimental-write")]
fn validate_config_override(io: *mut c_void, key: &[u8], value: &[u8]) -> Result<(), c_int> {
    let Some(name) = config_override_name(key) else {
        return Ok(());
    };
    let name = std::str::from_utf8(name).map_err(|_| -libc::EINVAL)?;
    if !name.starts_with("rbd_") {
        return Err(-libc::EINVAL);
    }
    if config::config_option_is_excluded(name) {
        return Err(-libc::EINVAL);
    }
    config::validate_config_option_value(name, value)?;
    let name = CString::new(name).map_err(|_| -libc::EINVAL)?;
    let contexts = open_contexts(io)?;
    match contexts.rbd_config_string(&name) {
        Ok(_) => Ok(()),
        Err(status) if status == -libc::ENOENT => Err(-libc::EINVAL),
        Err(status) => Err(status),
    }
}

/// Notify clients that a pool-level configuration override changed. The
/// pinned reference treats notification failure as non-fatal.
#[cfg(feature = "experimental-write")]
fn notify_config_override_update(io: *mut c_void) {
    let Ok(mon) = (unsafe { crate::rados_context::MonCommand::from_ioctx(io) }) else {
        return;
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|duration| duration.as_secs())
        .unwrap_or(0);
    let _ = mon.config_key_set(
        "rbd_config_pool_override_update_timestamp",
        &now.to_string(),
    );
}

/// Read the pool's `conf_*` metadata overrides from the default namespace.
#[cfg(feature = "experimental-write")]
pub(crate) fn config_overrides(contexts: &RadosContextPair) -> Result<MetadataOverrides, c_int> {
    list(contexts, &[], 0)
}

fn list(contexts: &RadosContextPair, start: &[u8], max: u64) -> Result<MetadataEntries, c_int> {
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
        let reply =
            match contexts.read_class_object_in(c"rbd_info", c"rbd", c"metadata_list", &input) {
                Ok(reply) => reply,
                Err(ClassReadError::Remote(status))
                    if status == -libc::ENOENT || status == -libc::EOPNOTSUPP =>
                {
                    return Ok(Vec::new());
                }
                Err(error) => return Err(read_errno(error)),
            };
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

/// Byte count needed for one value plus its terminating NUL.
fn required_value_len(length: usize) -> Result<usize, c_int> {
    length.checked_add(1).ok_or(-libc::EOVERFLOW)
}

/// Read one pool metadata value as bytes: the C++ adapter's binary-safe path
/// (spec section 11).
pub(crate) fn pool_metadata_get_bytes(io: *mut c_void, key: &[u8]) -> Result<Vec<u8>, c_int> {
    let contexts = open_contexts(io)?;
    let mut input = Vec::new();
    enc(key, &mut input)?;
    let reply = contexts
        .read_class_object_in(c"rbd_info", c"rbd", c"metadata_get", &input)
        .map_err(read_errno)?;
    let mut reply = reply.as_slice();
    let result = dec(&mut reply)?;
    if !reply.is_empty() {
        return Err(-libc::EIO);
    }
    Ok(result)
}

/// List pool metadata entries as byte pairs: the C++ adapter's binary-safe
/// path (spec section 11).
pub(crate) fn pool_metadata_list_bytes(
    io: *mut c_void,
    start: &[u8],
    max: u64,
) -> Result<MetadataEntries, c_int> {
    let contexts = open_contexts(io)?;
    list(&contexts, start, max)
}

/// Set one pool metadata key from bytes: the C++ adapter's binary-safe path
/// (spec section 11). The `conf_` override validation is unchanged.
#[cfg(feature = "experimental-write")]
pub(crate) fn pool_metadata_set_bytes(io: *mut c_void, key: &[u8], value: &[u8]) -> c_int {
    if let Err(status) = validate_config_override(io, key, value) {
        return status;
    }
    let mut contexts = match open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let mut input = Vec::new();
    input.extend_from_slice(&1u32.to_le_bytes());
    if let Err(status) = enc(key, &mut input).and_then(|()| enc(value, &mut input)) {
        return status;
    }
    let status = contexts.pool_metadata_mutate(c"metadata_set", &input);
    if status == 0 && config_override_name(key).is_some() {
        notify_config_override_update(io);
    }
    status
}

/// Remove one pool metadata key from bytes: the C++ adapter's binary-safe
/// path (spec section 11).
#[cfg(feature = "experimental-write")]
pub(crate) fn pool_metadata_remove_bytes(io: *mut c_void, key: &[u8]) -> c_int {
    let mut contexts = match open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let mut input = Vec::new();
    if let Err(status) = enc(key, &mut input) {
        return status;
    }
    match contexts.read_class_object_in(c"rbd_info", c"rbd", c"metadata_get", &input) {
        Ok(_) => {}
        Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => {
            return -libc::ENOENT;
        }
        Err(error) => return read_errno(error),
    }
    let status = contexts.pool_metadata_mutate(c"metadata_remove", &input);
    if status == 0 && config_override_name(key).is_some() {
        notify_config_override_update(io);
    }
    status
}

/// Copy one pool metadata value, including a terminating NUL when it fits.
/// # Safety
/// `io` is a live ioctx, `key` is NUL-terminated, `value` holds `*vallen`
/// bytes, and `vallen` is live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_pool_metadata_get(
    io: *mut c_void,
    key: *const c_char,
    value: *mut c_char,
    vallen: *mut usize,
) -> c_int {
    if key.is_null() || value.is_null() || vallen.is_null() {
        return -libc::EINVAL;
    }
    let key_bytes = unsafe { CStr::from_ptr(key) }.to_bytes();
    let result = match pool_metadata_get_bytes(io, key_bytes) {
        Ok(result) => result,
        Err(status) => return status,
    };
    let needed = match required_value_len(result.len()) {
        Ok(needed) => needed,
        Err(status) => return status,
    };
    if unsafe { *vallen } < needed {
        unsafe { *vallen = needed };
        return -libc::ERANGE;
    }
    unsafe {
        ptr::copy_nonoverlapping(result.as_ptr(), value.cast::<u8>(), result.len());
        value.add(result.len()).write(0);
    }
    0
}

/// List pool metadata keys and values into caller-owned buffers.
/// # Safety
/// `io` is a live ioctx, `key` holds `*key_len` bytes, `value` holds
/// `*val_len` bytes, and both length pointers are live. `start` may be null.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_pool_metadata_list(
    io: *mut c_void,
    start: *const c_char,
    max: u64,
    key: *mut c_char,
    key_len: *mut usize,
    value: *mut c_char,
    val_len: *mut usize,
) -> c_int {
    if key.is_null() || key_len.is_null() || value.is_null() || val_len.is_null() {
        return -libc::EINVAL;
    }
    let start_bytes = if start.is_null() {
        &[][..]
    } else {
        unsafe { CStr::from_ptr(start) }.to_bytes()
    };
    let entries = match pool_metadata_list_bytes(io, start_bytes, max) {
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
    let mut key_total = 0usize;
    let mut val_total = 0usize;
    for (k, v) in &entries {
        key_total = match key_total.checked_add(k.len() + 1) {
            Some(total) => total,
            None => return -libc::EOVERFLOW,
        };
        val_total = match val_total.checked_add(v.len() + 1) {
            Some(total) => total,
            None => return -libc::EOVERFLOW,
        };
    }
    if unsafe { *key_len } < key_total || unsafe { *val_len } < val_total {
        unsafe {
            *key_len = key_total;
            *val_len = val_total;
        };
        return -libc::ERANGE;
    }
    unsafe {
        *key_len = key_total;
        *val_len = val_total;
    }
    let mut key_p = key;
    let mut val_p = value;
    for (k, v) in &entries {
        unsafe {
            ptr::copy_nonoverlapping(k.as_ptr(), key_p.cast::<u8>(), k.len());
            key_p.add(k.len()).write(0);
            key_p = key_p.add(k.len() + 1);
            ptr::copy_nonoverlapping(v.as_ptr(), val_p.cast::<u8>(), v.len());
            val_p.add(v.len()).write(0);
            val_p = val_p.add(v.len() + 1);
        }
    }
    0
}

/// Set one pool metadata key.
/// # Safety
/// `io` is a live ioctx and `key` and `value` are NUL-terminated.
#[cfg(feature = "experimental-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_pool_metadata_set(
    io: *mut c_void,
    key: *const c_char,
    value: *const c_char,
) -> c_int {
    if key.is_null() || value.is_null() {
        return -libc::EINVAL;
    }
    let key_bytes = unsafe { CStr::from_ptr(key) }.to_bytes();
    let value_bytes = unsafe { CStr::from_ptr(value) }.to_bytes();
    pool_metadata_set_bytes(io, key_bytes, value_bytes)
}

/// Remove one pool metadata key.
/// # Safety
/// `io` is a live ioctx and `key` is NUL-terminated.
#[cfg(feature = "experimental-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_pool_metadata_remove(io: *mut c_void, key: *const c_char) -> c_int {
    if key.is_null() {
        return -libc::EINVAL;
    }
    pool_metadata_remove_bytes(io, unsafe { CStr::from_ptr(key) }.to_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn required_value_len_reports_overflow() {
        assert_eq!(required_value_len(4), Ok(5));
        assert_eq!(required_value_len(usize::MAX), Err(-libc::EOVERFLOW));
    }

    /// The byte cores refuse a missing ioctx like the C entries do.
    #[test]
    fn byte_cores_refuse_a_missing_io() {
        assert_eq!(
            pool_metadata_get_bytes(ptr::null_mut(), b"k"),
            Err(-libc::EINVAL)
        );
        assert_eq!(
            pool_metadata_list_bytes(ptr::null_mut(), b"", 0),
            Err(-libc::EINVAL)
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn write_byte_cores_refuse_a_missing_io_and_a_nul_option_name() {
        assert_eq!(
            pool_metadata_set_bytes(ptr::null_mut(), b"k", b"v"),
            -libc::EINVAL
        );
        assert_eq!(
            pool_metadata_remove_bytes(ptr::null_mut(), b"k"),
            -libc::EINVAL
        );
        // A `conf_` option name with an interior NUL stays -EINVAL before any
        // I/O, as in the image path.
        assert_eq!(
            pool_metadata_set_bytes(ptr::null_mut(), b"conf_rbd_cache\0x", b"v"),
            -libc::EINVAL
        );
    }

    #[test]
    fn pool_metadata_get_rejects_missing_arguments() {
        let mut len = 0usize;
        let value = ptr::dangling_mut::<c_char>();
        assert_eq!(
            unsafe { rbd_pool_metadata_get(ptr::null_mut(), c"k".as_ptr(), value, &mut len) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_pool_metadata_get(ptr::null_mut(), ptr::null(), value, &mut len) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_pool_metadata_get(ptr::null_mut(), c"k".as_ptr(), ptr::null_mut(), &mut len)
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_pool_metadata_get(ptr::null_mut(), c"k".as_ptr(), value, ptr::null_mut())
            },
            -libc::EINVAL
        );
    }

    #[test]
    fn pool_metadata_list_rejects_missing_arguments() {
        let mut key_len = 0usize;
        let mut val_len = 0usize;
        let key = ptr::dangling_mut::<c_char>();
        let value = ptr::dangling_mut::<c_char>();
        assert_eq!(
            unsafe {
                rbd_pool_metadata_list(
                    ptr::null_mut(),
                    ptr::null(),
                    0,
                    key,
                    &mut key_len,
                    value,
                    &mut val_len,
                )
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_pool_metadata_list(
                    ptr::null_mut(),
                    ptr::null(),
                    0,
                    ptr::null_mut(),
                    &mut key_len,
                    value,
                    &mut val_len,
                )
            },
            -libc::EINVAL
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn config_override_name_requires_a_nonempty_conf_prefix() {
        assert_eq!(config_override_name(b"conf_rbd_foo"), Some(&b"rbd_foo"[..]));
        assert_eq!(config_override_name(b"conf_"), None);
        assert_eq!(config_override_name(b"rbd_foo"), None);
        assert!(super::config::config_option_is_excluded(
            "rbd_default_format"
        ));
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn pool_metadata_write_rejects_missing_arguments() {
        assert_eq!(
            unsafe { rbd_pool_metadata_set(ptr::null_mut(), c"k".as_ptr(), c"v".as_ptr()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_pool_metadata_set(ptr::null_mut(), ptr::null(), c"v".as_ptr()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_pool_metadata_set(ptr::null_mut(), c"k".as_ptr(), ptr::null()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_pool_metadata_remove(ptr::null_mut(), c"k".as_ptr()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_pool_metadata_remove(ptr::null_mut(), ptr::null()) },
            -libc::EINVAL
        );
    }
}

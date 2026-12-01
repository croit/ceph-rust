// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned C mirror peer-site attribute entry points on the monitor config-key store.

#[cfg(feature = "experimental-write")]
use super::open_contexts;
use crate::rados_context::MonCommand;
use std::ffi::{CStr, c_char, c_int, c_void};

#[cfg(feature = "experimental-write")]
const MIRROR_OBJECT: &CStr = c"rbd_mirroring";

/// One decoded attribute pair with owned bytes.
type AttrPair = (Vec<u8>, Vec<u8>);

/// Build the pinned monitor config key for one peer site.
pub(super) fn peer_config_key(pool: i64, uuid: &[u8]) -> String {
    format!("rbd/mirror/peer/{}/{}", pool, String::from_utf8_lossy(uuid))
}

/// Parse a peer-attribute JSON object into its string key/value pairs.
fn parse_attributes(value: &[u8]) -> Result<Vec<AttrPair>, c_int> {
    let parsed: serde_json::Value = serde_json::from_slice(value).map_err(|_| -libc::EINVAL)?;
    let object = parsed.as_object().ok_or(-libc::EINVAL)?;
    let mut pairs = Vec::with_capacity(object.len());
    for (key, val) in object {
        let text = val.as_str().ok_or(-libc::EINVAL)?;
        pairs.push((key.as_bytes().to_vec(), text.as_bytes().to_vec()));
    }
    Ok(pairs)
}

/// Serialize attribute pairs as a JSON object of strings.
#[cfg(feature = "experimental-write")]
fn build_attributes_json(pairs: &[AttrPair]) -> Result<String, c_int> {
    let mut object = serde_json::Map::new();
    for (key, val) in pairs {
        let k = String::from_utf8(key.clone()).map_err(|_| -libc::EINVAL)?;
        let v = String::from_utf8(val.clone()).map_err(|_| -libc::EINVAL)?;
        object.insert(k, serde_json::Value::String(v));
    }
    serde_json::to_string(&object).map_err(|_| -libc::EINVAL)
}

/// Read one NUL-terminated byte string from a C pointer.
///
/// # Safety
/// `ptr` addresses a NUL-terminated string that stays live for the read.
#[cfg(feature = "experimental-write")]
unsafe fn read_cstr_at(ptr: *const c_char) -> (Vec<u8>, usize) {
    let mut bytes = Vec::new();
    let mut index = 0usize;
    while unsafe { *ptr.add(index) } != 0 {
        bytes.push(crate::rados_context::c_char_as_u8(unsafe {
            *ptr.add(index)
        }));
        index += 1;
    }
    (bytes, index + 1)
}

/// Read one peer site's connectivity attributes from the monitor config key.
///
/// # Safety
/// `io` is a live ioctx; `uuid` is NUL-terminated; `keys`, `values`, and the
/// three length pointers are writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_peer_site_get_attributes(
    io: *mut c_void,
    uuid: *const c_char,
    keys: *mut c_char,
    max_key_len: *mut usize,
    values: *mut c_char,
    max_val_len: *mut usize,
    key_value_count: *mut usize,
) -> c_int {
    if io.is_null()
        || uuid.is_null()
        || keys.is_null()
        || max_key_len.is_null()
        || values.is_null()
        || max_val_len.is_null()
        || key_value_count.is_null()
    {
        return -libc::EINVAL;
    }
    let uuid_bytes = unsafe { CStr::from_ptr(uuid) }.to_bytes();
    let mon = match unsafe { MonCommand::from_ioctx(io) } {
        Ok(mon) => mon,
        Err(status) => return status,
    };
    let pool = mon.pool_id().expect("from_ioctx binds a pool");
    let key = peer_config_key(pool, uuid_bytes);
    let value = match mon.config_key_get(&key) {
        Ok(value) => value,
        Err(status) => return status,
    };
    if value.is_empty() {
        return -libc::ENOENT;
    }
    let pairs = match parse_attributes(&value) {
        Ok(pairs) => pairs,
        Err(status) => return status,
    };
    let key_total = pairs.iter().map(|(key, _)| key.len() + 1).sum::<usize>();
    let val_total = pairs.iter().map(|(_, val)| val.len() + 1).sum::<usize>();
    let original_key = unsafe { *max_key_len };
    let original_val = unsafe { *max_val_len };
    unsafe {
        *max_key_len = key_total;
        *max_val_len = val_total;
        *key_value_count = pairs.len();
    }
    if original_key < key_total || original_val < val_total {
        return -libc::ERANGE;
    }
    let mut key_offset = 0usize;
    let mut val_offset = 0usize;
    for (key, val) in &pairs {
        unsafe {
            std::ptr::copy_nonoverlapping(
                key.as_ptr(),
                keys.add(key_offset).cast::<u8>(),
                key.len(),
            );
            keys.add(key_offset + key.len()).write(0);
            std::ptr::copy_nonoverlapping(
                val.as_ptr(),
                values.add(val_offset).cast::<u8>(),
                val.len(),
            );
            values.add(val_offset + val.len()).write(0);
        }
        key_offset += key.len() + 1;
        val_offset += val.len() + 1;
    }
    0
}

/// Set one peer site's connectivity attributes on the monitor config key.
///
/// # Safety
/// `io` is a live ioctx; `uuid`, `keys`, and `values` are NUL-terminated
/// strings (with `count` entries each) that stay live for the call.
#[cfg(feature = "experimental-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_peer_site_set_attributes(
    io: *mut c_void,
    uuid: *const c_char,
    keys: *const c_char,
    values: *const c_char,
    count: usize,
) -> c_int {
    if io.is_null() || uuid.is_null() || (count != 0 && (keys.is_null() || values.is_null())) {
        return -libc::EINVAL;
    }
    let uuid_bytes = unsafe { CStr::from_ptr(uuid) }.to_bytes();
    let mut pairs = Vec::new();
    if pairs.try_reserve(count).is_err() {
        return -libc::ENOMEM;
    }
    let mut key_ptr = keys;
    let mut val_ptr = values;
    for _ in 0..count {
        let (key, key_len) = unsafe { read_cstr_at(key_ptr) };
        key_ptr = unsafe { key_ptr.add(key_len) };
        let (val, val_len) = unsafe { read_cstr_at(val_ptr) };
        val_ptr = unsafe { val_ptr.add(val_len) };
        pairs.push((key, val));
    }
    let contexts = match open_contexts(io) {
        Ok(contexts) => contexts,
        Err(status) => return status,
    };
    let reply = match contexts.read_class_object_in(MIRROR_OBJECT, c"rbd", c"mirror_peer_list", &[])
    {
        Ok(reply) => reply,
        Err(error) => return super::read_errno(error),
    };
    let mut rest = reply.as_slice();
    let records = match super::mirror_pool::dec_peer_records(&mut rest) {
        Ok(records) => records,
        Err(status) => return status,
    };
    if !records
        .iter()
        .any(|record| record.uuid.as_slice() == uuid_bytes)
    {
        return -libc::ENOENT;
    }
    let json = match build_attributes_json(&pairs) {
        Ok(json) => json,
        Err(status) => return status,
    };
    let mon = match unsafe { MonCommand::from_ioctx(io) } {
        Ok(mon) => mon,
        Err(status) => return status,
    };
    let pool = mon.pool_id().expect("from_ioctx binds a pool");
    let key = peer_config_key(pool, uuid_bytes);
    let status = mon.config_key_set(&key, &json);
    if status < 0 && status != -libc::ENOENT {
        return status;
    }
    0
}

/// Deprecated alias for `rbd_mirror_peer_site_get_attributes`.
///
/// # Safety
/// As `rbd_mirror_peer_site_get_attributes`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_peer_get_attributes(
    io: *mut c_void,
    uuid: *const c_char,
    keys: *mut c_char,
    max_key_len: *mut usize,
    values: *mut c_char,
    max_val_len: *mut usize,
    key_value_count: *mut usize,
) -> c_int {
    unsafe {
        rbd_mirror_peer_site_get_attributes(
            io,
            uuid,
            keys,
            max_key_len,
            values,
            max_val_len,
            key_value_count,
        )
    }
}

/// Deprecated alias for `rbd_mirror_peer_site_set_attributes`.
///
/// # Safety
/// As `rbd_mirror_peer_site_set_attributes`.
#[cfg(feature = "experimental-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_peer_set_attributes(
    io: *mut c_void,
    uuid: *const c_char,
    keys: *const c_char,
    values: *const c_char,
    count: usize,
) -> c_int {
    unsafe { rbd_mirror_peer_site_set_attributes(io, uuid, keys, values, count) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_a_peer_attribute_json_object() {
        let pairs = parse_attributes(b"{\"mon_host\": \"host1\", \"key\": \"AAAA\"}").unwrap();
        assert_eq!(pairs.len(), 2);
        let by_key = |name: &[u8]| -> Option<&[u8]> {
            pairs
                .iter()
                .find(|(key, _)| key.as_slice() == name)
                .map(|(_, val)| val.as_slice())
        };
        assert_eq!(by_key(b"mon_host"), Some(b"host1".as_slice()));
        assert_eq!(by_key(b"key"), Some(b"AAAA".as_slice()));
    }

    #[test]
    fn rejects_a_non_object_attribute_value() {
        assert_eq!(parse_attributes(b"[\"mon_host\"]"), Err(-libc::EINVAL));
        assert_eq!(parse_attributes(b"{}"), Ok(Vec::new()));
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn set_attributes_rejects_an_unreservable_pair_count() {
        assert_eq!(
            unsafe {
                rbd_mirror_peer_site_set_attributes(
                    std::ptr::dangling_mut::<c_void>(),
                    c"uuid".as_ptr(),
                    c"k".as_ptr(),
                    c"v".as_ptr(),
                    usize::MAX,
                )
            },
            -libc::ENOMEM
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn builds_a_peer_attribute_json_object() {
        let pairs = vec![
            (b"mon_host".to_vec(), b"host1".to_vec()),
            (b"key".to_vec(), b"A\\\"B".to_vec()),
        ];
        let json = build_attributes_json(&pairs).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        let object = parsed.as_object().unwrap();
        assert_eq!(object.len(), 2);
        assert_eq!(object["mon_host"].as_str(), Some("host1"));
        assert_eq!(object["key"].as_str(), Some("A\\\"B"));
        assert_eq!(build_attributes_json(&[]).unwrap(), "{}");
    }

    #[test]
    fn peer_config_key_uses_pool_and_uuid() {
        assert_eq!(peer_config_key(7, b"abcd"), "rbd/mirror/peer/7/abcd");
    }

    #[test]
    fn get_attributes_rejects_missing_arguments() {
        let mut max_key_len = 0usize;
        let mut max_val_len = 0usize;
        let mut count = 0usize;
        let buffer = std::ptr::dangling_mut::<c_char>();
        assert_eq!(
            unsafe {
                rbd_mirror_peer_site_get_attributes(
                    std::ptr::null_mut(),
                    c"u".as_ptr(),
                    buffer,
                    &mut max_key_len,
                    buffer,
                    &mut max_val_len,
                    &mut count,
                )
            },
            -libc::EINVAL
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn set_attributes_rejects_missing_arguments() {
        assert_eq!(
            unsafe {
                rbd_mirror_peer_site_set_attributes(
                    std::ptr::null_mut(),
                    c"u".as_ptr(),
                    c"k".as_ptr(),
                    c"v".as_ptr(),
                    1,
                )
            },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_mirror_peer_site_set_attributes(
                    std::ptr::null_mut(),
                    std::ptr::null(),
                    c"k".as_ptr(),
                    c"v".as_ptr(),
                    1,
                )
            },
            -libc::EINVAL
        );
    }
}

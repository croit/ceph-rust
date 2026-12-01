// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned C mirror site-name entry points on the monitor config-key store.

use crate::rados_context::MonCommand;
#[cfg(feature = "experimental-write")]
use std::ffi::CStr;
use std::{
    ffi::{c_char, c_int, c_void},
    ptr,
};

/// The pinned monitor config key for the RBD mirror site name.
const SITE_NAME_KEY: &str = "rbd/mirror/site_name";

/// Read the mirror site name, falling back to the cluster fsid when the config
/// key is absent or empty.
///
/// # Safety
/// `cluster` is a live `rados_t`; `name` is writable for `*max_len` bytes and
/// `max_len` is writable.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_site_name_get(
    cluster: *mut c_void,
    name: *mut c_char,
    max_len: *mut usize,
) -> c_int {
    if cluster.is_null() || name.is_null() || max_len.is_null() {
        return -libc::EINVAL;
    }
    let mon = match unsafe { MonCommand::from_cluster(cluster) } {
        Ok(mon) => mon,
        Err(status) => return status,
    };
    let site_name = match mon.config_key_get(SITE_NAME_KEY) {
        Ok(value) if !value.is_empty() => value,
        Ok(_) => match mon.cluster_fsid() {
            Ok(fsid) => fsid,
            Err(status) => return status,
        },
        Err(status) if status == -libc::EOPNOTSUPP => return -libc::EOPNOTSUPP,
        Err(status) if status == -libc::ENOENT => match mon.cluster_fsid() {
            Ok(fsid) => fsid,
            Err(status) => return status,
        },
        Err(status) => return status,
    };
    let total = site_name.len() + 1;
    if unsafe { *max_len } < total {
        unsafe { *max_len = total };
        return -libc::ERANGE;
    }
    unsafe {
        ptr::copy_nonoverlapping(site_name.as_ptr(), name.cast::<u8>(), site_name.len());
        name.add(site_name.len()).write(0);
        *max_len = total;
    }
    0
}

/// Set the mirror site name (trimming ASCII whitespace) on the monitor.
///
/// # Safety
/// `cluster` is a live `rados_t`; `name` is NUL-terminated.
#[cfg(feature = "experimental-write")]
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_site_name_set(
    cluster: *mut c_void,
    name: *const c_char,
) -> c_int {
    if cluster.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    let bytes = unsafe { CStr::from_ptr(name) }.to_bytes();
    let trimmed = trim_ascii(bytes);
    let mon = match unsafe { MonCommand::from_cluster(cluster) } {
        Ok(mon) => mon,
        Err(status) => return status,
    };
    let value = String::from_utf8_lossy(trimmed);
    let status = mon.config_key_set(SITE_NAME_KEY, &value);
    if status < 0 && status != -libc::ENOENT {
        return status;
    }
    0
}

/// Trim ASCII whitespace from both ends of a byte string.
#[cfg(feature = "experimental-write")]
fn trim_ascii(bytes: &[u8]) -> &[u8] {
    const WHITESPACE: &[u8] = b" \t\n\r\x0b\x0c";
    let start = bytes
        .iter()
        .position(|byte| !WHITESPACE.contains(byte))
        .unwrap_or(bytes.len());
    let end = bytes
        .iter()
        .rposition(|byte| !WHITESPACE.contains(byte))
        .map(|index| index + 1)
        .unwrap_or(start);
    &bytes[start..end]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr;

    #[test]
    fn site_name_get_rejects_missing_arguments() {
        let mut max_len = 0usize;
        let buffer = ptr::dangling_mut::<c_char>();
        assert_eq!(
            unsafe { rbd_mirror_site_name_get(ptr::null_mut(), buffer, &mut max_len) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_mirror_site_name_get(ptr::null_mut(), ptr::null_mut(), &mut max_len) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_mirror_site_name_get(ptr::null_mut(), buffer, ptr::null_mut()) },
            -libc::EINVAL
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn site_name_set_rejects_missing_arguments() {
        assert_eq!(
            unsafe { rbd_mirror_site_name_set(ptr::null_mut(), c"name".as_ptr()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_mirror_site_name_set(ptr::null_mut(), ptr::null()) },
            -libc::EINVAL
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn trims_ascii_whitespace_from_both_ends() {
        assert_eq!(trim_ascii(b"  hello \t\n"), b"hello");
        assert_eq!(trim_ascii(b"   "), b"");
        assert_eq!(trim_ascii(b"no-trim"), b"no-trim");
        assert_eq!(trim_ascii(b""), b"");
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn preserves_json_metacharacters_in_site_names() {
        assert_eq!(trim_ascii(b"  \"site\\name\"  "), b"\"site\\name\"");
    }
}

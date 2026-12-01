// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Owned C image options for the pinned create, clone and copy APIs.

use std::{
    collections::BTreeMap,
    ffi::{CStr, CString, c_char, c_int, c_void},
    ptr,
    sync::{Arc, Mutex},
};

#[derive(Clone)]
pub(crate) enum Value {
    Number(u64),
    String(CString),
}

/// Pinned `rbd_image_options_t` key ids: `0..=13` are valid, and the
/// journal-pool and data-pool ids hold a string instead of a `uint64`.
const LAST_OPTION: c_int = 13;
#[cfg(feature = "experimental-write")]
const OPT_ORDER: c_int = 2;
const OPT_JOURNAL_POOL: c_int = 7;
const OPT_DATA_POOL: c_int = 10;

struct Options(Arc<Mutex<BTreeMap<c_int, Value>>>);

/// One retained options map for a synchronous operation's shared output.
#[cfg(feature = "experimental-write")]
pub(crate) struct SharedOptions(Arc<Mutex<BTreeMap<c_int, Value>>>);

#[cfg(feature = "experimental-write")]
impl SharedOptions {
    pub(crate) fn snapshot(&self) -> BTreeMap<c_int, Value> {
        self.0
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clone()
    }

    /// Publish only resolved ORDER, leaving every other caller entry intact.
    pub(crate) fn publish_order(&self, order: u64) {
        self.0
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .insert(OPT_ORDER, Value::Number(order));
    }
}

/// Retain the shared map before the caller can retire its opaque handle.
/// # Safety
/// `handle` remains live until this capture returns.
#[cfg(feature = "experimental-write")]
pub(crate) unsafe fn capture(handle: *mut c_void) -> Result<SharedOptions, c_int> {
    Ok(SharedOptions(Arc::clone(&unsafe { options(handle) }?.0)))
}

fn valid(name: c_int) -> bool {
    (0..=LAST_OPTION).contains(&name)
}

fn string_kind(name: c_int) -> bool {
    name == OPT_JOURNAL_POOL || name == OPT_DATA_POOL
}

unsafe fn options<'a>(handle: *mut c_void) -> Result<&'a Options, c_int> {
    if handle.is_null() {
        Err(-libc::EINVAL)
    } else {
        Ok(unsafe { &*handle.cast::<Options>() })
    }
}

/// Capture one coherent option set before a create/clone operation starts.
/// The caller owns every copied value and may release its handle afterwards.
#[cfg(feature = "experimental-write")]
pub(crate) unsafe fn snapshot(handle: *mut c_void) -> Result<BTreeMap<c_int, Value>, c_int> {
    let options = unsafe { options(handle) }?;
    Ok(options
        .0
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .clone())
}

/// New handle sharing `src`'s option map (`ImageOptions(rbd_image_options_t)`:
/// a reference, not a copy); null when `src` is null.
///
/// # Safety
/// `src` is null or a live options handle. The result is destroyed with
/// `rbd_image_options_destroy`, which drops one reference.
#[cfg(feature = "librbd-cxx")]
pub(crate) unsafe fn options_create_ref(src: *mut c_void) -> *mut c_void {
    match unsafe { options(src) } {
        Ok(source) => Box::into_raw(Box::new(Options(Arc::clone(&source.0)))).cast(),
        Err(_) => ptr::null_mut(),
    }
}

/// New handle owning a deep copy of `src`'s map (`ImageOptions(const
/// ImageOptions&)`); null when `src` is null.
///
/// # Safety
/// As [options_create_ref].
#[cfg(feature = "librbd-cxx")]
pub(crate) unsafe fn options_copy(src: *mut c_void) -> *mut c_void {
    let Ok(source) = (unsafe { options(src) }) else {
        return ptr::null_mut();
    };
    let values = source
        .0
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .clone();
    Box::into_raw(Box::new(Options(Arc::new(Mutex::new(values))))).cast()
}

/// Store a string-valued option from bytes (`ImageOptions::set(int, const
/// std::string&)`). The only string options are pool names, so a value with
/// an interior NUL is rejected with `-EINVAL` instead of being stored binary
/// safe (the stored value is a C string for the pool lookups).
///
/// # Safety
/// `handle` is null or a live options handle.
#[cfg(feature = "librbd-cxx")]
pub(crate) unsafe fn options_set_bytes(handle: *mut c_void, name: c_int, value: &[u8]) -> c_int {
    let Ok(value) = CString::new(value) else {
        return -libc::EINVAL;
    };
    unsafe { rbd_image_options_set_string(handle, name, value.as_ptr()) }
}

/// Read a string-valued option as bytes without any buffer limit
/// (`ImageOptions::get(int, std::string*)`); errors as
/// `rbd_image_options_get_string` (`-EINVAL`, `-ENOENT`).
///
/// # Safety
/// `handle` is null or a live options handle.
#[cfg(feature = "librbd-cxx")]
pub(crate) unsafe fn options_get_bytes(handle: *mut c_void, name: c_int) -> Result<Vec<u8>, c_int> {
    if !valid(name) || !string_kind(name) {
        return Err(-libc::EINVAL);
    }
    let options = unsafe { options(handle) }?;
    match options
        .0
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .get(&name)
    {
        Some(Value::String(value)) => Ok(value.as_bytes().to_vec()),
        _ => Err(-libc::ENOENT),
    }
}

/// Create an independently owned option map.
///
/// # Safety
/// `output` is writable for one opaque pointer. The caller must destroy a
/// successful result exactly once.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_image_options_create(output: *mut *mut c_void) {
    if !output.is_null() {
        let value = Box::new(Options(Arc::new(Mutex::new(BTreeMap::new()))));
        unsafe { output.write(Box::into_raw(value).cast()) };
    }
}

/// Release an owned option map.
///
/// # Safety
/// `handle` was returned by `rbd_image_options_create` and is not used again.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_image_options_destroy(handle: *mut c_void) {
    if !handle.is_null() {
        drop(unsafe { Box::from_raw(handle.cast::<Options>()) });
    }
}

/// Copy a NUL-terminated string into a string-valued option.
///
/// # Safety
/// `handle` is live and `value` points to a NUL-terminated string.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_image_options_set_string(
    handle: *mut c_void,
    name: c_int,
    value: *const c_char,
) -> c_int {
    if !valid(name) || !string_kind(name) || value.is_null() {
        return -libc::EINVAL;
    }
    let Ok(options) = (unsafe { options(handle) }) else {
        return -libc::EINVAL;
    };
    let value = unsafe { CStr::from_ptr(value) }.to_owned();
    options
        .0
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .insert(name, Value::String(value));
    0
}

/// Store an unsigned integer in a numeric option.
///
/// # Safety
/// `handle` is live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_image_options_set_uint64(
    handle: *mut c_void,
    name: c_int,
    value: u64,
) -> c_int {
    if !valid(name) || string_kind(name) {
        return -libc::EINVAL;
    }
    let Ok(options) = (unsafe { options(handle) }) else {
        return -libc::EINVAL;
    };
    options
        .0
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .insert(name, Value::Number(value));
    0
}

/// Copy one string value if the caller buffer holds its terminating NUL.
///
/// # Safety
/// `handle` is live and `output` is writable for `capacity` bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_image_options_get_string(
    handle: *mut c_void,
    name: c_int,
    output: *mut c_char,
    capacity: usize,
) -> c_int {
    if !valid(name) || !string_kind(name) || output.is_null() {
        return -libc::EINVAL;
    }
    let Ok(options) = (unsafe { options(handle) }) else {
        return -libc::EINVAL;
    };
    let values = options
        .0
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    let Some(Value::String(value)) = values.get(&name) else {
        return -libc::ENOENT;
    };
    let bytes = value.as_bytes_with_nul();
    if capacity < bytes.len() {
        return -libc::E2BIG;
    }
    unsafe { ptr::copy_nonoverlapping(bytes.as_ptr().cast(), output, bytes.len()) };
    0
}

/// Read a numeric option without modifying output on error.
///
/// # Safety
/// `handle` is live and `output` is writable for one `u64`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_image_options_get_uint64(
    handle: *mut c_void,
    name: c_int,
    output: *mut u64,
) -> c_int {
    if !valid(name) || string_kind(name) || output.is_null() {
        return -libc::EINVAL;
    }
    let Ok(options) = (unsafe { options(handle) }) else {
        return -libc::EINVAL;
    };
    let values = options
        .0
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    let Some(Value::Number(value)) = values.get(&name) else {
        return -libc::ENOENT;
    };
    unsafe { output.write(*value) };
    0
}

/// Test whether a valid option name has a stored value.
///
/// # Safety
/// `handle` is live and `output` is writable for one C `bool`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_image_options_is_set(
    handle: *mut c_void,
    name: c_int,
    output: *mut bool,
) -> c_int {
    if !valid(name) || output.is_null() {
        return -libc::EINVAL;
    }
    let Ok(options) = (unsafe { options(handle) }) else {
        return -libc::EINVAL;
    };
    let set = options
        .0
        .lock()
        .unwrap_or_else(|poison| poison.into_inner())
        .contains_key(&name);
    unsafe { output.write(set) };
    0
}

/// Remove one option if present.
///
/// # Safety
/// `handle` is live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_image_options_unset(handle: *mut c_void, name: c_int) -> c_int {
    if !valid(name) {
        return -libc::EINVAL;
    }
    let Ok(options) = (unsafe { options(handle) }) else {
        return -libc::EINVAL;
    };
    let mut values = options
        .0
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    if values.remove(&name).is_some() {
        0
    } else {
        -libc::ENOENT
    }
}

/// Remove all option values.
///
/// # Safety
/// `handle` is live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_image_options_clear(handle: *mut c_void) {
    if let Ok(options) = unsafe { options(handle) } {
        options
            .0
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .clear();
    }
}

/// Return one for an empty map, zero otherwise.
///
/// # Safety
/// `handle` is live.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_image_options_is_empty(handle: *mut c_void) -> c_int {
    let Ok(options) = (unsafe { options(handle) }) else {
        return -libc::EINVAL;
    };
    c_int::from(
        options
            .0
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .is_empty(),
    )
}

#[cfg(test)]
mod unset_tests {
    use super::*;

    fn create() -> *mut c_void {
        let mut handle = ptr::null_mut();
        unsafe { rbd_image_options_create(&mut handle) };
        assert!(!handle.is_null());
        handle
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn capture_shares_output_and_outlives_the_opaque_handle() {
        let handle = create();
        assert_eq!(unsafe { rbd_image_options_set_uint64(handle, 1, 61) }, 0);
        let retained = unsafe { capture(handle) }.unwrap();
        retained.publish_order(22);
        let mut order = 0;
        assert_eq!(
            unsafe { rbd_image_options_get_uint64(handle, 2, &mut order) },
            0
        );
        assert_eq!(order, 22);
        unsafe { rbd_image_options_destroy(handle) };
        retained.publish_order(25);
        let values = retained.snapshot();
        assert!(matches!(values.get(&2), Some(Value::Number(25))));
        assert!(matches!(values.get(&1), Some(Value::Number(61))));
    }

    #[test]
    fn unset_reports_an_absent_option() {
        let handle = create();
        assert_eq!(unsafe { rbd_image_options_set_uint64(handle, 1, 42) }, 0);
        assert_eq!(unsafe { rbd_image_options_unset(handle, 1) }, 0);
        assert_eq!(unsafe { rbd_image_options_unset(handle, 1) }, -libc::ENOENT);
        unsafe { rbd_image_options_destroy(handle) };
    }

    #[test]
    fn unset_rejects_an_invalid_option_name() {
        let handle = create();
        assert_eq!(
            unsafe { rbd_image_options_unset(handle, 14) },
            -libc::EINVAL
        );
        unsafe { rbd_image_options_destroy(handle) };
    }
}

#[cfg(all(test, feature = "librbd-cxx"))]
mod cxx_core_tests {
    use super::*;

    fn create() -> *mut c_void {
        let mut handle = ptr::null_mut();
        unsafe { rbd_image_options_create(&mut handle) };
        handle
    }

    fn number(handle: *mut c_void, name: c_int) -> Result<u64, c_int> {
        let mut out = 0;
        match unsafe { rbd_image_options_get_uint64(handle, name, &mut out) } {
            0 => Ok(out),
            rc => Err(rc),
        }
    }

    #[test]
    fn reference_handle_shares_and_outlives_its_source() {
        let source = create();
        let shared = unsafe { options_create_ref(source) };
        assert!(!shared.is_null() && shared != source);
        assert_eq!(unsafe { rbd_image_options_set_uint64(shared, 1, 7) }, 0);
        assert_eq!(number(source, 1), Ok(7));
        assert_eq!(unsafe { rbd_image_options_set_uint64(source, 2, 9) }, 0);
        assert_eq!(number(shared, 2), Ok(9));
        unsafe { rbd_image_options_destroy(source) };
        assert_eq!(number(shared, 2), Ok(9));
        unsafe { rbd_image_options_destroy(shared) };
        assert!(unsafe { options_create_ref(ptr::null_mut()) }.is_null());
    }

    #[test]
    fn copy_is_deep() {
        let source = create();
        assert_eq!(unsafe { rbd_image_options_set_uint64(source, 1, 7) }, 0);
        let copy = unsafe { options_copy(source) };
        assert_eq!(number(copy, 1), Ok(7));
        assert_eq!(unsafe { rbd_image_options_set_uint64(copy, 1, 8) }, 0);
        assert_eq!(unsafe { rbd_image_options_set_uint64(copy, 2, 9) }, 0);
        assert_eq!(number(source, 1), Ok(7));
        assert_eq!(number(source, 2), Err(-libc::ENOENT));
        unsafe { rbd_image_options_destroy(source) };
        assert_eq!(number(copy, 1), Ok(8));
        unsafe { rbd_image_options_destroy(copy) };
        assert!(unsafe { options_copy(ptr::null_mut()) }.is_null());
    }

    #[test]
    fn bytes_round_trip_and_error_codes() {
        let handle = create();
        let get = |name| unsafe { options_get_bytes(handle, name) };
        assert_eq!(get(OPT_DATA_POOL), Err(-libc::ENOENT));
        assert_eq!(
            unsafe { options_set_bytes(handle, OPT_DATA_POOL, b"ec-pool") },
            0
        );
        assert_eq!(get(OPT_DATA_POOL), Ok(b"ec-pool".to_vec()));
        assert_eq!(unsafe { options_set_bytes(handle, OPT_DATA_POOL, b"") }, 0);
        assert_eq!(get(OPT_DATA_POOL), Ok(Vec::new()));
        assert_eq!(
            unsafe { options_set_bytes(handle, OPT_DATA_POOL, b"a\0b") },
            -libc::EINVAL
        );
        assert_eq!(unsafe { options_set_bytes(handle, 1, b"x") }, -libc::EINVAL);
        assert_eq!(
            unsafe { options_set_bytes(handle, 14, b"x") },
            -libc::EINVAL
        );
        assert_eq!(get(1), Err(-libc::EINVAL));
        assert_eq!(
            unsafe { options_get_bytes(ptr::null_mut(), OPT_DATA_POOL) },
            Err(-libc::EINVAL)
        );
        unsafe { rbd_image_options_destroy(handle) };
    }
}

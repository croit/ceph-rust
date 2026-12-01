// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Monitor config-key access over a `rados_t` cluster handle.

use super::Symbols;
use std::{
    ffi::{CString, c_char, c_int, c_void},
    ptr,
};

/// The `rados_mon_command` ABI: a cluster handle, an array of JSON command
/// strings (its count), an input buffer, and two output buffers. The output
/// buffers, when non-null, are allocated by librados and owned by the caller.
type MonCommandFn = unsafe extern "C" fn(
    *mut c_void,
    *const *const c_char,
    usize,
    *const c_char,
    usize,
    *mut *mut c_char,
    *mut usize,
    *mut *mut c_char,
    *mut usize,
) -> c_int;

/// The `rados_buffer_free` ABI: releases a buffer returned by librados.
type BufferFreeFn = unsafe extern "C" fn(*mut c_char);

/// The `rados_cluster_fsid` ABI: writes a NUL-terminated fsid into `buf`.
type ClusterFsidFn = unsafe extern "C" fn(*mut c_void, *mut c_char, usize) -> c_int;

/// The `rados_ioctx_get_cluster` ABI: the cluster handle behind an ioctx.
type IoctxGetClusterFn = unsafe extern "C" fn(*mut c_void) -> *mut c_void;

/// The `rados_ioctx_get_id` ABI: the pool ID of an ioctx.
type IoctxGetIdFn = unsafe extern "C" fn(*mut c_void) -> i64;

/// A monitor-config access context bound to one live `rados_t` cluster handle.
pub struct MonCommand {
    pub(super) cluster: *mut c_void,
    mon_command: MonCommandFn,
    cluster_fsid: ClusterFsidFn,
    buffer_free: BufferFreeFn,
    pool: Option<i64>,
}

/// An output buffer owned by the consumer's librados instance.
struct MonitorOutput {
    pointer: *mut c_char,
    free: BufferFreeFn,
}

impl Drop for MonitorOutput {
    fn drop(&mut self) {
        if !self.pointer.is_null() {
            unsafe { (self.free)(self.pointer) };
        }
    }
}

/// Build a complete monitor command with JSON string escaping.
fn monitor_command(
    prefix: &str,
    fields: impl IntoIterator<Item = (&'static str, serde_json::Value)>,
) -> Result<String, i32> {
    let mut object = serde_json::Map::new();
    object.insert(
        "prefix".to_owned(),
        serde_json::Value::String(prefix.to_owned()),
    );
    for (key, value) in fields {
        object.insert(key.to_owned(), value);
    }
    serde_json::to_string(&serde_json::Value::Object(object)).map_err(|_| -libc::EINVAL)
}

fn config_key_get_command(key: &str) -> Result<String, i32> {
    monitor_command(
        "config-key get",
        [("key", serde_json::Value::String(key.to_owned()))],
    )
}

#[cfg(feature = "experimental-write")]
fn config_key_set_command(key: &str, value: &str) -> Result<String, i32> {
    monitor_command(
        "config-key set",
        [
            ("key", serde_json::Value::String(key.to_owned())),
            ("val", serde_json::Value::String(value.to_owned())),
        ],
    )
}

#[cfg(feature = "experimental-write")]
fn config_key_remove_command(key: &str) -> Result<String, i32> {
    monitor_command(
        "config-key rm",
        [("key", serde_json::Value::String(key.to_owned()))],
    )
}

impl MonCommand {
    /// Bind to one live `rados_t` cluster handle.
    ///
    /// The entry points are resolved in the global scope of the process, so
    /// they belong to the librados instance of the consumer.
    ///
    /// # Safety
    /// `cluster` must be a live cluster of the librados instance of the
    /// process. The caller must keep it live until this context is dropped.
    pub unsafe fn from_cluster(cluster: *mut c_void) -> Result<Self, i32> {
        if cluster.is_null() {
            return Err(-libc::EINVAL);
        }
        let symbols = Symbols;
        let mon_command = unsafe { symbols.get::<MonCommandFn>(b"rados_mon_command\0") }
            .map_err(|_| -libc::EOPNOTSUPP)?;
        let cluster_fsid = unsafe { symbols.get::<ClusterFsidFn>(b"rados_cluster_fsid\0") }
            .map_err(|_| -libc::EOPNOTSUPP)?;
        let buffer_free = unsafe { symbols.get::<BufferFreeFn>(b"rados_buffer_free\0") }
            .map_err(|_| -libc::EOPNOTSUPP)?;
        Ok(Self {
            cluster,
            mon_command,
            cluster_fsid,
            buffer_free,
            pool: None,
        })
    }

    /// Bind to the cluster and pool behind one live ioctx.
    ///
    /// The entry points are resolved in the global scope of the process, so
    /// they belong to the librados instance of the consumer.
    ///
    /// # Safety
    /// `ioctx` must be a live ioctx of the librados instance of the process.
    /// The caller must keep it live until this context is dropped.
    pub unsafe fn from_ioctx(ioctx: *mut c_void) -> Result<Self, i32> {
        if ioctx.is_null() {
            return Err(-libc::EINVAL);
        }
        let symbols = Symbols;
        let get_cluster = unsafe { symbols.get::<IoctxGetClusterFn>(b"rados_ioctx_get_cluster\0") }
            .map_err(|_| -libc::EOPNOTSUPP)?;
        let get_id = unsafe { symbols.get::<IoctxGetIdFn>(b"rados_ioctx_get_id\0") }
            .map_err(|_| -libc::EOPNOTSUPP)?;
        let cluster = unsafe { (get_cluster)(ioctx) };
        if cluster.is_null() {
            return Err(-libc::EINVAL);
        }
        let pool = unsafe { (get_id)(ioctx) };
        let mon_command = unsafe { symbols.get::<MonCommandFn>(b"rados_mon_command\0") }
            .map_err(|_| -libc::EOPNOTSUPP)?;
        let cluster_fsid = unsafe { symbols.get::<ClusterFsidFn>(b"rados_cluster_fsid\0") }
            .map_err(|_| -libc::EOPNOTSUPP)?;
        let buffer_free = unsafe { symbols.get::<BufferFreeFn>(b"rados_buffer_free\0") }
            .map_err(|_| -libc::EOPNOTSUPP)?;
        Ok(Self {
            cluster,
            mon_command,
            cluster_fsid,
            buffer_free,
            pool: Some(pool),
        })
    }

    /// The pool ID this context was bound from an ioctx, if any.
    pub fn pool_id(&self) -> Option<i64> {
        self.pool
    }

    /// Send one JSON monitor command, returning the raw output buffer.
    ///
    /// # Safety
    /// The bound cluster handle stays live for the call.
    pub(crate) fn send(&self, command: &str) -> Result<Vec<u8>, i32> {
        let command = CString::new(command).map_err(|_| -libc::EINVAL)?;
        let command_array = [command.as_ptr()];
        let mut out_buffer: *mut c_char = ptr::null_mut();
        let mut out_length = 0usize;
        let status = unsafe {
            (self.mon_command)(
                self.cluster,
                command_array.as_ptr(),
                1,
                ptr::null(),
                0,
                &mut out_buffer,
                &mut out_length,
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        let output = MonitorOutput {
            pointer: out_buffer,
            free: self.buffer_free,
        };
        if status < 0 {
            return Err(status);
        }
        if output.pointer.is_null() {
            return Ok(Vec::new());
        }
        Ok(unsafe { std::slice::from_raw_parts(output.pointer as *const u8, out_length) }.to_vec())
    }

    /// Read one monitor config key, returning its value as bytes.
    ///
    /// # Safety
    /// The bound cluster handle stays live for the call.
    pub fn config_key_get(&self, key: &str) -> Result<Vec<u8>, i32> {
        let command = config_key_get_command(key)?;
        self.send(&command).map_err(|status| {
            if status == -libc::EINVAL {
                -libc::EOPNOTSUPP
            } else {
                status
            }
        })
    }

    /// Set (or remove, for an empty value) one monitor config key.
    ///
    /// # Safety
    /// The bound cluster handle stays live for the call.
    #[cfg(feature = "experimental-write")]
    pub fn config_key_set(&self, key: &str, value: &str) -> i32 {
        let command = if value.is_empty() {
            config_key_remove_command(key)
        } else {
            config_key_set_command(key, value)
        };
        let command = match command {
            Ok(command) => command,
            Err(status) => return status,
        };
        match self.send(&command) {
            Ok(_) => 0,
            Err(status) if status == -libc::EINVAL => -libc::EOPNOTSUPP,
            Err(status) => status,
        }
    }

    /// Read the cluster fsid as a NUL-stripped byte string.
    ///
    /// # Safety
    /// The bound cluster handle stays live for the call.
    pub fn cluster_fsid(&self) -> Result<Vec<u8>, i32> {
        let mut buffer = vec![0u8; 40];
        let status = unsafe {
            (self.cluster_fsid)(
                self.cluster,
                buffer.as_mut_ptr() as *mut c_char,
                buffer.len(),
            )
        };
        if status < 0 {
            return Err(status);
        }
        let end = buffer
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(buffer.len());
        buffer.truncate(end);
        Ok(buffer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{cell::Cell, ffi::CString};

    thread_local! {
        static FREE_COUNT: Cell<usize> = const { Cell::new(0) };
        static FAILURE_STATUS: Cell<i32> = const { Cell::new(-libc::EIO) };
    }

    unsafe extern "C" fn fake_buffer_free(pointer: *mut c_char) {
        FREE_COUNT.with(|count| count.set(count.get() + 1));
        unsafe { drop(CString::from_raw(pointer)) };
    }

    unsafe extern "C" fn fake_mon_success(
        _cluster: *mut c_void,
        commands: *const *const c_char,
        _command_count: usize,
        _input: *const c_char,
        _input_length: usize,
        output: *mut *mut c_char,
        output_length: *mut usize,
        _status_output: *mut *mut c_char,
        _status_length: *mut usize,
    ) -> c_int {
        assert_eq!(
            unsafe { std::ffi::CStr::from_ptr(*commands) }.to_bytes(),
            b"{}"
        );
        let value = CString::new("reply").unwrap();
        unsafe {
            *output_length = value.as_bytes().len();
            *output = value.into_raw();
        }
        0
    }

    unsafe extern "C" fn fake_mon_error(
        _cluster: *mut c_void,
        _commands: *const *const c_char,
        _command_count: usize,
        _input: *const c_char,
        _input_length: usize,
        output: *mut *mut c_char,
        output_length: *mut usize,
        _status_output: *mut *mut c_char,
        _status_length: *mut usize,
    ) -> c_int {
        let value = CString::new("error").unwrap();
        unsafe {
            *output_length = value.as_bytes().len();
            *output = value.into_raw();
        }
        FAILURE_STATUS.with(Cell::get)
    }

    unsafe extern "C" fn fake_cluster_fsid(
        _cluster: *mut c_void,
        _buffer: *mut c_char,
        _length: usize,
    ) -> c_int {
        0
    }

    fn test_context(mon_command: MonCommandFn) -> MonCommand {
        MonCommand {
            cluster: std::ptr::dangling_mut(),
            mon_command,
            cluster_fsid: fake_cluster_fsid,
            buffer_free: fake_buffer_free,
            pool: None,
        }
    }

    #[test]
    fn monitor_commands_escape_complete_json() {
        let key = "rbd/\"name\\part";
        let get = config_key_get_command(key).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&get).unwrap();
        assert_eq!(parsed["prefix"].as_str(), Some("config-key get"));
        assert_eq!(parsed["key"].as_str(), Some(key));
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn monitor_write_commands_escape_complete_json() {
        let key = "rbd/\"name\\part";
        let nested = "{\"name\":\"a\\\"b\\\\c\"}";
        let set = config_key_set_command(key, nested).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&set).unwrap();
        assert_eq!(parsed["prefix"].as_str(), Some("config-key set"));
        assert_eq!(parsed["key"].as_str(), Some(key));
        assert_eq!(parsed["val"].as_str(), Some(nested));
        let nested_value: serde_json::Value =
            serde_json::from_str(parsed["val"].as_str().unwrap()).unwrap();
        assert_eq!(nested_value["name"].as_str(), Some("a\"b\\c"));

        let remove = config_key_remove_command(key).unwrap();
        let parsed: serde_json::Value = serde_json::from_str(&remove).unwrap();
        assert_eq!(parsed["prefix"].as_str(), Some("config-key rm"));
        assert!(parsed.get("val").is_none());
    }

    #[test]
    fn monitor_output_is_freed_on_success_and_error() {
        FREE_COUNT.with(|count| count.set(0));

        let success = test_context(fake_mon_success);
        assert_eq!(success.send("{}").unwrap(), b"reply");
        let error = test_context(fake_mon_error);
        assert_eq!(error.send("{}"), Err(-libc::EIO));

        assert_eq!(FREE_COUNT.with(Cell::get), 2);
    }

    #[test]
    fn monitor_rejects_interior_nul_before_dispatch() {
        let context = test_context(fake_mon_success);
        assert_eq!(context.send("{}\0extra"), Err(-libc::EINVAL));
    }

    #[test]
    fn config_key_mapping_does_not_hide_raw_auth_errors() {
        FAILURE_STATUS.with(|status| status.set(-libc::EINVAL));
        let context = test_context(fake_mon_error);
        assert_eq!(context.send("{}"), Err(-libc::EINVAL));
        assert_eq!(context.config_key_get("test"), Err(-libc::EOPNOTSUPP));
        #[cfg(feature = "experimental-write")]
        assert_eq!(context.config_key_set("test", "value"), -libc::EOPNOTSUPP);
        FAILURE_STATUS.with(|status| status.set(-libc::EIO));
    }
}

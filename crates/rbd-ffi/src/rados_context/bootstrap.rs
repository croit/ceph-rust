// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Owned remote connection and monitor configuration for mirror bootstrap.
use super::{MonCommand, Symbols};
use std::{
    ffi::{CStr, CString, c_char, c_void},
    ptr,
};

type Destroy = unsafe extern "C" fn(*mut c_void);
type Create = unsafe extern "C" fn(*mut *mut c_void, *const c_char) -> i32;
type Create2 = unsafe extern "C" fn(*mut *mut c_void, *const c_char, *const c_char, u64) -> i32;
type ConfSet = unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> i32;
type ConfReadFile = unsafe extern "C" fn(*mut c_void, *const c_char) -> i32;
type ConfGet = unsafe extern "C" fn(*mut c_void, *const c_char, *mut c_char, usize) -> i32;
type Connect = unsafe extern "C" fn(*mut c_void) -> i32;
type IoCreate = unsafe extern "C" fn(*mut c_void, *const c_char, *mut *mut c_void) -> i32;
type IoCreate2 = unsafe extern "C" fn(*mut c_void, i64, *mut *mut c_void) -> i32;

pub(crate) struct Remote {
    pub io: *mut c_void,
    pub cluster: *mut c_void,
    io_destroy: Destroy,
    shutdown: Destroy,
}
impl Drop for Remote {
    fn drop(&mut self) {
        if !self.io.is_null() {
            unsafe { (self.io_destroy)(self.io) };
        }
        if !self.cluster.is_null() {
            unsafe { (self.shutdown)(self.cluster) };
        }
    }
}
impl Remote {
    /// Create the independent client used by a native migration source.
    /// `cluster_name` selects the config-file search; an explicit mon/key pair
    /// is applied only when it is absent.
    pub(crate) fn connect_native(
        cluster_name: Option<&str>,
        entity_name: &str,
        mon_host: Option<&str>,
        key: Option<&str>,
    ) -> Result<Self, i32> {
        let symbols = Symbols;
        let resolve = |_| -libc::EOPNOTSUPP;
        let create: Create2 = unsafe { symbols.get(b"rados_create2\0") }.map_err(resolve)?;
        let conf_read: ConfReadFile =
            unsafe { symbols.get(b"rados_conf_read_file\0") }.map_err(resolve)?;
        let set: ConfSet = unsafe { symbols.get(b"rados_conf_set\0") }.map_err(resolve)?;
        let connect: Connect = unsafe { symbols.get(b"rados_connect\0") }.map_err(resolve)?;
        let io_destroy = unsafe { symbols.get(b"rados_ioctx_destroy\0") }.map_err(resolve)?;
        let shutdown = unsafe { symbols.get(b"rados_shutdown\0") }.map_err(resolve)?;
        let cluster_name = cluster_name
            .map(CString::new)
            .transpose()
            .map_err(|_| -libc::EINVAL)?;
        let entity_name = CString::new(entity_name).map_err(|_| -libc::EINVAL)?;
        let mut remote = Self {
            io: ptr::null_mut(),
            cluster: ptr::null_mut(),
            io_destroy,
            shutdown,
        };
        let status = unsafe {
            create(
                &mut remote.cluster,
                cluster_name
                    .as_ref()
                    .map_or(ptr::null(), |value| value.as_ptr()),
                entity_name.as_ptr(),
                0,
            )
        };
        if status < 0 {
            return Err(status);
        }
        if cluster_name.is_some() {
            let paths = default_config_paths();
            let paths = CString::new(paths).map_err(|_| -libc::EINVAL)?;
            let status = unsafe { conf_read(remote.cluster, paths.as_ptr()) };
            if status < 0 {
                return Err(status);
            }
        } else {
            let mon_host =
                CString::new(mon_host.ok_or(-libc::EINVAL)?).map_err(|_| -libc::EINVAL)?;
            let key = CString::new(key.ok_or(-libc::EINVAL)?).map_err(|_| -libc::EINVAL)?;
            for (name, value) in [(c"mon_host", mon_host), (c"key", key)] {
                let status = unsafe { set(remote.cluster, name.as_ptr(), value.as_ptr()) };
                if status < 0 {
                    return Err(status);
                }
            }
        }
        let status = unsafe { connect(remote.cluster) };
        if status < 0 {
            return Err(status);
        }
        Ok(remote)
    }

    pub(crate) fn connect(client_id: &str, key: &str, mon_host: &str) -> Result<Self, i32> {
        let symbols = Symbols;
        let resolve = |error| {
            let _ = error;
            -libc::EOPNOTSUPP
        };
        let create: Create = unsafe { symbols.get(b"rados_create\0") }.map_err(resolve)?;
        let set: ConfSet = unsafe { symbols.get(b"rados_conf_set\0") }.map_err(resolve)?;
        let connect: Connect = unsafe { symbols.get(b"rados_connect\0") }.map_err(resolve)?;
        let io_destroy = unsafe { symbols.get(b"rados_ioctx_destroy\0") }.map_err(resolve)?;
        let shutdown = unsafe { symbols.get(b"rados_shutdown\0") }.map_err(resolve)?;
        let id = CString::new(client_id).map_err(|_| -libc::EINVAL)?;
        let mut remote = Self {
            io: ptr::null_mut(),
            cluster: ptr::null_mut(),
            io_destroy,
            shutdown,
        };
        let status = unsafe { create(&mut remote.cluster, id.as_ptr()) };
        if status < 0 {
            return Err(status);
        }
        for (name, text) in [(c"mon_host", mon_host), (c"key", key)] {
            let value = CString::new(text).map_err(|_| -libc::EINVAL)?;
            let status = unsafe { set(remote.cluster, name.as_ptr(), value.as_ptr()) };
            if status < 0 {
                return Err(status);
            }
        }
        let status = unsafe { connect(remote.cluster) };
        if status < 0 {
            return Err(status);
        }
        Ok(remote)
    }
    pub(crate) fn open_pool(&mut self, pool: &CStr) -> Result<(), i32> {
        let create: IoCreate =
            unsafe { Symbols.get(b"rados_ioctx_create\0") }.map_err(|_| -libc::EOPNOTSUPP)?;
        let status = unsafe { create(self.cluster, pool.as_ptr(), &mut self.io) };
        if status < 0 {
            return Err(status);
        }
        Ok(())
    }

    pub(crate) fn open_pool_id(&mut self, pool_id: i64) -> Result<(), i32> {
        let create: IoCreate2 =
            unsafe { Symbols.get(b"rados_ioctx_create2\0") }.map_err(|_| -libc::EOPNOTSUPP)?;
        let status = unsafe { create(self.cluster, pool_id, &mut self.io) };
        if status < 0 {
            return Err(status);
        }
        Ok(())
    }
}

fn default_config_paths() -> &'static str {
    #[cfg(target_os = "freebsd")]
    {
        "$data_dir/config,/etc/ceph/$cluster.conf,$home/.ceph/$cluster.conf,$cluster.conf,/usr/local/etc/ceph/$cluster.conf"
    }
    #[cfg(target_os = "windows")]
    {
        "$data_dir/config,/etc/ceph/$cluster.conf,$home/.ceph/$cluster.conf,$cluster.conf,$programdata/ceph/$cluster.conf"
    }
    #[cfg(not(any(target_os = "freebsd", target_os = "windows")))]
    {
        "$data_dir/config,/etc/ceph/$cluster.conf,$home/.ceph/$cluster.conf,$cluster.conf"
    }
}

fn monitor_addresses(value: &serde_json::Value) -> Result<String, i32> {
    let mons = value
        .get("mons")
        .and_then(|v| v.as_array())
        .filter(|mons| !mons.is_empty())
        .ok_or(-libc::EBADMSG)?;
    let mut output = Vec::new();
    for mon in mons {
        let vector = mon
            .get("public_addrs")
            .and_then(|v| v.get("addrvec"))
            .and_then(|v| v.as_array())
            .filter(|v| !v.is_empty())
            .ok_or(-libc::EBADMSG)?;
        let mut addresses = Vec::new();
        for entry in vector {
            let kind = entry
                .get("type")
                .and_then(|v| v.as_str())
                .filter(|kind| matches!(*kind, "v1" | "v2"))
                .ok_or(-libc::EBADMSG)?;
            let address = entry
                .get("addr")
                .and_then(|v| v.as_str())
                .filter(|address| !address.is_empty() && !address.contains('\0'))
                .ok_or(-libc::EBADMSG)?;
            let nonce = entry
                .get("nonce")
                .and_then(|v| v.as_u64())
                .ok_or(-libc::EBADMSG)?;
            addresses.push(format!("{kind}:{address}/{nonce}"));
        }
        let addresses = addresses.join(",");
        output.push(if vector.len() > 1 {
            format!("[{addresses}]")
        } else {
            addresses
        });
    }
    Ok(output.join(","))
}

impl MonCommand {
    pub(crate) fn mon_host(&self) -> Result<String, i32> {
        // Active addresses also work when mon_host was populated by discovery.
        let command = serde_json::json!({"prefix":"mon dump","format":"json"}).to_string();
        if let Ok(reply) = self.send(&command) {
            let value: serde_json::Value =
                serde_json::from_slice(&reply).map_err(|_| -libc::EBADMSG)?;
            if let Ok(addresses) = monitor_addresses(&value) {
                return Ok(addresses);
            }
        }
        let get: ConfGet =
            unsafe { Symbols.get(b"rados_conf_get\0") }.map_err(|_| -libc::EOPNOTSUPP)?;
        let mut size = 256usize;
        loop {
            let mut buffer = Vec::new();
            buffer.try_reserve_exact(size).map_err(|_| -libc::ENOMEM)?;
            buffer.resize(size, 0u8);
            let status = unsafe {
                get(
                    self.cluster,
                    c"mon_host".as_ptr(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                )
            };
            if status == -libc::ENAMETOOLONG {
                size = size.checked_mul(2).ok_or(-libc::EOVERFLOW)?;
                continue;
            }
            if status < 0 {
                return Err(status);
            }
            let end = buffer
                .iter()
                .position(|byte| *byte == 0)
                .ok_or(-libc::EBADMSG)?;
            if end == 0 {
                return Err(-libc::ENOENT);
            }
            return String::from_utf8(buffer[..end].to_vec()).map_err(|_| -libc::EBADMSG);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn monitor_vectors_preserve_protocol_ipv6_and_nonce() {
        let value = serde_json::json!({"mons":[{"public_addrs":{"addrvec":[{"type":"v2","addr":"[::1]:3300","nonce":7},{"type":"v1","addr":"host:6789","nonce":0}]}}]});
        assert_eq!(
            monitor_addresses(&value).unwrap(),
            "[v2:[::1]:3300/7,v1:host:6789/0]"
        );
        assert!(monitor_addresses(&serde_json::json!({"mons":[]})).is_err());
        assert!(monitor_addresses(&serde_json::json!({"mons":[{"addr":"host:3300/0"}]})).is_err());
    }
}

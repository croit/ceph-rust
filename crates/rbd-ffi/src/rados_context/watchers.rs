// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Provider-owned GNU C++ IoCtx, string and watcher-list boundary.

use super::RadosContextPair;
use std::ffi::CStr;
#[cfg(feature = "experimental-write")]
use std::ffi::CString;

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Watcher {
    pub address: Vec<u8>,
    pub id: i64,
    pub cookie: u64,
}

#[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
mod gnu {
    use super::*;
    use std::{
        ffi::{c_char, c_void},
        ptr,
    };
    #[repr(C)]
    struct Link {
        next: *mut Link,
        prev: *mut Link,
    }
    #[repr(C)]
    struct List {
        head: Link,
        count: usize,
    }
    #[repr(C)]
    struct Node {
        link: Link,
        address: [c_char; 256],
        id: i64,
        cookie: u64,
        timeout: u32,
    }
    use super::super::provider_cpp::{Delete, Request, StringStorage, load};
    type ListWatchers =
        unsafe extern "C-unwind" fn(*const *mut c_void, *const StringStorage, *mut List) -> i32;
    type PrivateList =
        unsafe extern "C" fn(*mut c_void, *const c_char, *mut *mut c_char, *mut usize) -> i32;
    type BufferFree = unsafe extern "C" fn(*mut c_char);

    struct PrivateBuffer {
        data: *mut c_char,
        free: BufferFree,
    }
    impl Drop for PrivateBuffer {
        fn drop(&mut self) {
            unsafe { (self.free)(self.data) };
        }
    }

    fn decode_private(bytes: &[u8]) -> Result<Vec<Watcher>, i32> {
        let response =
            denc::from_slice::<opwire::ObjListWatchResponse>(bytes).map_err(|_| -libc::EIO)?;
        let mut result = Vec::new();
        result
            .try_reserve_exact(response.entries.len())
            .map_err(|_| -libc::ENOMEM)?;
        for item in response.entries {
            let host = match (item.addr.ipv4(), item.addr.ipv6()) {
                (Some(ip), _) => std::net::Ipv4Addr::from(ip).to_string(),
                (_, Some(ip)) => format!("[{}]", std::net::Ipv6Addr::from(ip)),
                _ => format!("(unrecognized address family {})", item.addr.family),
            };
            let address = if item.addr.ipv4().is_some() || item.addr.ipv6().is_some() {
                format!("{host}:{}/{}", item.addr.port(), item.addr.nonce)
            } else {
                format!("{host}/{}", item.addr.nonce)
            };
            result.push(Watcher {
                address: address.as_bytes()[..address.len().min(255)].to_vec(),
                id: item.name.num,
                cookie: item.cookie,
            });
        }
        Ok(result)
    }

    fn private_query(io: *mut c_void, object: &CStr) -> Result<Option<Vec<Watcher>>, i32> {
        use super::super::sparse_read::{ProviderScope, same_provider};
        let Ok(read) = load(b"rados_read\0") else {
            return Ok(None);
        };
        let Ok(scope) = ProviderScope::from_symbol(read) else {
            return Ok(None);
        };
        let Ok(list) = scope.load(b"rustyrados_list_watchers\0") else {
            return Ok(None);
        };
        if !same_provider(list, read) {
            return Ok(None);
        }
        let free = scope.load(b"rados_buffer_free\0")?;
        if !same_provider(free, read) {
            return Err(-libc::EOPNOTSUPP);
        }
        let list: PrivateList = unsafe { std::mem::transmute(list) };
        let free: BufferFree = unsafe { std::mem::transmute(free) };
        let mut buffer = PrivateBuffer {
            data: ptr::null_mut(),
            free,
        };
        let mut length = 0;
        let status = unsafe { list(io, object.as_ptr(), &mut buffer.data, &mut length) };
        if status < 0 {
            return Err(status);
        }
        if buffer.data.is_null() || length > isize::MAX as usize {
            return Err(-libc::EIO);
        }
        let bytes = unsafe { std::slice::from_raw_parts(buffer.data.cast::<u8>(), length) };
        decode_private(bytes).map(Some)
    }

    struct OwnedList {
        raw: Box<List>,
        delete: Delete,
    }
    impl Drop for OwnedList {
        fn drop(&mut self) {
            let head = ptr::addr_of_mut!(self.raw.head);
            let mut node = self.raw.head.next;
            while node != head {
                let next = unsafe { (*node).next };
                unsafe { (self.delete)(node.cast()) };
                node = next;
            }
        }
    }
    const _: () = {
        assert!(size_of::<List>() == 24);
        assert!(size_of::<Node>() == 296);
        assert!(std::mem::offset_of!(Node, address) == 16);
        assert!(std::mem::offset_of!(Node, id) == 272);
    };

    pub(super) fn query(io: *mut c_void, object: &CStr) -> Result<Vec<Watcher>, i32> {
        if let Some(watchers) = private_query(io, object)? {
            return Ok(watchers);
        }
        let query: ListWatchers = unsafe {
            std::mem::transmute(load(b"_ZN8librados7v14_2_05IoCtx13list_watchersERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEPNS2_4listI11obj_watch_tSaISB_EEE\0")?)
        };
        let request = Request::new(io, object)?;
        let mut list = OwnedList {
            raw: Box::new(List {
                head: Link {
                    next: ptr::null_mut(),
                    prev: ptr::null_mut(),
                },
                count: 0,
            }),
            delete: request.delete,
        };
        let head = ptr::addr_of_mut!(list.raw.head);
        list.raw.head.next = head;
        list.raw.head.prev = head;
        let status = unsafe { query(&request.context.raw, &*request.name.raw, &mut *list.raw) };
        if status < 0 {
            return Err(status);
        }
        let mut result = Vec::new();
        result
            .try_reserve_exact(list.raw.count)
            .map_err(|_| -libc::ENOMEM)?;
        let mut current = list.raw.head.next;
        for _ in 0..list.raw.count {
            if current == head || current.is_null() {
                return Err(-libc::EIO);
            }
            let node = unsafe { &*current.cast::<Node>() };
            let length = node
                .address
                .iter()
                .position(|byte| *byte == 0)
                .ok_or(-libc::EIO)?;
            let address = node.address[..length]
                .iter()
                .map(|byte| crate::rados_context::c_char_as_u8(*byte))
                .collect();
            result.push(Watcher {
                address,
                id: node.id,
                cookie: node.cookie,
            });
            current = node.link.next;
        }
        if current != head {
            return Err(-libc::EIO);
        }
        Ok(result)
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use denc::Encode;

        #[test]
        fn private_watcher_reply_validates_and_preserves_identity() {
            assert_eq!(decode_private(b"bad"), Err(-libc::EIO));
            let response = opwire::ObjListWatchResponse {
                entries: vec![opwire::WatchItem {
                    name: denc::types::EntityName::client(17),
                    cookie: 91,
                    timeout_s: 30,
                    addr: denc::types::EntityAddr::v4(
                        denc::types::EntityAddr::TYPE_MSGR2,
                        5,
                        [192, 0, 2, 9],
                        6800,
                    ),
                }],
            };
            assert_eq!(
                decode_private(&response.encode_to_vec().unwrap()).unwrap(),
                vec![Watcher {
                    address: b"192.0.2.9:6800/5".to_vec(),
                    id: 17,
                    cookie: 91
                }]
            );
        }
    }
}

impl RadosContextPair {
    pub(crate) fn list_object_watchers(&self, object: &CStr) -> Result<Vec<Watcher>, i32> {
        #[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
        {
            gnu::query(self.metadata_handle(), object)
        }
        #[cfg(not(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64")))]
        {
            let _ = object;
            Err(-libc::EOPNOTSUPP)
        }
    }

    #[cfg(feature = "experimental-write")]
    pub(crate) fn list_image_watchers(&self, image_id: &[u8]) -> Result<Vec<Watcher>, i32> {
        let mut name = b"rbd_header.".to_vec();
        name.extend_from_slice(image_id);
        let name = CString::new(name).map_err(|_| -libc::EINVAL)?;
        self.list_object_watchers(&name)
    }
}

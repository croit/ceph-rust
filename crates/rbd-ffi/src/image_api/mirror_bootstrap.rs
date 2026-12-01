// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Cross-cluster mirror bootstrap using independent public librados connections.
use super::{context_errno, read_errno};
use crate::rados_context::{MonCommand, RadosContextPair, Remote};
use base64::{Engine, engine::general_purpose::STANDARD};
use std::ffi::{CStr, CString, c_char, c_int, c_void};

struct Token {
    fsid: String,
    client_id: String,
    key: String,
    mon_host: String,
}
impl Token {
    fn encode(&self) -> String {
        STANDARD.encode(serde_json::json!({"fsid":self.fsid,"client_id":self.client_id,"key":self.key,"mon_host":self.mon_host}).to_string())
    }
    fn decode(text: &[u8]) -> Result<Self, c_int> {
        let bytes = STANDARD.decode(text).map_err(|_| -libc::EINVAL)?;
        let value: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| -libc::EINVAL)?;
        let get = |key| {
            value
                .get(key)
                .and_then(serde_json::Value::as_str)
                .filter(|text| !text.contains('\0'))
                .map(str::to_owned)
                .ok_or(-libc::EINVAL)
        };
        Ok(Self {
            fsid: get("fsid")?,
            client_id: get("client_id")?,
            key: get("key")?,
            mon_host: get("mon_host")?,
        })
    }
}
fn fsid(mon: &MonCommand) -> Result<String, c_int> {
    String::from_utf8(mon.cluster_fsid()?).map_err(|_| -libc::EBADMSG)
}
fn identity(mon: &MonCommand) -> Result<(String, String), c_int> {
    let id = match mon.config_key_get("rbd/mirror/peer_client_id") {
        Ok(bytes) => String::from_utf8(bytes).map_err(|_| -libc::EBADMSG)?,
        Err(status) if status == -libc::ENOENT => String::new(),
        Err(status) => return Err(status),
    };
    let id = if id.is_empty() {
        let status = mon.config_key_set("rbd/mirror/peer_client_id", "rbd-mirror-peer");
        if status < 0 {
            return Err(status);
        }
        "rbd-mirror-peer".to_owned()
    } else {
        id
    };
    let command = serde_json::json!({"prefix":"auth get-or-create","entity":format!("client.{id}"),"caps":["mon","profile rbd-mirror-peer","osd","profile rbd"],"format":"json"}).to_string();
    let reply = mon.send(&command).map_err(|status| {
        if status == -libc::EINVAL {
            -libc::EEXIST
        } else {
            status
        }
    })?;
    let value: serde_json::Value = serde_json::from_slice(&reply).map_err(|_| -libc::EBADMSG)?;
    let key = value
        .as_array()
        .and_then(|array| array.first())
        .and_then(|value| value.get("key"))
        .and_then(serde_json::Value::as_str)
        .ok_or(-libc::EBADMSG)?
        .to_owned();
    Ok((id, key))
}
fn mode(io: *mut c_void) -> Result<c_int, c_int> {
    let mut value = 0;
    let status = unsafe { super::mirror_pool::rbd_mirror_mode_get(io, &mut value) };
    if status == -libc::ENOENT {
        return Ok(0);
    }
    if status < 0 {
        return Err(status);
    }
    Ok(value)
}
fn site(mon: &MonCommand) -> Result<String, c_int> {
    match mon.config_key_get("rbd/mirror/site_name") {
        Ok(bytes) if !bytes.is_empty() => String::from_utf8(bytes).map_err(|_| -libc::EBADMSG),
        Ok(_) => fsid(mon),
        Err(status) if status == -libc::ENOENT => fsid(mon),
        Err(status) => Err(status),
    }
}
fn create_token(io: *mut c_void) -> Result<Token, c_int> {
    if mode(io)? == 0 {
        return Err(-libc::EINVAL);
    }
    let mon = unsafe { MonCommand::from_ioctx(io) }?;
    let fsid = fsid(&mon)?;
    let (client_id, key) = identity(&mon)?;
    let mon_host = mon.mon_host()?;
    Ok(Token {
        fsid,
        client_id,
        key,
        mon_host,
    })
}
fn peer(io: *mut c_void, direction: c_int, name: &str, token: &Token) -> Result<(), c_int> {
    let contexts = unsafe { RadosContextPair::duplicate_from(io) }.map_err(context_errno)?;
    let records =
        match contexts.read_class_object_in(c"rbd_mirroring", c"rbd", c"mirror_peer_list", &[]) {
            Ok(reply) => {
                let mut rest = reply.as_slice();
                let records = super::mirror_pool::dec_peer_records(&mut rest)?;
                if !rest.is_empty() {
                    return Err(-libc::EIO);
                }
                records
            }
            Err(crate::rados_context::ClassReadError::Remote(status))
                if status == -libc::ENOENT =>
            {
                Vec::new()
            }
            Err(error) => return Err(read_errno(error)),
        };
    let name = CString::new(name).map_err(|_| -libc::EINVAL)?;
    let uuid = if let Some(first) = records.first() {
        if first.site_name != name.as_bytes() && first.site_name != token.fsid.as_bytes() {
            return Err(-libc::EINVAL);
        }
        let uuid = CString::new(first.uuid.clone()).map_err(|_| -libc::EIO)?;
        if first.site_name == token.fsid.as_bytes() {
            let _ = unsafe {
                super::mirror_pool::rbd_mirror_peer_site_set_name(io, uuid.as_ptr(), name.as_ptr())
            };
        }
        uuid
    } else {
        let client =
            CString::new(format!("client.{}", token.client_id)).map_err(|_| -libc::EINVAL)?;
        let mut uuid = [0 as c_char; 37];
        let status = unsafe {
            super::mirror_pool::rbd_mirror_peer_site_add(
                io,
                uuid.as_mut_ptr(),
                uuid.len(),
                direction,
                name.as_ptr(),
                client.as_ptr(),
            )
        };
        if status < 0 {
            return Err(status);
        }
        unsafe { CStr::from_ptr(uuid.as_ptr()) }.to_owned()
    };
    let mut values = token.mon_host.as_bytes().to_vec();
    values.push(0);
    values.extend_from_slice(token.key.as_bytes());
    values.push(0);
    let keys = [c"mon_host".to_bytes_with_nul(), c"key".to_bytes_with_nul()].concat();
    let status = unsafe {
        super::mirror_peer_attrs::rbd_mirror_peer_site_set_attributes(
            io,
            uuid.as_ptr(),
            keys.as_ptr().cast(),
            values.as_ptr().cast(),
            2,
        )
    };
    if status < 0 {
        return Err(status);
    }
    Ok(())
}
fn import(io: *mut c_void, direction: c_int, token: Token) -> Result<(), c_int> {
    let local = unsafe { MonCommand::from_ioctx(io) }?;
    let local_fsid = fsid(&local)?;
    let local_site = site(&local)?;
    let mut remote = Remote::connect(&token.client_id, &token.key, &token.mon_host)?;
    let remote_mon = unsafe { MonCommand::from_cluster(remote.cluster) }?;
    let remote_fsid = fsid(&remote_mon)?;
    if local_fsid == remote_fsid || token.fsid != remote_fsid {
        return Err(-libc::EINVAL);
    }
    let remote_site = site(&remote_mon)?;
    if local_site == remote_site {
        return Err(-libc::EINVAL);
    }
    let contexts = unsafe { RadosContextPair::duplicate_from(io) }.map_err(context_errno)?;
    let pool = contexts
        .pool_name(contexts.metadata_location().0)
        .map_err(context_errno)?;
    let pool = CString::new(pool).map_err(|_| -libc::EIO)?;
    remote.open_pool(&pool)?;
    let remote_mode = mode(remote.io)?;
    if remote_mode == 0 {
        return Err(-libc::ENOSYS);
    }
    if mode(io)? == 0 {
        let status = unsafe { super::mirror_pool::rbd_mirror_mode_set(io, remote_mode) };
        if status < 0 {
            return Err(status);
        }
    }
    if direction == 2 {
        let (client_id, key) = identity(&local)?;
        let local_token = Token {
            fsid: local_fsid,
            client_id,
            key,
            mon_host: local.mon_host()?,
        };
        peer(remote.io, 2, &local_site, &local_token)?;
    }
    peer(io, direction, &remote_site, &token)
}

/// Create a bootstrap token. A length query may create the bootstrap identity.
/// # Safety
/// `io` is live; `max_len` is writable; `token` holds its input capacity.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_peer_bootstrap_create(
    io: *mut c_void,
    token: *mut c_char,
    max_len: *mut usize,
) -> c_int {
    if io.is_null() || max_len.is_null() {
        return -libc::EINVAL;
    }
    let encoded = match create_token(io) {
        Ok(token) => token.encode(),
        Err(status) => return status,
    };
    let capacity = unsafe { *max_len };
    unsafe { *max_len = encoded.len() + 1 };
    if capacity < encoded.len() + 1 {
        return -libc::ERANGE;
    }
    if token.is_null() {
        return -libc::EINVAL;
    }
    unsafe {
        std::ptr::copy_nonoverlapping(encoded.as_ptr(), token.cast(), encoded.len());
        token.add(encoded.len()).write(0);
    }
    0
}
/// Import a token using a separately owned connection to its remote cluster.
/// # Safety
/// `io` is live and `token` is NUL-terminated through this call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_mirror_peer_bootstrap_import(
    io: *mut c_void,
    direction: c_int,
    token: *const c_char,
) -> c_int {
    if io.is_null() || token.is_null() || !matches!(direction, 0 | 2) {
        return -libc::EINVAL;
    }
    let token = match Token::decode(unsafe { CStr::from_ptr(token) }.to_bytes()) {
        Ok(token) => token,
        Err(status) => return status,
    };
    import(io, direction, token).err().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bootstrap_token_is_standard_base64_json_and_escapes_strings() {
        let token = Token {
            fsid: "test-fsid".into(),
            client_id: "mirror\"\\".into(),
            key: "test-only-key".into(),
            mon_host: "[v2:host:3300/0]".into(),
        };
        let decoded = Token::decode(token.encode().as_bytes()).unwrap();
        assert_eq!(decoded.client_id, token.client_id);
        assert_eq!(decoded.mon_host, token.mon_host);
        assert!(Token::decode(b"invalid").is_err());
        assert!(Token::decode(STANDARD.encode(b"{}").as_bytes()).is_err());
    }
}

// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pool-name resolution through the pinned public librados ABI.

use super::{ContextError, RadosContextPair};
use std::{
    ffi::{CString, c_char, c_void},
    ptr,
};

type PoolList = unsafe extern "C" fn(*mut c_void, *mut c_char, usize) -> i32;
type PoolLookup = unsafe extern "C" fn(*mut c_void, *const c_char) -> i64;

/// Yield the non-empty pool names in a NUL-separated `rados_pool_list` buffer.
/// The field after the final NUL is empty and never yielded.
fn pool_names<'a>(buffer: &'a [u8]) -> impl Iterator<Item = &'a [u8]> + 'a {
    buffer
        .split(|byte| *byte == 0)
        .filter(|name| !name.is_empty())
}

impl RadosContextPair {
    /// Resolve one pool name to its ID in this context's cluster.
    pub fn pool_id(&self, pool_name: &[u8]) -> Result<i64, ContextError> {
        let lookup: PoolLookup = unsafe { self.symbols.get(b"rados_pool_lookup\0")? };
        let name = CString::new(pool_name).map_err(|_| ContextError::InvalidInput)?;
        let cluster = unsafe { (self.owner.fns.get_cluster)(self.owner.metadata) };
        if cluster.is_null() {
            return Err(ContextError::InvalidInput);
        }
        let pool = unsafe { lookup(cluster, name.as_ptr()) };
        if pool < 0 {
            return Err(ContextError::Remote(
                i32::try_from(pool).unwrap_or(-libc::EIO),
            ));
        }
        Ok(pool)
    }

    /// Resolve a pool ID to its name by listing names and matching the ID.
    ///
    /// # Errors
    /// Returns `Remote(-ENOENT)` when no listed pool carries the ID.
    pub fn pool_name(&self, pool_id: i64) -> Result<Vec<u8>, ContextError> {
        let list: PoolList = unsafe { self.symbols.get(b"rados_pool_list\0")? };
        let lookup: PoolLookup = unsafe { self.symbols.get(b"rados_pool_lookup\0")? };
        let cluster = unsafe { (self.owner.fns.get_cluster)(self.owner.metadata) };
        if cluster.is_null() {
            return Err(ContextError::InvalidInput);
        }
        let required = unsafe { (list)(cluster, ptr::null_mut(), 0) };
        if required < 0 {
            return Err(ContextError::Remote(required));
        }
        let required = usize::try_from(required).map_err(|_| ContextError::InvalidNamespace)?;
        if required < 2 {
            return Err(ContextError::InvalidNamespace);
        }
        let mut names = vec![0u8; required];
        let actual = unsafe { (list)(cluster, names.as_mut_ptr().cast(), names.len()) };
        if actual < 0 {
            return Err(ContextError::Remote(actual));
        }
        if usize::try_from(actual).ok() != Some(required) {
            return Err(ContextError::InvalidNamespace);
        }
        for name in pool_names(&names) {
            let c_name = CString::new(name).map_err(|_| ContextError::InvalidNamespace)?;
            let id = unsafe { (lookup)(cluster, c_name.as_ptr()) };
            if id == pool_id {
                return Ok(name.to_vec());
            }
        }
        Err(ContextError::Remote(-libc::ENOENT))
    }

    /// List every cluster pool as (ID, name) pairs in `rados_pool_list` order.
    pub fn pool_list(&self) -> Result<Vec<(i64, Vec<u8>)>, ContextError> {
        let list: PoolList = unsafe { self.symbols.get(b"rados_pool_list\0")? };
        let lookup: PoolLookup = unsafe { self.symbols.get(b"rados_pool_lookup\0")? };
        let cluster = unsafe { (self.owner.fns.get_cluster)(self.owner.metadata) };
        if cluster.is_null() {
            return Err(ContextError::InvalidInput);
        }
        let required = unsafe { (list)(cluster, ptr::null_mut(), 0) };
        if required < 0 {
            return Err(ContextError::Remote(required));
        }
        let required = usize::try_from(required).map_err(|_| ContextError::InvalidNamespace)?;
        if required < 2 {
            return Err(ContextError::InvalidNamespace);
        }
        let mut names = vec![0u8; required];
        let actual = unsafe { (list)(cluster, names.as_mut_ptr().cast(), names.len()) };
        if actual < 0 {
            return Err(ContextError::Remote(actual));
        }
        if usize::try_from(actual).ok() != Some(required) {
            return Err(ContextError::InvalidNamespace);
        }
        let mut pools = Vec::new();
        for name in pool_names(&names) {
            let c_name = CString::new(name).map_err(|_| ContextError::InvalidNamespace)?;
            let id = unsafe { (lookup)(cluster, c_name.as_ptr()) };
            if id < 0 {
                return Err(ContextError::Remote(id as i32));
            }
            pools.push((id, name.to_vec()));
        }
        Ok(pools)
    }

    /// Resolve a pool's base tier ID. A pool that is not a cache tier reports
    /// its own ID; a missing pool is `Remote(-ENOENT)`.
    pub fn pool_base_tier(&self, pool_id: i64) -> Result<i64, ContextError> {
        type BaseTier = unsafe extern "C" fn(*mut c_void, i64, *mut i64) -> i32;
        let base_tier: BaseTier = unsafe { self.symbols.get(b"rados_pool_get_base_tier\0")? };
        let cluster = unsafe { (self.owner.fns.get_cluster)(self.owner.metadata) };
        if cluster.is_null() {
            return Err(ContextError::InvalidInput);
        }
        let mut base = 0i64;
        let status = unsafe { (base_tier)(cluster, pool_id, &mut base) };
        if status < 0 {
            return Err(ContextError::Remote(status));
        }
        if status != 0 {
            return Err(ContextError::InvalidInput);
        }
        Ok(base)
    }
}

#[cfg(test)]
mod tests {
    use super::pool_names;

    #[test]
    fn name_iterator_yields_only_nonempty_fields() {
        let names: Vec<&[u8]> = pool_names(b"rbd\0data\0").collect();
        assert_eq!(names, vec![&b"rbd"[..], &b"data"[..]]);
        let single: Vec<&[u8]> = pool_names(b"rbd\0").collect();
        assert_eq!(single, vec![&b"rbd"[..]]);
        assert!(pool_names(b"").next().is_none());
    }
}

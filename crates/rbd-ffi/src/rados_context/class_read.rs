// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Exact synchronous class-call batches through the public librados C ABI.

use super::{ContextError, RadosContextPair, Symbols};
use opwire::OsdOp;
use rustyrados::{Access, CompoundRequest, RequestContext};
use rustyrbd::{QueryError, Versioned};
use std::{
    ffi::{CStr, CString, c_char, c_void},
    ptr,
};

type Create = unsafe extern "C" fn() -> *mut c_void;
type Release = unsafe extern "C" fn(*mut c_void);
type ExecUserBuf = unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *const c_char,
    *const c_char,
    usize,
    *mut c_char,
    usize,
    *mut usize,
    *mut i32,
);
type ExecAllocated = unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *const c_char,
    *const c_char,
    usize,
    *mut *mut c_char,
    *mut usize,
    *mut i32,
);
type BufferFree = unsafe extern "C" fn(*mut c_char);
type Operate = unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_char, i32) -> i32;
type LastVersion = unsafe extern "C" fn(*mut c_void) -> u64;

#[derive(Clone, Copy)]
pub(super) struct ReadFns {
    pub(super) create: Create,
    pub(super) release: Release,
    pub(super) exec_user_buf: ExecUserBuf,
    pub(super) exec_allocated: ExecAllocated,
    pub(super) buffer_free: BufferFree,
    pub(super) operate: Operate,
    pub(super) last_version: LastVersion,
}

impl ReadFns {
    pub(super) unsafe fn load(symbols: &Symbols) -> Result<Self, ContextError> {
        Ok(Self {
            create: unsafe { symbols.get(b"rados_create_read_op\0")? },
            release: unsafe { symbols.get(b"rados_release_read_op\0")? },
            exec_user_buf: unsafe { symbols.get(b"rados_read_op_exec_user_buf\0")? },
            exec_allocated: unsafe { symbols.get(b"rados_read_op_exec\0")? },
            buffer_free: unsafe { symbols.get(b"rados_buffer_free\0")? },
            operate: unsafe { symbols.get(b"rados_read_op_operate\0")? },
            last_version: unsafe { symbols.get(b"rados_get_last_version\0")? },
        })
    }
}

struct ReadOp {
    handle: *mut c_void,
    release: Release,
}

impl ReadOp {
    fn new(fns: ReadFns) -> Result<Self, ClassReadError> {
        let handle = unsafe { (fns.create)() };
        if handle.is_null() {
            return Err(ClassReadError::Allocation);
        }
        Ok(Self {
            handle,
            release: fns.release,
        })
    }
}

impl Drop for ReadOp {
    fn drop(&mut self) {
        unsafe { (self.release)(self.handle) }
    }
}

/// Local translation, RADOS status, or exact output validation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClassReadError {
    Query(QueryError),
    InvalidRequest,
    InvalidReply,
    Remote(i32),
    Allocation,
}

impl From<QueryError> for ClassReadError {
    fn from(error: QueryError) -> Self {
        Self::Query(error)
    }
}

impl std::fmt::Display for ClassReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Query(error) => std::fmt::Display::fmt(error, f),
            Self::InvalidRequest => f.write_str("invalid RBD metadata C read request"),
            Self::InvalidReply => f.write_str("invalid RBD metadata C read reply"),
            Self::Remote(error) => write!(f, "RBD metadata C read failed with {error}"),
            Self::Allocation => f.write_str("cannot allocate RBD metadata C read operation"),
        }
    }
}

impl std::error::Error for ClassReadError {}

#[cfg(feature = "experimental-open")]
impl ClassReadError {
    /// Map a class-read failure to its public errno without a libc import.
    pub(crate) fn errno(self) -> i32 {
        match self {
            Self::Query(QueryError::Remote(status)) => status,
            Self::Query(
                QueryError::InvalidTarget
                | QueryError::InvalidImageId
                | QueryError::InvalidImageName
                | QueryError::InvalidSnapshot
                | QueryError::InvalidOutputLimit,
            ) => -libc::EINVAL,
            Self::Query(_) => -libc::EIO,
            Self::Remote(status) => status,
            Self::InvalidRequest => -libc::EINVAL,
            Self::Allocation => -libc::ENOMEM,
            Self::InvalidReply => -libc::EIO,
        }
    }
}

fn validate_request(
    pool: i64,
    namespace: &[u8],
    request: &CompoundRequest,
    capacities: &[usize],
) -> Result<CString, ClassReadError> {
    let object = validate_common(pool, namespace, request)?;
    let total = capacities
        .iter()
        .try_fold(0usize, |sum, &cap| sum.checked_add(cap))
        .ok_or(ClassReadError::InvalidRequest)?;
    if request.operations.len() != capacities.len() || total != request.max_output_bytes as usize {
        return Err(ClassReadError::InvalidRequest);
    }
    Ok(object)
}

fn validate_common(
    pool: i64,
    namespace: &[u8],
    request: &CompoundRequest,
) -> Result<CString, ClassReadError> {
    if request.target.pool != pool
        || request.target.namespace != namespace
        || !request.target.locator.is_empty()
        || request.access != Access::Read
        || request.context != RequestContext::default()
        || request.operations.is_empty()
        || request
            .operations
            .iter()
            .any(|operation| operation.cls_call().is_err())
    {
        return Err(ClassReadError::InvalidRequest);
    }
    CString::new(request.target.object.as_slice()).map_err(|_| ClassReadError::InvalidRequest)
}

struct AllocatedOutputs {
    pointers: Vec<*mut c_char>,
    lengths: Vec<usize>,
    free: BufferFree,
}

impl AllocatedOutputs {
    fn new(count: usize, free: BufferFree) -> Self {
        Self {
            pointers: vec![ptr::null_mut(); count],
            lengths: vec![0; count],
            free,
        }
    }
}

impl Drop for AllocatedOutputs {
    fn drop(&mut self) {
        for &pointer in &self.pointers {
            if !pointer.is_null() {
                unsafe { (self.free)(pointer) };
            }
        }
    }
}

fn execute(
    fns: ReadFns,
    metadata: *mut c_void,
    pool: i64,
    namespace: &[u8],
    request: CompoundRequest,
    capacities: &[usize],
) -> Result<Versioned<Vec<OsdOp>>, ClassReadError> {
    let object = validate_request(pool, namespace, &request, capacities)?;
    let mut outputs = Vec::with_capacity(capacities.len());
    for &capacity in capacities {
        let mut output = Vec::new();
        output
            .try_reserve_exact(capacity)
            .map_err(|_| ClassReadError::Allocation)?;
        output.resize(capacity, 0);
        outputs.push(output);
    }
    let mut used = vec![0usize; capacities.len()];
    let mut rvals = vec![0i32; capacities.len()];
    let builder = ReadOp::new(fns)?;
    let mut names = Vec::with_capacity(capacities.len());
    for (i, operation) in request.operations.iter().enumerate() {
        let call = operation
            .cls_call()
            .map_err(|_| ClassReadError::InvalidRequest)?;
        names.push((
            CString::new(call.class).map_err(|_| ClassReadError::InvalidRequest)?,
            CString::new(call.method).map_err(|_| ClassReadError::InvalidRequest)?,
        ));
        let (class, method) = names.last().ok_or(ClassReadError::InvalidRequest)?;
        let input = if call.input.is_empty() {
            ptr::null()
        } else {
            call.input.as_ptr().cast()
        };
        unsafe {
            (fns.exec_user_buf)(
                builder.handle,
                class.as_ptr(),
                method.as_ptr(),
                input,
                call.input.len(),
                outputs[i].as_mut_ptr().cast(),
                outputs[i].len(),
                &mut used[i],
                &mut rvals[i],
            )
        };
    }
    let result = unsafe { (fns.operate)(builder.handle, metadata, object.as_ptr(), 0) };
    if result < 0 {
        return Err(ClassReadError::Remote(result));
    }
    if result != 0 {
        return Err(ClassReadError::InvalidReply);
    }
    let user_version = unsafe { (fns.last_version)(metadata) };
    let mut replies = Vec::with_capacity(request.operations.len());
    for ((operation, mut output), (used, rval)) in request
        .operations
        .into_iter()
        .zip(outputs)
        .zip(used.into_iter().zip(rvals))
    {
        if rval < 0 {
            return Err(ClassReadError::Remote(rval));
        }
        if rval != 0 || used > output.len() {
            return Err(ClassReadError::InvalidReply);
        }
        output.truncate(used);
        let mut reply = operation.echo();
        reply.outdata = output.into();
        replies.push(reply);
    }
    Ok(Versioned {
        value: replies,
        user_version,
    })
}

fn execute_allocated(
    fns: ReadFns,
    metadata: *mut c_void,
    pool: i64,
    namespace: &[u8],
    request: CompoundRequest,
    capacities: Option<&[usize]>,
) -> Result<Versioned<Vec<OsdOp>>, ClassReadError> {
    let object = match capacities {
        Some(capacities) => validate_request(pool, namespace, &request, capacities)?,
        None if request.max_output_bytes == u32::MAX => validate_common(pool, namespace, &request)?,
        None => return Err(ClassReadError::InvalidRequest),
    };
    let count = request.operations.len();
    // These slots must stay at stable addresses until synchronous operate returns.
    // The guard also frees outputs published before a later class call fails.
    let mut outputs = AllocatedOutputs::new(count, fns.buffer_free);
    let mut rvals = vec![0i32; count];
    let builder = ReadOp::new(fns)?;
    let mut names = Vec::with_capacity(count);
    for (i, operation) in request.operations.iter().enumerate() {
        let call = operation
            .cls_call()
            .map_err(|_| ClassReadError::InvalidRequest)?;
        names.push((
            CString::new(call.class).map_err(|_| ClassReadError::InvalidRequest)?,
            CString::new(call.method).map_err(|_| ClassReadError::InvalidRequest)?,
        ));
        let (class, method) = names.last().ok_or(ClassReadError::InvalidRequest)?;
        let input = if call.input.is_empty() {
            ptr::null()
        } else {
            call.input.as_ptr().cast()
        };
        unsafe {
            (fns.exec_allocated)(
                builder.handle,
                class.as_ptr(),
                method.as_ptr(),
                input,
                call.input.len(),
                &mut outputs.pointers[i],
                &mut outputs.lengths[i],
                &mut rvals[i],
            )
        };
    }
    let result = unsafe { (fns.operate)(builder.handle, metadata, object.as_ptr(), 0) };
    if result < 0 {
        return Err(ClassReadError::Remote(result));
    }
    if result != 0 {
        return Err(ClassReadError::InvalidReply);
    }
    let user_version = unsafe { (fns.last_version)(metadata) };
    drop(builder);
    let mut replies = Vec::with_capacity(request.operations.len());
    let mut total = 0usize;
    for (i, mut operation) in request.operations.into_iter().enumerate() {
        if rvals[i] < 0 {
            return Err(ClassReadError::Remote(rvals[i]));
        }
        let len = outputs.lengths[i];
        let pointer = outputs.pointers[i];
        total = total.checked_add(len).ok_or(ClassReadError::InvalidReply)?;
        if rvals[i] != 0
            || total > request.max_output_bytes as usize
            || capacities.is_some_and(|limits| len > limits[i])
            || (len != 0 && pointer.is_null())
        {
            return Err(ClassReadError::InvalidReply);
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(len)
            .map_err(|_| ClassReadError::Allocation)?;
        if len != 0 {
            bytes.extend_from_slice(unsafe { std::slice::from_raw_parts(pointer.cast(), len) });
        }
        operation.outdata = bytes.into();
        replies.push(operation);
    }
    Ok(Versioned {
        value: replies,
        user_version,
    })
}

impl RadosContextPair {
    /// Read a bounded metadata OMAP page, retaining the server's continuation
    /// bit even when a byte cap returns fewer than `maximum` entries.
    #[cfg(feature = "experimental-write")]
    pub(crate) fn metadata_omap_page(
        &self,
        object: &CStr,
        after: &CStr,
        prefix: &CStr,
        maximum: u64,
    ) -> Result<(super::DirectoryEntries, bool), i32> {
        type Page = unsafe extern "C" fn(
            *mut c_void,
            *const c_char,
            *const c_char,
            u64,
            *mut *mut c_void,
            *mut u8,
            *mut i32,
        );
        type Next = unsafe extern "C" fn(
            *mut c_void,
            *mut *mut c_char,
            *mut *mut c_char,
            *mut usize,
            *mut usize,
        ) -> i32;
        let page: Page = unsafe { self.symbols.get(b"rados_read_op_omap_get_vals2\0") }
            .map_err(|_| -libc::ENOSYS)?;
        let next: Next =
            unsafe { self.symbols.get(b"rados_omap_get_next2\0") }.map_err(|_| -libc::ENOSYS)?;
        let end: Release =
            unsafe { self.symbols.get(b"rados_omap_get_end\0") }.map_err(|_| -libc::ENOSYS)?;
        let op = ReadOp::new(self.read_fns).map_err(|_| -libc::ENOMEM)?;
        let mut iterator = ptr::null_mut();
        let mut more = 0;
        let mut result = 0;
        unsafe {
            page(
                op.handle,
                after.as_ptr(),
                prefix.as_ptr(),
                maximum,
                &mut iterator,
                &mut more,
                &mut result,
            )
        };
        let status =
            unsafe { (self.read_fns.operate)(op.handle, self.owner.metadata, object.as_ptr(), 0) };
        // Iterators belong to the caller even when submission/suboperation fails.
        struct IteratorGuard {
            handle: *mut c_void,
            end: Release,
        }
        impl Drop for IteratorGuard {
            fn drop(&mut self) {
                if !self.handle.is_null() {
                    unsafe { (self.end)(self.handle) }
                }
            }
        }
        let iterator = IteratorGuard {
            handle: iterator,
            end,
        };
        if status != 0 {
            return Err(status);
        }
        if result != 0 {
            return Err(result);
        }
        if iterator.handle.is_null() || more > 1 {
            return Err(-libc::EBADMSG);
        }
        let mut entries = Vec::new();
        loop {
            let mut key = ptr::null_mut();
            let mut value = ptr::null_mut();
            let mut key_len = 0;
            let mut value_len = 0;
            let status = unsafe {
                next(
                    iterator.handle,
                    &mut key,
                    &mut value,
                    &mut key_len,
                    &mut value_len,
                )
            };
            if status != 0 {
                return Err(status);
            }
            if key.is_null() {
                if key_len != 0 || value_len != 0 {
                    return Err(-libc::EBADMSG);
                }
                break;
            }
            if entries.len() as u64 >= maximum
                || (value.is_null() && value_len != 0)
                || key_len > isize::MAX as usize
                || value_len > isize::MAX as usize
            {
                return Err(-libc::EBADMSG);
            }
            let key = unsafe { std::slice::from_raw_parts(key.cast::<u8>(), key_len) }.to_vec();
            let value = if value_len == 0 {
                Vec::new()
            } else {
                unsafe { std::slice::from_raw_parts(value.cast::<u8>(), value_len) }.to_vec()
            };
            entries.push((key, value));
        }
        Ok((entries, more != 0))
    }

    /// Execute one read-only class method on an image header and copy its
    /// allocated result before returning it to the caller.
    pub fn read_header_class(
        &mut self,
        image_id: &[u8],
        method: &CStr,
        input: &[u8],
    ) -> Result<Vec<u8>, ClassReadError> {
        self.read_header_class_in(image_id, c"rbd", method, input)
    }

    /// Read one named class on the image header through the owned ioctx.
    pub fn read_header_class_in(
        &mut self,
        image_id: &[u8],
        class: &CStr,
        method: &CStr,
        input: &[u8],
    ) -> Result<Vec<u8>, ClassReadError> {
        let mut object = b"rbd_header.".to_vec();
        object.extend_from_slice(image_id);
        let object = CString::new(object).map_err(|_| ClassReadError::InvalidRequest)?;
        self.read_class_on_io(self.owner.metadata, &object, class, method, input)
    }

    /// Execute one read-only class method on an arbitrary object in this
    /// context's metadata pool and namespace.
    pub fn read_class_object_in(
        &self,
        object: &CStr,
        class: &CStr,
        method: &CStr,
        input: &[u8],
    ) -> Result<Vec<u8>, ClassReadError> {
        self.read_class_on_io(self.owner.metadata, object, class, method, input)
    }

    /// Like [`Self::read_class_object_in`] but retain the object user version
    /// alongside the payload. Used by the format-1 refresh to join the
    /// `snap_list` reply to the header object's version.
    pub fn read_class_object_versioned(
        &self,
        object: &CStr,
        class: &CStr,
        method: &CStr,
        input: &[u8],
    ) -> Result<Versioned<Vec<u8>>, ClassReadError> {
        self.read_class_on_io_versioned(self.owner.metadata, object, class, method, input)
    }

    /// Capture payload and object version together for a conditional mutation.
    #[cfg(feature = "experimental-write")]
    pub(crate) fn read_metadata_class_versioned(
        &self,
        object: &CStr,
        class: &CStr,
        method: &CStr,
        input: &[u8],
    ) -> Result<Versioned<Vec<u8>>, ClassReadError> {
        self.read_class_on_io_versioned(self.owner.metadata, object, class, method, input)
    }

    /// Capture the current user version even when the class payload is corrupt.
    #[cfg(feature = "experimental-write")]
    pub(crate) fn metadata_object_version(&self, object: &CStr) -> Result<u64, ClassReadError> {
        let mut size = 0;
        let mut modified = 0;
        let status = unsafe {
            (self.owner.fns.stat)(
                self.owner.metadata,
                object.as_ptr(),
                &mut size,
                &mut modified,
            )
        };
        if status != 0 {
            return Err(ClassReadError::Remote(status));
        }
        Ok(self.metadata_last_version())
    }

    #[cfg(feature = "experimental-write")]
    pub(crate) fn metadata_last_version(&self) -> u64 {
        unsafe { (self.read_fns.last_version)(self.owner.metadata) }
    }

    /// Load the allocation map through Ceph's class method on the image's
    /// metadata pool. The caller validates the returned BitVector payload.
    pub fn read_object_map(&self, image_id: &[u8]) -> Result<Vec<u8>, ClassReadError> {
        self.read_object_map_class_in(image_id, c"rbd", c"object_map_load", &[])
    }

    /// Read one named class on the image's head object-map object.
    pub fn read_object_map_class_in(
        &self,
        image_id: &[u8],
        class: &CStr,
        method: &CStr,
        input: &[u8],
    ) -> Result<Vec<u8>, ClassReadError> {
        let mut object = b"rbd_object_map.".to_vec();
        object.extend_from_slice(image_id);
        let object = CString::new(object).map_err(|_| ClassReadError::InvalidRequest)?;
        self.read_class_on_io(self.owner.metadata, &object, class, method, input)
    }

    fn read_class_on_io(
        &self,
        io: *mut c_void,
        object: &CStr,
        class: &CStr,
        method: &CStr,
        input: &[u8],
    ) -> Result<Vec<u8>, ClassReadError> {
        self.read_class_on_io_versioned(io, object, class, method, input)
            .map(|reply| reply.value)
    }

    fn read_class_on_io_versioned(
        &self,
        io: *mut c_void,
        object: &CStr,
        class: &CStr,
        method: &CStr,
        input: &[u8],
    ) -> Result<Versioned<Vec<u8>>, ClassReadError> {
        let builder = ReadOp::new(self.read_fns)?;
        let mut outputs = AllocatedOutputs::new(1, self.read_fns.buffer_free);
        let mut rval = 0;
        unsafe {
            (self.read_fns.exec_allocated)(
                builder.handle,
                class.as_ptr(),
                method.as_ptr(),
                if input.is_empty() {
                    ptr::null()
                } else {
                    input.as_ptr().cast()
                },
                input.len(),
                &mut outputs.pointers[0],
                &mut outputs.lengths[0],
                &mut rval,
            );
        }
        let status = unsafe { (self.read_fns.operate)(builder.handle, io, object.as_ptr(), 0) };
        let user_version = unsafe { (self.read_fns.last_version)(io) };
        if status < 0 {
            return Err(ClassReadError::Remote(status));
        }
        if status != 0 {
            return Err(ClassReadError::InvalidReply);
        }
        if rval < 0 {
            return Err(ClassReadError::Remote(rval));
        }
        if rval != 0 {
            return Err(ClassReadError::InvalidReply);
        }
        let length = outputs.lengths[0];
        if outputs.pointers[0].is_null() {
            if length != 0 {
                return Err(ClassReadError::InvalidReply);
            }
            return Ok(Versioned {
                value: Vec::new(),
                user_version,
            });
        }
        let mut value = Vec::new();
        value
            .try_reserve_exact(length)
            .map_err(|_| ClassReadError::Allocation)?;
        value.extend_from_slice(unsafe {
            std::slice::from_raw_parts(outputs.pointers[0].cast::<u8>(), length)
        });
        Ok(Versioned {
            value,
            user_version,
        })
    }

    /// Probe v1 child records in every pool before dropping protection.
    /// A failed pool list or probe must never be treated as an empty child set.
    #[cfg(feature = "experimental-write")]
    pub fn has_v1_clone_children(
        &self,
        image_id: &[u8],
        snap_id: u64,
    ) -> Result<bool, ClassReadError> {
        let cluster = unsafe { (self.owner.fns.get_cluster)(self.owner.metadata) };
        if cluster.is_null() {
            return Err(ClassReadError::InvalidRequest);
        }
        let required = unsafe { (self.owner.fns.pool_list)(cluster, ptr::null_mut(), 0) };
        if required < 0 {
            return Err(ClassReadError::Remote(required));
        }
        let required = usize::try_from(required).map_err(|_| ClassReadError::InvalidReply)?;
        if required == 0 {
            return Err(ClassReadError::InvalidReply);
        }
        let mut names = vec![0u8; required];
        let actual =
            unsafe { (self.owner.fns.pool_list)(cluster, names.as_mut_ptr().cast(), names.len()) };
        if actual < 0 {
            return Err(ClassReadError::Remote(actual));
        }
        if usize::try_from(actual).ok() != Some(required) || !names.ends_with(&[0, 0]) {
            return Err(ClassReadError::InvalidReply);
        }
        let namespace = CString::new(self.owner.namespace.as_slice())
            .map_err(|_| ClassReadError::InvalidRequest)?;
        let mut input = Vec::with_capacity(8 + 4 + image_id.len() + 8);
        input.extend_from_slice(&self.owner.pool.to_le_bytes());
        let length = u32::try_from(image_id.len()).map_err(|_| ClassReadError::InvalidRequest)?;
        input.extend_from_slice(&length.to_le_bytes());
        input.extend_from_slice(image_id);
        input.extend_from_slice(&snap_id.to_le_bytes());
        for name in names[..names.len() - 2].split(|byte| *byte == 0) {
            let name = CString::new(name).map_err(|_| ClassReadError::InvalidReply)?;
            if name.as_bytes().is_empty() {
                return Err(ClassReadError::InvalidReply);
            }
            let pool = unsafe { (self.owner.fns.pool_lookup)(cluster, name.as_ptr()) };
            if pool < 0 {
                return Err(ClassReadError::Remote(pool as i32));
            }
            let mut io = ptr::null_mut();
            let status = unsafe { (self.owner.fns.create2)(cluster, pool, &mut io) };
            if status != 0 || io.is_null() {
                if !io.is_null() {
                    unsafe { (self.owner.fns.destroy)(io) };
                }
                return Err(if status < 0 {
                    ClassReadError::Remote(status)
                } else {
                    ClassReadError::InvalidReply
                });
            }
            unsafe { (self.owner.fns.set_namespace)(io, namespace.as_ptr()) };
            let result =
                self.read_class_on_io(io, c"rbd_children", c"rbd", c"get_children", &input);
            unsafe { (self.owner.fns.destroy)(io) };
            match result {
                Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => continue,
                Err(error) => return Err(error),
                Ok(reply) => {
                    let Some(bytes) = reply.get(..4) else {
                        return Err(ClassReadError::InvalidReply);
                    };
                    let count = u32::from_le_bytes(
                        bytes.try_into().map_err(|_| ClassReadError::InvalidReply)?,
                    );
                    if count != 0 {
                        return Ok(true);
                    }
                    if reply.len() != 4 {
                        return Err(ClassReadError::InvalidReply);
                    }
                }
            }
        }
        Ok(false)
    }

    /// Execute one native read-only class compound on the owned metadata
    /// ioctx. The caller must decode the reply with the matching query family.
    pub(super) fn execute_class_read(
        &mut self,
        request: CompoundRequest,
        capacities: &[usize],
    ) -> Result<Versioned<Vec<OsdOp>>, ClassReadError> {
        execute(
            self.read_fns,
            self.owner.metadata,
            self.owner.pool,
            &self.owner.namespace,
            request,
            capacities,
        )
    }

    /// Execute a bounded class batch whose individual outputs are allocated
    /// by librados; all provider storage is freed before returning.
    pub(super) fn execute_allocated_class_read(
        &mut self,
        request: CompoundRequest,
    ) -> Result<Versioned<Vec<OsdOp>>, ClassReadError> {
        execute_allocated(
            self.read_fns,
            self.owner.metadata,
            self.owner.pool,
            &self.owner.namespace,
            request,
            None,
        )
    }

    /// Resolve an image name to an ID through the owned metadata ioctx.
    /// The ID alone is not an open image.
    pub fn observe_image_id(
        &mut self,
        image_name: &[u8],
    ) -> Result<Versioned<Vec<u8>>, ClassReadError> {
        let query =
            rustyrbd::image_id_query(self.owner.pool, self.owner.namespace.clone(), image_name)?;
        let reply = self.execute_class_read(query, &[rustyrbd::IMAGE_ID_REPLY_CAPACITY])?;
        Ok(Versioned {
            value: rustyrbd::decode_image_id_query(0, reply.value)?,
            user_version: reply.user_version,
        })
    }

    /// Resolve an ID through the directory rather than trusting the caller's
    /// selector as an image name.
    pub fn observe_image_name(
        &mut self,
        image_id: &[u8],
    ) -> Result<Versioned<Vec<u8>>, ClassReadError> {
        let query =
            rustyrbd::image_name_query(self.owner.pool, self.owner.namespace.clone(), image_id)?;
        let reply = self.execute_class_read(query, &[rustyrbd::IMAGE_NAME_REPLY_CAPACITY])?;
        Ok(Versioned {
            value: rustyrbd::decode_image_name_query(0, reply.value)?,
            user_version: reply.user_version,
        })
    }

    /// Resolve an existing ID before reading its header. Only a missing
    /// directory entry permits the pinned trash-name fallback.
    #[cfg(feature = "experimental-open")]
    pub(crate) fn resolve_open_image_name(
        &mut self,
        image_id: &[u8],
    ) -> Result<Vec<u8>, ClassReadError> {
        match self.observe_image_name(image_id) {
            Ok(name) => return Ok(name.value),
            Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => {}
            Err(error) => return Err(error),
        }
        let length = u32::try_from(image_id.len())
            .map_err(|_| ClassReadError::Query(QueryError::InvalidImageId))?;
        let mut input = Vec::with_capacity(4 + image_id.len());
        input.extend_from_slice(&length.to_le_bytes());
        input.extend_from_slice(image_id);
        let reply = match self.read_class_object_in(c"rbd_trash", c"rbd", c"trash_get", &input) {
            Ok(reply) => reply,
            Err(ClassReadError::Remote(status)) if status == -libc::EOPNOTSUPP => {
                return Err(ClassReadError::Remote(-libc::ENOENT));
            }
            Err(error) => return Err(error),
        };
        rustyrbd::decode_trash_get_reply(&reply)
            .map(|(name, _, _, _)| name)
            .map_err(|_| ClassReadError::InvalidReply)
    }

    /// Capture the three header timestamps through one bounded class batch.
    pub fn observe_image_timestamps(
        &mut self,
        image_id: &[u8],
    ) -> Result<Versioned<rustyrbd::ImageTimestamps>, ClassReadError> {
        let query = rustyrbd::image_timestamps_query(
            self.owner.pool,
            self.owner.namespace.clone(),
            image_id,
        )?;
        let reply = self.execute_class_read(query, &rustyrbd::IMAGE_TIMESTAMP_REPLY_CAPACITIES)?;
        Ok(Versioned {
            value: rustyrbd::decode_image_timestamps_query(0, reply.value)?,
            user_version: reply.user_version,
        })
    }

    /// Observe one header version using the same class-read bridge.
    /// This is not an opened image or a watch grant.
    pub fn observe_header(
        &mut self,
        image_id: &[u8],
        read_only: bool,
    ) -> Result<Versioned<rustyrbd::ImageHeader>, ClassReadError> {
        let query = rustyrbd::header_query(
            self.owner.pool,
            self.owner.namespace.clone(),
            image_id,
            read_only,
        )?;
        let reply = self.execute_class_read(query, &rustyrbd::HEADER_REPLY_CAPACITIES)?;
        Ok(Versioned {
            value: rustyrbd::decode_header_query(0, reply.value)?,
            user_version: reply.user_version,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::{Cell, RefCell};
    use std::ffi::CStr;
    #[cfg(feature = "experimental-open")]
    use std::ffi::c_int;
    use std::sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    unsafe extern "C" {
        fn malloc(size: usize) -> *mut c_void;
        fn free(pointer: *mut c_void);
    }
    static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
    static FREES: AtomicUsize = AtomicUsize::new(0);
    static ALLOCATION_TEST_LOCK: Mutex<()> = Mutex::new(());
    thread_local! {
        static TEST_IMAGE_SIZE: Cell<u64> = const { Cell::new(4096) };
        static TEST_MANUAL_LOCK_FEATURES: Cell<u64> = const { Cell::new(0) };
        static TEST_SNAPSHOT_SIZE: Cell<Option<u64>> = const { Cell::new(None) };
        static TEST_IMAGE_RAW: RefCell<Option<Vec<u8>>> = const { RefCell::new(None) };
        /// Versions of the next `rbd_header.image1` operations; empty = 37.
        static TEST_HEADER_VERSIONS: RefCell<std::collections::VecDeque<u64>> =
            const { RefCell::new(std::collections::VecDeque::new()) };
        static TEST_LAST_VERSION: Cell<u64> = const { Cell::new(37) };
    }

    struct FakeCall {
        class: Vec<u8>,
        method: Vec<u8>,
        input: Vec<u8>,
        output: *mut c_char,
        capacity: usize,
        used: *mut usize,
        rval: *mut i32,
        allocated: bool,
    }

    unsafe extern "C" fn create() -> *mut c_void {
        Box::into_raw(Box::new(Vec::<FakeCall>::new())).cast()
    }
    unsafe extern "C" fn release(handle: *mut c_void) {
        unsafe { drop(Box::from_raw(handle.cast::<Vec<FakeCall>>())) };
    }
    unsafe extern "C" fn exec_user_buf(
        handle: *mut c_void,
        class: *const c_char,
        method: *const c_char,
        input: *const c_char,
        length: usize,
        output: *mut c_char,
        capacity: usize,
        used: *mut usize,
        rval: *mut i32,
    ) {
        let input = if length == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(input.cast(), length) }
        };
        unsafe { &mut *handle.cast::<Vec<FakeCall>>() }.push(FakeCall {
            class: unsafe { CStr::from_ptr(class) }.to_bytes().to_vec(),
            method: unsafe { CStr::from_ptr(method) }.to_bytes().to_vec(),
            input: input.to_vec(),
            output,
            capacity,
            used,
            rval,
            allocated: false,
        });
    }
    unsafe extern "C" fn exec_allocated(
        handle: *mut c_void,
        class: *const c_char,
        method: *const c_char,
        input: *const c_char,
        length: usize,
        output: *mut *mut c_char,
        used: *mut usize,
        rval: *mut i32,
    ) {
        unsafe {
            exec_user_buf(
                handle,
                class,
                method,
                input,
                length,
                output.cast(),
                usize::MAX,
                used,
                rval,
            )
        };
        unsafe { &mut *handle.cast::<Vec<FakeCall>>() }
            .last_mut()
            .unwrap()
            .allocated = true;
    }
    unsafe extern "C" fn buffer_free(pointer: *mut c_char) {
        unsafe { free(pointer.cast()) };
        FREES.fetch_add(1, Ordering::SeqCst);
    }
    fn header_outputs() -> [Vec<u8>; 4] {
        let mut size = vec![22];
        size.extend_from_slice(&TEST_IMAGE_SIZE.with(Cell::get).to_le_bytes());
        let mut features = 0u64.to_le_bytes().to_vec();
        features.extend_from_slice(&0u64.to_le_bytes());
        let mut prefix = 8u32.to_le_bytes().to_vec();
        prefix.extend_from_slice(b"data.img");
        [size, features, prefix, (-1i64).to_le_bytes().to_vec()]
    }
    fn snapshot_info_output() -> Vec<u8> {
        let mut bytes =
            include_bytes!("../../../../testdata/cls/dencoder/SnapshotInfo/1.bin").to_vec();
        if let Some(size) = TEST_SNAPSHOT_SIZE.with(Cell::get) {
            // In the checked dencoder vector image_size follows its framed
            // user namespace and the five-byte name "snap1".
            assert_eq!(u64::from_le_bytes(bytes[33..41].try_into().unwrap()), 123);
            bytes[33..41].copy_from_slice(&size.to_le_bytes());
        }
        bytes
    }
    fn envelope(body: &[u8]) -> Vec<u8> {
        let mut value = vec![1, 1];
        value.extend_from_slice(&(body.len() as u32).to_le_bytes());
        value.extend_from_slice(body);
        value
    }
    fn refresh_outputs() -> Vec<Vec<u8>> {
        let mut parent = (-1i64).to_le_bytes().to_vec();
        parent.extend_from_slice(&0u32.to_le_bytes());
        parent.extend_from_slice(&0u32.to_le_bytes());
        parent.extend_from_slice(&opwire::NOSNAP.to_le_bytes());
        let mut group = (-1i64).to_le_bytes().to_vec();
        group.extend_from_slice(&0u32.to_le_bytes());
        let mut snapcontext = 1u64.to_le_bytes().to_vec();
        snapcontext.extend_from_slice(&1u32.to_le_bytes());
        snapcontext.extend_from_slice(&1u64.to_le_bytes());
        vec![
            0u64.to_le_bytes().to_vec(),
            snapcontext,
            envelope(&parent),
            vec![0],
            envelope(&group),
        ]
    }

    /// A 131-byte format-1 header: order 22, size 4096, one snapshot `s1`
    /// (id 3, size 1000), block prefix `rb.1.1.1`.
    #[cfg(feature = "experimental-open")]
    fn legacy_header_bytes() -> Vec<u8> {
        let mut bytes = vec![0u8; rustyrbd::LEGACY_HEADER_FIXED_BYTES];
        bytes[..34].copy_from_slice(rustyrbd::RBD_HEADER_TEXT);
        bytes[40..48].copy_from_slice(b"rb.1.1.1");
        bytes[76] = 22;
        bytes[80..88].copy_from_slice(&4096u64.to_le_bytes());
        bytes[88..96].copy_from_slice(&3u64.to_le_bytes());
        bytes[96..100].copy_from_slice(&1u32.to_le_bytes());
        bytes[104..112].copy_from_slice(&3u64.to_le_bytes());
        // One snapshot record {id u64, image_size u64}, then the NUL-terminated name.
        bytes.extend_from_slice(&3u64.to_le_bytes());
        bytes.extend_from_slice(&1000u64.to_le_bytes());
        bytes.extend_from_slice(b"s1\0");
        bytes
    }

    /// The `rbd.snap_list` reply for one snapshot `s1` (id 3, size 1000).
    fn legacy_snap_list_output() -> Vec<u8> {
        let mut reply = Vec::new();
        reply.extend_from_slice(&3u64.to_le_bytes());
        reply.extend_from_slice(&1u32.to_le_bytes());
        reply.extend_from_slice(&3u64.to_le_bytes());
        reply.extend_from_slice(&1000u64.to_le_bytes());
        reply.extend_from_slice(&2u32.to_le_bytes());
        reply.extend_from_slice(b"s1");
        reply
    }
    #[rustfmt::skip]
    unsafe extern "C" fn operate(
        handle: *mut c_void,
        _: *mut c_void,
        object: *const c_char,
        flags: i32,
    ) -> i32 {
        let calls = unsafe { &mut *handle.cast::<Vec<FakeCall>>() };
        let object = unsafe { CStr::from_ptr(object) }.to_bytes();
        if flags != 0 || calls.iter().any(|call| call.class != b"rbd") {
            return -22;
        }
        let version = if object == b"rbd_header.image1" {
            TEST_HEADER_VERSIONS.with(|versions| versions.borrow_mut().pop_front())
        } else {
            None
        };
        TEST_LAST_VERSION.with(|last| last.set(version.unwrap_or(37)));
        let outputs: Vec<Vec<u8>> = if object == b"rbd_header.image1"
            && calls.len() == 4
            && calls[0].method == b"get_size"
        {
            let expected = [
                b"get_size".as_slice(),
                b"get_features",
                b"get_object_prefix",
                b"get_data_pool",
            ];
            if calls.len() != 4
                || calls
                    .iter()
                    .zip(expected)
                    .any(|(call, method)| call.method != method)
                || calls[0].input.as_slice() != opwire::NOSNAP.to_le_bytes()
                || calls[1].input != [opwire::NOSNAP.to_le_bytes().as_slice(), &[1]].concat()
                || !calls[2].input.is_empty()
                || !calls[3].input.is_empty()
            {
                return -22;
            }
            header_outputs().into()
        } else if object == b"rbd_header.image1"
            && calls.len() == 1
            && calls[0].method == b"get_features"
        {
            if calls[0].input != [opwire::NOSNAP.to_le_bytes().as_slice(), &[0]].concat() {
                return -22;
            }
            let features = TEST_MANUAL_LOCK_FEATURES.with(Cell::get);
            vec![[features.to_le_bytes(), features.to_le_bytes()].concat()]
        } else if object == b"rbd_header.image1"
            && calls.len() == 1
            && calls[0].method == b"snapshot_get"
        {
            if calls[0].input.as_slice() != 1u64.to_le_bytes() {
                return -22;
            }
            vec![snapshot_info_output()]
        } else if object == b"rbd_header.image1"
            && calls.len() == 3
            && calls[0].method == b"get_create_timestamp"
        {
            let expected = [
                b"get_create_timestamp".as_slice(),
                b"get_access_timestamp",
                b"get_modify_timestamp",
            ];
            if calls
                .iter()
                .zip(expected)
                .any(|(call, method)| call.method != method || !call.input.is_empty())
            {
                return -22;
            }
            [11u32, 12, 13]
                .into_iter()
                .map(|second| {
                    let mut bytes = second.to_le_bytes().to_vec();
                    bytes.extend_from_slice(&345u32.to_le_bytes());
                    bytes
                })
                .collect()
        } else if object == b"rbd_header.image1"
            && calls.len() == 4
            && calls[0].method == b"snapshot_get"
        {
            let expected = [
                b"snapshot_get".as_slice(),
                b"get_flags",
                b"parent_overlap_get",
                b"get_protection_status",
            ];
            if calls
                .iter()
                .zip(expected)
                .any(|(call, method)| call.method != method)
                || calls
                    .iter()
                    .any(|call| call.input.as_slice() != 1u64.to_le_bytes())
            {
                return -22;
            }
            vec![
                snapshot_info_output(),
                3u64.to_le_bytes().to_vec(),
                vec![0],
                vec![2],
            ]
        } else if object == b"rbd_header.image1" && calls.len() == 5 {
            let expected = [
                b"get_flags".as_slice(),
                b"get_snapcontext",
                b"parent_get",
                b"parent_overlap_get",
                b"image_group_get",
            ];
            if calls
                .iter()
                .zip(expected)
                .any(|(call, method)| call.method != method)
                || calls[0].input.as_slice() != opwire::NOSNAP.to_le_bytes()
                || !calls[1].input.is_empty()
                || !calls[2].input.is_empty()
                || calls[3].input.as_slice() != opwire::NOSNAP.to_le_bytes()
                || !calls[4].input.is_empty()
            {
                return -22;
            }
            refresh_outputs()
        } else if object == b"rbd_id.disk" {
            if calls.len() != 1 || calls[0].method != b"get_id" || !calls[0].input.is_empty() {
                return -22;
            }
            let mut id = 6u32.to_le_bytes().to_vec();
            id.extend_from_slice(b"image1");
            vec![id]
        } else if object == b"rbd_directory" {
            if calls.len() != 1
                || calls[0].method != b"dir_get_name"
                || calls[0].input != b"\x06\x00\x00\x00image1"
            {
                return -22;
            }
            vec![b"\x04\x00\x00\x00disk".to_vec()]
        } else if object == b"legacy.rbd"
            && calls.len() == 1
            && calls[0].method == b"snap_list"
        {
            if !calls[0].input.is_empty() {
                return -22;
            }
            vec![legacy_snap_list_output()]
        } else {
            return -2;
        };
        for (call, output) in calls.iter_mut().zip(outputs) {
            if !call.allocated && output.len() > call.capacity {
                return -34;
            }
            unsafe {
                if call.allocated {
                    let pointer = if output.is_empty() {
                        ptr::null_mut()
                    } else {
                        let pointer = malloc(output.len()).cast::<c_char>();
                        if pointer.is_null() {
                            return -12;
                        }
                        ALLOCATIONS.fetch_add(1, Ordering::SeqCst);
                        ptr::copy_nonoverlapping(output.as_ptr().cast(), pointer, output.len());
                        pointer
                    };
                    call.output.cast::<*mut c_char>().write(pointer);
                } else {
                    ptr::copy_nonoverlapping(output.as_ptr().cast(), call.output, output.len());
                }
                call.used.write(output.len());
                call.rval.write(0);
            }
        }
        0
    }
    unsafe extern "C" fn last_version(_: *mut c_void) -> u64 {
        TEST_LAST_VERSION.with(Cell::get)
    }
    fn fns() -> ReadFns {
        ReadFns {
            create,
            release,
            exec_user_buf,
            exec_allocated,
            buffer_free,
            operate,
            last_version,
        }
    }

    #[test]
    fn one_c_bridge_executes_name_and_header_queries() {
        let metadata = ptr::dangling_mut::<u8>().cast();
        let name = rustyrbd::image_id_query(7, b"ns".to_vec(), b"disk").unwrap();
        let id = execute(
            fns(),
            metadata,
            7,
            b"ns",
            name,
            &[rustyrbd::IMAGE_ID_REPLY_CAPACITY],
        )
        .unwrap();
        assert_eq!(
            rustyrbd::decode_image_id_query(0, id.value).unwrap(),
            b"image1"
        );
        let reverse = rustyrbd::image_name_query(7, b"ns".to_vec(), b"image1").unwrap();
        let name = execute(
            fns(),
            metadata,
            7,
            b"ns",
            reverse,
            &[rustyrbd::IMAGE_NAME_REPLY_CAPACITY],
        )
        .unwrap();
        assert_eq!(
            rustyrbd::decode_image_name_query(0, name.value).unwrap(),
            b"disk"
        );
        let header = rustyrbd::header_query(7, b"ns".to_vec(), b"image1", true).unwrap();
        let reply = execute(
            fns(),
            metadata,
            7,
            b"ns",
            header,
            &rustyrbd::HEADER_REPLY_CAPACITIES,
        )
        .unwrap();
        assert_eq!(reply.user_version, 37);
        let header = rustyrbd::Versioned {
            value: rustyrbd::decode_header_query(0, reply.value).unwrap(),
            user_version: reply.user_version,
        };
        assert_eq!(header.value.size, 4096);
    }

    #[test]
    fn wrong_pool_or_capacity_never_reaches_c_provider() {
        let query = rustyrbd::header_query(8, b"ns".to_vec(), b"image1", false).unwrap();
        assert_eq!(
            execute(
                fns(),
                ptr::dangling_mut::<u8>().cast(),
                7,
                b"ns",
                query,
                &rustyrbd::HEADER_REPLY_CAPACITIES
            )
            .unwrap_err(),
            ClassReadError::InvalidRequest
        );
        let query = rustyrbd::header_query(7, b"ns".to_vec(), b"image1", false).unwrap();
        assert_eq!(
            execute(
                fns(),
                ptr::dangling_mut::<u8>().cast(),
                7,
                b"ns",
                query,
                &[1, 2, 3, 4]
            )
            .unwrap_err(),
            ClassReadError::InvalidRequest
        );
    }

    #[test]
    fn allocated_class_results_are_copied_and_freed_on_success_and_rejection() {
        let _guard = ALLOCATION_TEST_LOCK.lock().unwrap();
        let before_allocations = ALLOCATIONS.load(Ordering::SeqCst);
        let before_frees = FREES.load(Ordering::SeqCst);
        let metadata = ptr::dangling_mut::<u8>().cast();
        let query = rustyrbd::header_query(7, b"ns".to_vec(), b"image1", true).unwrap();
        let reply = execute_allocated(
            fns(),
            metadata,
            7,
            b"ns",
            query,
            Some(&rustyrbd::HEADER_REPLY_CAPACITIES),
        )
        .unwrap();
        let header = rustyrbd::Versioned {
            value: rustyrbd::decode_header_query(0, reply.value).unwrap(),
            user_version: reply.user_version,
        };
        assert_eq!(header.value.size, 4096);
        let (query, receipt) =
            rustyrbd::head_refresh_query_allocated(header, 7, b"ns".to_vec(), b"image1").unwrap();
        assert_eq!(query.max_output_bytes, u32::MAX);
        let reply = execute_allocated(fns(), metadata, 7, b"ns", query, None).unwrap();
        let head = rustyrbd::decode_head_refresh_query(receipt, 0, reply.user_version, reply.value)
            .unwrap();
        let (query, receipt) =
            rustyrbd::snapshot_refresh_query_allocated(&head, 7, b"ns".to_vec(), b"image1", 1)
                .unwrap();
        assert_eq!(query.max_output_bytes, u32::MAX);
        let reply = execute_allocated(fns(), metadata, 7, b"ns", query, None).unwrap();
        let snapshot = rustyrbd::decode_snapshot_refresh_query(
            &head,
            receipt,
            0,
            reply.user_version,
            reply.value,
        )
        .unwrap();
        assert_eq!(snapshot.info().name, b"snap1");
        let mut query = rustyrbd::header_query(7, b"ns".to_vec(), b"image1", true).unwrap();
        let mut capacities = rustyrbd::HEADER_REPLY_CAPACITIES;
        capacities[1] = 1;
        query.max_output_bytes = capacities.iter().sum::<usize>() as u32;
        assert_eq!(
            execute_allocated(fns(), metadata, 7, b"ns", query, Some(&capacities)).unwrap_err(),
            ClassReadError::InvalidReply
        );
        assert_eq!(
            ALLOCATIONS.load(Ordering::SeqCst) - before_allocations,
            FREES.load(Ordering::SeqCst) - before_frees
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn v1_child_scan_uses_parent_namespace_in_each_pool() {
        use super::super::{ContextOwner, RadosFns};
        let _guard = ALLOCATION_TEST_LOCK.lock().unwrap();
        unsafe extern "C" fn pools(_: *mut c_void, out: *mut c_char, cap: usize) -> i32 {
            let names = b"pool\0\0";
            if cap != 0 {
                assert_eq!(cap, names.len());
                unsafe { ptr::copy_nonoverlapping(names.as_ptr().cast(), out, names.len()) };
            }
            names.len() as i32
        }
        unsafe extern "C" fn lookup(_: *mut c_void, name: *const c_char) -> i64 {
            assert_eq!(unsafe { CStr::from_ptr(name) }.to_bytes(), b"pool");
            7
        }
        unsafe extern "C" fn set_namespace(io: *mut c_void, name: *const c_char) {
            // The image namespace, or the metadata pool's default namespace
            // when the open reads the pool `rbd_info` overrides.
            assert!(matches!(
                unsafe { CStr::from_ptr(name) }.to_bytes(),
                b"ns" | b""
            ));
            unsafe { io.cast::<u8>().write(1) };
        }
        unsafe extern "C" fn children(
            op: *mut c_void,
            io: *mut c_void,
            object: *const c_char,
            _: i32,
        ) -> i32 {
            assert_eq!(
                unsafe { CStr::from_ptr(object) }.to_bytes(),
                b"rbd_children"
            );
            // The default namespace has no child index; the parent's namespace
            // does. Missing namespace selection must fail the safety assertion.
            if unsafe { io.cast::<u8>().read() } == 0 {
                return -libc::ENOENT;
            }
            let calls = unsafe { &mut *op.cast::<Vec<FakeCall>>() };
            assert_eq!(calls.len(), 1);
            assert_eq!(calls[0].method, b"get_children");
            let output = 1u32.to_le_bytes();
            let pointer = unsafe { malloc(output.len()).cast::<c_char>() };
            assert!(!pointer.is_null());
            ALLOCATIONS.fetch_add(1, Ordering::SeqCst);
            unsafe {
                ptr::copy_nonoverlapping(output.as_ptr().cast(), pointer, output.len());
                calls[0].output.cast::<*mut c_char>().write(pointer);
                calls[0].used.write(output.len());
                calls[0].rval.write(0);
            }
            0
        }
        let contexts = RadosContextPair {
            owner: ContextOwner {
                fns: RadosFns {
                    pool_list: pools,
                    pool_lookup: lookup,
                    set_namespace,
                    ..super::super::tests::fns()
                },
                metadata: ptr::null_mut(),
                data: ptr::null_mut(),
                pool: 7,
                data_pool: 7,
                namespace: b"ns".to_vec(),
            },
            read_fns: ReadFns {
                operate: children,
                ..fns()
            },
            symbols: super::super::Symbols,
            #[cfg(all(
                feature = "experimental-open",
                target_os = "linux",
                target_env = "gnu",
                target_pointer_width = "64"
            ))]
            sparse_provider: std::sync::Arc::default(),
        };
        assert_eq!(contexts.has_v1_clone_children(b"parent", 19), Ok(true));
    }

    #[cfg(all(target_os = "linux", feature = "experimental-open"))]
    #[test]
    fn read_only_c_handle_owns_contexts_and_exposes_captured_geometry() {
        let _guard = ALLOCATION_TEST_LOCK.lock().unwrap();
        use super::super::{ContextOwner, RadosFns};
        use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

        static DESTROYS: AtomicUsize = AtomicUsize::new(0);
        unsafe extern "C" fn cluster(_: *mut c_void) -> *mut c_void {
            ptr::dangling_mut::<u8>().cast()
        }
        unsafe extern "C" fn pool(_: *mut c_void) -> i64 {
            7
        }
        unsafe extern "C" fn namespace(_: *mut c_void, _: *mut c_char, _: u32) -> i32 {
            0
        }
        unsafe extern "C" fn create2(_: *mut c_void, _: i64, out: *mut *mut c_void) -> i32 {
            unsafe {
                out.write(Box::into_raw(Box::new(0u8)).cast());
            }
            0
        }
        unsafe extern "C" fn set_namespace(_: *mut c_void, _: *const c_char) {}
        unsafe extern "C" fn destroy(context: *mut c_void) {
            unsafe { drop(Box::from_raw(context.cast::<u8>())) };
            DESTROYS.fetch_add(1, Ordering::SeqCst);
        }
        unsafe extern "C" fn read(
            _: *mut c_void,
            object: *const c_char,
            buffer: *mut c_char,
            length: usize,
            offset: u64,
        ) -> i32 {
            let object = unsafe { CStr::from_ptr(object) }.to_bytes();
            // Format-1 header object and its (absent) data objects.
            if object == b"legacy.rbd" {
                let bytes = legacy_header_bytes();
                let start = offset as usize;
                if start >= bytes.len() {
                    return 0;
                }
                let count = (bytes.len() - start).min(length);
                unsafe {
                    ptr::copy_nonoverlapping(
                        bytes[start..start + count].as_ptr().cast(),
                        buffer,
                        count,
                    )
                };
                return count as i32;
            }
            if object.starts_with(b"rb.1.1.1.") {
                return -libc::ENOENT;
            }
            if let Some(count) = TEST_IMAGE_RAW.with(|raw| {
                let raw = raw.borrow();
                let raw = raw.as_ref()?;
                let Some(separator) = object.iter().rposition(|byte| *byte == b'.') else {
                    return Some(-libc::EINVAL);
                };
                let number = &object[separator + 1..];
                let Ok(number) = u64::from_str_radix(std::str::from_utf8(number).unwrap(), 16)
                else {
                    return Some(-libc::EINVAL);
                };
                let Some(base) = number.checked_mul(1 << 22) else {
                    return Some(-libc::EOVERFLOW);
                };
                let Some(start) = base.checked_add(offset) else {
                    return Some(-libc::EOVERFLOW);
                };
                if start >= raw.len() as u64 {
                    return Some(-libc::ENOENT);
                }
                let count = (raw.len() as u64 - start).min(length as u64) as usize;
                unsafe {
                    ptr::copy_nonoverlapping(raw.as_ptr().add(start as usize).cast(), buffer, count)
                };
                Some(count as i32)
            }) {
                return count;
            }
            if object != b"data.img.0000000000000000" {
                // An absent metadata object (e.g. a missing `.rbd` probe).
                return -libc::ENOENT;
            }
            if offset != 0 {
                return -libc::ENOENT;
            }
            assert!(length >= 4);
            unsafe { ptr::copy_nonoverlapping(b"ABCD".as_ptr().cast(), buffer, 4) };
            4
        }
        static SELECTED_SNAPSHOT: AtomicU64 = AtomicU64::new(opwire::NOSNAP);
        unsafe extern "C" fn snap_set_read(_: *mut c_void, id: u64) {
            SELECTED_SNAPSHOT.store(id, Ordering::SeqCst);
        }
        #[cfg(feature = "experimental-write")]
        unsafe extern "C" fn write(
            _: *mut c_void,
            _: *const c_char,
            _: *const c_char,
            _: usize,
            _: u64,
        ) -> i32 {
            -libc::ENOSYS
        }
        #[cfg(feature = "experimental-write")]
        unsafe extern "C" fn set_write_context(_: *mut c_void, _: u64, _: *mut u64, _: i32) -> i32 {
            -libc::ENOSYS
        }
        #[cfg(feature = "experimental-write")]
        unsafe extern "C" fn create_snapshot(_: *mut c_void, _: *mut u64) -> i32 {
            -libc::ENOSYS
        }
        #[cfg(feature = "experimental-write")]
        unsafe extern "C" fn remove_snapshot(_: *mut c_void, _: u64) -> i32 {
            -libc::ENOSYS
        }
        #[cfg(feature = "experimental-aio")]
        struct FakeAioCompletion {
            callback: Option<unsafe extern "C" fn(*mut c_void, *mut c_void)>,
            arg: *mut c_void,
            result: i32,
        }
        #[cfg(feature = "experimental-aio")]
        unsafe extern "C" fn aio_create(
            arg: *mut c_void,
            callback: super::super::AioCallback,
            _: super::super::AioCallback,
            out: *mut *mut c_void,
        ) -> i32 {
            unsafe {
                out.write(
                    Box::into_raw(Box::new(FakeAioCompletion {
                        callback,
                        arg,
                        result: 0,
                    }))
                    .cast(),
                );
            }
            0
        }
        #[cfg(feature = "experimental-aio")]
        unsafe extern "C" fn aio_read(
            io: *mut c_void,
            object: *const c_char,
            completion: *mut c_void,
            buffer: *mut c_char,
            length: usize,
            offset: u64,
        ) -> i32 {
            let result = unsafe { read(io, object, buffer, length, offset) };
            let completion = unsafe { &mut *completion.cast::<FakeAioCompletion>() };
            completion.result = result;
            if let Some(callback) = completion.callback {
                unsafe { callback(completion as *mut _ as *mut c_void, completion.arg) };
            }
            0
        }
        #[cfg(feature = "experimental-aio")]
        unsafe extern "C" fn aio_result(completion: *mut c_void) -> i32 {
            unsafe { (*completion.cast::<FakeAioCompletion>()).result }
        }
        #[cfg(feature = "experimental-aio")]
        unsafe extern "C" fn aio_release(completion: *mut c_void) {
            unsafe { drop(Box::from_raw(completion.cast::<FakeAioCompletion>())) };
        }
        #[cfg(feature = "experimental-write")]
        unsafe extern "C" fn pool_list(_: *mut c_void, _: *mut c_char, _: usize) -> i32 {
            -libc::ENOSYS
        }
        #[cfg(feature = "experimental-write")]
        unsafe extern "C" fn pool_lookup(_: *mut c_void, _: *const c_char) -> i64 {
            -i64::from(libc::ENOSYS)
        }
        fn pair() -> RadosContextPair {
            #[cfg(all(
                feature = "experimental-open",
                target_os = "linux",
                target_env = "gnu",
                target_pointer_width = "64"
            ))]
            let sparse_provider = {
                let slot = std::sync::OnceLock::new();
                assert!(
                    slot.set(Ok(super::super::sparse_read::SparseProvider::fixture(read)))
                        .is_ok()
                );
                std::sync::Arc::new(slot)
            };
            RadosContextPair {
                owner: ContextOwner {
                    fns: RadosFns {
                        get_cluster: cluster,
                        get_id: pool,
                        get_namespace: namespace,
                        #[cfg(feature = "experimental-write")]
                        pool_list,
                        #[cfg(feature = "experimental-write")]
                        pool_lookup,
                        create2,
                        set_namespace,
                        destroy,
                        read,
                        #[cfg(feature = "experimental-write")]
                        write,
                        #[cfg(feature = "experimental-write")]
                        set_write_context,
                        #[cfg(feature = "experimental-write")]
                        create_snapshot,
                        #[cfg(feature = "experimental-write")]
                        remove_snapshot,
                        snap_set_read,
                        #[cfg(feature = "experimental-aio")]
                        aio: super::super::RadosAioFns {
                            create: aio_create,
                            read: aio_read,
                            #[cfg(feature = "experimental-write")]
                            write: super::super::tests::aio_write_test,
                            #[cfg(feature = "experimental-write")]
                            writev: None,
                            readv: None,
                            result: aio_result,
                            release: aio_release,
                        },
                        ..super::super::tests::fns()
                    },
                    metadata: Box::into_raw(Box::new(0u8)).cast(),
                    data: Box::into_raw(Box::new(0u8)).cast(),
                    pool: 7,
                    data_pool: 7,
                    namespace: b"ns".to_vec(),
                },
                read_fns: fns(),
                symbols: super::super::Symbols,
                #[cfg(all(
                    feature = "experimental-open",
                    target_os = "linux",
                    target_env = "gnu",
                    target_pointer_width = "64"
                ))]
                sparse_provider,
            }
        }

        // Every successful open of this namespaced image also opens and
        // closes one metadata-pool default-namespace pair for the pool level
        // `rbd_plugins` override: two extra context destroys per open.
        let before = DESTROYS.load(Ordering::SeqCst);
        let handle =
            crate::image_api::open_read_only_with_pair(pair(), b"disk", false, None).unwrap();
        #[cfg(feature = "experimental-write")]
        {
            // Open captured featureless metadata. A peer then toggles E;
            // manual lock admission must query the current header independently
            // of the captured view and the serial DATA writer.
            let current = crate::image_api::lock_exclusive::current_exclusive_lock_feature;
            assert_eq!(current(&handle), Ok(false));
            TEST_MANUAL_LOCK_FEATURES.with(|features| features.set(4));
            assert_eq!(current(&handle), Ok(true));
            TEST_MANUAL_LOCK_FEATURES.with(|features| features.set(0));
            assert_eq!(current(&handle), Ok(false));
        }
        let image = Box::into_raw(handle).cast();
        let mut value = 0u64;
        assert_eq!(unsafe { crate::rbd_get_size(image, &mut value) }, 0);
        assert_eq!(value, 4096);
        assert_eq!(unsafe { crate::rbd_get_stripe_unit(image, &mut value) }, 0);
        assert_eq!(value, 1 << 22);
        assert_eq!(unsafe { crate::rbd_get_stripe_count(image, &mut value) }, 0);
        assert_eq!(value, 1);
        assert_eq!(unsafe { crate::rbd_get_features(image, &mut value) }, 0);
        assert_eq!(value, 0);
        assert_eq!(unsafe { crate::rbd_get_flags(image, &mut value) }, 0);
        assert_eq!(value, 0);
        assert_eq!(unsafe { crate::rbd_get_overlap(image, &mut value) }, 0);
        assert_eq!(value, 0);
        assert_eq!(unsafe { crate::rbd_get_data_pool_id(image) }, 7);
        assert_eq!(std::mem::size_of::<crate::RbdImageInfo>(), 160);
        assert_eq!(std::mem::offset_of!(crate::RbdImageInfo, parent_pool), 56);
        let mut stat: crate::RbdImageInfo = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { crate::rbd_stat(image, &mut stat, 160) }, 0);
        assert_eq!(
            (stat.size, stat.obj_size, stat.num_objs, stat.order),
            (4096, 1 << 22, 1, 22)
        );
        assert_eq!(
            &stat.block_name_prefix[..9],
            b"data.img\0".map(|byte| byte as c_char).as_slice()
        );
        assert_eq!(stat.parent_pool, -1);
        assert_eq!(stat.parent_name[0], 0);
        let mut timestamp = libc::timespec {
            tv_sec: -1,
            tv_nsec: -1,
        };
        assert_eq!(
            unsafe { crate::rbd_get_create_timestamp(image, &mut timestamp) },
            0
        );
        assert_eq!((timestamp.tv_sec, timestamp.tv_nsec), (11, 345));
        assert_eq!(
            unsafe { crate::rbd_get_access_timestamp(image, &mut timestamp) },
            0
        );
        assert_eq!((timestamp.tv_sec, timestamp.tv_nsec), (12, 345));
        assert_eq!(
            unsafe { crate::rbd_get_modify_timestamp(image, &mut timestamp) },
            0
        );
        assert_eq!((timestamp.tv_sec, timestamp.tv_nsec), (13, 345));
        let mut old = u8::MAX;
        assert_eq!(unsafe { crate::rbd_get_old_format(image, &mut old) }, 0);
        assert_eq!(old, 0);
        let mut bytes = [0xffu8; 8];
        assert_eq!(
            unsafe { crate::rbd_read(image, 0, 8, bytes.as_mut_ptr().cast()) },
            8
        );
        assert_eq!(&bytes, b"ABCD\0\0\0\0");
        bytes.fill(0xff);
        assert_eq!(
            unsafe { crate::rbd_read(image, 20, 8, bytes.as_mut_ptr().cast()) },
            8
        );
        assert_eq!(bytes, [0; 8]);
        bytes.fill(0xff);
        assert_eq!(
            unsafe { crate::rbd_read(image, 4096, 8, bytes.as_mut_ptr().cast()) },
            -libc::EINVAL as isize
        );
        assert_eq!(bytes, [0xff; 8]);
        assert_eq!(
            unsafe { crate::rbd_read(image, 0, 8, ptr::null_mut()) },
            -libc::EINVAL as isize
        );
        assert_eq!(unsafe { crate::rbd_close(image) }, 0);
        assert_eq!(DESTROYS.load(Ordering::SeqCst), before + 4);

        let handle =
            crate::image_api::open_read_only_with_pair(pair(), b"image1", true, None).unwrap();
        let image = Box::into_raw(handle).cast();
        assert_eq!(unsafe { crate::rbd_get_size(image, &mut value) }, 0);
        assert_eq!(value, 4096);
        assert_eq!(unsafe { crate::rbd_close(image) }, 0);
        assert_eq!(DESTROYS.load(Ordering::SeqCst), before + 8);

        assert_eq!(
            crate::image_api::open_read_only_with_pair(pair(), b"unknown", false, None)
                .unwrap_err(),
            -libc::ENOENT
        );
        assert_eq!(DESTROYS.load(Ordering::SeqCst), before + 10);

        let handle =
            crate::image_api::open_read_only_with_pair(pair(), b"disk", false, Some(b"snap1"))
                .unwrap();
        assert_eq!(SELECTED_SNAPSHOT.load(Ordering::SeqCst), 1);
        let image = Box::into_raw(handle).cast();
        assert_eq!(unsafe { crate::rbd_get_size(image, &mut value) }, 0);
        assert_eq!(value, 123);
        assert_eq!(unsafe { crate::rbd_get_flags(image, &mut value) }, 0);
        assert_eq!(value, 3);
        assert_eq!(
            unsafe { crate::rbd_read(image, 123, 8, bytes.as_mut_ptr().cast()) },
            -libc::EINVAL as isize
        );
        assert_eq!(unsafe { crate::rbd_close(image) }, 0);
        assert_eq!(DESTROYS.load(Ordering::SeqCst), before + 14);

        assert_eq!(
            crate::image_api::open_read_only_with_pair(pair(), b"disk", false, Some(b"absent"))
                .unwrap_err(),
            -libc::ENOENT
        );
        assert_eq!(DESTROYS.load(Ordering::SeqCst), before + 16);

        // CL-rbd-04: another client advances the header between reads of
        // one observation; open restarts from a new header query.
        let schedule = |versions: &[u64]| {
            TEST_HEADER_VERSIONS
                .with(|queue| *queue.borrow_mut() = versions.iter().copied().collect());
        };
        let pending = || TEST_HEADER_VERSIONS.with(|queue| queue.borrow().len());
        // Header 37, head refresh 38: restart; header and head at 38.
        schedule(&[37, 38, 38, 38]);
        let handle =
            crate::image_api::open_read_only_with_pair(pair(), b"image1", true, None).unwrap();
        assert_eq!(pending(), 0);
        assert_eq!(unsafe { crate::rbd_close(Box::into_raw(handle).cast()) }, 0);
        // Snapshot info from a newer header than the head: restart the head.
        // Header, head, snapshot info (39), then header, head, snapshot info,
        // snapshot refresh at 39.
        schedule(&[38, 38, 39, 39, 39, 39, 39]);
        let handle =
            crate::image_api::open_read_only_with_pair(pair(), b"disk", false, Some(b"snap1"))
                .unwrap();
        assert_eq!(pending(), 0);
        assert_eq!(unsafe { crate::rbd_close(Box::into_raw(handle).cast()) }, 0);
        // A reply older than its header is no forward progress: no restart.
        schedule(&[40, 39, 50, 50]);
        assert_eq!(
            crate::image_api::open_read_only_with_pair(pair(), b"image1", true, None).unwrap_err(),
            -libc::EAGAIN
        );
        assert_eq!(pending(), 2);
        // Continuous churn: the restart budget ends with a loud EAGAIN.
        let churn: Vec<u64> = (0..=u64::from(super::super::image_head::HEADER_RESTARTS))
            .flat_map(|attempt| [100 + 2 * attempt, 101 + 2 * attempt])
            .chain([7, 7])
            .collect();
        schedule(&churn);
        assert_eq!(
            crate::image_api::open_read_only_with_pair(pair(), b"image1", true, None).unwrap_err(),
            -libc::EAGAIN
        );
        assert_eq!(pending(), 2);
        schedule(&[]);
        assert_eq!(DESTROYS.load(Ordering::SeqCst), before + 28);

        // A public handle opened at a snapshot retains a separate HEAD view.
        let handle = crate::image_api::open_read_only_image_with_pair(
            pair(),
            b"disk",
            false,
            Some(b"snap1"),
        )
        .unwrap();
        let image = Box::into_raw(handle).cast();
        // Local subscription works with this read-only mock's class interface:
        // it must not resolve or invoke any provider watch entry points.
        unsafe extern "C" fn local_update(_arg: *mut c_void) {}
        let mut callback = 0;
        assert_eq!(
            unsafe { crate::rbd_update_watch(image, &mut callback, local_update, ptr::null_mut()) },
            0
        );
        assert_eq!(unsafe { crate::rbd_update_unwatch(image, callback) }, 0);
        assert_eq!(unsafe { crate::rbd_get_size(image, &mut value) }, 0);
        assert_eq!(value, 123);
        assert_eq!(unsafe { crate::rbd_snap_set(image, ptr::null()) }, 0);
        assert_eq!(unsafe { crate::rbd_get_size(image, &mut value) }, 0);
        assert_eq!(value, 4096);
        assert_eq!(unsafe { crate::rbd_snap_set_by_id(image, 1) }, 0);
        assert_eq!(unsafe { crate::rbd_get_size(image, &mut value) }, 0);
        assert_eq!(value, 123);
        assert_eq!(unsafe { crate::rbd_snap_set_by_id(image, u64::MAX - 1) }, 0);
        assert_eq!(unsafe { crate::rbd_get_size(image, &mut value) }, 0);
        assert_eq!(value, 4096);
        assert_eq!(unsafe { crate::rbd_close(image) }, 0);

        #[cfg(feature = "experimental-write")]
        {
            use rustyrbd::luks::{ALG_AES128, Cryptor, luks2_create};

            const RAW_SIZE: usize = 32 * 1024 * 1024;
            let passphrase = b"snapshot-key";
            let (mut raw, loaded) = luks2_create(passphrase, ALG_AES128, 4 << 20).unwrap();
            raw.resize(RAW_SIZE, 0);
            let mut plaintext = vec![0x5au8; 4096];
            Cryptor::new(&loaded.volume_key, loaded.data_offset, loaded.sector_size)
                .unwrap()
                .encrypt(&mut plaintext, 0)
                .unwrap();
            let payload_start = loaded.data_offset as usize;
            raw[payload_start..payload_start + plaintext.len()].copy_from_slice(&plaintext);
            TEST_IMAGE_SIZE.with(|size| size.set(RAW_SIZE as u64));
            TEST_SNAPSHOT_SIZE.with(|size| size.set(Some(RAW_SIZE as u64)));
            TEST_IMAGE_RAW.with(|image| *image.borrow_mut() = Some(raw));

            #[repr(C)]
            struct AutoLoadOptions {
                passphrase: *const c_char,
                passphrase_size: usize,
            }
            let wrong = b"wrong-key";
            let wrong_options = AutoLoadOptions {
                passphrase: wrong.as_ptr().cast(),
                passphrase_size: wrong.len(),
            };
            let options = AutoLoadOptions {
                passphrase: passphrase.as_ptr().cast(),
                passphrase_size: passphrase.len(),
            };
            let handle = crate::image_api::open_read_only_image_with_pair(
                pair(),
                b"disk",
                false,
                Some(b"snap1"),
            )
            .unwrap();
            let image = Box::into_raw(handle).cast();
            assert_eq!(
                unsafe {
                    crate::rbd_encryption_load(
                        image,
                        2,
                        (&wrong_options as *const AutoLoadOptions).cast(),
                        std::mem::size_of::<AutoLoadOptions>(),
                    )
                },
                -libc::EPERM
            );
            assert_eq!(unsafe { crate::rbd_get_size(image, &mut value) }, 0);
            assert_eq!(value, RAW_SIZE as u64);
            assert_eq!(
                unsafe {
                    crate::rbd_encryption_load(
                        image,
                        2,
                        (&options as *const AutoLoadOptions).cast(),
                        std::mem::size_of::<AutoLoadOptions>(),
                    )
                },
                0
            );
            assert_eq!(unsafe { crate::rbd_get_size(image, &mut value) }, 0);
            assert_eq!(value, (RAW_SIZE as u64) - loaded.data_offset);
            assert_eq!(
                unsafe {
                    crate::rbd_encryption_load(
                        image,
                        2,
                        (&options as *const AutoLoadOptions).cast(),
                        std::mem::size_of::<AutoLoadOptions>(),
                    )
                },
                -libc::EEXIST
            );
            let mut info: crate::RbdImageInfo = unsafe { std::mem::zeroed() };
            assert_eq!(
                unsafe { crate::rbd_stat(image, &mut info, std::mem::size_of_val(&info)) },
                0
            );
            assert_eq!(info.size, value);
            assert_eq!(
                info.num_objs, 4,
                "the object count follows the DATA-area size"
            );

            let mut output = vec![0u8; 4096];
            assert_eq!(
                unsafe { crate::rbd_read(image, 0, output.len(), output.as_mut_ptr().cast()) },
                output.len() as isize
            );
            assert_eq!(output, vec![0x5a; output.len()]);
            output.fill(0);
            assert_eq!(
                unsafe { crate::rbd_read2(image, 0, output.len(), output.as_mut_ptr().cast(), 0) },
                output.len() as isize
            );
            assert_eq!(output, vec![0x5a; output.len()]);

            unsafe extern "C" fn collect_iterated(
                offset: u64,
                length: usize,
                buffer: *const c_char,
                arg: *mut c_void,
            ) -> i32 {
                if offset != 0 || length < 512 {
                    return -libc::EINVAL;
                }
                unsafe {
                    ptr::copy_nonoverlapping(buffer.cast::<u8>(), arg.cast::<u8>(), 512);
                }
                0
            }
            let mut iterated = [0u8; 512];
            assert_eq!(
                unsafe {
                    crate::rbd_read_iterate(
                        image,
                        0,
                        512,
                        collect_iterated,
                        iterated.as_mut_ptr().cast(),
                    )
                },
                512
            );
            assert_eq!(iterated, [0x5a; 512]);

            let handle_state = unsafe { &*image.cast::<crate::image_api::ImageHandle>() };
            assert_eq!(handle_state.publish_test_update(), 0);
            assert_eq!(unsafe { crate::rbd_get_size(image, &mut value) }, 0);
            assert_eq!(value, (RAW_SIZE as u64) - loaded.data_offset);
            assert_eq!(unsafe { crate::rbd_snap_set(image, ptr::null()) }, 0);
            assert_eq!(unsafe { crate::rbd_get_size(image, &mut value) }, 0);
            assert_eq!(value, (RAW_SIZE as u64) - loaded.data_offset);
            output.fill(0);
            assert_eq!(
                unsafe { crate::rbd_read(image, 0, output.len(), output.as_mut_ptr().cast()) },
                output.len() as isize
            );
            assert_eq!(output, vec![0x5a; output.len()]);
            assert_eq!(unsafe { crate::rbd_snap_set_by_id(image, 1) }, 0);
            assert_eq!(unsafe { crate::rbd_get_size(image, &mut value) }, 0);
            assert_eq!(value, (RAW_SIZE as u64) - loaded.data_offset);
            output.fill(0);
            assert_eq!(
                unsafe { crate::rbd_read(image, 0, output.len(), output.as_mut_ptr().cast()) },
                output.len() as isize
            );
            assert_eq!(output, vec![0x5a; output.len()]);

            #[cfg(feature = "experimental-aio")]
            {
                let mut completion = ptr::null_mut();
                assert_eq!(
                    unsafe {
                        crate::rbd_aio_create_completion(ptr::null_mut(), None, &mut completion)
                    },
                    0
                );
                output.fill(0);
                assert_eq!(
                    unsafe {
                        crate::rbd_aio_read(
                            image,
                            0,
                            output.len(),
                            output.as_mut_ptr().cast(),
                            completion,
                        )
                    },
                    0
                );
                assert_eq!(unsafe { crate::rbd_aio_wait_for_complete(completion) }, 0);
                assert_eq!(unsafe { crate::rbd_aio_get_return_value(completion) }, 4096);
                assert_eq!(output, vec![0x5a; output.len()]);
                unsafe { crate::rbd_aio_release(completion) };

                let mut first = [0u8; 512];
                let mut second = [0u8; 3584];
                #[repr(C)]
                struct IoVec {
                    base: *mut c_void,
                    len: usize,
                }
                let vectors = [
                    IoVec {
                        base: first.as_mut_ptr().cast(),
                        len: first.len(),
                    },
                    IoVec {
                        base: second.as_mut_ptr().cast(),
                        len: second.len(),
                    },
                ];
                assert_eq!(vectors[0].len + vectors[1].len, 4096);
                assert!(!vectors[0].base.is_null() && !vectors[1].base.is_null());
                assert_eq!(
                    unsafe {
                        crate::rbd_aio_create_completion(ptr::null_mut(), None, &mut completion)
                    },
                    0
                );
                assert_eq!(
                    unsafe {
                        crate::rbd_aio_readv(
                            image,
                            vectors.as_ptr().cast(),
                            vectors.len() as i32,
                            0,
                            completion,
                        )
                    },
                    0
                );
                assert_eq!(unsafe { crate::rbd_aio_wait_for_complete(completion) }, 0);
                assert_eq!(unsafe { crate::rbd_aio_get_return_value(completion) }, 4096);
                assert_eq!(first, [0x5a; 512]);
                assert_eq!(second, [0x5a; 3584]);
                unsafe { crate::rbd_aio_release(completion) };

                TEST_IMAGE_RAW.with(|image| {
                    image
                        .borrow_mut()
                        .as_mut()
                        .unwrap()
                        .truncate(loaded.data_offset as usize)
                });
                output.fill(0xff);
                assert_eq!(
                    unsafe { crate::rbd_read(image, 0, output.len(), output.as_mut_ptr().cast()) },
                    output.len() as isize
                );
                assert_eq!(output, vec![0; output.len()]);
                assert_eq!(
                    unsafe {
                        crate::rbd_aio_create_completion(ptr::null_mut(), None, &mut completion)
                    },
                    0
                );
                output.fill(0xff);
                assert_eq!(
                    unsafe {
                        crate::rbd_aio_read(
                            image,
                            0,
                            output.len(),
                            output.as_mut_ptr().cast(),
                            completion,
                        )
                    },
                    0
                );
                assert_eq!(unsafe { crate::rbd_aio_wait_for_complete(completion) }, 0);
                assert_eq!(unsafe { crate::rbd_aio_get_return_value(completion) }, 4096);
                assert_eq!(output, vec![0; output.len()]);
                unsafe { crate::rbd_aio_release(completion) };
            }
            assert_eq!(unsafe { crate::rbd_close(image) }, 0);
            // A raw image that ends at the data offset leaves a visible size
            // of zero; every nonempty I/O is `-EINVAL` (spec "Visible size
            // after format and load").
            TEST_IMAGE_SIZE.with(|size| size.set(loaded.data_offset));
            TEST_SNAPSHOT_SIZE.with(|size| size.set(Some(loaded.data_offset)));
            let handle = crate::image_api::open_read_only_image_with_pair(
                pair(),
                b"disk",
                false,
                Some(b"snap1"),
            )
            .unwrap();
            let image = Box::into_raw(handle).cast();
            assert_eq!(
                unsafe {
                    crate::rbd_encryption_load(
                        image,
                        2,
                        (&options as *const AutoLoadOptions).cast(),
                        std::mem::size_of::<AutoLoadOptions>(),
                    )
                },
                0
            );
            assert_eq!(unsafe { crate::rbd_get_size(image, &mut value) }, 0);
            assert_eq!(value, 0);
            output.fill(0xff);
            assert_eq!(
                unsafe { crate::rbd_read(image, 0, 512, output.as_mut_ptr().cast()) },
                -libc::EINVAL as isize
            );
            assert_eq!(output, vec![0xff; output.len()]);
            assert_eq!(unsafe { crate::rbd_close(image) }, 0);
            TEST_IMAGE_RAW.with(|image| *image.borrow_mut() = None);
            TEST_SNAPSHOT_SIZE.with(|size| size.set(None));
            TEST_IMAGE_SIZE.with(|size| size.set(4096));
        }
    }

    #[cfg(feature = "experimental-open")]
    #[test]
    fn legacy_format1_read_only_open_reports_getters_and_zero_reads() {
        let _guard = ALLOCATION_TEST_LOCK.lock().unwrap();
        use super::super::{ContextOwner, RadosFns};
        unsafe extern "C" fn read_legacy(
            _: *mut c_void,
            object: *const c_char,
            buffer: *mut c_char,
            length: usize,
            offset: u64,
        ) -> i32 {
            let object = unsafe { CStr::from_ptr(object) }.to_bytes();
            if object == b"legacy.rbd" {
                let bytes = legacy_header_bytes();
                let start = offset as usize;
                if start >= bytes.len() {
                    return 0;
                }
                let count = (bytes.len() - start).min(length);
                unsafe {
                    ptr::copy_nonoverlapping(
                        bytes[start..start + count].as_ptr().cast(),
                        buffer,
                        count,
                    );
                }
                return count as i32;
            }
            -libc::ENOENT
        }
        let contexts = RadosContextPair {
            owner: ContextOwner {
                fns: RadosFns {
                    read: read_legacy,
                    ..super::super::tests::fns()
                },
                metadata: ptr::null_mut(),
                data: ptr::null_mut(),
                pool: 7,
                data_pool: 7,
                namespace: b"ns".to_vec(),
            },
            read_fns: fns(),
            symbols: super::super::Symbols,
            #[cfg(all(
                feature = "experimental-open",
                target_os = "linux",
                target_env = "gnu",
                target_pointer_width = "64"
            ))]
            sparse_provider: std::sync::Arc::default(),
        };
        let handle =
            crate::image_api::open_read_only_with_pair(contexts, b"legacy", false, None).unwrap();
        assert!(handle.is_legacy());
        let image = Box::into_raw(handle).cast();
        let mut value = 0u64;
        let mut old = 0u8;
        assert_eq!(unsafe { crate::rbd_get_old_format(image, &mut old) }, 0);
        assert_eq!(old, 1);
        assert_eq!(unsafe { crate::rbd_get_size(image, &mut value) }, 0);
        assert_eq!(value, 4096);
        assert_eq!(unsafe { crate::rbd_get_features(image, &mut value) }, 0);
        assert_eq!(value, 0);
        assert_eq!(unsafe { crate::rbd_get_op_features(image, &mut value) }, 0);
        assert_eq!(value, 0);
        assert_eq!(unsafe { crate::rbd_get_flags(image, &mut value) }, 0);
        assert_eq!(value, 0);
        assert_eq!(unsafe { crate::rbd_get_data_pool_id(image) }, 7);
        assert_eq!(unsafe { crate::rbd_get_stripe_unit(image, &mut value) }, 0);
        assert_eq!(value, 1 << 22);
        assert_eq!(unsafe { crate::rbd_get_stripe_count(image, &mut value) }, 0);
        assert_eq!(value, 1);

        // Format 1 has no ID object.
        let mut id = [0i8; 16];
        assert_eq!(
            unsafe { crate::rbd_get_id(image, id.as_mut_ptr(), id.len()) },
            -libc::EINVAL
        );

        // Block name prefix comes from the 24-byte header field.
        let mut prefix = [0i8; 16];
        assert_eq!(
            unsafe { crate::rbd_get_block_name_prefix(image, prefix.as_mut_ptr(), prefix.len()) },
            0
        );
        assert_eq!(
            unsafe { CStr::from_ptr(prefix.as_ptr()) }.to_bytes(),
            b"rb.1.1.1"
        );

        let mut timestamp = libc::timespec {
            tv_sec: -1,
            tv_nsec: -1,
        };
        assert_eq!(
            unsafe { crate::rbd_get_create_timestamp(image, &mut timestamp) },
            0
        );
        assert_eq!((timestamp.tv_sec, timestamp.tv_nsec), (0, 0));

        let mut stat: crate::RbdImageInfo = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { crate::rbd_stat(image, &mut stat, 160) }, 0);
        assert_eq!(
            (stat.size, stat.obj_size, stat.num_objs, stat.order),
            (4096, 1 << 22, 1, 22)
        );
        assert_eq!(stat.parent_pool, -1);

        // The data object is absent, so reads return zeros.
        let mut bytes = [0xffu8; 8];
        assert_eq!(
            unsafe { crate::rbd_read(image, 0, 8, bytes.as_mut_ptr().cast()) },
            8
        );
        assert_eq!(bytes, [0; 8]);

        // USER snapshot list and zero timestamp come from the header.
        let mut snaps = [crate::RbdSnapInfo {
            id: 0,
            size: 0,
            name: ptr::null_mut(),
        }; 4];
        let mut max = snaps.len() as c_int;
        assert_eq!(
            unsafe { crate::rbd_snap_list(image, snaps.as_mut_ptr(), &mut max) },
            1
        );
        assert_eq!(unsafe { *snaps[0].name }, b's' as c_char);
        assert_eq!(snaps[0].id, 3);
        assert_eq!(snaps[0].size, 1000);
        unsafe { crate::rbd_snap_list_end(snaps.as_mut_ptr()) };
        assert_eq!(
            unsafe { crate::rbd_snap_get_timestamp(image, 3, &mut timestamp) },
            0
        );
        assert_eq!((timestamp.tv_sec, timestamp.tv_nsec), (0, 0));

        // No parent and no group.
        assert_eq!(
            unsafe {
                crate::rbd_get_parent_info(
                    image,
                    ptr::null_mut(),
                    0,
                    ptr::null_mut(),
                    0,
                    ptr::null_mut(),
                    0,
                )
            },
            -libc::ENOENT
        );
        let mut group = crate::RbdGroupInfo {
            name: ptr::null_mut(),
            pool: 0,
        };
        assert_eq!(
            unsafe { crate::rbd_get_group(image, &mut group, std::mem::size_of_val(&group)) },
            0
        );
        assert_eq!(group.pool, -1);
        assert_eq!(unsafe { CStr::from_ptr(group.name) }.to_bytes(), b"");
        unsafe { crate::rbd_group_info_cleanup(&mut group, std::mem::size_of_val(&group)) };

        assert_eq!(unsafe { crate::rbd_close(image) }, 0);
    }
}

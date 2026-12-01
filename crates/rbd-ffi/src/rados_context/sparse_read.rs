// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Provider sparse-read ABI and allocation-aware decryption.

#[cfg(feature = "experimental-aio")]
use super::provider_cpp::Request;
use super::provider_cpp::{
    BufferList, BufferNode, BufferOwner, Delete, Dispose, Release, RequestFns, StringStorage, load,
};
use rustyrados::diag;
#[cfg(feature = "experimental-aio")]
use std::{
    cell::UnsafeCell,
    sync::{Arc, OnceLock},
};
use std::{
    ffi::{CStr, c_char, c_void},
    ptr,
};

#[repr(C)]
struct Node {
    color: u32,
    parent: *mut Node,
    left: *mut Node,
    right: *mut Node,
}
#[repr(C)]
struct Tree {
    comparator: usize,
    header: Node,
    count: usize,
}
const _: () = {
    assert!(size_of::<Node>() == 32);
    assert!(size_of::<Tree>() == 48);
    assert!(std::mem::offset_of!(Tree, header) == 8);
    assert!(std::mem::offset_of!(Tree, count) == 40);
};
type Erase = unsafe extern "C-unwind" fn(*mut Node, *mut Node) -> *mut Node;
type Increment = unsafe extern "C-unwind" fn(*const Node) -> *const Node;
type BufferData = unsafe extern "C-unwind" fn(*mut BufferList) -> *const u8;
type SparseRead = unsafe extern "C-unwind" fn(
    *const *mut c_void,
    *const StringStorage,
    *mut Tree,
    *mut BufferList,
    u64,
    u64,
) -> i32;

#[cfg(feature = "experimental-aio")]
type CppAioSparse = unsafe extern "C-unwind" fn(
    *const *mut c_void,
    *const StringStorage,
    *const CompletionWrapper,
    *mut Tree,
    *mut BufferList,
    u64,
    u64,
) -> i32;
#[cfg(feature = "experimental-aio")]
#[repr(C)]
struct CompletionWrapper(*mut c_void);

struct MapOwner {
    tree: Box<Tree>,
    erase: Erase,
    delete: Delete,
    max_nodes: usize,
}
impl MapOwner {
    fn new(erase: Erase, delete: Delete, max_nodes: usize) -> Self {
        let mut tree = Box::new(Tree {
            comparator: 0,
            header: Node {
                color: 0,
                parent: ptr::null_mut(),
                left: ptr::null_mut(),
                right: ptr::null_mut(),
            },
            count: 0,
        });
        let head = ptr::addr_of_mut!(tree.header);
        tree.header.left = head;
        tree.header.right = head;
        Self {
            tree,
            erase,
            delete,
            max_nodes,
        }
    }
}
impl Drop for MapOwner {
    fn drop(&mut self) {
        if self.tree.count > self.max_nodes {
            diag!("WARNING malformed provider sparse extent map; cannot safely release nodes");
            return;
        }
        let head = ptr::addr_of_mut!(self.tree.header);
        while self.tree.count != 0 {
            let node = self.tree.header.left;
            if node.is_null() || node == head {
                diag!("WARNING malformed provider sparse extent tree; cannot safely release nodes");
                return;
            }
            let removed = unsafe { (self.erase)(node, head) };
            unsafe { (self.delete)(removed.cast()) };
            self.tree.count -= 1;
        }
    }
}

pub(crate) type SparseReply = (Vec<(u64, u64)>, Vec<u8>);

/// Assemble a validated object reply and decrypt complete object fragments.
pub(crate) fn decrypt_reply(
    reply: SparseReply,
    object_offset: u64,
    logical_offset: u64,
    buffer: &mut [u8],
    cryptor: &rustyrbd::luks::Cryptor,
) -> Result<(), i32> {
    let (extents, packed) = reply;
    let mut ranges = Vec::new();
    ranges
        .try_reserve_exact(extents.len())
        .map_err(|_| -libc::ENOMEM)?;
    let mut cursor = 0usize;
    let mut previous = 0usize;
    for (at, length) in extents {
        let start = usize::try_from(at.checked_sub(object_offset).ok_or(-libc::EIO)?)
            .map_err(|_| -libc::EIO)?;
        let length = usize::try_from(length).map_err(|_| -libc::EIO)?;
        let end = start.checked_add(length).ok_or(-libc::EIO)?;
        cursor = cursor.checked_add(length).ok_or(-libc::EIO)?;
        if length == 0 || start < previous || end > buffer.len() || cursor > packed.len() {
            return Err(-libc::EIO);
        }
        previous = end;
        ranges.push((start, length));
    }
    if cursor != packed.len() {
        return Err(-libc::EIO);
    }
    cursor = 0;
    for &(start, length) in &ranges {
        buffer[start..start + length].copy_from_slice(&packed[cursor..cursor + length]);
        cursor += length;
    }
    cryptor
        .decrypt_sparse_fragment(buffer, logical_offset, &ranges)
        .map_err(|_| -libc::EIO)
}

/// A capability is usable only when it is exported by the same loaded
/// provider as the C `rados_read` selected for the caller's ioctx. Resolving
/// by name alone can select another librados already present in global scope.
pub(super) fn same_provider(candidate: *mut c_void, read: *mut c_void) -> bool {
    let mut left: libc::Dl_info = unsafe { std::mem::zeroed() };
    let mut right: libc::Dl_info = unsafe { std::mem::zeroed() };
    unsafe {
        libc::dladdr(candidate.cast_const(), &mut left) != 0
            && libc::dladdr(read.cast_const(), &mut right) != 0
            && !left.dli_fbase.is_null()
            && left.dli_fbase == right.dli_fbase
    }
}

/// An extra reference to the already loaded provider; RTLD_NOLOAD prevents
/// loading another instance. Lookup includes this provider's dependencies.
pub(super) struct ProviderScope(usize);
impl ProviderScope {
    pub(super) fn from_symbol(symbol: *mut c_void) -> Result<Self, i32> {
        let mut info: libc::Dl_info = unsafe { std::mem::zeroed() };
        if unsafe { libc::dladdr(symbol.cast_const(), &mut info) } == 0 || info.dli_fname.is_null()
        {
            return Err(-libc::EOPNOTSUPP);
        }
        let handle = unsafe { libc::dlopen(info.dli_fname, libc::RTLD_NOLOAD | libc::RTLD_LAZY) };
        if handle.is_null() {
            return Err(-libc::EOPNOTSUPP);
        }
        Ok(Self(handle as usize))
    }

    pub(super) fn load(&self, name: &[u8]) -> Result<*mut c_void, i32> {
        let symbol = unsafe { libc::dlsym(self.0 as *mut c_void, name.as_ptr().cast()) };
        if symbol.is_null() {
            Err(-libc::EOPNOTSUPP)
        } else {
            Ok(symbol)
        }
    }
}
impl Drop for ProviderScope {
    fn drop(&mut self) {
        unsafe { libc::dlclose(self.0 as *mut c_void) };
    }
}

type PrivateRead = unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    u64,
    usize,
    *mut *mut c_char,
    *mut usize,
) -> i32;
type BufferFree = unsafe extern "C" fn(*mut c_char);
#[cfg(feature = "experimental-aio")]
type PrivateAioRead = unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *mut c_void,
    u64,
    usize,
    *mut *mut c_char,
    *mut usize,
) -> i32;

struct PrivateBuffer {
    data: *mut c_char,
    free: BufferFree,
}
impl Drop for PrivateBuffer {
    fn drop(&mut self) {
        unsafe { (self.free)(self.data) };
    }
}

fn decode_private(
    buffer: &PrivateBuffer,
    encoded_len: usize,
    offset: u64,
    length: usize,
) -> Result<SparseReply, i32> {
    if buffer.data.is_null() || encoded_len > isize::MAX as usize {
        return Err(-libc::EIO);
    }
    let encoded = unsafe { std::slice::from_raw_parts(buffer.data.cast::<u8>(), encoded_len) };
    let view = denc::from_slice::<opwire::SparseReadView<'_>>(encoded).map_err(|_| -libc::EIO)?;
    view.validate_range(offset, length as u64)
        .map_err(|_| -libc::EIO)?;
    if view.extents().any(|(_, len)| len == 0) {
        return Err(-libc::EIO);
    }
    let mut extents = Vec::new();
    extents
        .try_reserve_exact(view.extents().len())
        .map_err(|_| -libc::ENOMEM)?;
    extents.extend(view.extents());
    let mut data = Vec::new();
    data.try_reserve_exact(view.data().len())
        .map_err(|_| -libc::ENOMEM)?;
    data.extend_from_slice(view.data());
    Ok((extents, data))
}

#[cfg(feature = "lab-diagnostics")]
pub(crate) fn query(
    io: *mut c_void,
    object: &CStr,
    offset: u64,
    length: usize,
) -> Result<SparseReply, i32> {
    SparseProvider::new()?.query(io, object, offset, length)
}

/// A provider-scoped capability that can be retained for repeated operations.
pub(crate) struct SparseProvider {
    _scope: Option<ProviderScope>,
    kind: ProviderKind,
}

#[derive(Clone, Copy)]
enum ProviderKind {
    Private {
        read: PrivateRead,
        free: BufferFree,
        #[cfg(feature = "experimental-aio")]
        aio: Option<PrivateAioRead>,
    },
    Cpp(CppFns),
    #[cfg(test)]
    Fixture(super::Read),
}

#[derive(Clone, Copy)]
struct CppFns {
    sparse: SparseRead,
    erase: Erase,
    increment: Increment,
    dispose: Dispose,
    release: Release,
    data: BufferData,
    empty: usize,
    request: RequestFns,
    #[cfg(feature = "experimental-aio")]
    aio: Option<CppAioSparse>,
}

impl CppFns {
    fn resolve(scope: &ProviderScope) -> Result<Self, i32> {
        let load = |name: &[u8]| scope.load(name);
        let sparse: SparseRead = unsafe {
            std::mem::transmute(load(b"_ZN8librados7v14_2_05IoCtx11sparse_readERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEERSt3mapImmSt4lessImESaISt4pairIKmmEEERN4ceph6buffer7v15_2_04listEmm\0")?)
        };
        let erase: Erase = unsafe {
            std::mem::transmute(load(
                b"_ZSt28_Rb_tree_rebalance_for_erasePSt18_Rb_tree_node_baseRS_\0",
            )?)
        };
        let increment: Increment = unsafe {
            std::mem::transmute(load(b"_ZSt18_Rb_tree_incrementPKSt18_Rb_tree_node_base\0")?)
        };
        let dispose: Dispose = unsafe {
            std::mem::transmute(load(
                b"_ZN4ceph6buffer7v15_2_08ptr_node24dispose_if_hypercombinedEPS2_\0",
            )?)
        };
        let release: Release =
            unsafe { std::mem::transmute(load(b"_ZN4ceph6buffer7v15_2_03ptr7releaseEv\0")?) };
        let data: BufferData =
            unsafe { std::mem::transmute(load(b"_ZN4ceph6buffer7v15_2_04list5c_strEv\0")?) };
        let empty = load(b"_ZN4ceph6buffer7v15_2_04list17always_empty_bptrE\0")? as usize;
        let request = RequestFns::resolve(load)?;
        #[cfg(feature = "experimental-aio")]
        let aio = load(b"_ZN8librados7v14_2_05IoCtx15aio_sparse_readERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEPNS0_13AioCompletionEPSt3mapImmSt4lessImESaISt4pairIKmmEEEPN4ceph6buffer7v15_2_04listEmm\0")
            .ok().filter(|candidate| same_provider(*candidate, sparse as *const () as *mut c_void))
            .map(|pointer| unsafe { std::mem::transmute::<*mut c_void, CppAioSparse>(pointer) });
        Ok(Self {
            sparse,
            erase,
            increment,
            dispose,
            release,
            data,
            empty,
            request,
            #[cfg(feature = "experimental-aio")]
            aio,
        })
    }
}

impl SparseProvider {
    pub(crate) fn new() -> Result<Self, i32> {
        let read = load(b"rados_read\0")?;
        let scope = ProviderScope::from_symbol(read)?;
        let kind = if let Ok(private) = scope.load(b"rustyrados_sparse_read\0")
            && same_provider(private, read)
        {
            let free = scope.load(b"rados_buffer_free\0")?;
            if !same_provider(free, read) {
                return Err(-libc::EOPNOTSUPP);
            }
            ProviderKind::Private {
                read: unsafe { std::mem::transmute::<*mut c_void, PrivateRead>(private) },
                free: unsafe { std::mem::transmute::<*mut c_void, BufferFree>(free) },
                #[cfg(feature = "experimental-aio")]
                aio: scope
                    .load(b"rustyrados_aio_sparse_read\0")
                    .ok()
                    .filter(|candidate| same_provider(*candidate, read))
                    .map(|pointer| unsafe {
                        std::mem::transmute::<*mut c_void, PrivateAioRead>(pointer)
                    }),
            }
        } else {
            let cpp = scope.load(b"_ZN8librados7v14_2_05IoCtx11sparse_readERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEERSt3mapImmSt4lessImESaISt4pairIKmmEEERN4ceph6buffer7v15_2_04listEmm\0")?;
            if !same_provider(cpp, read) {
                return Err(-libc::EOPNOTSUPP);
            }
            ProviderKind::Cpp(CppFns::resolve(&scope)?)
        };
        Ok(Self {
            _scope: Some(scope),
            kind,
        })
    }

    #[cfg(test)]
    pub(super) fn fixture(read: super::Read) -> Self {
        Self {
            _scope: None,
            kind: ProviderKind::Fixture(read),
        }
    }

    pub(crate) fn query(
        &self,
        io: *mut c_void,
        object: &CStr,
        offset: u64,
        length: usize,
    ) -> Result<SparseReply, i32> {
        if length > i32::MAX as usize {
            return Err(-libc::EDOM);
        }
        offset.checked_add(length as u64).ok_or(-libc::EOVERFLOW)?;
        #[cfg(test)]
        if let ProviderKind::Fixture(read) = self.kind {
            let mut bytes = vec![0; length];
            let status = unsafe {
                read(
                    io,
                    object.as_ptr(),
                    bytes.as_mut_ptr().cast(),
                    length,
                    offset,
                )
            };
            if status < 0 {
                return Err(status);
            }
            let count = status as usize;
            if count > length {
                return Err(-libc::EIO);
            }
            bytes.truncate(count);
            let extents = if count == 0 {
                Vec::new()
            } else {
                vec![(offset, count as u64)]
            };
            return Ok((extents, bytes));
        }
        if let ProviderKind::Private {
            read: private,
            free,
            ..
        } = self.kind
        {
            let mut buffer = PrivateBuffer {
                data: ptr::null_mut(),
                free,
            };
            let mut encoded_len = 0usize;
            let status = unsafe {
                private(
                    io,
                    object.as_ptr(),
                    offset,
                    length,
                    &mut buffer.data,
                    &mut encoded_len,
                )
            };
            if status < 0 {
                return Err(status);
            }
            if status != 0 {
                return Err(-libc::EIO);
            }
            return decode_private(&buffer, encoded_len, offset, length);
        }
        match self.kind {
            ProviderKind::Cpp(fns) => query_cpp(fns, io, object, offset, length),
            _ => Err(-libc::EIO),
        }
    }
}

#[cfg(feature = "experimental-aio")]
pub(crate) type ProviderCache = Arc<OnceLock<Result<SparseProvider, i32>>>;

#[cfg(feature = "experimental-aio")]
enum AsyncStorage {
    Private {
        read: PrivateAioRead,
        buffer: PrivateBuffer,
        length: usize,
    },
    Cpp {
        read: CppAioSparse,
        fns: CppFns,
        request: Request,
        map: MapOwner,
        buffer: BufferOwner,
    },
    #[cfg(test)]
    Fixture { buffer: Vec<u8> },
}

/// Stable provider-owned output storage shared by submission and its callback.
#[cfg(feature = "experimental-aio")]
pub(crate) struct AsyncSparse {
    storage: UnsafeCell<AsyncStorage>,
    wrapper: UnsafeCell<CompletionWrapper>,
    _provider: ProviderCache,
    offset: u64,
    length: usize,
}

// SAFETY: The provider alone mutates the outputs until its terminal callback.
// The caller retains a separate Arc through submission; only that callback
// consumes the outputs and no other code accesses them concurrently.
#[cfg(feature = "experimental-aio")]
unsafe impl Send for AsyncSparse {}
#[cfg(feature = "experimental-aio")]
unsafe impl Sync for AsyncSparse {}

#[cfg(feature = "experimental-aio")]
impl AsyncSparse {
    pub(crate) fn offset(&self) -> u64 {
        self.offset
    }
    pub(crate) fn prepare(
        provider: ProviderCache,
        io: *mut c_void,
        object: &CStr,
        offset: u64,
        length: usize,
    ) -> Result<Arc<Self>, i32> {
        if length > i32::MAX as usize {
            return Err(-libc::EDOM);
        }
        offset.checked_add(length as u64).ok_or(-libc::EOVERFLOW)?;
        let kind = provider
            .get_or_init(SparseProvider::new)
            .as_ref()
            .map_err(|status| *status)?
            .kind;
        let storage = match kind {
            ProviderKind::Private { free, aio, .. } => AsyncStorage::Private {
                read: aio.ok_or(-libc::EOPNOTSUPP)?,
                buffer: PrivateBuffer {
                    data: ptr::null_mut(),
                    free,
                },
                length: 0,
            },
            ProviderKind::Cpp(fns) => {
                let read = fns.aio.ok_or(-libc::EOPNOTSUPP)?;
                let request = unsafe { fns.request.create(io, object) };
                let map = MapOwner::new(fns.erase, request.delete, length.saturating_add(1));
                let buffer = BufferOwner::new(
                    fns.empty as *mut BufferNode,
                    fns.dispose,
                    fns.release,
                    request.delete,
                );
                AsyncStorage::Cpp {
                    read,
                    fns,
                    request,
                    map,
                    buffer,
                }
            }
            #[cfg(test)]
            ProviderKind::Fixture(_) => AsyncStorage::Fixture {
                buffer: vec![0; length],
            },
        };
        Ok(Arc::new(Self {
            _provider: provider,
            storage: UnsafeCell::new(storage),
            wrapper: UnsafeCell::new(CompletionWrapper(ptr::null_mut())),
            offset,
            length,
        }))
    }

    /// Submit once. Outputs remain exclusively provider-owned until callback.
    /// # Safety
    /// The caller retains this state and its ioctx until completion. Completion
    /// and object are live; a rejected submission does not invoke its callback.
    pub(crate) unsafe fn submit(
        &self,
        io: *mut c_void,
        object: *const c_char,
        completion: *mut c_void,
        _dense_read: super::AioRead,
    ) -> i32 {
        enum Args {
            Private(PrivateAioRead, *mut *mut c_char, *mut usize),
            Cpp(
                CppAioSparse,
                *const *mut c_void,
                *const StringStorage,
                *mut Tree,
                *mut BufferList,
            ),
            #[cfg(test)]
            Fixture(*mut c_char),
        }
        // End all Rust borrows before entering the provider: it may complete
        // inline and call back while the submission function is still active.
        let args = unsafe {
            match &mut *self.storage.get() {
                AsyncStorage::Private {
                    read,
                    buffer,
                    length,
                } => Args::Private(*read, ptr::addr_of_mut!(buffer.data), ptr::from_mut(length)),
                AsyncStorage::Cpp {
                    read,
                    request,
                    map,
                    buffer,
                    ..
                } => Args::Cpp(
                    *read,
                    ptr::addr_of!(request.context.raw),
                    &*request.name.raw,
                    &mut *map.tree,
                    &mut *buffer.list,
                ),
                #[cfg(test)]
                AsyncStorage::Fixture { buffer } => Args::Fixture(buffer.as_mut_ptr().cast()),
            }
        };
        match args {
            Args::Private(read, out, used) => unsafe {
                read(io, object, completion, self.offset, self.length, out, used)
            },
            Args::Cpp(read, context, name, extents, data) => {
                let wrapper = self.wrapper.get();
                unsafe { wrapper.write(CompletionWrapper(completion)) };
                unsafe {
                    read(
                        context,
                        name,
                        wrapper,
                        extents,
                        data,
                        self.length as u64,
                        self.offset,
                    )
                }
            }
            #[cfg(test)]
            Args::Fixture(buffer) => unsafe {
                _dense_read(io, object, completion, buffer, self.length, self.offset)
            },
        }
    }

    /// Decode once from the terminal callback, after provider publication.
    /// # Safety
    /// Only the terminal callback may invoke this method, and only once.
    pub(crate) unsafe fn finish(&self, status: i32) -> Result<SparseReply, i32> {
        if status < 0 {
            return Err(status);
        }
        match unsafe { &mut *self.storage.get() } {
            AsyncStorage::Private { buffer, length, .. } => {
                if status != 0 {
                    return Err(-libc::EIO);
                }
                decode_private(buffer, *length, self.offset, self.length)
            }
            AsyncStorage::Cpp {
                fns, map, buffer, ..
            } => {
                if status != 0 {
                    return Err(-libc::EIO);
                }
                unpack_cpp(*fns, map, buffer, self.offset, self.length, None)
            }
            #[cfg(test)]
            AsyncStorage::Fixture { buffer } => {
                let count = status as usize;
                if count > self.length {
                    return Err(-libc::EIO);
                }
                let extents = if count == 0 {
                    Vec::new()
                } else {
                    vec![(self.offset, count as u64)]
                };
                Ok((extents, buffer[..count].to_vec()))
            }
        }
    }
}

fn query_cpp(
    fns: CppFns,
    io: *mut c_void,
    object: &CStr,
    offset: u64,
    length: usize,
) -> Result<SparseReply, i32> {
    if length > i32::MAX as usize {
        return Err(-libc::EDOM);
    }
    if offset.checked_add(length as u64).is_none() {
        return Err(-libc::EOVERFLOW);
    }
    let request = unsafe { fns.request.create(io, object) };
    let mut map = MapOwner::new(fns.erase, request.delete, length.saturating_add(1));
    let mut buffer = BufferOwner::new(
        fns.empty as *mut BufferNode,
        fns.dispose,
        fns.release,
        request.delete,
    );
    let status = unsafe {
        (fns.sparse)(
            &request.context.raw,
            &*request.name.raw,
            &mut *map.tree,
            &mut *buffer.list,
            length as u64,
            offset,
        )
    };
    if status < 0 {
        return Err(status);
    }
    unpack_cpp(
        fns,
        &mut map,
        &mut buffer,
        offset,
        length,
        Some(status as usize),
    )
}

/// Validate and decode outputs after terminal completion. Synchronous calls
/// return the extent count; asynchronous completion returns overall status.
fn unpack_cpp(
    fns: CppFns,
    map: &mut MapOwner,
    buffer: &mut BufferOwner,
    offset: u64,
    length: usize,
    sync_count: Option<usize>,
) -> Result<SparseReply, i32> {
    if sync_count.is_some_and(|count| count != map.tree.count)
        || map.tree.count > length
        || buffer.list.length as usize > length
    {
        return Err(-libc::EIO);
    }
    let mut extents = Vec::new();
    extents
        .try_reserve_exact(map.tree.count)
        .map_err(|_| -libc::ENOMEM)?;
    let head = ptr::addr_of!(map.tree.header);
    let mut node = map.tree.header.left.cast_const();
    let mut end = offset;
    let mut total = 0u64;
    for _ in 0..map.tree.count {
        if node.is_null() || node == head {
            return Err(-libc::EIO);
        }
        let pair = unsafe { node.add(1).cast::<u64>() };
        let start = unsafe { *pair };
        let len = unsafe { *pair.add(1) };
        let next = start.checked_add(len).ok_or(-libc::EIO)?;
        if len == 0 || start < end || next > offset + length as u64 {
            return Err(-libc::EIO);
        }
        total = total.checked_add(len).ok_or(-libc::EIO)?;
        extents.push((start, len));
        end = next;
        node = unsafe { (fns.increment)(node) };
    }
    if node != head || total != u64::from(buffer.list.length) {
        return Err(-libc::EIO);
    }
    let mut packed = Vec::new();
    let count = buffer.list.length as usize;
    packed.try_reserve_exact(count).map_err(|_| -libc::ENOMEM)?;
    if count != 0 {
        buffer.validate_links()?;
        let source = unsafe { (fns.data)(&mut *buffer.list) };
        if source.is_null() {
            return Err(-libc::EIO);
        }
        packed.extend_from_slice(unsafe { std::slice::from_raw_parts(source, count) });
    }
    Ok((extents, packed))
}

#[cfg(test)]
mod tests {
    use super::super::provider_cpp::BufferPtr;
    use super::{BufferNode, BufferOwner, ProviderScope, decrypt_reply, same_provider};
    use std::{
        ffi::c_void,
        ptr,
        sync::atomic::{AtomicUsize, Ordering},
    };

    static DISPOSED: AtomicUsize = AtomicUsize::new(0);

    #[cfg(feature = "experimental-aio")]
    #[test]
    fn sparse_outputs_survive_an_inline_completion() {
        use super::{AsyncSparse, SparseProvider, SparseReply};
        use std::sync::{Arc, OnceLock};
        struct Inline {
            state: Arc<AsyncSparse>,
            result: Option<Result<SparseReply, i32>>,
        }
        unsafe extern "C" fn fixture_read(
            _: *mut c_void,
            _: *const std::ffi::c_char,
            _: *mut std::ffi::c_char,
            _: usize,
            _: u64,
        ) -> i32 {
            -libc::ENOSYS
        }
        unsafe extern "C" fn inline_read(
            _: *mut c_void,
            _: *const std::ffi::c_char,
            completion: *mut c_void,
            data: *mut std::ffi::c_char,
            _: usize,
            _: u64,
        ) -> i32 {
            unsafe { ptr::copy_nonoverlapping(b"test".as_ptr(), data.cast::<u8>(), 4) };
            let inline = unsafe { &mut *completion.cast::<Inline>() };
            inline.result = Some(unsafe { inline.state.finish(4) });
            0
        }
        let slot = OnceLock::new();
        assert!(slot.set(Ok(SparseProvider::fixture(fixture_read))).is_ok());
        let state = AsyncSparse::prepare(Arc::new(slot), ptr::null_mut(), c"test", 8, 4).unwrap();
        let mut inline = Inline {
            state: Arc::clone(&state),
            result: None,
        };
        let status = unsafe {
            state.submit(
                ptr::null_mut(),
                c"test".as_ptr(),
                ptr::from_mut(&mut inline).cast(),
                inline_read,
            )
        };
        assert_eq!(status, 0);
        assert_eq!(
            inline.result.unwrap().unwrap(),
            (vec![(8, 4)], b"test".to_vec())
        );
    }

    #[test]
    fn sparse_reply_decrypts_allocated_data_and_leaves_holes_zero() {
        let cryptor = rustyrbd::luks::Cryptor::new(&[7; 64], 4 << 20, 4096).unwrap();
        let plain = vec![42u8; 4096];
        let mut cipher = plain.clone();
        cryptor.encrypt(&mut cipher, 0).unwrap();
        let mut output = vec![0xaau8; 8192];
        decrypt_reply((vec![(1024, 4096)], cipher), 1024, 0, &mut output, &cryptor).unwrap();
        assert_eq!(&output[..4096], plain);
        assert!(output[4096..].iter().all(|byte| *byte == 0));
        let before = output.clone();
        assert_eq!(
            decrypt_reply((vec![(1024, 4)], vec![1]), 1024, 0, &mut output, &cryptor),
            Err(-libc::EIO)
        );
        assert_eq!(output, before);
    }
    unsafe extern "C-unwind" fn dispose(_: *mut BufferNode) -> bool {
        DISPOSED.fetch_add(1, Ordering::Relaxed);
        true
    }
    unsafe extern "C-unwind" fn release(_: *mut BufferPtr) {}
    unsafe extern "C-unwind" fn delete(_: *mut c_void) {}

    #[test]
    fn malformed_buffer_cycle_is_detected_before_any_disposal() {
        DISPOSED.store(0, Ordering::Relaxed);
        let mut list = BufferOwner::new(ptr::null_mut(), dispose, release, delete);
        let head = ptr::from_mut(&mut *list.list).cast::<BufferNode>();
        let mut first = Box::new(BufferNode {
            next: ptr::null_mut(),
            value: BufferPtr {
                raw: ptr::null_mut(),
                offset: 0,
                length: 2,
            },
        });
        let mut second = Box::new(BufferNode {
            next: head,
            value: BufferPtr {
                raw: ptr::null_mut(),
                offset: 0,
                length: 3,
            },
        });
        first.next = ptr::from_mut(&mut *second);
        list.list.head = ptr::from_mut(&mut *first);
        list.list.tail = ptr::from_mut(&mut *second);
        list.list.count = 2;
        list.list.length = 5;
        assert_eq!(list.validate_links(), Ok(()));
        second.next = ptr::from_mut(&mut *first);
        assert_eq!(list.validate_links(), Err(-libc::EIO));
        drop(list);
        assert_eq!(DISPOSED.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn capability_must_belong_to_the_selected_provider_image() {
        let malloc = libc::malloc as *const () as *mut c_void;
        let local = same_provider as *const () as *mut c_void;
        assert!(same_provider(malloc, malloc));
        assert!(!same_provider(ptr::null_mut(), malloc));
        assert!(!same_provider(local, malloc));
        let provider = ProviderScope::from_symbol(malloc).expect("loaded libc scope");
        let scoped_malloc = provider.load(b"malloc\0").expect("scoped malloc");
        assert!(same_provider(scoped_malloc, malloc));
        assert!(
            provider
                .load(b"not_a_real_sparse_provider_symbol\0")
                .is_err()
        );
        assert!(ProviderScope::from_symbol(ptr::null_mut()).is_err());
    }
}

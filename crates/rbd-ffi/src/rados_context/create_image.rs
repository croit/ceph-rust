// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned class-backed image creation through the loaded librados ABI.

use super::{ContextError, RadosContextPair, Symbols};
use crate::image_api::mirror_image_enable::MirrorEnable;
use rustyrados::diag;
use rustyrbd::MAX_OBJECT_MAP_OBJECTS;
use std::{
    ffi::{CStr, CString, c_char, c_int, c_void},
    fs::File,
    io::Read,
    ptr,
};

type CreateWriteOp = unsafe extern "C" fn() -> *mut c_void;
type ReleaseWriteOp = unsafe extern "C" fn(*mut c_void);
type OpCreate = unsafe extern "C" fn(*mut c_void, i32, *const c_char);
type OpExec =
    unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char, *const c_char, usize, *mut i32);
type OpRemove = unsafe extern "C" fn(*mut c_void);
type OpOperate =
    unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_char, *mut libc::time_t, i32) -> i32;
type OpWriteFull = unsafe extern "C" fn(*mut c_void, *const c_char, usize);
type OpWrite = unsafe extern "C" fn(*mut c_void, *const c_char, usize, u64);
type RadosCreate = unsafe extern "C" fn(*mut c_void, *const c_char, i32) -> i32;
type Remove = unsafe extern "C" fn(*mut c_void, *const c_char) -> i32;
type Stat = unsafe extern "C" fn(*mut c_void, *const c_char, *mut u64, *mut libc::time_t) -> i32;
type RadosRead = unsafe extern "C" fn(*mut c_void, *const c_char, *mut c_char, usize, u64) -> i32;
type WriteFull = unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char, usize) -> i32;
type RadosWrite =
    unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char, usize, u64) -> i32;
type PoolAppEnable = unsafe extern "C" fn(*mut c_void, *const c_char, i32) -> i32;
type SelfSnapCreate = unsafe extern "C" fn(*mut c_void, *mut u64) -> i32;
type SelfSnapRemove = unsafe extern "C" fn(*mut c_void, u64) -> i32;

fn write_full_object(write_full: WriteFull, io: *mut c_void, object: &CStr, data: &[u8]) -> i32 {
    unsafe { write_full(io, object.as_ptr(), data.as_ptr().cast(), data.len()) }
}

struct CreateFns {
    create: CreateWriteOp,
    release: ReleaseWriteOp,
    op_create: OpCreate,
    exec: OpExec,
    op_remove: OpRemove,
    operate: OpOperate,
    write_full_op: OpWriteFull,
    write_op: OpWrite,
    create_rados: RadosCreate,
    remove: Remove,
    stat: Stat,
    read: RadosRead,
    write_full: WriteFull,
    write: RadosWrite,
    pool_app_enable: PoolAppEnable,
    self_snap_create: SelfSnapCreate,
    self_snap_remove: SelfSnapRemove,
}

impl CreateFns {
    unsafe fn load(symbols: &Symbols) -> Result<Self, ContextError> {
        Ok(Self {
            create: unsafe { symbols.get::<CreateWriteOp>(b"rados_create_write_op\0")? },
            release: unsafe { symbols.get::<ReleaseWriteOp>(b"rados_release_write_op\0")? },
            op_create: unsafe { symbols.get::<OpCreate>(b"rados_write_op_create\0")? },
            exec: unsafe { symbols.get::<OpExec>(b"rados_write_op_exec\0")? },
            op_remove: unsafe { symbols.get::<OpRemove>(b"rados_write_op_remove\0")? },
            operate: unsafe { symbols.get::<OpOperate>(b"rados_write_op_operate\0")? },
            write_full_op: unsafe { symbols.get::<OpWriteFull>(b"rados_write_op_write_full\0")? },
            write_op: unsafe { symbols.get::<OpWrite>(b"rados_write_op_write\0")? },
            create_rados: unsafe { symbols.get::<RadosCreate>(b"rados_create\0")? },
            remove: unsafe { symbols.get::<Remove>(b"rados_remove\0")? },
            stat: unsafe { symbols.get::<Stat>(b"rados_stat\0")? },
            read: unsafe { symbols.get::<RadosRead>(b"rados_read\0")? },
            write_full: unsafe { symbols.get::<WriteFull>(b"rados_write_full\0")? },
            write: unsafe { symbols.get::<RadosWrite>(b"rados_write\0")? },
            pool_app_enable: unsafe {
                symbols.get::<PoolAppEnable>(b"rados_application_enable\0")?
            },
            self_snap_create: unsafe {
                symbols.get::<SelfSnapCreate>(b"rados_ioctx_selfmanaged_snap_create\0")?
            },
            self_snap_remove: unsafe {
                symbols.get::<SelfSnapRemove>(b"rados_ioctx_selfmanaged_snap_remove\0")?
            },
        })
    }

    fn class_write(
        &self,
        io: *mut c_void,
        object: &CStr,
        method: &CStr,
        input: &[u8],
        exclusive: bool,
    ) -> i32 {
        let op = unsafe { (self.create)() };
        if op.is_null() {
            return -libc::ENOMEM;
        }
        if exclusive {
            unsafe { (self.op_create)(op, 1, ptr::null()) };
        }
        let mut class_status = 0;
        unsafe {
            (self.exec)(
                op,
                c"rbd".as_ptr(),
                method.as_ptr(),
                input.as_ptr().cast(),
                input.len(),
                &mut class_status,
            );
        }
        let status = unsafe { (self.operate)(op, io, object.as_ptr(), ptr::null_mut(), 0) };
        unsafe { (self.release)(op) };
        if status != 0 { status } else { class_status }
    }

    /// Register only in a READY namespace, atomically with the mapping.
    fn directory_add(&self, io: *mut c_void, namespace_required: bool, input: &[u8]) -> i32 {
        let op = unsafe { (self.create)() };
        if op.is_null() {
            return -libc::ENOMEM;
        }
        let mut assert_status = 0;
        let mut add_status = 0;
        let ready = [0u8];
        unsafe {
            if namespace_required {
                (self.exec)(
                    op,
                    c"rbd".as_ptr(),
                    c"dir_state_assert".as_ptr(),
                    ready.as_ptr().cast(),
                    ready.len(),
                    &mut assert_status,
                );
            }
            (self.exec)(
                op,
                c"rbd".as_ptr(),
                c"dir_add_image".as_ptr(),
                input.as_ptr().cast(),
                input.len(),
                &mut add_status,
            );
        }
        let status =
            unsafe { (self.operate)(op, io, c"rbd_directory".as_ptr(), ptr::null_mut(), 0) };
        unsafe { (self.release)(op) };
        if status != 0 {
            status
        } else if assert_status != 0 {
            assert_status
        } else {
            add_status
        }
    }

    /// Probe self-managed snapshots and overwrite support in default namespace.
    fn validate_pool(&self, io: *mut c_void) -> i32 {
        const VALIDATED: &[u8] = b"overwrite validated";
        const INITIAL: &[u8] = b"validate";
        // One extra byte distinguishes an exact marker from a longer object.
        let mut marker = [0u8; VALIDATED.len() + 1];
        let read = unsafe {
            (self.read)(
                io,
                c"rbd_info".as_ptr(),
                marker.as_mut_ptr().cast(),
                marker.len(),
                0,
            )
        };
        if read < 0 && read != -libc::ENOENT {
            return read;
        }
        if read == VALIDATED.len() as i32 && &marker[..VALIDATED.len()] == VALIDATED {
            return 0;
        }
        if read != INITIAL.len() as i32 || &marker[..INITIAL.len()] != INITIAL {
            let mut snapshot = 0;
            let status = unsafe { (self.self_snap_create)(io, &mut snapshot) };
            if status != 0 {
                return status;
            }
            let op = unsafe { (self.create)() };
            let status = if op.is_null() {
                -libc::ENOMEM
            } else {
                unsafe {
                    (self.op_create)(op, 1, ptr::null());
                    (self.write_op)(op, INITIAL.as_ptr().cast(), INITIAL.len(), 0);
                }
                let status =
                    unsafe { (self.operate)(op, io, c"rbd_info".as_ptr(), ptr::null_mut(), 0) };
                unsafe { (self.release)(op) };
                if status == -libc::EEXIST { 0 } else { status }
            };
            let removed = unsafe { (self.self_snap_remove)(io, snapshot) };
            if removed != 0 {
                diag!(
                    "WARNING RBD pool validation snapshot cleanup failed ({removed}); snapshot={snapshot}"
                );
            }
            if status != 0 {
                return if status == -libc::EOPNOTSUPP {
                    -libc::EINVAL
                } else {
                    status
                };
            }
        }
        // Keep omap/config metadata and preserve the reference's nontruncating
        // overwrite semantics. This marker is shared by concurrent creators.
        let status = unsafe {
            (self.write)(
                io,
                c"rbd_info".as_ptr(),
                VALIDATED.as_ptr().cast(),
                VALIDATED.len(),
                0,
            )
        };
        if status == -libc::EOPNOTSUPP {
            -libc::EINVAL
        } else {
            status
        }
    }

    /// Create one object exclusively and write its full content in one op.
    fn exclusive_write_full(&self, io: *mut c_void, object: &CStr, data: &[u8]) -> i32 {
        let op = unsafe { (self.create)() };
        if op.is_null() {
            return -libc::ENOMEM;
        }
        unsafe { (self.op_create)(op, 1, object.as_ptr()) };
        unsafe { (self.write_full_op)(op, data.as_ptr().cast(), data.len()) };
        let status = unsafe { (self.operate)(op, io, object.as_ptr(), ptr::null_mut(), 0) };
        unsafe { (self.release)(op) };
        status
    }

    /// Create one object exclusively and run a class method on it in one op.
    fn exclusive_class_write(
        &self,
        io: *mut c_void,
        object: &CStr,
        method: &CStr,
        input: &[u8],
    ) -> i32 {
        let op = unsafe { (self.create)() };
        if op.is_null() {
            return -libc::ENOMEM;
        }
        unsafe { (self.op_create)(op, 1, object.as_ptr()) };
        let mut class_status = 0;
        unsafe {
            (self.exec)(
                op,
                c"rbd".as_ptr(),
                method.as_ptr(),
                input.as_ptr().cast(),
                input.len(),
                &mut class_status,
            );
        }
        let status = unsafe { (self.operate)(op, io, object.as_ptr(), ptr::null_mut(), 0) };
        unsafe { (self.release)(op) };
        if status != 0 { status } else { class_status }
    }

    fn remove_object(&self, io: *mut c_void, object: &CStr) -> i32 {
        let status = unsafe { (self.remove)(io, object.as_ptr()) };
        if status == -libc::ENOENT { 0 } else { status }
    }

    /// Create one object in the selected pool. A pre-existing object is an
    /// error unless the create is non-exclusive, in which case it succeeds.
    fn create_object(&self, io: *mut c_void, object: &CStr, exclusive: bool) -> i32 {
        unsafe { (self.create_rados)(io, object.as_ptr(), if exclusive { 1 } else { 0 }) }
    }
}

/// Constructed only after this request owns its directory name/ID claim.
struct CreateClaims<'a> {
    name: &'a CStr,
    id: &'a str,
    id_object: &'a CStr,
    id_owned: bool,
    header: Option<&'a CStr>,
}

/// Explicit journal create options (RBD image options 5..7). `None` selects
/// the effective `rbd_journal_*` configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CreateJournal {
    pub order: Option<u8>,
    pub splay: Option<u8>,
    pub pool: Option<Vec<u8>>,
}

/// Selected geometry for a new image. `stripe_unit==0` selects object size.
#[derive(Debug)]
pub struct CreateGeometry {
    pub size: u64,
    pub features: u64,
    pub order: u8,
    pub stripe_unit: u64,
    pub stripe_count: u64,
    /// Journal create options when `features` includes JOURNALING.
    pub journal: Option<CreateJournal>,
    /// `RBD_IMAGE_OPTION_MIRROR_IMAGE_MODE` (create-lifecycle.md stage 10):
    /// present forces the internal mirror enable whatever the pool mode is.
    pub mirror_mode: Option<u64>,
    /// Internal skip-mirror flag (create-lifecycle.md "Final mirror
    /// integration"): stages 1-9 run unchanged, no enable inside create. A
    /// clone or a deep copy with a parent enables after the parent attach
    /// (clone steps C1-C3).
    pub mirror_skip: bool,
}

/// The journal and mirror stages of image create (create-lifecycle.md stages
/// 9-10).
trait CreateMirrorStage {
    fn create_journal(&mut self) -> i32;
    /// Stage 9's automatic POOL-mode journal enable.
    fn enable_pool_journal(&mut self) -> i32;
    /// Stage 10's forced enable; returns the status and the mirror snapshot
    /// this call created, for the D1 cleanup.
    fn enable_explicit(&mut self, mode: u64) -> MirrorEnable;
    fn remove_journal(&mut self) -> i32;
    /// D1: the mirror snapshot's object-map object and data-pool snapshot id.
    fn remove_mirror_snapshot(&mut self, snapshot_id: u64) -> i32;
    fn cleanup_image(&mut self) -> i32;
}

/// Run create stages 9-10 with the cleanup table of create-lifecycle.md.
///
/// A mirror-mode fetch or journal-create failure removes the map (when this
/// create made one), header, ID and directory; the journal helper removes its
/// own partial journal first. A final mirror-enable failure removes the
/// failed enable's mirror snapshot (D1), the journal, then the same reverse
/// image cleanup. An explicit mode suppresses stage 9's automatic POOL enable:
/// stage 10 is the only enable then. The internal skip flag suppresses both
/// enables and leaves stage 9's journal creation and pool-mode read unchanged.
fn run_create_mirror_stage(
    io: &mut impl CreateMirrorStage,
    journaling: bool,
    pool_mode: Result<u32, i32>,
    explicit: Option<u64>,
    skip: bool,
) -> i32 {
    let mut journal_pool_mode = None;
    if journaling {
        let mode = match pool_mode {
            Ok(mode) => mode,
            Err(status) => {
                let _ = io.cleanup_image();
                return status;
            }
        };
        let status = io.create_journal();
        if status != 0 {
            let _ = io.cleanup_image();
            return status;
        }
        journal_pool_mode = Some(mode);
    }
    if skip {
        return 0;
    }
    if explicit.is_none() && journal_pool_mode == Some(crate::image_api::mirror_pool::MODE_POOL) {
        let status = io.enable_pool_journal();
        if status != 0 {
            let _ = io.remove_journal();
            let _ = io.cleanup_image();
            return status;
        }
    }
    let Some(mode) = explicit else {
        return 0;
    };
    let outcome = io.enable_explicit(mode);
    if outcome.status == 0 {
        return 0;
    }
    // D1: stock leaks the mirror snapshot's map object and its snapshot id.
    if let Some(snapshot_id) = outcome.snapshot_id {
        let status = io.remove_mirror_snapshot(snapshot_id);
        if status != 0 {
            diag!(
                "WARNING RBD image create D1 mirror snapshot cleanup failed ({status}); snapshot={snapshot_id}"
            );
        }
    }
    if journaling {
        let _ = io.remove_journal();
    }
    let _ = io.cleanup_image();
    outcome.status
}

/// Stage-9/10 adapter over the actual create resources.
struct JournalStage<'a, 'b> {
    contexts: &'a mut RadosContextPair,
    /// The effective data pool when it differs from the metadata pool; the
    /// mirror snapshot's id is allocated there.
    data: Option<&'a RadosContextPair>,
    fns: &'a CreateFns,
    claims: &'a CreateClaims<'b>,
    map_object: &'a CStr,
    image_id: &'a str,
    journal: Option<&'a CreateJournal>,
    features: u64,
}

impl CreateMirrorStage for JournalStage<'_, '_> {
    fn create_journal(&mut self) -> i32 {
        crate::image_api::mirror_image_enable::create_image_journal_with(
            self.contexts,
            self.image_id.as_bytes(),
            self.journal.and_then(|journal| journal.order),
            self.journal.and_then(|journal| journal.splay),
            self.journal.and_then(|journal| journal.pool.as_deref()),
        )
    }
    fn enable_pool_journal(&mut self) -> i32 {
        crate::image_api::mirror_image_enable::enable_journal_mirror(
            self.contexts,
            self.image_id.as_bytes(),
        )
    }
    fn enable_explicit(&mut self, mode: u64) -> MirrorEnable {
        crate::image_api::mirror_image_enable::enable_image(
            self.contexts,
            self.image_id.as_bytes(),
            None,
            mode as i32,
            true,
        )
    }
    fn remove_journal(&mut self) -> i32 {
        crate::image_api::mirror_image_enable::remove_image_journal(
            self.contexts,
            self.image_id.as_bytes(),
        )
    }
    fn remove_mirror_snapshot(&mut self, snapshot_id: u64) -> i32 {
        let mut status = 0;
        match RadosContextPair::object_map_snapshot_name(self.image_id.as_bytes(), snapshot_id) {
            Ok(object) => {
                let removed = self.contexts.remove_pool_object_raw(&object);
                if removed != 0 && removed != -libc::ENOENT {
                    status = removed;
                }
            }
            Err(error) => status = error,
        }
        let released = match self.data {
            Some(data) => data.release_data_snapshot(snapshot_id),
            None => self.contexts.release_data_snapshot(snapshot_id),
        };
        if released != 0 && released != -libc::ENOENT {
            status = released;
        }
        status
    }
    fn cleanup_image(&mut self) -> i32 {
        self.contexts.rollback_create_stage9(
            self.fns,
            self.claims,
            self.map_object,
            self.features,
            0,
        )
    }
}

fn encoded_string(value: &[u8], output: &mut Vec<u8>) -> Result<(), i32> {
    let length = u32::try_from(value.len()).map_err(|_| -libc::E2BIG)?;
    output.extend_from_slice(&length.to_le_bytes());
    output.extend_from_slice(value);
    Ok(())
}

fn object_count(geometry: &CreateGeometry) -> Result<u64, i32> {
    let unit = u128::from(geometry.stripe_unit);
    let count = u128::from(geometry.stripe_count);
    let set = u128::from(1u64 << geometry.order) * count;
    let size = u128::from(geometry.size);
    let result = (size / set) * count + ((size % set).div_ceil(unit)).min(count);
    u64::try_from(result).map_err(|_| -libc::EOVERFLOW)
}

pub(crate) fn random_image_id() -> Result<String, i32> {
    let mut bytes = [0u8; 16];
    File::open("/dev/urandom")
        .and_then(|mut source| source.read_exact(&mut bytes))
        .map_err(|_| -libc::EIO)?;
    let mut id = String::with_capacity(32);
    for byte in bytes {
        use std::fmt::Write;
        write!(&mut id, "{byte:02x}").map_err(|_| -libc::EIO)?;
    }
    Ok(id)
}

/// Use the full prefix budget without modulo bias. Twenty-two base62 digits
/// carry over128 random bits; even a19-digit pool ID leaves14 (~83 bits).
fn random_data_pool_image_id(metadata_pool: i64) -> Result<String, i32> {
    if metadata_pool < 0 {
        return Err(-libc::EINVAL);
    }
    const ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
    let prefix_length = format!("rbd_data.{metadata_pool}.").len();
    let length = 43usize
        .checked_sub(prefix_length)
        .ok_or(-libc::EINVAL)?
        .min(22);
    let accepted = (256 / ALPHABET.len()) * ALPHABET.len();
    let mut source = File::open("/dev/urandom").map_err(|_| -libc::EIO)?;
    let mut id = String::with_capacity(length);
    let mut bytes = [0u8; 32];
    while id.len() < length {
        source.read_exact(&mut bytes).map_err(|_| -libc::EIO)?;
        for byte in bytes {
            if usize::from(byte) < accepted {
                id.push(ALPHABET[usize::from(byte) % ALPHABET.len()] as char);
                if id.len() == length {
                    break;
                }
            }
        }
    }
    Ok(id)
}

/// Stage-1 inner validation of the requested geometry (create-lifecycle.md
/// "Ordered successful stages" 1). Pure: it must stay the first thing create
/// does so a refusal mutates nothing.
fn validate_create_geometry(name: &CStr, geometry: &CreateGeometry) -> Result<(), c_int> {
    if name.to_bytes().is_empty()
        || geometry.order == 0
        || geometry.order >= 64
        || geometry.stripe_unit == 0
        || geometry.stripe_count == 0
        || geometry.stripe_unit > (1u64 << geometry.order)
        || !(1u64 << geometry.order).is_multiple_of(geometry.stripe_unit)
    {
        return Err(-libc::EINVAL);
    }
    if geometry.features & !0xfff != 0 {
        return Err(-libc::ENOSYS);
    }
    if geometry.features & !0xff != 0 {
        return Err(-libc::EOPNOTSUPP);
    }
    // D2: only the two pinned mirror modes are decodable by every reader. An
    // option value outside 0/1 is refused before the first mutation instead
    // of writing an undefined mode byte.
    if geometry.mirror_mode.is_some_and(|mode| mode > 1) {
        return Err(-libc::EINVAL);
    }
    Ok(())
}

impl RadosContextPair {
    /// Load the class-creation entry points of the consumer's library.
    fn create_fns(&self) -> Result<CreateFns, i32> {
        unsafe { CreateFns::load(&self.symbols) }.map_err(|error| {
            diag!("WARNING librados entry point unavailable: {error}");
            -libc::ENOSYS
        })
    }

    /// Publish a copied baseline only while the snapshot still records a hole.
    pub(crate) fn update_copyup_snapshot_map(
        &mut self,
        image_id: &[u8],
        snapshot_id: u64,
        number: u64,
        state: rustyrbd::ObjectState,
    ) -> i32 {
        let object = match Self::object_map_snapshot_name(image_id, snapshot_id) {
            Ok(object) => object,
            Err(status) => return status,
        };
        let Some(end) = number.checked_add(1) else {
            return -libc::EINVAL;
        };
        let mut input = number.to_le_bytes().to_vec();
        input.extend_from_slice(&end.to_le_bytes());
        input.push(state as u8);
        input.push(1);
        input.push(rustyrbd::ObjectState::Nonexistent as u8);
        self.class_write_exec_op(&object, c"rbd", c"object_map_update", &input)
    }

    /// Copy the full checksummed head map into one snapshot-map object.
    pub fn create_object_map_snapshot(&mut self, image_id: &[u8], snapshot_id: u64) -> i32 {
        let object = match Self::object_map_snapshot_name(image_id, snapshot_id) {
            Ok(object) => object,
            Err(status) => return status,
        };
        let fns = match self.create_fns() {
            Ok(fns) => fns,
            Err(status) => return status,
        };
        let head = match CString::new([b"rbd_object_map.".as_slice(), image_id].concat()) {
            Ok(object) => object,
            Err(_) => return -libc::EINVAL,
        };
        let mut size = 0u64;
        let status = unsafe {
            (fns.stat)(
                self.owner.metadata,
                head.as_ptr(),
                &mut size,
                ptr::null_mut(),
            )
        };
        if status != 0 {
            return status;
        }
        let max_data = MAX_OBJECT_MAP_OBJECTS.div_ceil(4);
        let max_crc_blocks = max_data.div_ceil(4096);
        let max_size = 18u64 + max_data + 12 + 4 * max_crc_blocks;
        if size < 22 || size > max_size || size > isize::MAX as u64 {
            return -libc::EIO;
        }
        let Ok(length) = usize::try_from(size) else {
            return -libc::EOVERFLOW;
        };
        let mut bytes = Vec::new();
        if bytes.try_reserve_exact(length).is_err() {
            return -libc::ENOMEM;
        }
        bytes.resize(length, 0);
        let read = unsafe {
            (fns.read)(
                self.owner.metadata,
                head.as_ptr(),
                bytes.as_mut_ptr().cast(),
                length,
                0,
            )
        };
        if read < 0 {
            return read;
        }
        if read as usize != length {
            return -libc::EIO;
        }
        write_full_object(fns.write_full, self.owner.metadata, &object, &bytes)
    }

    /// Load the snapshot map through the class, which validates its on-disk
    /// checksums and returns the encoding accepted by snapshot-map merge.
    pub fn read_object_map_snapshot(
        &mut self,
        image_id: &[u8],
        snapshot_id: u64,
    ) -> Result<Vec<u8>, i32> {
        let object = Self::object_map_snapshot_name(image_id, snapshot_id)?;
        self.read_class_object_in(&object, c"rbd", c"object_map_load", &[])
            .map_err(crate::image_api::read_errno)
    }

    /// Delete one snapshot-map object. Missing objects are reported.
    pub fn remove_object_map_snapshot(&mut self, image_id: &[u8], snapshot_id: u64) -> i32 {
        let object = match Self::object_map_snapshot_name(image_id, snapshot_id) {
            Ok(object) => object,
            Err(status) => return status,
        };
        let fns = match self.create_fns() {
            Ok(fns) => fns,
            Err(status) => return status,
        };
        fns.remove_object(self.owner.metadata, &object)
    }

    /// Remove one image-owned object from the selected metadata or data pool.
    /// An already absent object is in the desired state.
    pub fn remove_image_object(&mut self, object: &CStr, data_pool: bool) -> i32 {
        let fns = match self.create_fns() {
            Ok(fns) => fns,
            Err(status) => return status,
        };
        fns.remove_object(
            if data_pool {
                self.owner.data
            } else {
                self.owner.metadata
            },
            object,
        )
    }

    /// Resolve a published image identity through the current directory.
    /// Clone/removal name lookup must not trust a leftover rbd_id object.
    pub(crate) fn image_directory_id(&self, name: &CStr) -> Result<Vec<u8>, i32> {
        let mut input = Vec::new();
        encoded_string(name.to_bytes(), &mut input)?;
        let reply = self
            .read_class_object_in(c"rbd_directory", c"rbd", c"dir_get_id", &input)
            .map_err(crate::image_api::read_errno)?;
        let length = reply.get(..4).ok_or(-libc::EIO)?;
        let length = u32::from_le_bytes([length[0], length[1], length[2], length[3]]) as usize;
        let id = reply.get(4..).ok_or(-libc::EIO)?;
        if id.len() != length || id.is_empty() || !id.iter().all(u8::is_ascii_alphanumeric) {
            return Err(-libc::EIO);
        }
        Ok(id.to_vec())
    }

    /// Remove the matching name/ID pair from the RBD directory class.
    pub fn remove_image_directory_entry(&mut self, name: &CStr, id: &[u8]) -> i32 {
        let fns = match self.create_fns() {
            Ok(fns) => fns,
            Err(status) => return status,
        };
        let mut input = Vec::new();
        if let Err(status) = encoded_string(name.to_bytes(), &mut input)
            .and_then(|()| encoded_string(id, &mut input))
        {
            return status;
        }
        fns.class_write(
            self.owner.metadata,
            c"rbd_directory",
            c"dir_remove_image",
            &input,
            false,
        )
    }

    /// Move one directory entry from `src` to `dest` for a fixed image ID.
    /// The source pair must match or the class refuses with `-ESTALE`.
    pub fn rename_image_directory_entry(&mut self, src: &CStr, dest: &CStr, id: &[u8]) -> i32 {
        let fns = match self.create_fns() {
            Ok(fns) => fns,
            Err(status) => return status,
        };
        let mut input = Vec::new();
        if let Err(status) = encoded_string(src.to_bytes(), &mut input)
            .and_then(|()| encoded_string(dest.to_bytes(), &mut input))
            .and_then(|()| encoded_string(id, &mut input))
        {
            return status;
        }
        fns.class_write(
            self.owner.metadata,
            c"rbd_directory",
            c"dir_rename_image",
            &input,
            false,
        )
    }

    /// Write one pool-metadata class method on the `rbd_info` object.
    pub fn pool_metadata_mutate(&mut self, method: &CStr, input: &[u8]) -> i32 {
        let fns = match self.create_fns() {
            Ok(fns) => fns,
            Err(status) => return status,
        };
        fns.class_write(self.owner.metadata, c"rbd_info", method, input, false)
    }

    /// Write one non-exclusive class method on a named object of this context.
    pub fn class_write_object(&mut self, object: &CStr, method: &CStr, input: &[u8]) -> i32 {
        let fns = match self.create_fns() {
            Ok(fns) => fns,
            Err(status) => return status,
        };
        fns.class_write(self.owner.metadata, object, method, input, false)
    }

    /// Create one object exclusively and run a class method on it in one op.
    pub fn exclusive_class_write_object(
        &mut self,
        object: &CStr,
        method: &CStr,
        input: &[u8],
    ) -> i32 {
        let fns = match self.create_fns() {
            Ok(fns) => fns,
            Err(status) => return status,
        };
        fns.exclusive_class_write(self.owner.metadata, object, method, input)
    }

    /// Write one class method and delete the object in the same write op.
    pub fn class_write_remove_object(&mut self, object: &CStr, method: &CStr, input: &[u8]) -> i32 {
        let fns = match self.create_fns() {
            Ok(fns) => fns,
            Err(status) => return status,
        };
        let op = unsafe { (fns.create)() };
        if op.is_null() {
            return -libc::ENOMEM;
        }
        let mut class_status = 0;
        unsafe {
            (fns.exec)(
                op,
                c"rbd".as_ptr(),
                method.as_ptr(),
                input.as_ptr().cast(),
                input.len(),
                &mut class_status,
            );
            (fns.op_remove)(op);
        }
        let status =
            unsafe { (fns.operate)(op, self.owner.metadata, object.as_ptr(), ptr::null_mut(), 0) };
        unsafe { (fns.release)(op) };
        if status != 0 { status } else { class_status }
    }

    /// Remove precisely the metadata version whose identity was checked.
    /// A replacement object must never be deleted after a successful read of
    /// the old image ID. Version assertion and remove form one transaction.
    pub(crate) fn remove_metadata_object_version(&self, object: &CStr, version: u64) -> i32 {
        let fns = match self.create_fns() {
            Ok(fns) => fns,
            Err(status) => return status,
        };
        let assert_version = match unsafe {
            self.symbols.get::<unsafe extern "C" fn(*mut c_void, u64)>(
                c"rados_write_op_assert_version".to_bytes_with_nul(),
            )
        } {
            Ok(call) => call,
            Err(_) => return -libc::ENOSYS,
        };
        let op = unsafe { (fns.create)() };
        if op.is_null() {
            return -libc::ENOMEM;
        }
        unsafe {
            assert_version(op, version);
            (fns.op_remove)(op);
        }
        let status =
            unsafe { (fns.operate)(op, self.owner.metadata, object.as_ptr(), ptr::null_mut(), 0) };
        unsafe { (fns.release)(op) };
        status
    }

    /// Execute one OSD class method on an object and return its status.
    ///
    /// The class name, method name and encoded input buffer are supplied by the
    /// caller; the operation is atomic (one write transaction) on the metadata
    /// pool object named by `object`.
    pub fn class_write_exec_op(
        &self,
        object: &CStr,
        class: &CStr,
        method: &CStr,
        input: &[u8],
    ) -> i32 {
        self.class_write_exec_op_on(self.owner.metadata, object, class, method, input)
    }

    /// Execute one OSD class method on an object of this context's data pool.
    pub fn class_write_exec_op_data(
        &self,
        object: &CStr,
        class: &CStr,
        method: &CStr,
        input: &[u8],
    ) -> i32 {
        self.class_write_exec_op_on(self.owner.data, object, class, method, input)
    }

    fn class_write_exec_op_on(
        &self,
        io: *mut c_void,
        object: &CStr,
        class: &CStr,
        method: &CStr,
        input: &[u8],
    ) -> i32 {
        let fns = match self.create_fns() {
            Ok(fns) => fns,
            Err(status) => return status,
        };
        let op = unsafe { (fns.create)() };
        if op.is_null() {
            return -libc::ENOMEM;
        }
        let mut class_status = 0;
        unsafe {
            (fns.exec)(
                op,
                class.as_ptr(),
                method.as_ptr(),
                input.as_ptr().cast(),
                input.len(),
                &mut class_status,
            );
        }
        let status = unsafe { (fns.operate)(op, io, object.as_ptr(), ptr::null_mut(), 0) };
        unsafe { (fns.release)(op) };
        if status != 0 { status } else { class_status }
    }

    /// Create one object in this context's metadata pool, non-exclusively.
    pub fn create_pool_object(&mut self, object: &CStr) -> i32 {
        let fns = match self.create_fns() {
            Ok(fns) => fns,
            Err(status) => return status,
        };
        fns.create_object(self.owner.metadata, object, false)
    }

    /// Create one metadata object exclusively and write its full contents in
    /// the same op (the format-1 header create, D3). An existing object fails
    /// the op with `-EEXIST` and is not touched.
    pub(crate) fn create_metadata_object_exclusive(&self, object: &CStr, data: &[u8]) -> i32 {
        let fns = match self.create_fns() {
            Ok(fns) => fns,
            Err(status) => return status,
        };
        let op = unsafe { (fns.create)() };
        if op.is_null() {
            return -libc::ENOMEM;
        }
        unsafe {
            (fns.op_create)(op, 1, ptr::null());
            (fns.write_full_op)(op, data.as_ptr().cast(), data.len());
        }
        let status =
            unsafe { (fns.operate)(op, self.owner.metadata, object.as_ptr(), ptr::null_mut(), 0) };
        unsafe { (fns.release)(op) };
        status
    }

    /// Stat one object in this context's metadata pool: zero when present.
    pub fn stat_pool_object(&self, object: &CStr) -> i32 {
        let fns = match self.create_fns() {
            Ok(fns) => fns,
            Err(status) => return status,
        };
        let mut size = 0u64;
        let status = unsafe {
            (fns.stat)(
                self.owner.metadata,
                object.as_ptr(),
                &mut size,
                ptr::null_mut(),
            )
        };
        if status == 0 { 0 } else { status }
    }

    /// Stat one object in this context's data pool: zero when present.
    pub fn stat_data_object(&self, object: &CStr) -> i32 {
        let fns = match self.create_fns() {
            Ok(fns) => fns,
            Err(status) => return status,
        };
        let mut size = 0u64;
        let status =
            unsafe { (fns.stat)(self.owner.data, object.as_ptr(), &mut size, ptr::null_mut()) };
        if status == 0 { 0 } else { status }
    }

    /// Read physical presence and size for a committed raw-RADOS lab oracle.
    #[cfg(feature = "lab-diagnostics")]
    pub fn inspect_data_object(&self, object: &CStr) -> (i32, Option<u64>) {
        let fns = match self.create_fns() {
            Ok(fns) => fns,
            Err(status) => return (status, None),
        };
        let mut size = 0u64;
        let status =
            unsafe { (fns.stat)(self.owner.data, object.as_ptr(), &mut size, ptr::null_mut()) };
        (status, (status == 0).then_some(size))
    }

    /// Remove one object from this context's metadata pool; a missing object
    /// is not an error.
    #[cfg(feature = "experimental-write")]
    pub fn remove_pool_object(&self, object: &CStr) -> i32 {
        let fns = match self.create_fns() {
            Ok(fns) => fns,
            Err(status) => return status,
        };
        let status = unsafe { (fns.remove)(self.owner.metadata, object.as_ptr()) };
        if status == -libc::ENOENT { 0 } else { status }
    }

    /// Remove one object from this context's data pool; a missing object is
    /// not an error.
    pub fn remove_data_object(&self, object: &CStr) -> i32 {
        let fns = match self.create_fns() {
            Ok(fns) => fns,
            Err(status) => return status,
        };
        let status = unsafe { (fns.remove)(self.owner.data, object.as_ptr()) };
        if status == -libc::ENOENT { 0 } else { status }
    }

    /// Remove one object from this context's metadata pool, keeping the raw
    /// status (`-ENOENT` when the object is absent).
    pub fn remove_pool_object_raw(&self, object: &CStr) -> i32 {
        let fns = match self.create_fns() {
            Ok(fns) => fns,
            Err(status) => return status,
        };
        unsafe { (fns.remove)(self.owner.metadata, object.as_ptr()) }
    }

    /// Remove one object from this context's data pool, keeping the raw
    /// status (`-ENOENT` when the object is absent).
    pub fn remove_data_object_raw(&self, object: &CStr) -> i32 {
        let fns = match self.create_fns() {
            Ok(fns) => fns,
            Err(status) => return status,
        };
        unsafe { (fns.remove)(self.owner.data, object.as_ptr()) }
    }

    /// A private removal DATA context must capture the current live snapshots
    /// before deleting HEAD, including revisions needed by mirror promotion.
    pub(crate) fn select_removal_snap_context(
        &self,
        snapc: &rustyrbd::ImageSnapContext,
    ) -> Result<(), i32> {
        type SetWriteContext = unsafe extern "C" fn(*mut c_void, u64, *mut u64, i32) -> i32;
        if self.owner.data.is_null() {
            return Ok(());
        }
        let select = unsafe {
            self.symbols
                .get::<SetWriteContext>(b"rados_ioctx_selfmanaged_snap_set_write_ctx\0")
        }
        .map_err(|_| -libc::ENOSYS)?;
        let mut ids = snapc.ids.clone();
        let count = i32::try_from(ids.len()).map_err(|_| -libc::E2BIG)?;
        let status = unsafe { select(self.owner.data, snapc.sequence, ids.as_mut_ptr(), count) };
        if status == 0 { Ok(()) } else { Err(status) }
    }

    /// Enable the RBD application on this context's pool.
    pub fn pool_app_enable(&self, force: bool) -> i32 {
        let fns = match self.create_fns() {
            Ok(fns) => fns,
            Err(status) => return status,
        };
        unsafe {
            (fns.pool_app_enable)(
                self.owner.metadata,
                c"rbd".as_ptr(),
                if force { 1 } else { 0 },
            )
        }
    }

    /// Allocate a self-managed snapshot ID: the new ID on success.
    pub fn self_snap_create(&self) -> Result<u64, i32> {
        let fns = self.create_fns()?;
        let mut id = 0u64;
        let status = unsafe { (fns.self_snap_create)(self.owner.metadata, &mut id) };
        if status == 0 { Ok(id) } else { Err(status) }
    }

    /// Remove one self-managed snapshot by ID.
    pub fn self_snap_remove(&self, id: u64) -> i32 {
        let fns = match self.create_fns() {
            Ok(fns) => fns,
            Err(status) => return status,
        };
        unsafe { (fns.self_snap_remove)(self.owner.metadata, id) }
    }

    /// Write one object's full content in this context's metadata pool.
    pub fn write_full_pool_object(&self, object: &CStr, data: &[u8]) -> i32 {
        let fns = match self.create_fns() {
            Ok(fns) => fns,
            Err(status) => return status,
        };
        unsafe {
            (fns.write_full)(
                self.owner.metadata,
                object.as_ptr(),
                data.as_ptr().cast(),
                data.len(),
            )
        }
    }

    /// Create one object exclusively and write its full content in this
    /// context's metadata pool.
    pub fn exclusive_write_full_pool_object(&self, object: &CStr, data: &[u8]) -> i32 {
        let fns = match self.create_fns() {
            Ok(fns) => fns,
            Err(status) => return status,
        };
        fns.exclusive_write_full(self.owner.metadata, object, data)
    }

    /// Read one object's full content from this context's metadata pool.
    /// A missing object is `Ok(None)`.
    pub fn read_pool_object(&self, object: &CStr) -> Result<Option<Vec<u8>>, i32> {
        let fns = self.create_fns()?;
        let mut size = 0u64;
        let status = unsafe {
            (fns.stat)(
                self.owner.metadata,
                object.as_ptr(),
                &mut size,
                ptr::null_mut(),
            )
        };
        if status == -libc::ENOENT {
            return Ok(None);
        }
        if status != 0 {
            return Err(status);
        }
        let mut buffer = vec![0u8; size as usize];
        let read = unsafe {
            (fns.read)(
                self.owner.metadata,
                object.as_ptr(),
                buffer.as_mut_ptr().cast::<c_char>(),
                buffer.len(),
                0,
            )
        };
        if read < 0 {
            return Err(read);
        }
        if read as usize != size as usize {
            return Err(-libc::EIO);
        }
        Ok(Some(buffer))
    }

    /// Query both current client-compatibility release fields of this connection.
    pub(crate) fn min_client_release(&self) -> Result<i8, i32> {
        type GetMin = unsafe extern "C" fn(*mut c_void, *mut i8, *mut i8) -> i32;
        let get_min: GetMin = unsafe { self.symbols.get(b"rados_get_min_compatible_client\0") }
            .map_err(|error| crate::image_api::context_errno(error.into()))?;
        let cluster = unsafe { (self.owner.fns.get_cluster)(self.owner.metadata) };
        if cluster.is_null() {
            return Err(-libc::EINVAL);
        }
        let (mut derived, mut required) = (0, 0);
        let status = unsafe { get_min(cluster, &mut derived, &mut required) };
        if status != 0 {
            Err(status)
        } else {
            Ok(derived.max(required))
        }
    }

    /// Read a numeric RBD configuration value from the cluster that owns this
    /// context. The server and original library may be configured differently.
    pub fn rbd_config_u64(&self, key: &CStr) -> Result<u64, i32> {
        let value = self.rbd_config_string(key)?;
        value.parse::<u64>().map_err(|_| -libc::EINVAL)
    }

    /// Read a boolean RBD configuration value from the cluster that owns this
    /// context. The cluster reports a boolean option as `true` or `false`.
    pub fn rbd_config_bool(&self, key: &CStr) -> Result<bool, i32> {
        match self.rbd_config_string(key)?.as_str() {
            "true" => Ok(true),
            "false" => Ok(false),
            _ => Err(-libc::EINVAL),
        }
    }

    /// The mon client name of this connection (e.g. `client.0`), used as the
    /// lock identity for the exclusive RBD lock.
    pub fn client_name(&self) -> Result<Vec<u8>, i32> {
        self.rbd_config_string(c"client_name")
            .map(|value| value.into_bytes())
    }

    /// Read one RBD configuration value as text from the cluster that owns
    /// this context.
    pub(crate) fn rbd_config_string(&self, key: &CStr) -> Result<String, i32> {
        crate::image_api::local_config_value(self, key)
    }

    /// Create an image ID, directory entry, header and optional object map.
    /// Failed later stages undo previously completed owned objects. A rollback
    /// error is logged because the original operation error still belongs to
    /// the caller and the residual metadata needs operator attention.
    pub fn create_image(&mut self, name: &CStr, geometry: &CreateGeometry) -> i32 {
        self.create_image_destination(name, geometry, None, false)
    }

    /// Create in an explicit/configured data pool, with metadata retained here.
    /// Empty names select the metadata pool; absent names resolve destination
    /// configuration. Only omitted FEATURES negotiates.
    pub fn create_image_destination(
        &mut self,
        name: &CStr,
        geometry: &CreateGeometry,
        data_pool: Option<&CStr>,
        negotiate: bool,
    ) -> i32 {
        self.create_image_destination_with_id(name, geometry, data_pool, negotiate, None)
    }

    /// Create with a caller-chosen image ID.
    ///
    /// The migration prepare generates the destination ID before the image
    /// exists so its source record can name the destination (spec Q3 before
    /// Q4); every other caller passes `None` and keeps the generated ID.
    pub(crate) fn create_image_destination_with_id(
        &mut self,
        name: &CStr,
        geometry: &CreateGeometry,
        data_pool: Option<&CStr>,
        negotiate: bool,
        image_id: Option<&str>,
    ) -> i32 {
        let configured;
        let data_pool = match data_pool {
            Some(pool) => pool,
            None => {
                let overrides = match crate::create_api::creation_pool_overrides(self) {
                    Ok(overrides) => overrides,
                    Err(status) => return status,
                };
                configured = match crate::create_api::configured_data_pool(self, &overrides, None) {
                    Ok(pool) => pool,
                    Err(status) => return status,
                };
                &configured
            }
        };
        self.create_image_inner(name, geometry, negotiate, data_pool, image_id)
    }

    fn create_image_inner(
        &mut self,
        name: &CStr,
        geometry: &CreateGeometry,
        negotiate: bool,
        data_pool_name: &CStr,
        image_id: Option<&str>,
    ) -> i32 {
        if let Err(status) = validate_create_geometry(name, geometry) {
            return status;
        }
        let count = match object_count(geometry) {
            Ok(count) => count,
            Err(status) => return status,
        };
        if count > 256_000_000 && geometry.features & 8 != 0 {
            return -libc::EINVAL;
        }
        let fns = match self.create_fns() {
            Ok(fns) => fns,
            Err(status) => return status,
        };
        let data_pool_id = match (!data_pool_name.to_bytes().is_empty()).then_some(data_pool_name) {
            Some(name) => {
                let cluster = unsafe { (self.owner.fns.get_cluster)(self.owner.metadata) };
                if cluster.is_null() {
                    return -libc::EINVAL;
                }
                let pool = unsafe { (self.owner.fns.pool_lookup)(cluster, name.as_ptr()) };
                if pool < 0 {
                    return i32::try_from(pool).unwrap_or(-libc::EIO);
                }
                pool
            }
            None => self.owner.pool,
        };
        let data_contexts = if data_pool_id != self.owner.pool {
            match self.for_pool_namespace(data_pool_id, &self.owner.namespace) {
                Ok(contexts) => Some(contexts),
                Err(error) => return crate::image_api::context_errno(error),
            }
        } else {
            None
        };
        let requested_features =
            (geometry.features & !128) | if data_contexts.is_some() { 128 } else { 0 };
        let validate_pool = match self.rbd_config_bool(c"rbd_validate_pool") {
            Ok(validate) => validate,
            Err(status) => return status,
        };
        if validate_pool {
            let pool = match self.for_pool_namespace(data_pool_id, b"") {
                Ok(pool) => pool,
                Err(error) => return crate::image_api::context_errno(error),
            };
            let status = fns.validate_pool(pool.owner.metadata);
            if status != 0 {
                return status;
            }
        }
        let id = match image_id {
            Some(id) => id.to_owned(),
            None => match if data_contexts.is_some() {
                random_data_pool_image_id(self.owner.pool)
            } else {
                random_image_id()
            } {
                Ok(id) => id,
                Err(status) => return status,
            },
        };
        let id_object = match CString::new([b"rbd_id.".as_slice(), name.to_bytes()].concat()) {
            Ok(object) => object,
            Err(_) => return -libc::EINVAL,
        };
        let Ok(header_object) = CString::new(format!("rbd_header.{id}")) else {
            return -libc::EINVAL;
        };
        let Ok(map_object) = CString::new(format!("rbd_object_map.{id}")) else {
            return -libc::EINVAL;
        };
        let io = self.owner.metadata;
        let mut input = Vec::new();
        if let Err(status) = encoded_string(name.to_bytes(), &mut input)
            .and_then(|()| encoded_string(id.as_bytes(), &mut input))
        {
            return status;
        }
        let status = fns.directory_add(io, !self.owner.namespace.is_empty(), &input);
        if status != 0 {
            return status;
        }
        let mut claims = CreateClaims {
            name,
            id: &id,
            id_object: &id_object,
            id_owned: false,
            header: None,
        };
        input.clear();
        if let Err(status) = encoded_string(id.as_bytes(), &mut input) {
            return self.rollback_create(&fns, &claims, status);
        }
        let status = fns.class_write(io, &id_object, c"set_id", &input, true);
        if status != 0 {
            return self.rollback_create(&fns, &claims, status);
        }
        claims.id_owned = true;
        let features = if negotiate {
            match self.read_class_object_in(c"rbd_directory", c"rbd", c"get_all_features", &[]) {
                Ok(bytes) if bytes.len() >= 8 => {
                    let mut encoded = [0u8; 8];
                    encoded.copy_from_slice(&bytes[..8]);
                    requested_features & u64::from_le_bytes(encoded)
                }
                Ok(_) => {
                    diag!(
                        "WARNING RBD feature negotiation returned a short reply; retaining configured features"
                    );
                    requested_features
                }
                Err(error) => {
                    diag!(
                        "WARNING RBD feature negotiation failed ({error:?}); retaining configured features"
                    );
                    requested_features
                }
            }
        } else {
            requested_features
        };
        input.clear();
        input.extend_from_slice(&geometry.size.to_le_bytes());
        input.push(geometry.order);
        input.extend_from_slice(&features.to_le_bytes());
        let prefix = if data_contexts.is_some() {
            format!("rbd_data.{}.{id}", self.owner.pool)
        } else {
            format!("rbd_data.{id}")
        };
        if prefix.len() > 43 {
            return self.rollback_create(&fns, &claims, -libc::EINVAL);
        }
        if let Err(status) = encoded_string(prefix.as_bytes(), &mut input) {
            return self.rollback_create(&fns, &claims, status);
        }
        // The public creation request includes the signed data-pool selector.
        let stored_data_pool = if data_contexts.is_some() {
            data_pool_id
        } else {
            -1
        };
        input.extend_from_slice(&stored_data_pool.to_le_bytes());
        let status = fns.class_write(io, &header_object, c"create", &input, true);
        if status != 0 {
            return self.rollback_create(&fns, &claims, status);
        }
        claims.header = Some(&header_object);
        if geometry.stripe_unit != 1u64 << geometry.order || geometry.stripe_count != 1 {
            input.clear();
            input.extend_from_slice(&geometry.stripe_unit.to_le_bytes());
            input.extend_from_slice(&geometry.stripe_count.to_le_bytes());
            let status =
                fns.class_write(io, &header_object, c"set_stripe_unit_count", &input, false);
            if status != 0 {
                return self.rollback_create(&fns, &claims, status);
            }
        }
        if features & 8 != 0 {
            // The compound exclusive create + resize either commits entirely
            // or owns nothing. Never resize/remove a pre-existing map.
            input.clear();
            input.extend_from_slice(&count.to_le_bytes());
            input.push(0);
            let status = fns.class_write(io, &map_object, c"object_map_resize", &input, true);
            if status != 0 {
                return self.rollback_create(&fns, &claims, status);
            }
        }
        if features & (1 << 6) != 0 || geometry.mirror_mode.is_some() {
            // Stages 9-10: read the pool mirror mode (a missing rbd_mirroring
            // object means DISABLED) and create the journal, then the final
            // mirror integration (automatic POOL enable, or the forced enable
            // of the explicit option). The stage owns the cleanup-table order.
            let pool_mode = if features & (1 << 6) != 0 {
                crate::image_api::mirror_pool::read_mirror_mode(self)
            } else {
                Ok(0)
            };
            let mut stage = JournalStage {
                contexts: self,
                data: data_contexts.as_ref(),
                fns: &fns,
                claims: &claims,
                map_object: &map_object,
                image_id: &id,
                journal: geometry.journal.as_ref(),
                features,
            };
            let status = run_create_mirror_stage(
                &mut stage,
                features & (1 << 6) != 0,
                pool_mode,
                geometry.mirror_mode,
                geometry.mirror_skip,
            );
            if status != 0 {
                return status;
            }
        }
        0
    }

    /// Journal-stage failure cleanup: the journal helper already removed its
    /// partial journal; remove the map (when this create made one), then the
    /// header, ID and directory.
    fn rollback_create_stage9(
        &mut self,
        fns: &CreateFns,
        claims: &CreateClaims<'_>,
        map_object: &CStr,
        features: u64,
        original: i32,
    ) -> i32 {
        let io = self.owner.metadata;
        if features & 8 != 0 {
            let status = fns.remove_object(io, map_object);
            if status != 0 && status != -libc::ENOENT {
                diag!(
                    "WARNING RBD image create stage-9 map cleanup failed ({status}); original={original}"
                );
            }
        }
        self.rollback_create(fns, claims, original)
    }

    fn rollback_create(
        &mut self,
        fns: &CreateFns,
        claims: &CreateClaims<'_>,
        original: i32,
    ) -> i32 {
        let io = self.owner.metadata;
        let mut rollback_error = 0;
        // Failed/ambiguous exclusive creates do not prove ownership. Preserve
        // pre-existing objects and only remove stages known to have succeeded.
        if let Some(header) = claims.header {
            let status = fns.remove_object(io, header);
            if status != 0 {
                rollback_error = status;
            }
        }
        if claims.id_owned {
            let status = fns.remove_object(io, claims.id_object);
            if status != 0 {
                rollback_error = status;
            }
        }
        let mut input = Vec::new();
        let status = match encoded_string(claims.name.to_bytes(), &mut input)
            .and_then(|()| encoded_string(claims.id.as_bytes(), &mut input))
        {
            Ok(()) => fns.class_write(io, c"rbd_directory", c"dir_remove_image", &input, false),
            Err(status) => status,
        };
        if status != 0 {
            rollback_error = status;
        }
        if rollback_error != 0 {
            diag!(
                "WARNING RBD image create rollback failed ({rollback_error}); original={original}"
            );
        }
        original
    }
}

/// Forced format-1 create: the storage steps of the addendum's check order
/// (6-9) against the cluster. `rbd_validate_pool`, the namespace, the
/// `rbd_directory` tmap and the header object are all read through this
/// context's metadata pool and namespace.
impl crate::create_api::LegacyCreateIo for RadosContextPair {
    fn validate_pool(&mut self) -> i32 {
        let validate = match self.rbd_config_bool(c"rbd_validate_pool") {
            Ok(validate) => validate,
            Err(status) => return status,
        };
        if !validate {
            return 0;
        }
        match self.metadata_object_exists(super::legacy_directory::LEGACY_DIRECTORY_OBJECT) {
            0 => 0,
            status if status == -libc::ENOENT => {
                // The directory object is absent. A self-managed snapshot ID
                // round trip proves the pool accepts them; a pool in
                // pool-snapshot mode answers -EINVAL. A failed release is
                // logged, not returned: the ID only served as a probe.
                match self.allocate_data_snapshot() {
                    Ok(id) => {
                        let status = self.release_data_snapshot(id);
                        if status != 0 {
                            rustyrados::diag!(
                                "WARNING format1 create: validation snapshot {id} release failed ({status})"
                            );
                        }
                        0
                    }
                    Err(status) => status,
                }
            }
            status => status,
        }
    }

    fn namespace_is_empty(&self) -> bool {
        self.metadata_location().1.is_empty()
    }

    fn add_directory_entry(&mut self, name: &[u8]) -> i32 {
        match super::legacy_directory::add_name(self, name) {
            Ok(()) => 0,
            Err(status) => status,
        }
    }

    fn remove_directory_entry(&mut self, name: &[u8]) -> i32 {
        match rustyrbd::encode_tmap_remove(name) {
            Ok(commands) => {
                super::legacy_directory::LegacyDirectoryIo::tmap_update(self, &commands)
            }
            Err(_) => -libc::EINVAL,
        }
    }

    fn create_header(&mut self, name: &[u8], header: &[u8]) -> i32 {
        let object = match CString::new([name, b".rbd"].concat()) {
            Ok(object) => object,
            Err(_) => return -libc::EINVAL,
        };
        self.create_metadata_object_exclusive(&object, header)
    }

    fn block_prefix(&mut self) -> Result<Vec<u8>, i32> {
        type GetInstanceId = unsafe extern "C" fn(*mut c_void) -> u64;
        let get_instance_id: GetInstanceId = unsafe {
            self.symbols
                .get(b"rados_get_instance_id\0")
                .map_err(|error| crate::image_api::context_errno(error.into()))?
        };
        let cluster = unsafe { (self.owner.fns.get_cluster)(self.owner.metadata) };
        if cluster.is_null() {
            return Err(-libc::EINVAL);
        }
        let instance = unsafe { get_instance_id(cluster) };
        let mut random = [0u8; 4];
        File::open("/dev/urandom")
            .and_then(|mut source| source.read_exact(&mut random))
            .map_err(|_| -libc::EIO)?;
        // 0..0xffff_fffe, as the pinned prefix generator.
        let random = u32::from_le_bytes(random) % 0xffff_fffe;
        Ok(rustyrbd::legacy_block_prefix(
            (instance >> 32) as u32,
            instance as u32,
            random,
        ))
    }
}

#[cfg(test)]
mod ffi_core_tests {
    use super::*;
    use std::ptr;

    unsafe extern "C" fn read_mock(
        _: *mut c_void,
        _: *const c_char,
        _: *mut c_char,
        _: usize,
        _: u64,
    ) -> i32 {
        -libc::ENOENT
    }

    unsafe extern "C" fn write_full_mock(
        _: *mut c_void,
        _: *const c_char,
        _: *const c_char,
        _: usize,
    ) -> i32 {
        -libc::ENOSPC
    }

    #[test]
    fn separate_pool_ids_fit_the_class_prefix_capacity() {
        for pool in [0, 9, 10, 999_999_999, i64::MAX] {
            let id = random_data_pool_image_id(pool).unwrap();
            assert!(id.as_bytes().iter().all(u8::is_ascii_alphanumeric));
            assert_eq!(id.len(), (43 - format!("rbd_data.{pool}.").len()).min(22));
            assert!(format!("rbd_data.{pool}.{id}").len() <= 43);
        }
        assert_eq!(random_data_pool_image_id(-1), Err(-libc::EINVAL));
    }

    #[test]
    fn rados_read_uses_the_c_int_return_type() {
        let read: RadosRead = read_mock;
        assert_eq!(
            unsafe { read(ptr::null_mut(), c"object".as_ptr(), ptr::null_mut(), 0, 0) },
            -libc::ENOENT
        );
    }

    #[test]
    fn write_full_status_is_propagated() {
        assert_eq!(
            write_full_object(write_full_mock, ptr::null_mut(), c"object", b"data"),
            -libc::ENOSPC
        );
    }

    #[test]
    fn loads_pinned_create_symbols_when_artifact_is_supplied() {
        let Some(path) = std::env::var_os("RBD_TEST_LIBRADOS_PATH") else {
            return;
        };
        let _library = unsafe {
            libloading::os::unix::Library::open(
                Some(path),
                libloading::os::unix::RTLD_LAZY | libloading::os::unix::RTLD_GLOBAL,
            )
        }
        .unwrap();
        unsafe { CreateFns::load(&Symbols) }.unwrap();
    }

    /// Records the create stage-9/10 calls and injects the first failure.
    struct StageRecorder {
        events: Vec<&'static str>,
        create: i32,
        enable: i32,
        explicit: MirrorEnable,
        snapshot_cleanup: i32,
        mode: Option<u64>,
    }

    impl StageRecorder {
        fn new(create: i32, enable: i32) -> Self {
            Self {
                events: Vec::new(),
                create,
                enable,
                explicit: MirrorEnable::default(),
                snapshot_cleanup: 0,
                mode: None,
            }
        }

        fn explicit(status: i32, snapshot_id: Option<u64>) -> Self {
            let mut recorder = Self::new(0, 0);
            recorder.explicit = MirrorEnable {
                status,
                snapshot_id,
            };
            recorder
        }
    }

    impl CreateMirrorStage for StageRecorder {
        fn create_journal(&mut self) -> i32 {
            self.events.push("create");
            self.create
        }
        fn enable_pool_journal(&mut self) -> i32 {
            self.events.push("enable");
            self.enable
        }
        fn enable_explicit(&mut self, mode: u64) -> MirrorEnable {
            self.events.push("enable_explicit");
            self.mode = Some(mode);
            self.explicit
        }
        fn remove_journal(&mut self) -> i32 {
            self.events.push("remove_journal");
            0
        }
        fn remove_mirror_snapshot(&mut self, _snapshot_id: u64) -> i32 {
            self.events.push("remove_snapshot");
            self.snapshot_cleanup
        }
        fn cleanup_image(&mut self) -> i32 {
            self.events.push("cleanup");
            0
        }
    }

    const POOL_MODE: u32 = crate::image_api::mirror_pool::MODE_POOL;

    #[test]
    fn create_mirror_stage_follows_the_cleanup_table() {
        // Mirror-mode fetch failure: reverse image cleanup only.
        let mut recorder = StageRecorder::new(0, 0);
        assert_eq!(
            run_create_mirror_stage(&mut recorder, true, Err(-libc::EIO), None, false),
            -libc::EIO
        );
        assert_eq!(recorder.events, ["cleanup"]);

        // Journal creation failure: the helper removed its partial journal;
        // the reverse image cleanup runs.
        let mut recorder = StageRecorder::new(-libc::ENOSPC, 0);
        assert_eq!(
            run_create_mirror_stage(&mut recorder, true, Ok(0), None, false),
            -libc::ENOSPC
        );
        assert_eq!(recorder.events, ["create", "cleanup"]);

        // IMAGE pool mode: no automatic mirror stage.
        let mut recorder = StageRecorder::new(0, 0);
        assert_eq!(
            run_create_mirror_stage(&mut recorder, true, Ok(1), None, false),
            0
        );
        assert_eq!(recorder.events, ["create"]);

        // POOL mode with a successful automatic journal enable.
        let mut recorder = StageRecorder::new(0, 0);
        assert_eq!(
            run_create_mirror_stage(&mut recorder, true, Ok(POOL_MODE), None, false),
            0
        );
        assert_eq!(recorder.events, ["create", "enable"]);

        // DISABLED pool mode: the journal is created, no mirror stage.
        let mut recorder = StageRecorder::new(0, 0);
        assert_eq!(
            run_create_mirror_stage(&mut recorder, true, Ok(0), None, false),
            0
        );
        assert_eq!(recorder.events, ["create"]);

        // POOL mode mirror failure: journal removal before image cleanup.
        let mut recorder = StageRecorder::new(0, -libc::EBUSY);
        assert_eq!(
            run_create_mirror_stage(&mut recorder, true, Ok(POOL_MODE), None, false),
            -libc::EBUSY
        );
        assert_eq!(
            recorder.events,
            ["create", "enable", "remove_journal", "cleanup"]
        );
    }

    #[test]
    fn explicit_mirror_mode_runs_stage_ten_in_every_pool_mode() {
        // The forced enable is pool-mode agnostic: DISABLED, IMAGE, POOL and
        // an absent `rbd_mirroring` object (read as DISABLED) all enable.
        for pool_mode in [0, 1, POOL_MODE] {
            let mut recorder = StageRecorder::explicit(0, Some(3));
            assert_eq!(
                run_create_mirror_stage(&mut recorder, false, Ok(pool_mode), Some(1), false),
                0,
                "pool mode {pool_mode}"
            );
            assert_eq!(recorder.events, ["enable_explicit"]);
            assert_eq!(recorder.mode, Some(1));
        }
        // An explicit mode suppresses stage 9's automatic POOL enable even
        // with JOURNALING: stage 10 is the only enable.
        let mut recorder = StageRecorder::explicit(0, None);
        assert_eq!(
            run_create_mirror_stage(&mut recorder, true, Ok(POOL_MODE), Some(0), false),
            0
        );
        assert_eq!(recorder.events, ["create", "enable_explicit"]);
        assert_eq!(recorder.mode, Some(0));
    }

    #[test]
    fn explicit_mirror_mode_failure_cleans_up_in_table_order() {
        // E4 failure after E3: D1 (map object + snapshot id), journal, image.
        let mut recorder = StageRecorder::explicit(-libc::EIO, Some(9));
        assert_eq!(
            run_create_mirror_stage(&mut recorder, true, Ok(POOL_MODE), Some(1), false),
            -libc::EIO
        );
        assert_eq!(
            recorder.events,
            [
                "create",
                "enable_explicit",
                "remove_snapshot",
                "remove_journal",
                "cleanup"
            ]
        );

        // A failure before E3 has no snapshot to retire.
        let mut recorder = StageRecorder::explicit(-libc::EINVAL, None);
        assert_eq!(
            run_create_mirror_stage(&mut recorder, true, Ok(0), Some(0), false),
            -libc::EINVAL
        );
        assert_eq!(
            recorder.events,
            ["create", "enable_explicit", "remove_journal", "cleanup"]
        );

        // Without JOURNALING there is no journal to remove.
        let mut recorder = StageRecorder::explicit(-libc::ENOSPC, None);
        assert_eq!(
            run_create_mirror_stage(&mut recorder, false, Ok(0), Some(1), false),
            -libc::ENOSPC
        );
        assert_eq!(recorder.events, ["enable_explicit", "cleanup"]);
    }

    fn geometry(mirror_mode: Option<u64>) -> CreateGeometry {
        CreateGeometry {
            size: 1 << 22,
            features: 1,
            order: 22,
            stripe_unit: 1 << 22,
            stripe_count: 1,
            journal: None,
            mirror_mode,
            mirror_skip: false,
        }
    }

    #[test]
    fn the_skip_flag_leaves_stage_nine_and_suppresses_every_enable() {
        // A clone creates its journal in stage 9 (JOURNALING) but never
        // enables inside create, in any pool mode and with or without the
        // explicit option: the caller enables after the parent attach (C1-C3).
        for pool_mode in [0, 1, POOL_MODE] {
            for explicit in [None, Some(0), Some(1)] {
                let mut recorder = StageRecorder::explicit(0, Some(3));
                assert_eq!(
                    run_create_mirror_stage(&mut recorder, true, Ok(pool_mode), explicit, true),
                    0,
                    "pool mode {pool_mode} explicit {explicit:?}"
                );
                assert_eq!(recorder.events, ["create"]);
            }
        }
        // Without JOURNALING the skip flag performs no provider call at all.
        let mut recorder = StageRecorder::explicit(0, None);
        assert_eq!(
            run_create_mirror_stage(&mut recorder, false, Ok(0), Some(1), true),
            0
        );
        assert!(recorder.events.is_empty());
        // A stage-9 journal failure keeps its documented cleanup even when the
        // create skips the enable.
        let mut recorder = StageRecorder::new(-libc::ENOSPC, 0);
        assert_eq!(
            run_create_mirror_stage(&mut recorder, true, Ok(POOL_MODE), Some(1), true),
            -libc::ENOSPC
        );
        assert_eq!(recorder.events, ["create", "cleanup"]);
        // The pool-mode read failure aborts a skipping create as well.
        let mut recorder = StageRecorder::new(0, 0);
        assert_eq!(
            run_create_mirror_stage(&mut recorder, true, Err(-libc::EIO), Some(1), true),
            -libc::EIO
        );
        assert_eq!(recorder.events, ["cleanup"]);
    }

    #[test]
    fn d2_refuses_undefined_mirror_modes_before_any_mutation() {
        for mode in [2, 3, u64::MAX] {
            assert_eq!(
                validate_create_geometry(c"image", &geometry(Some(mode))),
                Err(-libc::EINVAL),
                "mode {mode}"
            );
            // The clone's skip flag does not defer the D2 validation: the
            // child is never created for an undecodable mode.
            let skipped = CreateGeometry {
                mirror_skip: true,
                ..geometry(Some(mode))
            };
            assert_eq!(
                validate_create_geometry(c"image", &skipped),
                Err(-libc::EINVAL),
                "skipped mode {mode}"
            );
        }
        for mode in [None, Some(0), Some(1)] {
            assert_eq!(validate_create_geometry(c"image", &geometry(mode)), Ok(()));
        }
    }
}

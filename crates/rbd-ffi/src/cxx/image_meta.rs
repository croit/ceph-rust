// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! `librbd::Image` metadata, children/descendants and image config
//! (spec section 13, step S10): `metadata_get`/`metadata_set`/
//! `metadata_remove`/`metadata_list` (binary-safe keys and values),
//! `list_children` (T app), `list_children2` (V app), `list_children3`/
//! `list_descendants` (V rep) and `config_list` (V app).
//!
//! Every one is a non-static member: the implicit `this` (the `Image` object,
//! one word: the C handle) comes first, and the body helpers take that handle
//! as a parameter, so a body that drops it fails in the unit tests, not only on
//! a cluster. A closed image (`ctx == null`) answers the section 12 values:
//! -EINVAL, and every out-parameter stays untouched on every error.

use super::bufferlist::{self, Blist, BufferFns};
use super::layout::{ChildInfo, ConfigOption, Image, LinkedImageSpec};
use super::{cstr_bytes, guarded, image_ctx, read_growing};
use crate::image_api::{
    RbdConfigOption, RbdLinkedImageSpec, metadata_get_bytes, metadata_list_bytes,
    metadata_remove_bytes, metadata_set_bytes, rbd_config_image_list,
    rbd_config_image_list_cleanup, rbd_linked_image_spec_list_cleanup, rbd_list_children3,
    rbd_list_descendants,
};
use core::ffi::{c_int, c_void};
use core::ptr::null_mut;
use gnucxx::{GnuMap, GnuPair, GnuSet, GnuString, GnuVector, StringPairProbe};

// ---- bodies (testable through fakes standing in for the C core) ----

/// The C core signature of `rbd_config_image_list` / its cleanup.
type ConfigList = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_int) -> c_int;
type ConfigCleanup = unsafe extern "C" fn(*mut c_void, c_int);

/// Body of `config_list` (V app): read the count through [read_growing], append
/// the entries to the caller's vector (existing entries stay), free the C
/// strings with the C cleanup, and return 0 (the C core reports the count
/// through the size argument, spec section 13, S10).
/// Shared by `Image::config_list` (S10) and `RBD::config_list` (S11, pool).
pub(super) fn config_list_body(
    ctx: *mut c_void,
    options: *mut GnuVector<ConfigOption>,
    get: ConfigList,
    cleanup: ConfigCleanup,
) -> c_int {
    let filled = match read_growing(
        "config option list",
        1,
        RbdConfigOption {
            name: null_mut(),
            value: null_mut(),
            source: 0,
        },
        |pointer, capacity| {
            let Ok(mut count) = c_int::try_from(*capacity) else {
                return -libc::EIO;
            };
            let status = unsafe { get(ctx, pointer.cast::<c_void>(), &mut count) };
            *capacity = count.max(0) as usize;
            status
        },
    ) {
        Ok(filled) => filled,
        // Untouched.
        Err(rc) => return rc,
    };
    // The core reports the filled entry count in the capacity argument.
    let count = filled.count.min(filled.entries.len());
    for entry in &filled.entries[..count] {
        unsafe {
            GnuVector::push_with(options, |slot| {
                GnuString::construct_from(&raw mut (*slot).name, cstr_bytes(entry.name));
                GnuString::construct_from(&raw mut (*slot).value, cstr_bytes(entry.value));
                (*slot).source = entry.source;
            });
        }
    }
    unsafe {
        cleanup(
            filled.entries.as_ptr().cast_mut().cast::<c_void>(),
            count as c_int,
        )
    };
    0
}

/// The byte-slice getter (section 11): binary-safe keys.
type MetadataGet = unsafe fn(*mut c_void, &[u8]) -> Result<Vec<u8>, c_int>;

/// Body of `metadata_get` (S-out S-in `set`): the key reaches the core as bytes
/// (stock passes the `std::string` unchanged, so an interior NUL is an ordinary
/// key byte) and the value is assigned from the reported length, so embedded
/// NULs survive; on every error the string stays untouched (spec section 13, S10).
fn metadata_get_body(
    ctx: *mut c_void,
    key: &[u8],
    value: *mut GnuString,
    get: MetadataGet,
) -> c_int {
    match unsafe { get(ctx, key) } {
        Ok(bytes) => {
            unsafe { GnuString::assign(value, &bytes) };
            0
        }
        Err(rc) => rc,
    }
}

/// The internal byte-slice setter (section 11): binary-safe keys and values.
type MetadataSet = unsafe fn(*mut c_void, &[u8], &[u8]) -> c_int;

/// Body of `metadata_set` (S-in x2): key and value reach the core as bytes
/// (stock passes both `std::string`s unchanged, interior NUL included).
fn metadata_set_body(ctx: *mut c_void, key: &[u8], value: &[u8], set: MetadataSet) -> c_int {
    unsafe { set(ctx, key, value) }
}

/// The internal byte-slice remover (section 11): binary-safe keys.
type MetadataRemove = unsafe fn(*mut c_void, &[u8]) -> c_int;

/// Body of `metadata_remove` (S-in): the key reaches the core as bytes.
fn metadata_remove_body(ctx: *mut c_void, key: &[u8], remove: MetadataRemove) -> c_int {
    unsafe { remove(ctx, key) }
}

/// The metadata entry list of the internal byte-slice lister (section 11).
type MetadataEntries = Vec<(Vec<u8>, Vec<u8>)>;

/// The internal byte-slice lister (section 11): binary-safe keys and values.
type MetadataList = unsafe fn(*mut c_void, &[u8], u64) -> Result<MetadataEntries, c_int>;

/// Body of `metadata_list` (M app): insert every entry without clearing
/// (existing entries stay, an existing key is not replaced) and leave the map
/// untouched on every error (spec section 13, S10 and its Note). The start key
/// and the returned keys are bytes, so an interior NUL survives.
fn metadata_list_body(
    ctx: *mut c_void,
    start: &[u8],
    max: u64,
    pairs: *mut GnuMap<GnuString, Blist>,
    get: MetadataList,
    fill: impl Fn(*mut Blist, &[u8]),
) -> c_int {
    let entries = match unsafe { get(ctx, start, max) } {
        Ok(entries) => entries,
        // Untouched.
        Err(rc) => return rc,
    };
    for (key, value) in &entries {
        unsafe {
            GnuMap::insert_with(pairs, key, |slot| fill(slot, value));
        }
    }
    0
}

/// The C core signature of `rbd_list_children3` / `rbd_list_descendants` and
/// their cleanup.
type LinkedSpecs = unsafe extern "C" fn(*mut c_void, *mut RbdLinkedImageSpec, *mut usize) -> c_int;
type LinkedSpecsCleanup = unsafe extern "C" fn(*mut RbdLinkedImageSpec, usize);

fn empty_linked_spec() -> RbdLinkedImageSpec {
    RbdLinkedImageSpec {
        pool_id: 0,
        pool_name: null_mut(),
        pool_namespace: null_mut(),
        image_id: null_mut(),
        image_name: null_mut(),
        trash: false,
    }
}

/// Read one linked-spec list into an owned array: the core takes the capacity
/// in `max_images` and reports the count there, so the read starts with one
/// slot and grows through [read_growing] on -ERANGE. The caller converts and
/// then frees the array with the C cleanup.
///
/// # Safety
/// `get` is one of the two linked-spec list entry points.
unsafe fn linked_specs(
    ctx: *mut c_void,
    get: LinkedSpecs,
) -> Result<Vec<RbdLinkedImageSpec>, c_int> {
    let filled = read_growing(
        "linked image list",
        1,
        empty_linked_spec(),
        |pointer, capacity| unsafe { get(ctx, pointer, capacity) },
    )?;
    let mut entries = filled.entries;
    entries.truncate(filled.count.min(entries.len()));
    Ok(entries)
}

/// Fill one C++ linked image spec from the C struct.
unsafe fn fill_linked(slot: *mut LinkedImageSpec, spec: &RbdLinkedImageSpec) {
    unsafe {
        (*slot).pool_id = spec.pool_id;
        GnuString::construct_from(&raw mut (*slot).pool_name, cstr_bytes(spec.pool_name));
        GnuString::construct_from(
            &raw mut (*slot).pool_namespace,
            cstr_bytes(spec.pool_namespace),
        );
        GnuString::construct_from(&raw mut (*slot).image_id, cstr_bytes(spec.image_id));
        GnuString::construct_from(&raw mut (*slot).image_name, cstr_bytes(spec.image_name));
        (*slot).trash = spec.trash;
    }
}

/// Body of `list_children3` and `list_descendants` (V rep): cleared before
/// the fill, so on every error it is cleared or partially filled
/// (spec section 9 `rep`).
fn linked_image_vector_body(
    ctx: *mut c_void,
    images: *mut GnuVector<LinkedImageSpec>,
    get: LinkedSpecs,
    cleanup: LinkedSpecsCleanup,
) -> c_int {
    unsafe { GnuVector::clear(images) };
    let specs = match unsafe { linked_specs(ctx, get) } {
        Ok(specs) => specs,
        Err(rc) => return rc,
    };
    for spec in &specs {
        unsafe { GnuVector::push_with(images, |slot| fill_linked(slot, spec)) };
    }
    unsafe { cleanup(specs.as_ptr().cast_mut(), specs.len()) };
    0
}

/// Body of `list_children2` (V app): the existing entries stay, and the vector
/// is untouched on every error (spec section 13, S10).
fn children2_body(
    ctx: *mut c_void,
    children: *mut GnuVector<ChildInfo>,
    get: LinkedSpecs,
    cleanup: LinkedSpecsCleanup,
) -> c_int {
    let specs = match unsafe { linked_specs(ctx, get) } {
        Ok(specs) => specs,
        Err(rc) => return rc,
    };
    for spec in &specs {
        unsafe {
            GnuVector::push_with(children, |slot| {
                GnuString::construct_from(&raw mut (*slot).pool_name, cstr_bytes(spec.pool_name));
                GnuString::construct_from(&raw mut (*slot).image_name, cstr_bytes(spec.image_name));
                GnuString::construct_from(&raw mut (*slot).image_id, cstr_bytes(spec.image_id));
                (*slot).trash = spec.trash;
            });
        }
    }
    unsafe { cleanup(specs.as_ptr().cast_mut(), specs.len()) };
    0
}

/// Body of `list_children` (T app): insert the `(pool_name, image_name)` pair
/// of every non-trash child without clearing; untouched on error
/// (spec section 13, S10).
fn children_set_body(
    ctx: *mut c_void,
    children: *mut GnuSet<GnuPair<GnuString, GnuString>>,
    get: LinkedSpecs,
    cleanup: LinkedSpecsCleanup,
) -> c_int {
    let specs = match unsafe { linked_specs(ctx, get) } {
        Ok(specs) => specs,
        Err(rc) => return rc,
    };
    for spec in &specs {
        if spec.trash {
            // `list_children` skips trash entries; `list_children2` keeps them.
            continue;
        }
        let pool = unsafe { cstr_bytes(spec.pool_name) };
        let image = unsafe { cstr_bytes(spec.image_name) };
        unsafe { GnuSet::insert(children, &StringPairProbe::new(pool, image)) };
    }
    unsafe { cleanup(specs.as_ptr().cast_mut(), specs.len()) };
    0
}

// ---- exports ----

/// `Image::config_list(std::vector<config_option_t>*)`: V app.
///
/// # Safety
/// `this` is a live `Image`; a non-null `options` is a live `std::vector`.
#[unsafe(export_name = "_ZN6librbd5Image11config_listEPSt6vectorINS_15config_option_tESaIS2_EE")]
pub unsafe extern "C-unwind" fn image_config_list(
    this: *mut Image,
    options: *mut GnuVector<ConfigOption>,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || options.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        config_list_body(
            ctx,
            options,
            rbd_config_image_list,
            rbd_config_image_list_cleanup,
        )
    })
}

/// `Image::metadata_get(std::string const&, std::string*)`: S-out S-in `set`.
///
/// # Safety
/// `this` is a live `Image`; non-null `key` and `value` are live strings.
#[unsafe(export_name = "_ZN6librbd5Image12metadata_getERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEPS6_")]
pub unsafe extern "C-unwind" fn image_metadata_get(
    this: *mut Image,
    key: *const GnuString,
    value: *mut GnuString,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || key.is_null() || value.is_null() {
        return -libc::EINVAL;
    }
    let key = unsafe { GnuString::as_bytes(key) }.to_vec();
    guarded(-libc::EIO, || {
        metadata_get_body(ctx, &key, value, metadata_get_bytes)
    })
}

/// `Image::metadata_set(std::string const&, std::string const&)`: S-in; the
/// key and the value are binary-safe (spec section 11).
///
/// # Safety
/// `this` is a live `Image`; non-null `key` and `value` are live strings.
#[unsafe(export_name = "_ZN6librbd5Image12metadata_setERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEES8_")]
pub unsafe extern "C-unwind" fn image_metadata_set(
    this: *mut Image,
    key: *const GnuString,
    value: *const GnuString,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || key.is_null() || value.is_null() {
        return -libc::EINVAL;
    }
    let key = unsafe { GnuString::as_bytes(key) }.to_vec();
    let value = unsafe { GnuString::as_bytes(value) }.to_vec();
    guarded(-libc::EIO, || {
        metadata_set_body(ctx, &key, &value, metadata_set_bytes)
    })
}

/// `Image::metadata_remove(std::string const&)`: S-in; the key is binary-safe
/// (spec section 11).
///
/// # Safety
/// `this` is a live `Image`; a non-null `key` is a live string.
#[unsafe(export_name = "_ZN6librbd5Image15metadata_removeERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE")]
pub unsafe extern "C-unwind" fn image_metadata_remove(
    this: *mut Image,
    key: *const GnuString,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || key.is_null() {
        return -libc::EINVAL;
    }
    let key = unsafe { GnuString::as_bytes(key) }.to_vec();
    guarded(-libc::EIO, || {
        metadata_remove_body(ctx, &key, metadata_remove_bytes)
    })
}

/// `Image::metadata_list(std::string const&, uint64_t,
/// std::map<std::string, ceph::bufferlist>*)`: M app, binary-safe keys and
/// values.
///
/// # Safety
/// `this` is a live `Image`; a non-null `start` is a live string and a non-null
/// `pairs` is a live `std::map`.
#[unsafe(export_name = "_ZN6librbd5Image13metadata_listERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEEmPSt3mapIS6_N4ceph6buffer7v15_2_04listESt4lessIS6_ESaISt4pairIS7_SD_EEE")]
pub unsafe extern "C-unwind" fn image_metadata_list(
    this: *mut Image,
    start: *const GnuString,
    max: u64,
    pairs: *mut GnuMap<GnuString, Blist>,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || start.is_null() || pairs.is_null() {
        return -libc::EINVAL;
    }
    let fns: &'static BufferFns = match bufferlist::fns_or_status() {
        Ok(fns) => fns,
        Err(_) => return -libc::ENOSYS,
    };
    let start = unsafe { GnuString::as_bytes(start) }.to_vec();
    guarded(-libc::EIO, || {
        metadata_list_body(
            ctx,
            &start,
            max,
            pairs,
            metadata_list_bytes,
            |slot, value| unsafe {
                bufferlist::construct_empty(fns, slot);
                bufferlist::replace_from_contiguous(fns, slot, value.as_ptr(), value.len());
            },
        )
    })
}

/// `Image::list_children(std::set<std::pair<std::string, std::string> >*)`:
/// T app, trash entries skipped (spec section 13, S10).
///
/// # Safety
/// `this` is a live `Image`; a non-null `children` is a live `std::set`.
#[unsafe(export_name = "_ZN6librbd5Image13list_childrenEPSt3setISt4pairINSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEES8_ESt4lessIS9_ESaIS9_EE")]
pub unsafe extern "C-unwind" fn image_list_children(
    this: *mut Image,
    children: *mut GnuSet<GnuPair<GnuString, GnuString>>,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || children.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        children_set_body(
            ctx,
            children,
            rbd_list_children3,
            rbd_linked_image_spec_list_cleanup,
        )
    })
}

/// `Image::list_children2(std::vector<librbd::child_info_t>*)`: V app, trash
/// entries kept (spec section 13, S10).
///
/// # Safety
/// `this` is a live `Image`; a non-null `children` is a live `std::vector`.
#[unsafe(export_name = "_ZN6librbd5Image14list_children2EPSt6vectorINS_12child_info_tESaIS2_EE")]
pub unsafe extern "C-unwind" fn image_list_children2(
    this: *mut Image,
    children: *mut GnuVector<ChildInfo>,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || children.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        children2_body(
            ctx,
            children,
            rbd_list_children3,
            rbd_linked_image_spec_list_cleanup,
        )
    })
}

/// `Image::list_children3(std::vector<linked_image_spec_t>*)`: V rep.
///
/// # Safety
/// `this` is a live `Image`; a non-null `images` is a live `std::vector`.
#[unsafe(export_name = "_ZN6librbd5Image14list_children3EPSt6vectorINS_19linked_image_spec_tESaIS2_EE")]
pub unsafe extern "C-unwind" fn image_list_children3(
    this: *mut Image,
    images: *mut GnuVector<LinkedImageSpec>,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || images.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        linked_image_vector_body(
            ctx,
            images,
            rbd_list_children3,
            rbd_linked_image_spec_list_cleanup,
        )
    })
}

/// `Image::list_descendants(std::vector<linked_image_spec_t>*)`: V rep.
///
/// # Safety
/// `this` is a live `Image`; a non-null `images` is a live `std::vector`.
#[unsafe(export_name = "_ZN6librbd5Image16list_descendantsEPSt6vectorINS_19linked_image_spec_tESaIS2_EE")]
pub unsafe extern "C-unwind" fn image_list_descendants(
    this: *mut Image,
    images: *mut GnuVector<LinkedImageSpec>,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || images.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        linked_image_vector_body(
            ctx,
            images,
            rbd_list_descendants,
            rbd_linked_image_spec_list_cleanup,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    /// The image handle the bodies hand to the core; every fake asserts it, so
    /// a body that drops the handle fails here, not only on a cluster.
    const FAKE_CTX: *mut c_void = 0x5eed_0000 as *mut c_void;

    // The backing storage of every container is a `Box`, so its address is
    // stable when the helper returns it; a stack array would move and the
    // returned pointer would dangle.
    fn image_storage() -> (Box<[u64; 3]>, *mut Image) {
        let mut storage = Box::new([0u64; 3]);
        storage[1] = 0x5a5a_5a5a_5a5a_5a5a;
        storage[2] = 0x5a5a_5a5a_5a5a_5a5a;
        let this = storage.as_mut_ptr().cast::<Image>();
        unsafe { (*this).ctx = null_mut() };
        (storage, this)
    }

    fn string_storage() -> (Box<[u64; 4]>, *mut GnuString) {
        let mut storage = Box::new([0u64; 4]);
        let string = storage.as_mut_ptr().cast::<GnuString>();
        unsafe {
            GnuString::construct(string);
            GnuString::assign(string, b"sentinel");
        }
        (storage, string)
    }

    fn config_vector() -> (Box<[u64; 3]>, *mut GnuVector<ConfigOption>) {
        let mut storage = Box::new([0u64; 3]);
        let vector = storage.as_mut_ptr().cast::<GnuVector<ConfigOption>>();
        unsafe {
            GnuVector::construct(vector);
            GnuVector::push_with(vector, |slot| {
                GnuString::construct_from(&raw mut (*slot).name, b"sentinel");
                GnuString::construct_from(&raw mut (*slot).value, b"sentinel");
                (*slot).source = 99;
            });
        }
        (storage, vector)
    }

    fn child_vector() -> (Box<[u64; 3]>, *mut GnuVector<ChildInfo>) {
        let mut storage = Box::new([0u64; 3]);
        let vector = storage.as_mut_ptr().cast::<GnuVector<ChildInfo>>();
        unsafe {
            GnuVector::construct(vector);
            GnuVector::push_with(vector, |slot| {
                GnuString::construct_from(&raw mut (*slot).pool_name, b"sentinel");
                GnuString::construct_from(&raw mut (*slot).image_name, b"sentinel");
                GnuString::construct_from(&raw mut (*slot).image_id, b"sentinel");
                (*slot).trash = false;
            });
        }
        (storage, vector)
    }

    fn linked_vector() -> (Box<[u64; 3]>, *mut GnuVector<LinkedImageSpec>) {
        let mut storage = Box::new([0u64; 3]);
        let vector = storage.as_mut_ptr().cast::<GnuVector<LinkedImageSpec>>();
        unsafe {
            GnuVector::construct(vector);
            GnuVector::push_with(vector, |slot| {
                fill_linked(
                    slot,
                    &RbdLinkedImageSpec {
                        pool_id: 99,
                        pool_name: c"sentinel".as_ptr().cast_mut(),
                        pool_namespace: c"sentinel".as_ptr().cast_mut(),
                        image_id: c"sentinel".as_ptr().cast_mut(),
                        image_name: c"sentinel".as_ptr().cast_mut(),
                        trash: true,
                    },
                );
            });
        }
        (storage, vector)
    }

    fn child_set() -> (Box<[u64; 6]>, *mut GnuSet<GnuPair<GnuString, GnuString>>) {
        let mut storage = Box::new([0u64; 6]);
        let set = storage
            .as_mut_ptr()
            .cast::<GnuSet<GnuPair<GnuString, GnuString>>>();
        unsafe { GnuSet::construct(set) };
        (storage, set)
    }

    /// Every metadata/children/config method on a closed image is refused
    /// before the core and every out stays untouched (spec sections 9, 12).
    #[test]
    fn s10_meta_closed_image_argument_checks() {
        let (storage, this) = image_storage();
        let (_key_storage, key) = string_storage();
        let (_value_storage, value) = string_storage();
        let (_vector_storage, options) = config_vector();
        let (_children_storage, children) = child_vector();
        let (_linked_storage, linked) = linked_vector();
        let (_set_storage, set) = child_set();
        let mut map_storage = [0u64; 6];
        let map = map_storage.as_mut_ptr().cast::<GnuMap<GnuString, Blist>>();
        unsafe { GnuMap::construct(map) };
        unsafe {
            assert_eq!(image_config_list(this, options), -libc::EINVAL);
            assert_eq!(image_metadata_get(this, key, value), -libc::EINVAL);
            assert_eq!(image_metadata_set(this, key, value), -libc::EINVAL);
            assert_eq!(image_metadata_remove(this, key), -libc::EINVAL);
            assert_eq!(image_metadata_list(this, key, 0, map), -libc::EINVAL);
            assert_eq!(image_list_children(this, set), -libc::EINVAL);
            assert_eq!(image_list_children2(this, children), -libc::EINVAL);
            assert_eq!(image_list_children3(this, linked), -libc::EINVAL);
            assert_eq!(image_list_descendants(this, linked), -libc::EINVAL);
            // The outs stayed untouched.
            assert_eq!(GnuString::as_bytes(value), b"sentinel");
            assert_eq!(GnuVector::len(options), 1);
            assert_eq!(GnuVector::len(children), 1);
            assert_eq!(GnuVector::len(linked), 1);
            assert_eq!(GnuSet::len(set), 0);
            assert_eq!(GnuMap::len(map), 0);
            GnuVector::destroy(options);
            GnuVector::destroy(children);
            GnuVector::destroy(linked);
            GnuSet::destroy(set);
            GnuMap::destroy(map);
            GnuString::destroy(value);
            GnuString::destroy(key);
        }
        assert_eq!(storage[1], 0x5a5a_5a5a_5a5a_5a5a);
        assert_eq!(storage[2], 0x5a5a_5a5a_5a5a_5a5a);
    }

    /// Null out-arguments are refused before the core; the fake handle word is
    /// never dereferenced because every call is refused.
    #[test]
    fn s10_meta_null_arguments() {
        let mut storage = [0x1234_5678_9abc_def0_u64, 0, 0];
        let this = storage.as_mut_ptr().cast::<Image>();
        unsafe { (*this).ctx = storage.as_ptr() as *mut c_void };
        let (_key_storage, key) = string_storage();
        unsafe {
            assert_eq!(
                image_config_list(this, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_metadata_get(this, key, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_metadata_get(this, core::ptr::null(), key),
                -libc::EINVAL
            );
            assert_eq!(
                image_metadata_set(this, key, core::ptr::null()),
                -libc::EINVAL
            );
            assert_eq!(
                image_metadata_remove(this, core::ptr::null()),
                -libc::EINVAL
            );
            assert_eq!(
                image_metadata_list(this, key, 0, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_list_children(this, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_list_children2(this, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_list_children3(this, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_list_descendants(this, core::ptr::null_mut()),
                -libc::EINVAL
            );
        }
    }

    // ---- bodies against fakes standing in for the C core ----

    /// `rbd_config_image_list`: two options; -ERANGE with the count on the
    /// probe, the count on success.
    extern "C" fn fake_config_list(
        image: *mut c_void,
        options: *mut c_void,
        max_options: *mut c_int,
    ) -> c_int {
        assert_eq!(image, FAKE_CTX);
        const ROWS: [(&str, &str, c_int); 2] =
            [("rbd_cache", "true", 1), ("rbd_journal_order", "24", 2)];
        let capacity = unsafe { *max_options };
        unsafe { *max_options = ROWS.len() as c_int };
        if capacity < ROWS.len() as c_int {
            return -libc::ERANGE;
        }
        let array = options.cast::<RbdConfigOption>();
        for (index, (name, value, source)) in ROWS.iter().enumerate() {
            unsafe {
                array.add(index).write(RbdConfigOption {
                    name: CString::new(*name).unwrap().into_raw(),
                    value: CString::new(*value).unwrap().into_raw(),
                    source: *source,
                });
            }
        }
        0
    }

    extern "C" fn fake_config_list_error(
        image: *mut c_void,
        _options: *mut c_void,
        _max_options: *mut c_int,
    ) -> c_int {
        assert_eq!(image, FAKE_CTX);
        -libc::EIO
    }

    /// V app: the prefilled entry stays and the entries are appended; on error
    /// the vector is untouched.
    #[test]
    fn config_list_appends_and_leaves_on_error() {
        let (_storage, options) = config_vector();
        assert_eq!(
            config_list_body(
                FAKE_CTX,
                options,
                fake_config_list,
                rbd_config_image_list_cleanup
            ),
            0
        );
        assert_eq!(unsafe { GnuVector::len(options) }, 3);
        unsafe {
            let sentinel = GnuVector::get(options, 0);
            assert_eq!(
                GnuString::as_bytes(&raw const (*sentinel).name),
                b"sentinel"
            );
            let first = GnuVector::get(options, 1);
            assert_eq!(GnuString::as_bytes(&raw const (*first).name), b"rbd_cache");
            assert_eq!(GnuString::as_bytes(&raw const (*first).value), b"true");
            assert_eq!((*first).source, 1);
            let second = GnuVector::get(options, 2);
            assert_eq!(
                GnuString::as_bytes(&raw const (*second).name),
                b"rbd_journal_order"
            );
        }
        let (_error_storage, error_options) = config_vector();
        assert_eq!(
            config_list_body(
                FAKE_CTX,
                error_options,
                fake_config_list_error,
                rbd_config_image_list_cleanup
            ),
            -libc::EIO
        );
        assert_eq!(unsafe { GnuVector::len(error_options) }, 1);
        unsafe {
            GnuVector::destroy(options);
            GnuVector::destroy(error_options);
        }
    }

    /// `metadata_get_bytes`: the binary value "a\0b" for the binary key "k\0x".
    unsafe fn fake_metadata_get(image: *mut c_void, key: &[u8]) -> Result<Vec<u8>, c_int> {
        assert_eq!(image, FAKE_CTX);
        assert_eq!(key, b"k\0x");
        Ok(b"a\0b".to_vec())
    }

    unsafe fn fake_metadata_get_error(image: *mut c_void, _key: &[u8]) -> Result<Vec<u8>, c_int> {
        assert_eq!(image, FAKE_CTX);
        Err(-libc::ENOENT)
    }

    /// S-out set: the binary value survives (embedded NUL) for a binary key
    /// (embedded NUL, stock passes the `std::string` unchanged); on error the
    /// caller's string stays untouched.
    #[test]
    fn metadata_get_sets_binary_values_and_leaves_on_error() {
        let (_storage, value) = string_storage();
        assert_eq!(
            metadata_get_body(FAKE_CTX, b"k\0x", value, fake_metadata_get),
            0
        );
        assert_eq!(unsafe { GnuString::as_bytes(value) }, b"a\0b");
        assert_eq!(
            metadata_get_body(FAKE_CTX, b"k\0x", value, fake_metadata_get_error),
            -libc::ENOENT
        );
        assert_eq!(unsafe { GnuString::as_bytes(value) }, b"a\0b");
        unsafe { GnuString::destroy(value) };
    }

    /// `metadata_set_bytes` core: the binary key and the binary value arrive
    /// as bytes.
    unsafe fn fake_metadata_set(image: *mut c_void, key: &[u8], value: &[u8]) -> c_int {
        assert_eq!(image, FAKE_CTX);
        assert_eq!(key, b"k\0x");
        assert_eq!(value, b"a\0b");
        0
    }

    /// S-in: a binary key and a binary value reach the core unchanged.
    #[test]
    fn metadata_set_passes_binary_keys_and_values() {
        assert_eq!(
            metadata_set_body(FAKE_CTX, b"k\0x", b"a\0b", fake_metadata_set),
            0
        );
    }

    /// `metadata_remove_bytes` core.
    unsafe fn fake_metadata_remove(image: *mut c_void, key: &[u8]) -> c_int {
        assert_eq!(image, FAKE_CTX);
        assert_eq!(key, b"k\0x");
        0
    }

    #[test]
    fn metadata_remove_passes_the_binary_key() {
        assert_eq!(
            metadata_remove_body(FAKE_CTX, b"k\0x", fake_metadata_remove),
            0
        );
    }

    /// The internal binary-safe lister.
    unsafe fn fake_metadata_list(
        image: *mut c_void,
        start: &[u8],
        _max: u64,
    ) -> Result<MetadataEntries, c_int> {
        assert_eq!(image, FAKE_CTX);
        assert_eq!(start, b"");
        Ok(vec![
            (b"k\0x".to_vec(), b"a\0b".to_vec()),
            (b"k2".to_vec(), b"value2".to_vec()),
        ])
    }

    /// The lister with a binary start key: both keys stay intact.
    unsafe fn fake_metadata_list_binary_start(
        image: *mut c_void,
        start: &[u8],
        _max: u64,
    ) -> Result<MetadataEntries, c_int> {
        assert_eq!(image, FAKE_CTX);
        assert_eq!(start, b"k\0y");
        Ok(vec![(b"k\0z".to_vec(), b"v".to_vec())])
    }

    unsafe fn fake_metadata_list_error(
        image: *mut c_void,
        _start: &[u8],
        _max: u64,
    ) -> Result<MetadataEntries, c_int> {
        assert_eq!(image, FAKE_CTX);
        Err(-libc::EIO)
    }

    /// M app: existing entries stay, an existing key is not replaced, new
    /// (binary) keys are inserted; a binary start key is passed through; on
    /// error the map is untouched.
    #[test]
    fn metadata_list_appends_and_leaves_on_error() {
        let mut map_storage = [0u64; 6];
        let map = map_storage.as_mut_ptr().cast::<GnuMap<GnuString, Blist>>();
        unsafe {
            GnuMap::construct(map);
            GnuMap::insert_with(map, b"k2", |slot| slot.write(Blist::default()));
        }
        assert_eq!(
            metadata_list_body(
                FAKE_CTX,
                b"",
                0,
                map,
                fake_metadata_list,
                |slot, _value| unsafe { slot.write(Blist::default()) }
            ),
            0
        );
        unsafe {
            assert_eq!(GnuMap::len(map), 2);
            assert!(!GnuMap::get(map, b"k\0x").is_null());
            assert!(!GnuMap::get(map, b"k2").is_null());
        }
        assert_eq!(
            metadata_list_body(
                FAKE_CTX,
                b"k\0y",
                0,
                map,
                fake_metadata_list_binary_start,
                |slot, _value| unsafe { slot.write(Blist::default()) }
            ),
            0
        );
        unsafe {
            assert_eq!(GnuMap::len(map), 3);
            assert!(!GnuMap::get(map, b"k\0z").is_null());
        }
        assert_eq!(
            metadata_list_body(
                FAKE_CTX,
                b"",
                0,
                map,
                fake_metadata_list_error,
                |slot, _value| unsafe { slot.write(Blist::default()) }
            ),
            -libc::EIO
        );
        unsafe {
            assert_eq!(GnuMap::len(map), 3);
            GnuMap::destroy(map);
        }
    }

    /// `rbd_list_children3` / `rbd_list_descendants`: one live child and one
    /// trashed child; -ERANGE with the count on the probe.
    extern "C" fn fake_children(
        image: *mut c_void,
        images: *mut RbdLinkedImageSpec,
        max_images: *mut usize,
    ) -> c_int {
        assert_eq!(image, FAKE_CTX);
        const ROWS: [(&str, bool); 2] = [("child-a", false), ("child-trash", true)];
        let capacity = unsafe { *max_images };
        unsafe { *max_images = ROWS.len() };
        if capacity < ROWS.len() {
            return -libc::ERANGE;
        }
        for (index, (name, trash)) in ROWS.iter().enumerate() {
            unsafe {
                images.add(index).write(RbdLinkedImageSpec {
                    pool_id: 3,
                    pool_name: CString::new("pool").unwrap().into_raw(),
                    pool_namespace: CString::new("").unwrap().into_raw(),
                    image_id: CString::new(*name).unwrap().into_raw(),
                    image_name: CString::new(*name).unwrap().into_raw(),
                    trash: *trash,
                });
            }
        }
        0
    }

    extern "C" fn fake_children_error(
        image: *mut c_void,
        _images: *mut RbdLinkedImageSpec,
        _max_images: *mut usize,
    ) -> c_int {
        assert_eq!(image, FAKE_CTX);
        -libc::EIO
    }

    /// T app: only the non-trash child is inserted as `(pool, image)`.
    #[test]
    fn list_children_skips_trash_entries() {
        let (_storage, set) = child_set();
        assert_eq!(
            children_set_body(
                FAKE_CTX,
                set,
                fake_children,
                rbd_linked_image_spec_list_cleanup
            ),
            0
        );
        assert_eq!(unsafe { GnuSet::len(set) }, 1);
        let probe = StringPairProbe::new(b"pool", b"child-a");
        assert!(unsafe { GnuSet::contains(set, &probe) });
        let probe = StringPairProbe::new(b"pool", b"child-trash");
        assert!(!unsafe { GnuSet::contains(set, &probe) });
        unsafe { GnuSet::destroy(set) };
    }

    /// V app: the existing entry stays and both children are appended with
    /// their trash flag; on error the vector is untouched.
    #[test]
    fn list_children2_appends_with_the_trash_flag() {
        let (_storage, children) = child_vector();
        assert_eq!(
            children2_body(
                FAKE_CTX,
                children,
                fake_children,
                rbd_linked_image_spec_list_cleanup
            ),
            0
        );
        assert_eq!(unsafe { GnuVector::len(children) }, 3);
        unsafe {
            let sentinel = GnuVector::get(children, 0);
            assert_eq!(
                GnuString::as_bytes(&raw const (*sentinel).image_name),
                b"sentinel"
            );
            let live = GnuVector::get(children, 1);
            assert_eq!(
                GnuString::as_bytes(&raw const (*live).image_name),
                b"child-a"
            );
            assert_eq!(GnuString::as_bytes(&raw const (*live).image_id), b"child-a");
            assert!(!(*live).trash);
            let trashed = GnuVector::get(children, 2);
            assert_eq!(
                GnuString::as_bytes(&raw const (*trashed).image_name),
                b"child-trash"
            );
            assert!((*trashed).trash);
        }
        let (_error_storage, error_children) = child_vector();
        assert_eq!(
            children2_body(
                FAKE_CTX,
                error_children,
                fake_children_error,
                rbd_linked_image_spec_list_cleanup
            ),
            -libc::EIO
        );
        assert_eq!(unsafe { GnuVector::len(error_children) }, 1);
        unsafe {
            GnuVector::destroy(children);
            GnuVector::destroy(error_children);
        }
    }

    /// V rep: cleared before the fill, so success replaces the prefilled entry
    /// and an error leaves it cleared (spec section 9 `rep`).
    #[test]
    fn list_children3_and_descendants_replace() {
        let (_storage, linked) = linked_vector();
        assert_eq!(
            linked_image_vector_body(
                FAKE_CTX,
                linked,
                fake_children,
                rbd_linked_image_spec_list_cleanup
            ),
            0
        );
        assert_eq!(unsafe { GnuVector::len(linked) }, 2);
        unsafe {
            let first = GnuVector::get(linked, 0);
            assert_eq!((*first).pool_id, 3);
            assert_eq!(GnuString::as_bytes(&raw const (*first).pool_name), b"pool");
            assert_eq!(
                GnuString::as_bytes(&raw const (*first).image_name),
                b"child-a"
            );
            assert!(!(*first).trash);
            let second = GnuVector::get(linked, 1);
            assert!((*second).trash);
        }
        let (_error_storage, error_linked) = linked_vector();
        assert_eq!(
            linked_image_vector_body(
                FAKE_CTX,
                error_linked,
                fake_children_error,
                rbd_linked_image_spec_list_cleanup
            ),
            -libc::EIO
        );
        assert_eq!(unsafe { GnuVector::len(error_linked) }, 0);
        unsafe {
            GnuVector::destroy(linked);
            GnuVector::destroy(error_linked);
        }
    }
}

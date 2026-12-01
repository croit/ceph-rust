// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Pinned C image creation entry points backed by class operations.

use crate::{
    image_api::context_errno,
    image_options::{self, Value},
    rados_context::{CreateGeometry, RadosContextPair},
};
use rustyrados::diag;
use std::{
    collections::BTreeMap,
    ffi::{CStr, CString, OsStr, c_char, c_int, c_void},
};

/// The pinned reference accepts only the object orders that fit a Ceph
/// object size: 4 KiB to 32 MiB.
const MIN_OBJECT_ORDER: u8 = 12;
const MAX_OBJECT_ORDER: u8 = 25;
const MIN_STRIPE_UNIT: u64 = 512;

const FEATURE_STRIPING_V2: u64 = 1 << 1;
const FEATURE_EXCLUSIVE_LOCK: u64 = 1 << 2;
const FEATURE_OBJECT_MAP: u64 = 1 << 3;
const FEATURE_FAST_DIFF: u64 = 1 << 4;
const FEATURE_JOURNALING: u64 = 1 << 6;
const FEATURE_DATA_POOL: u64 = 1 << 7;
const FEATURE_OPERATIONS: u64 = 1 << 8;
const FEATURE_MIGRATING: u64 = 1 << 9;
const FEATURE_NON_PRIMARY: u64 = 1 << 10;
const FEATURE_DIRTY_CACHE: u64 = 1 << 11;
const FEATURES_IMPLICIT_ENABLE: u64 = FEATURE_STRIPING_V2
    | FEATURE_FAST_DIFF
    | FEATURE_DATA_POOL
    | FEATURE_OPERATIONS
    | FEATURE_MIGRATING
    | FEATURE_NON_PRIMARY
    | FEATURE_DIRTY_CACHE;

/// Normalize the requested feature mask and validate its dependencies.
///
/// The pinned reference clears implicitly enabled feature bits before it
/// derives the bits implied by the requested geometry. Object-map therefore
/// enables fast-diff, while an explicitly requested fast-diff bit without
/// object-map is cleared. Object-map itself requires exclusive-lock.
pub(crate) fn normalize_features(
    mut features: u64,
    nondefault_striping: bool,
) -> Result<u64, c_int> {
    features &= !FEATURES_IMPLICIT_ENABLE;
    if features & FEATURE_OBJECT_MAP != 0 {
        features |= FEATURE_FAST_DIFF;
    }
    if nondefault_striping {
        features |= FEATURE_STRIPING_V2;
    }
    if features & !4095 != 0 {
        return Err(-libc::ENOSYS);
    }
    if features & FEATURE_JOURNALING != 0 && features & FEATURE_EXCLUSIVE_LOCK == 0 {
        return Err(-libc::EINVAL);
    }
    if features & FEATURE_OBJECT_MAP != 0 && features & FEATURE_EXCLUSIVE_LOCK == 0 {
        return Err(-libc::EINVAL);
    }
    Ok(features)
}

fn default_u64(contexts: &RadosContextPair, key: &CStr) -> Result<u64, c_int> {
    contexts.rbd_config_u64(key)
}

fn override_value<'a>(overrides: &'a [(Vec<u8>, Vec<u8>)], option: &str) -> Option<&'a [u8]> {
    overrides.iter().find_map(|(key, value)| {
        key.strip_prefix(b"conf_")
            .filter(|name| *name == option.as_bytes())
            .map(|_| value.as_slice())
    })
}

fn default_features(
    contexts: &RadosContextPair,
    overrides: &[(Vec<u8>, Vec<u8>)],
) -> Result<u64, i32> {
    if let Some(value) = override_value(overrides, "rbd_default_features") {
        match crate::feature_api::parse_feature_mask(value) {
            Ok(features) => return Ok(features),
            Err(status) => diag!(
                "WARNING invalid pool override rbd_default_features ({status}); retaining global value"
            ),
        }
    }
    let value = contexts.rbd_config_string(c"rbd_default_features")?;
    crate::feature_api::parse_feature_mask(value.as_bytes())
}

pub(crate) type PoolOverrides = Vec<(Vec<u8>, Vec<u8>)>;

/// Read eligible destination overrides from its default namespace.
pub(crate) fn creation_pool_overrides(contexts: &RadosContextPair) -> Result<PoolOverrides, c_int> {
    let defaults = contexts
        .for_pool_namespace(contexts.metadata_location().0, b"")
        .map_err(context_errno)?;
    match crate::image_api::config_overrides(&defaults) {
        Ok(overrides) => Ok(overrides),
        Err(status) => {
            diag!("WARNING pool configuration read failed ({status}); retaining global values");
            Ok(Vec::new())
        }
    }
}

pub(crate) fn clone_format(
    contexts: &RadosContextPair,
    explicit: Option<u64>,
) -> Result<u64, c_int> {
    if let Some(format) = explicit {
        return if matches!(format, 1 | 2) {
            Ok(format)
        } else {
            Err(-libc::EINVAL)
        };
    }
    let global = contexts.rbd_config_string(c"rbd_default_clone_format")?;
    let overrides = creation_pool_overrides(contexts)?;
    let configured = match override_value(&overrides, "rbd_default_clone_format") {
        Some(value) if matches!(value, b"1" | b"2" | b"auto") => value,
        Some(_) => {
            diag!("WARNING invalid pool override rbd_default_clone_format; retaining global value");
            global.as_bytes()
        }
        None => global.as_bytes(),
    };
    match configured {
        b"1" => Ok(1),
        b"2" => Ok(2),
        b"auto" => {
            // ceph_release_t::MIMIC, also defined by the native OSDMap codec.
            const MIMIC_RELEASE: i8 = 13;
            contexts
                .min_client_release()
                .map(|release| if release < MIMIC_RELEASE { 1 } else { 2 })
        }
        _ => Err(-libc::EINVAL),
    }
}

/// Resolve a destination pool without inheriting source DATA_POOL identity.
pub(crate) fn configured_data_pool(
    contexts: &RadosContextPair,
    overrides: &[(Vec<u8>, Vec<u8>)],
    explicit: Option<&[u8]>,
) -> Result<CString, c_int> {
    let pool = match explicit {
        Some(pool) => pool.to_vec(),
        None => {
            let global = contexts.rbd_config_string(c"rbd_default_data_pool")?;
            match override_value(overrides, "rbd_default_data_pool") {
                Some(value) if value.contains(&b'@') || value.contains(&b'/') => {
                    diag!(
                        "WARNING invalid pool override rbd_default_data_pool; selecting metadata pool"
                    );
                    Vec::new()
                }
                Some(value) => value.to_vec(),
                None => global.into_bytes(),
            }
        }
    };
    CString::new(pool).map_err(|_| -libc::EINVAL)
}

fn default_order(contexts: &RadosContextPair) -> Result<u64, i32> {
    default_u64(contexts, c"rbd_default_order")
}

fn create_name_available(exists: impl FnMut(&CStr) -> c_int, name: &CStr) -> c_int {
    let mut exists = exists;
    // The legacy header probe precedes even the format-2 ID probe.
    for bytes in [
        [name.to_bytes(), b".rbd"].concat(),
        [b"rbd_id.", name.to_bytes()].concat(),
    ] {
        let object = match CString::new(bytes) {
            Ok(object) => object,
            Err(_) => return -libc::EINVAL,
        };
        match exists(&object) {
            0 => return -libc::EEXIST,
            status if status == -libc::ENOENT => {}
            status => return status,
        }
    }
    0
}

/// `RBD_FORCE_ALLOW_V1` gates format-1 creation by presence only: an empty
/// value counts, exactly like the pinned reference.
fn forced_v1(value: Option<&OsStr>) -> bool {
    value.is_some()
}

fn force_allow_v1() -> bool {
    forced_v1(std::env::var_os("RBD_FORCE_ALLOW_V1").as_deref())
}

fn validate_stripe_unit(stripe_unit: u64) -> Result<(), c_int> {
    if stripe_unit != 0 && stripe_unit < MIN_STRIPE_UNIT {
        Err(-libc::EINVAL)
    } else {
        Ok(())
    }
}

fn default_stripe_unit(
    contexts: &RadosContextPair,
    overrides: &[(Vec<u8>, Vec<u8>)],
) -> Result<u64, i32> {
    if let Some(value) = override_value(overrides, "rbd_default_stripe_unit") {
        if let Ok(value) = crate::image_api::parse_config_size(value) {
            return Ok(value);
        }
        diag!("WARNING invalid pool override rbd_default_stripe_unit; retaining global value");
    }
    let value = contexts.rbd_config_string(c"rbd_default_stripe_unit")?;
    crate::image_api::parse_config_size(value.as_bytes())
}

fn default_stripe_count(
    contexts: &RadosContextPair,
    overrides: &[(Vec<u8>, Vec<u8>)],
) -> Result<u64, i32> {
    if let Some(value) = override_value(overrides, "rbd_default_stripe_count") {
        if let Ok(value) = crate::image_api::parse_config_uint(value) {
            return Ok(value);
        }
        diag!("WARNING invalid pool override rbd_default_stripe_count; retaining global value");
    }
    default_u64(contexts, c"rbd_default_stripe_count")
}

#[derive(Default)]
struct CreateInput {
    format: Option<u64>,
    features: Option<u64>,
    features_set: u64,
    features_clear: u64,
    order: u64,
    stripe_unit: u64,
    stripe_count: u64,
    data_pool: Option<Vec<u8>>,
    mirror_mode: Option<u64>,
    /// Internal skip-mirror flag of an inherited (clone) destination.
    mirror_skip: bool,
    journal_order: Option<u64>,
    journal_splay: Option<u64>,
    journal_pool: Option<Vec<u8>>,
}

fn create_input(values: &BTreeMap<c_int, Value>) -> CreateInput {
    let number = |key| match values.get(&key) {
        Some(Value::Number(value)) => Some(*value),
        _ => None,
    };
    let string = |key| match values.get(&key) {
        Some(Value::String(value)) => Some(value.as_bytes().to_vec()),
        _ => None,
    };
    let data_pool = string(10);
    CreateInput {
        format: number(0),
        features: number(1),
        order: number(2).unwrap_or(0),
        stripe_unit: number(3).unwrap_or(0),
        stripe_count: number(4).unwrap_or(0),
        features_set: number(8).unwrap_or(0),
        features_clear: number(9).unwrap_or(0),
        data_pool,
        mirror_mode: number(13),
        mirror_skip: false,
        journal_order: number(5),
        journal_splay: number(6),
        journal_pool: string(7),
    }
}

fn inherited_input(geometry: &CreateGeometry, values: &BTreeMap<c_int, Value>) -> CreateInput {
    let mut input = create_input(values);
    input.format.get_or_insert(2);
    input.features.get_or_insert(geometry.features);
    // The mirror decision of an inherited destination is the geometry's: a
    // clone creates with the skip flag and enables after the parent attach.
    input.mirror_mode = geometry.mirror_mode.or(input.mirror_mode);
    input.mirror_skip = geometry.mirror_skip;
    if !values.contains_key(&2) {
        input.order = u64::from(geometry.order);
    }
    if !values.contains_key(&3) {
        input.stripe_unit = geometry.stripe_unit;
    }
    if !values.contains_key(&4) {
        input.stripe_count = geometry.stripe_count;
    }
    input
}

/// Clone/private migration creation bypasses general CREATE outer admission.
pub(crate) fn create_inherited_destination(
    contexts: &mut RadosContextPair,
    name: &CStr,
    geometry: &CreateGeometry,
    values: &BTreeMap<c_int, Value>,
) -> c_int {
    let input = inherited_input(geometry, values);
    if input.format != Some(2) {
        return -libc::EINVAL;
    }
    create_format2(contexts, name, geometry.size, &input)
}

/// Shallow copies create through the same outer/default/option pipeline; a
/// `FORMAT=1` option reaches the forced format-1 create like `rbd_create4`
/// (spec ffi-format1-image.md, "Forced create"), and the copy then opens the
/// new image for writing.
/// # Safety
/// `io` is live and `name` is a valid owned C string throughout the call.
pub(crate) unsafe fn create_copy_destination(
    io: *mut c_void,
    name: &CStr,
    geometry: &CreateGeometry,
    values: Option<&BTreeMap<c_int, Value>>,
) -> c_int {
    let empty = BTreeMap::new();
    let values = values.unwrap_or(&empty);
    if values.contains_key(&11) || values.contains_key(&12) {
        return -libc::EINVAL;
    }
    let input = inherited_input(geometry, values);
    if input.features.is_some_and(|features| features & !4095 != 0) {
        return -libc::ENOSYS;
    }
    unsafe {
        create(
            io,
            name.as_ptr(),
            geometry.size,
            input,
            OrderOutput::Integer(std::ptr::null_mut()),
        )
    }
}

enum OrderOutput {
    Integer(*mut c_int),
    Shared(image_options::SharedOptions),
}

impl OrderOutput {
    unsafe fn publish(&self, order: u64) {
        match self {
            Self::Integer(output) if !output.is_null() => unsafe { output.write(order as c_int) },
            Self::Integer(_) => {}
            Self::Shared(output) => output.publish_order(order),
        }
    }
}

unsafe fn input_order(order: *mut c_int) -> u64 {
    if order.is_null() {
        0
    } else {
        (unsafe { *order }) as u64
    }
}

fn pool_order(contexts: &RadosContextPair, overrides: &[(Vec<u8>, Vec<u8>)]) -> Result<u64, c_int> {
    if let Some(value) = override_value(overrides, "rbd_default_order") {
        if let Ok(value) = crate::image_api::parse_config_uint(value) {
            return Ok(value);
        }
        diag!("WARNING invalid pool override rbd_default_order; retaining global value");
    }
    default_order(contexts)
}

unsafe fn create(
    io: *mut c_void,
    name: *const c_char,
    size: u64,
    input: CreateInput,
    output: OrderOutput,
) -> c_int {
    if io.is_null() || name.is_null() {
        return -libc::EINVAL;
    }
    let name = unsafe { CStr::from_ptr(name) };
    if name.to_bytes().is_empty() {
        return -libc::EINVAL;
    }
    let mut contexts = match unsafe { RadosContextPair::duplicate_from(io) } {
        Ok(contexts) => contexts,
        Err(error) => return context_errno(error),
    };
    // Steps 2-5: format, existence, order and the force gate. None of them
    // writes the ORDER option back.
    let target = match resolve_create_target(
        input.format,
        || default_u64(&contexts, c"rbd_default_format"),
        || create_name_available(|object| contexts.metadata_object_exists(object), name),
        input.order,
        || default_order(&contexts),
        force_allow_v1(),
    ) {
        Ok(target) => target,
        Err(status) => return status,
    };
    // Steps 6-10 (format 1) / the format-2 pipeline. The resolved order is
    // published whether the storage steps succeeded or failed. A copy
    // destination reaches the same pipeline (a `FORMAT=1` option through the
    // forced create) and is opened for writing by the copy afterwards.
    create_and_publish(target.order, &output, || {
        if target.format == 1 {
            create_v1(&mut contexts, name.to_bytes(), size, target.order as u8)
        } else {
            create_format2(&mut contexts, name, size, &input)
        }
    })
}

/// What the pre-storage checks resolved: the format to create and the object
/// order to publish.
struct CreateTarget {
    format: u64,
    order: u64,
}

/// The pinned pre-storage check order: format = option or `rbd_default_format`
/// and its 1..=2 range, then `<name>.rbd`/`rbd_id.<name>` existence, then the
/// order = option or `rbd_default_order` and its 12..=25 range, then the
/// `RBD_FORCE_ALLOW_V1` gate for format 1. Nothing is written and no ORDER is
/// published on any of these failures.
fn resolve_create_target(
    format: Option<u64>,
    default_format: impl FnOnce() -> Result<u64, i32>,
    name_available: impl FnOnce() -> c_int,
    order: u64,
    default_order: impl FnOnce() -> Result<u64, i32>,
    force_v1: bool,
) -> Result<CreateTarget, c_int> {
    let format = match format {
        Some(format) => format,
        None => default_format()?,
    };
    if !(1..=2).contains(&format) {
        return Err(-libc::EINVAL);
    }
    let available = name_available();
    if available != 0 {
        return Err(available);
    }
    let order = if order == 0 { default_order()? } else { order };
    if !(u64::from(MIN_OBJECT_ORDER)..=u64::from(MAX_OBJECT_ORDER)).contains(&order) {
        return Err(-libc::EDOM);
    }
    if format == 1 && !force_v1 {
        return Err(-libc::EINVAL);
    }
    Ok(CreateTarget { format, order })
}

/// Run the storage steps and publish the resolved order afterwards, on success
/// and on failure alike (addendum step 10).
fn create_and_publish(order: u64, output: &OrderOutput, create: impl FnOnce() -> c_int) -> c_int {
    let status = create();
    unsafe { output.publish(order) };
    status
}

/// The storage steps of a forced format-1 create, one method per persistent
/// step of the addendum's check order. [`RadosContextPair`] implements it
/// against the cluster; the tests use an in-memory provider.
pub(crate) trait LegacyCreateIo {
    /// Step 6: when `rbd_validate_pool` is true, prove the pool accepts a
    /// self-managed snapshot ID (a pool-snapshot-mode pool answers `-EINVAL`).
    fn validate_pool(&mut self) -> c_int;
    /// Step 7: whether the image ioctx namespace is empty.
    fn namespace_is_empty(&self) -> bool;
    /// Step 8: TMAPUP `'s' name` on `rbd_directory`.
    fn add_directory_entry(&mut self, name: &[u8]) -> c_int;
    /// Step 9 rollback: TMAPUP `'r' name`, best effort.
    fn remove_directory_entry(&mut self, name: &[u8]) -> c_int;
    /// Step 9: exclusive create plus write-full of the 112-byte header.
    fn create_header(&mut self, name: &[u8], header: &[u8]) -> c_int;
    /// The new image's data-object block prefix.
    fn block_prefix(&mut self) -> Result<Vec<u8>, c_int>;
}

/// Forced format-1 create (`RBD_FORCE_ALLOW_V1`), addendum steps 6-9. `name`
/// is the image name without its `.rbd` suffix. Every step is one atomic
/// object op, so a failure leaves one of the listed partial states and never
/// a new one: the block prefix is generated before the first write, the
/// directory entry is added before the header (stock order), and a header
/// failure rolls the entry back.
fn create_v1(io: &mut impl LegacyCreateIo, name: &[u8], size: u64, order: u8) -> c_int {
    let status = io.validate_pool();
    if status != 0 {
        return status;
    }
    // Format-1 images live in the default namespace only; the check follows
    // pool validation.
    if !io.namespace_is_empty() {
        return -libc::EINVAL;
    }
    let block_prefix = match io.block_prefix() {
        Ok(prefix) => prefix,
        Err(status) => return status,
    };
    let status = io.add_directory_entry(name);
    if status != 0 {
        return status;
    }
    let header = rustyrbd::build_legacy_header(order, size, &block_prefix);
    let status = io.create_header(name, &header);
    if status == 0 {
        return 0;
    }
    // D3 (lead, 2026-11-09): the header is created exclusively. `-EEXIST`
    // means a racing creator won between the existence probe and here; the
    // directory entry belongs to that winner, so it is left alone (stock
    // writes plainly, lets the last writer win and both creators return 0).
    if status != -libc::EEXIST {
        let rollback = io.remove_directory_entry(name);
        if rollback != 0 {
            diag!("WARNING format1 create directory rollback failed ({rollback})");
        }
    }
    status
}

/// Narrow and validate the explicit journal options 5..7. `None` selects the
/// effective `rbd_journal_*` configuration. Journal-only options are ignored
/// without JOURNALING.
fn journal_create_options(
    input: &CreateInput,
    features: u64,
) -> Result<Option<crate::rados_context::CreateJournal>, c_int> {
    if features & FEATURE_JOURNALING == 0 {
        return Ok(None);
    }
    let order = match input.journal_order {
        Some(raw) => {
            let order = raw as u8;
            if !(12..=26).contains(&order) {
                diag!(
                    "format2 create stage=journal_order status={} value={raw}",
                    -libc::EDOM
                );
                return Err(-libc::EDOM);
            }
            Some(order)
        }
        None => None,
    };
    let splay = match input.journal_splay {
        Some(raw) => {
            let splay = raw as u8;
            if splay == 0 {
                diag!(
                    "format2 create stage=journal_splay status={} value={raw}",
                    -libc::EINVAL
                );
                return Err(-libc::EINVAL);
            }
            Some(splay)
        }
        None => None,
    };
    Ok(Some(crate::rados_context::CreateJournal {
        order,
        splay,
        pool: input.journal_pool.clone(),
    }))
}

fn create_format2(
    contexts: &mut RadosContextPair,
    name: &CStr,
    size: u64,
    input: &CreateInput,
) -> c_int {
    let pool_overrides = match creation_pool_overrides(contexts) {
        Ok(overrides) => overrides,
        Err(status) => {
            diag!("format2 create stage=pool_overrides status={status}");
            return status;
        }
    };
    let features = match input.features {
        Some(features) => features,
        None => match default_features(contexts, &pool_overrides) {
            Ok(features) => features,
            Err(status) => {
                diag!("format2 create stage=features status={status}");
                return status;
            }
        },
    };
    let conflict = input.features_set & input.features_clear;
    let features =
        (features | (input.features_set & !conflict)) & !(input.features_clear & !conflict);
    let features = match normalize_features(features, false) {
        Ok(features) => features,
        Err(status) => {
            diag!("format2 create stage=normalize_features status={status}");
            return status;
        }
    };
    let order = if input.order == 0 {
        match pool_order(contexts, &pool_overrides) {
            Ok(order) => order,
            Err(status) => {
                diag!("format2 create stage=order status={status}");
                return status;
            }
        }
    } else {
        input.order
    };
    if !(u64::from(MIN_OBJECT_ORDER)..=u64::from(MAX_OBJECT_ORDER)).contains(&order) {
        return -libc::EDOM;
    }
    let effective_order = order as u8;
    let object_size = 1u64 << effective_order;
    let raw_stripe_unit = if input.stripe_unit == 0 {
        match default_stripe_unit(contexts, &pool_overrides) {
            Ok(value) => value,
            Err(status) => {
                diag!("format2 create stage=stripe_unit status={status}");
                return status;
            }
        }
    } else {
        input.stripe_unit
    };
    let raw_stripe_count = if input.stripe_count == 0 {
        match default_stripe_count(contexts, &pool_overrides) {
            Ok(value) => value,
            Err(status) => {
                diag!("format2 create stage=stripe_count status={status}");
                return status;
            }
        }
    } else {
        input.stripe_count
    };
    if let Err(status) = validate_stripe_unit(raw_stripe_unit) {
        diag!("format2 create stage=validate_stripe_unit status={status} value={raw_stripe_unit}");
        return status;
    }
    let (stripe_unit, stripe_count) = if raw_stripe_unit == 0 || raw_stripe_count == 0 {
        (object_size, 1)
    } else {
        (raw_stripe_unit, raw_stripe_count)
    };
    let nondefault_striping = (raw_stripe_unit != 0 && raw_stripe_unit != object_size)
        || (raw_stripe_count != 0 && raw_stripe_count != 1);
    let features = if nondefault_striping {
        features | FEATURE_STRIPING_V2
    } else {
        features
    };
    let data_pool =
        match configured_data_pool(contexts, &pool_overrides, input.data_pool.as_deref()) {
            Ok(pool) => pool,
            Err(status) => {
                diag!("format2 create stage=data_pool status={status}");
                return status;
            }
        };
    let journal = match journal_create_options(input, features) {
        Ok(journal) => journal,
        Err(status) => return status,
    };
    let geometry = CreateGeometry {
        size,
        features,
        order: effective_order,
        stripe_unit,
        stripe_count,
        journal,
        mirror_mode: input.mirror_mode,
        mirror_skip: input.mirror_skip,
    };
    let status = contexts.create_image_destination(
        name,
        &geometry,
        Some(&data_pool),
        input.features.is_none(),
    );
    if status != 0 {
        diag!(
            "format2 create stage=create_image status={status} size={size} features={features} order={effective_order} stripe_unit={stripe_unit} stripe_count={stripe_count}"
        );
    }
    status
}

/// Create a migration import through the same destination-configured format-2
/// pipeline as ordinary image creation. Native source layout and features do
/// not supply defaults for the destination.
pub(crate) fn create_import_destination(
    contexts: &mut RadosContextPair,
    name: &CStr,
    size: u64,
    values: &BTreeMap<c_int, Value>,
) -> c_int {
    let mut input = create_input(values);
    if input.format.unwrap_or(2) != 2 {
        diag!(
            "native import create stage=format status={} value={:?}",
            -libc::EINVAL,
            input.format
        );
        return -libc::EINVAL;
    }
    input.format = Some(2);
    // A migration destination takes its mirror mode from the migration spec,
    // never from the create option (WP-6).
    input.mirror_mode = None;
    input.mirror_skip = false;
    if input.features.is_some_and(|features| features & !4095 != 0) {
        diag!(
            "native import create stage=features_mask status={}",
            -libc::ENOSYS
        );
        return -libc::ENOSYS;
    }
    let available = create_name_available(|object| contexts.metadata_object_exists(object), name);
    if available != 0 {
        diag!("native import create stage=name_available status={available}");
        return available;
    }
    create_format2(contexts, name, size, &input)
}

/// Create with cluster-configured features and object order.
///
/// Order zero selects the global default. Other orders must be in 12..=25;
/// wide values, including pool order overrides, are rejected with `-EDOM`
/// rather than narrowed to their low byte as in the reference's invalid-input
/// quirk. Outer name/order failures
/// preserve the caller's order; inner results publish the resolved order.
///
/// # Safety
/// `io` is a live ioctx from the loaded librados; `name` is NUL-terminated,
/// and a non-null `order` is writable for one `int`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_create(
    io: *mut c_void,
    name: *const c_char,
    size: u64,
    order: *mut c_int,
) -> c_int {
    unsafe {
        create(
            io,
            name,
            size,
            CreateInput {
                order: input_order(order),
                ..CreateInput::default()
            },
            OrderOutput::Integer(order),
        )
    }
}

/// Create with explicit image feature bits.
/// See [`rbd_create`] for order validation and output behavior.
///
/// # Safety
/// The pointer and ownership requirements of `rbd_create` apply.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_create2(
    io: *mut c_void,
    name: *const c_char,
    size: u64,
    features: u64,
    order: *mut c_int,
) -> c_int {
    unsafe {
        create(
            io,
            name,
            size,
            CreateInput {
                format: Some(2),
                features: Some(features),
                order: input_order(order),
                ..CreateInput::default()
            },
            OrderOutput::Integer(order),
        )
    }
}

/// Create with explicit feature bits and stripe geometry.
/// See [`rbd_create`] for order validation and output behavior.
///
/// # Safety
/// The pointer and ownership requirements of `rbd_create` apply.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_create3(
    io: *mut c_void,
    name: *const c_char,
    size: u64,
    features: u64,
    order: *mut c_int,
    stripe_unit: u64,
    stripe_count: u64,
) -> c_int {
    unsafe {
        create(
            io,
            name,
            size,
            CreateInput {
                format: Some(2),
                features: Some(features),
                order: input_order(order),
                stripe_unit,
                stripe_count,
                ..CreateInput::default()
            },
            OrderOutput::Integer(order),
        )
    }
}

/// Create from a retained shared image-options map.
/// Only resolved ORDER is published back, including inner request failure.
/// Early argument/name/order/format refusal leaves the map unchanged.
///
/// # Safety
/// `io` and `name` follow `rbd_create`; `options` is a live handle created by
/// this library and remains valid until the copied option snapshot is taken.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_create4(
    io: *mut c_void,
    name: *const c_char,
    size: u64,
    options: *mut c_void,
) -> c_int {
    let shared = match unsafe { image_options::capture(options) } {
        Ok(shared) => shared,
        Err(status) => return status,
    };
    let values = shared.snapshot();
    if values.contains_key(&11) || values.contains_key(&12) {
        return -libc::EINVAL;
    }
    let input = create_input(&values);
    unsafe { create(io, name, size, input, OrderOutput::Shared(shared)) }
}

#[cfg(test)]
mod tests {
    use super::{
        CreateGeometry, LegacyCreateIo, OrderOutput, create_and_publish, create_name_available,
        create_v1, forced_v1, normalize_features, resolve_create_target, validate_stripe_unit,
    };
    use crate::image_api::parse_config_size as parse_size;
    use crate::rados_context::legacy_directory::{LegacyDirectoryIo, fake::FakeDirectory};
    use std::ffi::OsStr;

    /// In-memory forced-create provider: a `rbd_directory` with the OSD TMAP
    /// semantics, one header object, and one-shot failures per step.
    struct FakeCreate {
        directory: FakeDirectory,
        header: Option<(Vec<u8>, Vec<u8>)>,
        prefix: Vec<u8>,
        prefix_status: Option<i32>,
        pool_status: i32,
        namespace_empty: bool,
        header_status: Option<i32>,
        rollback_status: Option<i32>,
        events: Vec<&'static str>,
    }

    impl FakeCreate {
        fn new() -> Self {
            Self {
                directory: FakeDirectory::default(),
                header: None,
                prefix: b"rb.1.2.3".to_vec(),
                prefix_status: None,
                pool_status: 0,
                namespace_empty: true,
                header_status: None,
                rollback_status: None,
                events: Vec::new(),
            }
        }
    }

    impl LegacyCreateIo for FakeCreate {
        fn validate_pool(&mut self) -> i32 {
            self.events.push("validate_pool");
            self.pool_status
        }
        fn namespace_is_empty(&self) -> bool {
            self.namespace_empty
        }
        fn add_directory_entry(&mut self, name: &[u8]) -> i32 {
            self.events.push("add");
            self.directory
                .tmap_update(&rustyrbd::encode_tmap_set(name).unwrap())
        }
        fn remove_directory_entry(&mut self, name: &[u8]) -> i32 {
            self.events.push("remove");
            if let Some(status) = self.rollback_status.take() {
                return status;
            }
            self.directory
                .tmap_update(&rustyrbd::encode_tmap_remove(name).unwrap())
        }
        fn create_header(&mut self, name: &[u8], header: &[u8]) -> i32 {
            self.events.push("header");
            if let Some(status) = self.header_status.take() {
                return status;
            }
            if self.header.is_some() {
                return -libc::EEXIST;
            }
            self.header = Some(([name, b".rbd"].concat(), header.to_vec()));
            0
        }
        fn block_prefix(&mut self) -> Result<Vec<u8>, i32> {
            self.events.push("prefix");
            match self.prefix_status.take() {
                Some(status) => Err(status),
                None => Ok(self.prefix.clone()),
            }
        }
    }

    const SIZE: u64 = 3 * 4 * 1024 * 1024;

    #[test]
    fn forced_create_writes_the_directory_entry_before_the_header() {
        let mut io = FakeCreate::new();
        assert_eq!(create_v1(&mut io, b"img", SIZE, 22), 0);
        assert_eq!(io.events, ["validate_pool", "prefix", "add", "header"]);
        assert_eq!(io.directory.names(), vec![b"img".to_vec()]);
        assert_eq!(
            io.header,
            Some((
                b"img.rbd".to_vec(),
                rustyrbd::build_legacy_header(22, SIZE, b"rb.1.2.3").to_vec(),
            ))
        );
    }

    #[test]
    fn pool_validation_precedes_the_namespace_check() {
        let mut io = FakeCreate::new();
        io.pool_status = -libc::EPERM;
        io.namespace_empty = false;
        assert_eq!(create_v1(&mut io, b"img", SIZE, 22), -libc::EPERM);
        assert_eq!(io.events, ["validate_pool"]);
        assert!(io.directory.names().is_empty());
        assert!(io.header.is_none());
    }

    #[test]
    fn a_nonempty_namespace_is_rejected_after_pool_validation() {
        let mut io = FakeCreate::new();
        io.namespace_empty = false;
        assert_eq!(create_v1(&mut io, b"img", SIZE, 22), -libc::EINVAL);
        assert_eq!(io.events, ["validate_pool"]);
        assert!(io.directory.names().is_empty());
        assert!(io.header.is_none());
    }

    #[test]
    fn a_pool_snapshot_mode_pool_is_returned_as_einval() {
        // The OSD answers -EINVAL for a pool in pool-snapshot mode.
        let mut io = FakeCreate::new();
        io.pool_status = -libc::EINVAL;
        assert_eq!(create_v1(&mut io, b"img", SIZE, 22), -libc::EINVAL);
        assert!(io.directory.names().is_empty());
        assert!(io.header.is_none());
    }

    #[test]
    fn a_prefix_failure_writes_nothing() {
        let mut io = FakeCreate::new();
        io.prefix_status = Some(-libc::EIO);
        assert_eq!(create_v1(&mut io, b"img", SIZE, 22), -libc::EIO);
        assert_eq!(io.events, ["validate_pool", "prefix"]);
        assert!(io.directory.names().is_empty());
        assert!(io.header.is_none());
    }

    #[test]
    fn a_failed_directory_update_writes_nothing() {
        let mut io = FakeCreate::new();
        io.directory.fail_next = Some(-libc::EIO);
        assert_eq!(create_v1(&mut io, b"img", SIZE, 22), -libc::EIO);
        assert_eq!(io.events, ["validate_pool", "prefix", "add"]);
        assert!(io.header.is_none());
    }

    #[test]
    fn a_failed_header_write_rolls_the_directory_entry_back() {
        let mut io = FakeCreate::new();
        io.header_status = Some(-libc::EIO);
        assert_eq!(create_v1(&mut io, b"img", SIZE, 22), -libc::EIO);
        assert_eq!(
            io.events,
            ["validate_pool", "prefix", "add", "header", "remove"]
        );
        assert!(io.directory.names().is_empty());
        assert!(io.header.is_none());
    }

    #[test]
    fn a_failed_rollback_still_returns_the_header_error() {
        let mut io = FakeCreate::new();
        io.header_status = Some(-libc::EIO);
        io.rollback_status = Some(-libc::EIO);
        assert_eq!(create_v1(&mut io, b"img", SIZE, 22), -libc::EIO);
        // Documented partial state: a directory entry without a header.
        assert_eq!(io.directory.names(), vec![b"img".to_vec()]);
        assert!(io.header.is_none());
    }

    #[test]
    fn an_existing_header_returns_eexist_and_leaves_the_directory_alone() {
        let mut io = FakeCreate::new();
        io.header_status = Some(-libc::EEXIST);
        assert_eq!(create_v1(&mut io, b"img", SIZE, 22), -libc::EEXIST);
        // D3: the entry belongs to the creator that won the race.
        assert_eq!(io.events, ["validate_pool", "prefix", "add", "header"]);
        assert_eq!(io.directory.names(), vec![b"img".to_vec()]);
    }

    #[test]
    fn create_target_matrix_follows_the_pinned_check_order() {
        // The format range precedes the existence probe.
        let mut probed = false;
        assert_eq!(
            resolve_create_target(
                Some(3),
                || Ok(2),
                || {
                    probed = true;
                    0
                },
                22,
                || Ok(22),
                false,
            )
            .err(),
            Some(-libc::EINVAL)
        );
        assert!(!probed);
        assert_eq!(
            resolve_create_target(Some(0), || Ok(2), || 0, 22, || Ok(22), false).err(),
            Some(-libc::EINVAL)
        );
        // Absent FORMAT selects rbd_default_format; its error propagates.
        assert_eq!(
            resolve_create_target(None, || Ok(1), || 0, 22, || Ok(22), true)
                .map(|target| target.format),
            Ok(1)
        );
        assert_eq!(
            resolve_create_target(None, || Err(-libc::EPERM), || 0, 22, || Ok(22), false).err(),
            Some(-libc::EPERM)
        );
        // Existence precedes the order range, and covers both objects.
        assert_eq!(
            resolve_create_target(Some(2), || Ok(2), || -libc::EEXIST, 11, || Ok(22), false).err(),
            Some(-libc::EEXIST)
        );
        assert_eq!(
            resolve_create_target(Some(2), || Ok(2), || -libc::EACCES, 22, || Ok(22), false).err(),
            Some(-libc::EACCES)
        );
        // Orders outside 12..=25 are -EDOM for both formats.
        for order in [11u64, 26] {
            for format in [1u64, 2] {
                assert_eq!(
                    resolve_create_target(Some(format), || Ok(2), || 0, order, || Ok(22), true)
                        .err(),
                    Some(-libc::EDOM)
                );
            }
        }
        // An absent order selects rbd_default_order; its error propagates.
        assert_eq!(
            resolve_create_target(Some(2), || Ok(2), || 0, 0, || Ok(25), false)
                .map(|target| target.order),
            Ok(25)
        );
        assert_eq!(
            resolve_create_target(Some(2), || Ok(2), || 0, 0, || Err(-libc::EIO), false).err(),
            Some(-libc::EIO)
        );
        // Format 1 needs the environment gate; format 2 never does.
        assert_eq!(
            resolve_create_target(Some(1), || Ok(2), || 0, 22, || Ok(22), false).err(),
            Some(-libc::EINVAL)
        );
        assert_eq!(
            resolve_create_target(Some(1), || Ok(2), || 0, 22, || Ok(22), true)
                .map(|target| (target.format, target.order)),
            Ok((1, 22))
        );
        assert_eq!(
            resolve_create_target(Some(2), || Ok(2), || 0, 22, || Ok(22), false)
                .map(|target| target.format),
            Ok(2)
        );
    }

    #[test]
    fn the_force_gate_is_presence_only() {
        assert!(!forced_v1(None));
        assert!(forced_v1(Some(OsStr::new(""))));
        assert!(forced_v1(Some(OsStr::new("0"))));
    }

    #[test]
    fn the_resolved_order_is_published_after_the_storage_steps() {
        let mut order = 0;
        let output = OrderOutput::Integer(std::ptr::from_mut(&mut order));
        assert_eq!(create_and_publish(22, &output, || -libc::EIO), -libc::EIO);
        assert_eq!(order, 22);
        assert_eq!(create_and_publish(25, &output, || 0), 0);
        assert_eq!(order, 25);
    }

    #[test]
    fn name_availability_probes_the_legacy_header_first() {
        let name = c"img";
        let mut probes: Vec<Vec<u8>> = Vec::new();
        assert_eq!(
            create_name_available(
                |object| {
                    probes.push(object.to_bytes().to_vec());
                    0
                },
                name
            ),
            -libc::EEXIST
        );
        assert_eq!(probes, vec![b"img.rbd".to_vec()]);

        let mut probes: Vec<Vec<u8>> = Vec::new();
        assert_eq!(
            create_name_available(
                |object| {
                    probes.push(object.to_bytes().to_vec());
                    if object.to_bytes() == b"rbd_id.img" {
                        0
                    } else {
                        -libc::ENOENT
                    }
                },
                name
            ),
            -libc::EEXIST
        );
        assert_eq!(probes, vec![b"img.rbd".to_vec(), b"rbd_id.img".to_vec()]);

        // A stat error other than -ENOENT is returned, both absent is free.
        assert_eq!(
            create_name_available(|_| -libc::EACCES, name),
            -libc::EACCES
        );
        assert_eq!(create_name_available(|_| -libc::ENOENT, name), 0);
    }

    #[test]
    fn flatten_and_clone_format_options_are_refused_before_any_io() {
        let mut options = std::ptr::null_mut();
        unsafe { crate::image_options::rbd_image_options_create(&mut options) };
        for key in [11, 12] {
            assert_eq!(
                unsafe { crate::image_options::rbd_image_options_set_uint64(options, key, 1) },
                0
            );
            // A null ioctx proves the refusal precedes every context call.
            assert_eq!(
                unsafe { super::rbd_create4(std::ptr::null_mut(), c"img".as_ptr(), 0, options) },
                -libc::EINVAL
            );
            assert_eq!(
                unsafe { crate::image_options::rbd_image_options_unset(options, key) },
                0
            );
        }
        unsafe { crate::image_options::rbd_image_options_destroy(options) };

        let mut values = std::collections::BTreeMap::new();
        values.insert(11, crate::image_options::Value::Number(1));
        let geometry = CreateGeometry {
            size: SIZE,
            features: 0,
            order: 22,
            stripe_unit: 0,
            stripe_count: 0,
            journal: None,
            mirror_mode: None,
            mirror_skip: false,
        };
        assert_eq!(
            unsafe {
                super::create_copy_destination(
                    std::ptr::null_mut(),
                    c"img",
                    &geometry,
                    Some(&values),
                )
            },
            -libc::EINVAL
        );
    }

    #[test]
    fn creation_normalizes_striping_v2() {
        assert_eq!(normalize_features(1, true), Ok(1 | 2));
        assert_eq!(normalize_features(3, false), Ok(1));
    }

    #[test]
    fn creation_rejects_a_stripe_unit_below_the_minimum() {
        assert_eq!(validate_stripe_unit(256), Err(-libc::EINVAL));
        assert_eq!(validate_stripe_unit(512), Ok(()));
        assert_eq!(parse_size(b"4M"), Ok(4 * 1024 * 1024));
        assert_eq!(parse_size(b"512"), Ok(512));
    }

    #[test]
    fn creation_requires_feature_dependencies() {
        assert_eq!(normalize_features(8, false), Err(-libc::EINVAL));
        assert_eq!(normalize_features(16, false), Ok(0));
        assert_eq!(normalize_features(12, false), Ok(12 | 16));
        assert_eq!(normalize_features(64, false), Err(-libc::EINVAL));
        assert_eq!(normalize_features(68, false), Ok(68));
    }

    #[test]
    fn journal_create_options_narrow_and_validate() {
        use crate::image_options::Value;
        use crate::rados_context::CreateJournal;
        use std::collections::BTreeMap;
        use std::ffi::CString;
        let input = |values: &[(i32, Value)]| {
            let map: BTreeMap<i32, Value> = values.iter().cloned().collect();
            super::create_input(&map)
        };
        // Journal-only options are ignored without JOURNALING.
        let ignored = input(&[(5, Value::Number(99)), (6, Value::Number(0))]);
        assert_eq!(super::journal_create_options(&ignored, 0), Ok(None));
        // Absent explicit values select the effective configuration.
        assert_eq!(
            super::journal_create_options(&input(&[]), 64),
            Ok(Some(CreateJournal::default()))
        );
        // Explicit order is narrowed to u8; outside 12..=26 is -EDOM.
        for (raw, expected) in [
            (12u64, Ok(Some(12u8))),
            (26, Ok(Some(26))),
            (11, Err(-libc::EDOM)),
            (27, Err(-libc::EDOM)),
            (300, Err(-libc::EDOM)),
        ] {
            let input = input(&[(5, Value::Number(raw))]);
            assert_eq!(
                super::journal_create_options(&input, 64),
                expected.map(|order| Some(CreateJournal {
                    order,
                    splay: None,
                    pool: None,
                }))
            );
        }
        // Width 0, including 256 narrowed to u8 0, is -EINVAL.
        for raw in [0u64, 256] {
            let input = input(&[(6, Value::Number(raw))]);
            assert_eq!(
                super::journal_create_options(&input, 64),
                Err(-libc::EINVAL)
            );
        }
        let splay = input(&[(6, Value::Number(4))]);
        assert_eq!(
            super::journal_create_options(&splay, 64)
                .unwrap()
                .unwrap()
                .splay,
            Some(4)
        );
        // An explicit empty pool is retained; absent selects the config.
        let empty = input(&[(7, Value::String(CString::new("").unwrap()))]);
        assert_eq!(
            super::journal_create_options(&empty, 64)
                .unwrap()
                .unwrap()
                .pool,
            Some(Vec::new())
        );
    }

    #[test]
    fn creation_clears_every_pinned_implicit_feature() {
        let implicit = 2 | 16 | 128 | 256 | 512 | 1024 | 2048;
        assert_eq!(normalize_features(implicit, false), Ok(0));
    }

    #[test]
    fn unknown_creation_features_precede_dependency_errors() {
        for unknown in [1 << 12, 1 << 63] {
            for known in [0, 8, 64, 3986] {
                assert_eq!(
                    normalize_features(unknown | known, false),
                    Err(-libc::ENOSYS)
                );
            }
        }
    }
}

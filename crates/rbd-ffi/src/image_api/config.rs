// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The pinned C RBD config-list entry points.

use super::{
    ImageHandle, context_errno, read_errno,
    wire::{MetadataEntries, enc, page},
};
use crate::rados_context::{ConfGet, RadosContextPair};
#[cfg(feature = "experimental-write")]
use rustyrados::diag;
use std::ffi::{CStr, CString, c_char, c_int, c_void};
#[cfg(test)]
use std::ptr;

/// Pinned `rbd_config_source_t` values.
const SOURCE_CONFIG: c_int = 0;
const SOURCE_POOL: c_int = 1;
const SOURCE_IMAGE: c_int = 2;

const MIRROR_PREFIX: &[u8] = b"rbd_mirror_";
/// Pinned `ImageCtx::METADATA_CONF_PREFIX`: config overrides are stored in
/// the metadata under `conf_<config name>`.
const CONF_PREFIX: &[u8] = b"conf_";

/// Pinned scalar type of one local RBD option.
#[cfg(feature = "experimental-write")]
#[derive(Clone, Copy)]
enum OptionType {
    Bool,
    Uint,
    Int,
    Size,
    Float,
    Str,
}

/// Pinned custom validator for one local RBD option.
#[cfg(feature = "experimental-write")]
#[derive(Clone, Copy)]
enum CustomValidator {
    DefaultPool,
    DefaultDataPool,
    DefaultFeatures,
    DiscardGranularityBytes,
    QosExcludeOps,
}

/// Pinned type and validation metadata for one local RBD option.
#[cfg(feature = "experimental-write")]
#[derive(Clone, Copy)]
struct OptionSchema {
    name: &'static str,
    kind: OptionType,
    enum_values: &'static [&'static str],
    min: Option<u64>,
    max: Option<u64>,
    validator: Option<CustomValidator>,
}

/// The name-only schema used by the read-only config lists.
#[cfg(not(feature = "experimental-write"))]
struct OptionSchema {
    name: &'static str,
}

#[cfg(feature = "experimental-write")]
macro_rules! define_pinned_rbd_schemas {
    ($(
        $name:literal => $kind:ident, $enum_values:expr, $min:expr, $max:expr, $validator:expr;
    )+) => {
        const PINNED_RBD_SCHEMAS: &[OptionSchema] = &[
            $(
                OptionSchema {
                    name: $name,
                    kind: OptionType::$kind,
                    enum_values: $enum_values,
                    min: $min,
                    max: $max,
                    validator: $validator,
                },
            )+
        ];
    };
}

#[cfg(not(feature = "experimental-write"))]
macro_rules! define_pinned_rbd_schemas {
    ($(
        $name:literal => $kind:ident, $enum_values:expr, $min:expr, $max:expr, $validator:expr;
    )+) => {
        const PINNED_RBD_SCHEMAS: &[OptionSchema] = &[
            $(OptionSchema { name: $name },)+
        ];
    };
}

// The 121 `rbd_` option schemas of Ceph v21.2.0.
//
// The entries are sorted so membership can be checked without allocation.
define_pinned_rbd_schemas! {
    "rbd_atime_update_interval" => Uint, &[], Some(0), None, None;
    "rbd_auto_exclusive_lock_until_manual_request" => Bool, &[], None, None, None;
    "rbd_balance_parent_reads" => Bool, &[], None, None, None;
    "rbd_balance_snap_reads" => Bool, &[], None, None, None;
    "rbd_blkin_trace_all" => Bool, &[], None, None, None;
    "rbd_blocklist_expire_seconds" => Uint, &[], None, None, None;
    "rbd_blocklist_on_break_lock" => Bool, &[], None, None, None;
    "rbd_cache" => Bool, &[], None, None, None;
    "rbd_cache_block_writes_upfront" => Bool, &[], None, None, None;
    "rbd_cache_max_dirty" => Size, &[], None, None, None;
    "rbd_cache_max_dirty_age" => Float, &[], None, None, None;
    "rbd_cache_max_dirty_object" => Uint, &[], None, None, None;
    "rbd_cache_policy" => Str, &["writethrough", "writeback", "writearound"], None, None, None;
    "rbd_cache_size" => Size, &[], None, None, None;
    "rbd_cache_target_dirty" => Size, &[], None, None, None;
    "rbd_cache_writethrough_until_flush" => Bool, &[], None, None, None;
    "rbd_clone_copy_on_read" => Bool, &[], None, None, None;
    "rbd_compression_hint" => Str, &["none", "compressible", "incompressible"], None, None, None;
    "rbd_concurrent_management_ops" => Uint, &[], Some(1), None, None;
    "rbd_config_pool_override_update_timestamp" => Uint, &[], None, None, None;
    "rbd_default_clone_format" => Str, &["1", "2", "auto"], None, None, None;
    "rbd_default_data_pool" => Str, &[], None, None, Some(CustomValidator::DefaultDataPool);
    "rbd_default_features" => Str, &[], None, None, Some(CustomValidator::DefaultFeatures);
    "rbd_default_format" => Uint, &[], None, None, None;
    "rbd_default_map_options" => Str, &[], None, None, None;
    "rbd_default_order" => Uint, &[], None, None, None;
    "rbd_default_pool" => Str, &[], None, None, Some(CustomValidator::DefaultPool);
    "rbd_default_snapshot_quiesce_mode" => Str, &["required", "ignore-error", "skip"], None, None, None;
    "rbd_default_stripe_count" => Uint, &[], None, None, None;
    "rbd_default_stripe_unit" => Size, &[], None, None, None;
    "rbd_disable_zero_copy_writes" => Bool, &[], None, None, None;
    "rbd_discard_granularity_bytes" => Uint, &[], Some(4096), Some(33554432), Some(CustomValidator::DiscardGranularityBytes);
    "rbd_discard_on_zeroed_write_same" => Bool, &[], None, None, None;
    "rbd_enable_alloc_hint" => Bool, &[], None, None, None;
    "rbd_invalidate_object_map_on_timeout" => Bool, &[], None, None, None;
    "rbd_io_scheduler" => Str, &["none", "simple"], None, None, None;
    "rbd_io_scheduler_simple_max_delay" => Uint, &[], Some(0), None, None;
    "rbd_journal_commit_age" => Float, &[], None, None, None;
    "rbd_journal_max_concurrent_object_sets" => Uint, &[], None, None, None;
    "rbd_journal_max_payload_bytes" => Size, &[], None, None, None;
    "rbd_journal_object_flush_age" => Float, &[], None, None, None;
    "rbd_journal_object_flush_bytes" => Size, &[], None, None, None;
    "rbd_journal_object_flush_interval" => Uint, &[], None, None, None;
    "rbd_journal_object_max_in_flight_appends" => Uint, &[], None, None, None;
    "rbd_journal_object_writethrough_until_flush" => Bool, &[], None, None, None;
    "rbd_journal_order" => Uint, &[], Some(12), Some(26), None;
    "rbd_journal_pool" => Str, &[], None, None, None;
    "rbd_journal_splay_width" => Uint, &[], None, None, None;
    "rbd_localize_parent_reads" => Bool, &[], None, None, None;
    "rbd_localize_snap_reads" => Bool, &[], None, None, None;
    "rbd_mirror_concurrent_image_deletions" => Uint, &[], Some(1), None, None;
    "rbd_mirror_concurrent_image_syncs" => Uint, &[], None, None, None;
    "rbd_mirror_delete_retry_interval" => Float, &[], None, None, None;
    "rbd_mirror_image_perf_stats_prio" => Int, &[], Some(0), Some(11), None;
    "rbd_mirror_image_policy_migration_throttle" => Uint, &[], None, None, None;
    "rbd_mirror_image_policy_rebalance_timeout" => Float, &[], None, None, None;
    "rbd_mirror_image_policy_type" => Str, &["none", "simple"], None, None, None;
    "rbd_mirror_image_policy_update_throttle_interval" => Float, &[], Some(1), None, None;
    "rbd_mirror_image_state_check_interval" => Uint, &[], Some(1), None, None;
    "rbd_mirror_journal_commit_age" => Float, &[], None, None, None;
    "rbd_mirror_journal_poll_age" => Float, &[], None, None, None;
    "rbd_mirror_leader_heartbeat_interval" => Uint, &[], Some(1), None, None;
    "rbd_mirror_leader_max_acquire_attempts_before_break" => Uint, &[], None, None, None;
    "rbd_mirror_leader_max_missed_heartbeats" => Uint, &[], None, None, None;
    "rbd_mirror_memory_autotune" => Bool, &[], None, None, None;
    "rbd_mirror_memory_base" => Size, &[], None, None, None;
    "rbd_mirror_memory_cache_autotune_interval" => Float, &[], None, None, None;
    "rbd_mirror_memory_cache_min" => Size, &[], None, None, None;
    "rbd_mirror_memory_cache_resize_interval" => Float, &[], None, None, None;
    "rbd_mirror_memory_expected_fragmentation" => Float, &[], Some(0), Some(1), None;
    "rbd_mirror_memory_target" => Size, &[], None, None, None;
    "rbd_mirror_perf_stats_prio" => Int, &[], Some(0), Some(11), None;
    "rbd_mirror_pool_replayers_refresh_interval" => Uint, &[], None, None, None;
    "rbd_mirror_sync_point_update_age" => Float, &[], None, None, None;
    "rbd_mirroring_delete_delay" => Uint, &[], None, None, None;
    "rbd_mirroring_max_mirroring_snapshots" => Uint, &[], Some(3), None, None;
    "rbd_mirroring_replay_delay" => Uint, &[], None, None, None;
    "rbd_mirroring_resync_after_disconnect" => Bool, &[], None, None, None;
    "rbd_move_parent_to_trash_on_remove" => Bool, &[], None, None, None;
    "rbd_move_to_trash_on_remove" => Bool, &[], None, None, None;
    "rbd_move_to_trash_on_remove_expire_seconds" => Uint, &[], None, None, None;
    "rbd_mtime_update_interval" => Uint, &[], Some(0), None, None;
    "rbd_non_blocking_aio" => Bool, &[], None, None, None;
    "rbd_op_thread_timeout" => Uint, &[], None, None, None;
    "rbd_op_threads" => Uint, &[], None, None, None;
    "rbd_parent_cache_enabled" => Bool, &[], None, None, None;
    "rbd_persistent_cache_mode" => Str, &["disabled", "rwl", "ssd"], None, None, None;
    "rbd_persistent_cache_path" => Str, &[], None, None, None;
    "rbd_persistent_cache_size" => Uint, &[], Some(1073741824), None, None;
    "rbd_plugins" => Str, &[], None, None, None;
    "rbd_qos_bps_burst" => Uint, &[], None, None, None;
    "rbd_qos_bps_burst_seconds" => Uint, &[], Some(1), None, None;
    "rbd_qos_bps_limit" => Uint, &[], None, None, None;
    "rbd_qos_exclude_ops" => Str, &[], None, None, Some(CustomValidator::QosExcludeOps);
    "rbd_qos_iops_burst" => Uint, &[], None, None, None;
    "rbd_qos_iops_burst_seconds" => Uint, &[], Some(1), None, None;
    "rbd_qos_iops_limit" => Uint, &[], None, None, None;
    "rbd_qos_read_bps_burst" => Uint, &[], None, None, None;
    "rbd_qos_read_bps_burst_seconds" => Uint, &[], Some(1), None, None;
    "rbd_qos_read_bps_limit" => Uint, &[], None, None, None;
    "rbd_qos_read_iops_burst" => Uint, &[], None, None, None;
    "rbd_qos_read_iops_burst_seconds" => Uint, &[], Some(1), None, None;
    "rbd_qos_read_iops_limit" => Uint, &[], None, None, None;
    "rbd_qos_schedule_tick_min" => Uint, &[], Some(1), None, None;
    "rbd_qos_write_bps_burst" => Uint, &[], None, None, None;
    "rbd_qos_write_bps_burst_seconds" => Uint, &[], Some(1), None, None;
    "rbd_qos_write_bps_limit" => Uint, &[], None, None, None;
    "rbd_qos_write_iops_burst" => Uint, &[], None, None, None;
    "rbd_qos_write_iops_burst_seconds" => Uint, &[], Some(1), None, None;
    "rbd_qos_write_iops_limit" => Uint, &[], None, None, None;
    "rbd_quiesce_notification_attempts" => Uint, &[], Some(1), None, None;
    "rbd_read_from_replica_policy" => Str, &["default", "balance", "localize"], None, None, None;
    "rbd_readahead_disable_after_bytes" => Size, &[], None, None, None;
    "rbd_readahead_max_bytes" => Size, &[], None, None, None;
    "rbd_readahead_trigger_requests" => Uint, &[], None, None, None;
    "rbd_request_timed_out_seconds" => Uint, &[], None, None, None;
    "rbd_skip_partial_discard" => Bool, &[], None, None, None;
    "rbd_sparse_read_threshold_bytes" => Size, &[], None, None, None;
    "rbd_tracing" => Bool, &[], None, None, None;
    "rbd_validate_names" => Bool, &[], None, None, None;
    "rbd_validate_pool" => Bool, &[], None, None, None;
}

/// Initial local config value buffer size.
const INITIAL_CONFIG_VALUE_CAPACITY: usize = 128;

/// Upper bound for one local config value. Ceph config-file values are much
/// smaller; the bound prevents a corrupt value from causing unbounded growth.
const MAX_CONFIG_VALUE_CAPACITY: usize = 16 * 1024 * 1024;

/// Pinned `EXCLUDE_OPTIONS`: never reported by the config lists.
const EXCLUDE_OPTIONS: &[&str] = &[
    "rbd_auto_exclusive_lock_until_manual_request",
    "rbd_default_format",
    "rbd_default_pool",
    "rbd_discard_on_zeroed_write_same",
    "rbd_op_thread_timeout",
    "rbd_op_threads",
    "rbd_tracing",
    "rbd_validate_names",
    "rbd_validate_pool",
    "rbd_mirror_pool_replayers_refresh_interval",
    "rbd_config_pool_override_update_timestamp",
];
/// Pinned `EXCLUDE_IMAGE_OPTIONS`: additionally hidden from the image list.
const EXCLUDE_IMAGE_OPTIONS: &[&str] = &[
    "rbd_default_clone_format",
    "rbd_default_data_pool",
    "rbd_default_features",
    "rbd_default_format",
    "rbd_default_order",
    "rbd_default_stripe_count",
    "rbd_default_stripe_unit",
    "rbd_journal_order",
    "rbd_journal_pool",
    "rbd_journal_splay_width",
];

/// The pinned `rbd_config_option_t` layout.
#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct RbdConfigOption {
    pub(crate) name: *mut c_char,
    pub(crate) value: *mut c_char,
    pub(crate) source: c_int,
}

/// One computed option: name, value, and source.
type OptionTriple = (Vec<u8>, Vec<u8>, c_int);

/// One effective local option: name and value.
type LocalOption = (Vec<u8>, Vec<u8>);

/// Effective local options keyed by option name.
type LocalOptions = Vec<LocalOption>;

/// The consumer librados instance's local configuration reader.
struct LocalConfig {
    cluster: *mut c_void,
    conf_get: ConfGet,
}

impl LocalConfig {
    /// Bind to the effective local config cache of `contexts`.
    fn bind(contexts: &RadosContextPair) -> Result<Self, c_int> {
        let cluster = contexts.config_cluster();
        if cluster.is_null() {
            return Err(-libc::EINVAL);
        }
        Ok(Self {
            cluster,
            conf_get: contexts.conf_get(),
        })
    }

    /// Missing required provider options are not missing images. Keep ENOENT
    /// available to optional schema enumeration, but never let lifecycle open
    /// mistake unavailable configuration for an absent image/header.
    #[cfg(feature = "experimental-write")]
    fn required_bytes(&self, key: &CStr) -> Result<Vec<u8>, c_int> {
        self.get_bytes(key).map_err(|status| {
            if status == -libc::ENOENT {
                -libc::ENOSYS
            } else {
                status
            }
        })
    }

    /// String configuration can contain arbitrary bytes before its C NUL.
    fn get_bytes(&self, key: &CStr) -> Result<Vec<u8>, c_int> {
        let mut capacity = INITIAL_CONFIG_VALUE_CAPACITY;
        loop {
            let mut buffer = Vec::new();
            buffer
                .try_reserve_exact(capacity)
                .map_err(|_| -libc::ENOMEM)?;
            buffer.resize(capacity, 0);
            let status = unsafe {
                (self.conf_get)(
                    self.cluster,
                    key.as_ptr(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                )
            };
            if status == 0 {
                let end = buffer
                    .iter()
                    .position(|&byte| byte == 0)
                    .ok_or(-libc::EIO)?;
                buffer.truncate(end);
                return Ok(buffer);
            }
            if status != -libc::ENAMETOOLONG {
                return Err(status);
            }
            if capacity >= MAX_CONFIG_VALUE_CAPACITY {
                return Err(-libc::E2BIG);
            }
            capacity = capacity.saturating_mul(2).min(MAX_CONFIG_VALUE_CAPACITY);
        }
    }
}

/// Shared local configuration boundary, including allocated values and NUL
/// validation. Internal lifecycle/create callers use the same reader as lists.
#[cfg(feature = "experimental-write")]
pub(crate) fn local_config_value(contexts: &RadosContextPair, key: &CStr) -> Result<String, c_int> {
    String::from_utf8(local_config_bytes(contexts, key)?).map_err(|_| -libc::EINVAL)
}

/// Preserve unconstrained configuration bytes for plugin-name selection.
#[cfg(feature = "experimental-write")]
pub(crate) fn local_config_bytes(
    contexts: &RadosContextPair,
    key: &CStr,
) -> Result<Vec<u8>, c_int> {
    LocalConfig::bind(contexts)?.required_bytes(key)
}

/// Find one pinned option schema by name.
fn option_schema(name: &str) -> Option<&'static OptionSchema> {
    PINNED_RBD_SCHEMAS
        .binary_search_by_key(&name, |schema| schema.name)
        .ok()
        .map(|index| &PINNED_RBD_SCHEMAS[index])
}

#[cfg(feature = "experimental-write")]
/// Trim ASCII whitespace like the pinned Ceph string parsers.
fn trim_ascii(value: &[u8]) -> &[u8] {
    let start = value
        .iter()
        .position(|byte| !byte.is_ascii_whitespace())
        .unwrap_or(value.len());
    let end = value
        .iter()
        .rposition(|byte| !byte.is_ascii_whitespace())
        .map_or(start, |index| index + 1);
    &value[start..end]
}

#[cfg(feature = "experimental-write")]
/// Parse a decimal integer with the pinned Ceph SI suffix.
fn parse_si_integer(value: &[u8]) -> Result<i128, c_int> {
    if value.is_empty() {
        return Err(-libc::EINVAL);
    }
    let (number, multiplier) = if value
        .iter()
        .all(|byte| byte.is_ascii_digit() || matches!(byte, b'+' | b'-'))
    {
        (value, 1i128)
    } else {
        let Some((&unit, number)) = value.split_last() else {
            return Err(-libc::EINVAL);
        };
        let multiplier = match unit {
            b'K' => 1_000i128,
            b'M' => 1_000_000,
            b'G' => 1_000_000_000,
            b'T' => 1_000_000_000_000,
            b'P' => 1_000_000_000_000_000,
            b'E' => 1_000_000_000_000_000_000,
            _ => return Err(-libc::EINVAL),
        };
        (number, multiplier)
    };
    let number = std::str::from_utf8(number)
        .map_err(|_| -libc::EINVAL)?
        .parse::<i64>()
        .map_err(|_| -libc::EINVAL)?;
    i128::from(number)
        .checked_mul(multiplier)
        .ok_or(-libc::EINVAL)
}

#[cfg(feature = "experimental-write")]
/// Parse an unsigned integer with the pinned Ceph SI suffix.
pub(crate) fn parse_uint(value: &[u8]) -> Result<u64, c_int> {
    let number = parse_si_integer(value)?;
    u64::try_from(number).map_err(|_| -libc::EINVAL)
}

#[cfg(feature = "experimental-write")]
/// Parse a signed integer with the pinned Ceph SI suffix.
fn parse_int(value: &[u8]) -> Result<i64, c_int> {
    let number = parse_si_integer(value)?;
    i64::try_from(number).map_err(|_| -libc::EINVAL)
}

#[cfg(feature = "experimental-write")]
/// Parse a boolean using the pinned Ceph accepted forms (`cephconf::boolean`).
pub(crate) fn parse_bool(value: &[u8]) -> Result<bool, c_int> {
    cephconf::boolean(value).map_err(|_| -libc::EINVAL)
}

#[cfg(feature = "experimental-write")]
/// Parse a floating-point value using the pinned Ceph accepted syntax.
fn parse_float(value: &[u8]) -> Result<f64, c_int> {
    let text = std::str::from_utf8(value).map_err(|_| -libc::EINVAL)?;
    text.trim_start_matches(|byte: char| byte.is_ascii_whitespace())
        .parse::<f64>()
        .map_err(|_| -libc::EINVAL)
}

#[cfg(feature = "experimental-write")]
/// Parse a size using the pinned Ceph IEC/SI suffix forms (`cephconf::size`).
pub(crate) fn parse_size(value: &[u8]) -> Result<u64, c_int> {
    cephconf::size(value).map_err(|_| -libc::EINVAL)
}

#[cfg(feature = "experimental-write")]
/// Pinned `rbd_qos_exclude_ops` operation names and bits.
const QOS_EXCLUDE_OPERATIONS: &[(&[u8], u64)] = &[
    (b"read", 1),
    (b"write", 2),
    (b"discard", 4),
    (b"write_same", 8),
    (b"compare_and_write", 16),
];

#[cfg(feature = "experimental-write")]
/// Validate the pinned `rbd_qos_exclude_ops` custom validator.
fn validate_qos_exclude_ops(value: &[u8]) -> Result<(), c_int> {
    let value = trim_ascii(value);
    if value.is_empty() {
        return Ok(());
    }
    if let Some(number) = std::str::from_utf8(value)
        .ok()
        .and_then(|text| text.parse::<u64>().ok())
    {
        return if number <= 31 {
            Ok(())
        } else {
            Err(-libc::EINVAL)
        };
    }
    for operation in value.split(|byte| *byte == b',') {
        let operation = trim_ascii(operation);
        if !QOS_EXCLUDE_OPERATIONS
            .iter()
            .any(|(name, _)| *name == operation)
        {
            return Err(-libc::EINVAL);
        }
    }
    Ok(())
}

#[cfg(feature = "experimental-write")]
/// Apply one pinned custom option validator.
fn validate_custom(validator: CustomValidator, value: &[u8]) -> Result<(), c_int> {
    match validator {
        CustomValidator::DefaultPool => {
            if value.is_empty() || value.contains(&b'@') || value.contains(&b'/') {
                Err(-libc::EINVAL)
            } else {
                Ok(())
            }
        }
        // The config proxy sanitizes invalid separators to empty with success.
        // Metadata setters store the original bytes; consumers normalize when
        // applying the override (CREATE selects its metadata pool).
        CustomValidator::DefaultDataPool => Ok(()),
        CustomValidator::DefaultFeatures => {
            crate::feature_api::parse_feature_mask(value)?;
            Ok(())
        }
        CustomValidator::DiscardGranularityBytes => {
            let number = parse_uint(value)?;
            if number.is_power_of_two() {
                Ok(())
            } else {
                Err(-libc::EINVAL)
            }
        }
        CustomValidator::QosExcludeOps => validate_qos_exclude_ops(value),
    }
}

#[cfg(feature = "experimental-write")]
/// Check one numeric value against the pinned inclusive bounds.
fn validate_bounds(value: u64, min: Option<u64>, max: Option<u64>) -> Result<(), c_int> {
    if min.is_some_and(|min| value < min) || max.is_some_and(|max| value > max) {
        Err(-libc::EINVAL)
    } else {
        Ok(())
    }
}

#[cfg(feature = "experimental-write")]
/// Validate one value against the pinned option type, bounds, and enums.
fn validate_option_type(schema: &OptionSchema, value: &[u8]) -> Result<(), c_int> {
    match schema.kind {
        OptionType::Bool => {
            parse_bool(value)?;
        }
        OptionType::Uint => {
            let number = parse_uint(value)?;
            validate_bounds(number, schema.min, schema.max)?;
        }
        OptionType::Int => {
            let number = parse_int(value)?;
            let min = schema
                .min
                .map(i64::try_from)
                .transpose()
                .map_err(|_| -libc::EINVAL)?;
            let max = schema
                .max
                .map(i64::try_from)
                .transpose()
                .map_err(|_| -libc::EINVAL)?;
            if min.is_some_and(|min| number < min) || max.is_some_and(|max| number > max) {
                return Err(-libc::EINVAL);
            }
        }
        OptionType::Size => {
            let number = parse_size(value)?;
            validate_bounds(number, schema.min, schema.max)?;
        }
        OptionType::Float => {
            let number = parse_float(value)?;
            if schema.min.is_some_and(|min| number < min as f64)
                || schema.max.is_some_and(|max| number > max as f64)
            {
                return Err(-libc::EINVAL);
            }
        }
        OptionType::Str => {}
    }
    if !schema.enum_values.is_empty()
        && !schema
            .enum_values
            .iter()
            .any(|allowed| allowed.as_bytes() == value)
    {
        return Err(-libc::EINVAL);
    }
    Ok(())
}

#[cfg(feature = "experimental-write")]
/// Whether the pinned config lists exclude this option.
pub(crate) fn config_option_is_excluded(name: &str) -> bool {
    EXCLUDE_OPTIONS.contains(&name)
}

#[cfg(feature = "experimental-write")]
/// Validate one candidate value against the pinned Ceph v21.2.0 option schema.
///
/// Unknown names and values outside the option's type, bounds, enums, or
/// custom validator are rejected with `-EINVAL`.
pub(crate) fn validate_config_option_value(name: &str, value: &[u8]) -> Result<(), c_int> {
    let schema = option_schema(name).ok_or(-libc::EINVAL)?;
    if let Some(validator) = schema.validator {
        validate_custom(validator, value)?;
    }
    validate_option_type(schema, value)
}

/// Whether one name belongs in the requested pinned local option list.
fn option_visible(name: &str, image_apply_only: bool) -> bool {
    if option_schema(name).is_none() || EXCLUDE_OPTIONS.contains(&name) {
        return false;
    }
    if image_apply_only
        && (EXCLUDE_IMAGE_OPTIONS.contains(&name) || name.as_bytes().starts_with(MIRROR_PREFIX))
    {
        return false;
    }
    true
}

/// Query every visible pinned option and omit names unknown to the local
/// librados schema.
fn collect_local_options<F>(image_apply_only: bool, mut lookup: F) -> Result<LocalOptions, c_int>
where
    F: FnMut(&str) -> Result<Vec<u8>, c_int>,
{
    let mut options = Vec::new();
    for schema in PINNED_RBD_SCHEMAS {
        let name = schema.name;
        if !option_visible(name, image_apply_only) {
            continue;
        }
        match lookup(name) {
            Ok(value) => options.push((name.as_bytes().to_vec(), value)),
            Err(status) if status == -libc::ENOENT => continue,
            Err(status) => return Err(status),
        }
    }
    Ok(options)
}

/// Assemble the option list from effective local values, the pinned exclusion
/// sets, and the pool and image metadata overrides, sorted by option name like
/// the reference.
fn build_options(
    local_options: &[LocalOption],
    image_apply_only: bool,
    pool_overrides: &[(Vec<u8>, Vec<u8>)],
    image_overrides: &[(Vec<u8>, Vec<u8>)],
) -> Vec<OptionTriple> {
    let mut options: Vec<OptionTriple> = local_options
        .iter()
        .filter(|(key, _)| {
            std::str::from_utf8(key).is_ok_and(|name| option_visible(name, image_apply_only))
        })
        .map(|(key, value)| (key.clone(), value.clone(), SOURCE_CONFIG))
        .collect();
    apply_overrides(&mut options, pool_overrides, SOURCE_POOL);
    apply_overrides(&mut options, image_overrides, SOURCE_IMAGE);
    options.sort_by(|a, b| a.0.cmp(&b.0));
    options
}

/// Apply one metadata namespace's overrides without changing the source of
/// options overridden by the other namespace.
fn apply_overrides(options: &mut [OptionTriple], overrides: &[(Vec<u8>, Vec<u8>)], source: c_int) {
    for (meta_key, value) in overrides {
        // The metadata key is `conf_<config name>`; the stripped remainder is
        // the full config name from the pinned local schema.
        let Some(key) = meta_key.strip_prefix(CONF_PREFIX) else {
            continue;
        };
        if key.is_empty() {
            continue;
        }
        // A NUL cannot be part of a config value and `fill` publishes the
        // values as C strings, so such an override is skipped.
        if key.contains(&0) || value.contains(&0) {
            continue;
        }
        if let Some(option) = options
            .iter_mut()
            .find(|(name, _, _)| name.as_slice() == key)
        {
            option.1 = value.to_vec();
            option.2 = source;
        }
    }
}

/// Fill `max_options` slots, following the pinned size-probe convention.
/// # Safety
/// `max_options` is live. When `*max_options` is sufficient, `options` must
/// be writable for at least `*max_options` slots. The caller keeps the slot
/// strings alive until the matching cleanup.
unsafe fn fill(
    options: *mut RbdConfigOption,
    max_options: *mut c_int,
    computed: Vec<OptionTriple>,
) -> c_int {
    let count = match i32::try_from(computed.len()) {
        Ok(count) => count,
        Err(_) => return -libc::EOVERFLOW,
    };
    if unsafe { *max_options } < count {
        unsafe { *max_options = count };
        return -libc::ERANGE;
    }
    if options.is_null() {
        return -libc::EINVAL;
    }
    let mut slot = options;
    for (name, value, source) in &computed {
        // Pinned schema names and decoded metadata values are NUL-free.
        let name = CString::new(name.as_slice()).expect("schema name has no NUL");
        let value = CString::new(value.as_slice()).expect("decoded value has no NUL");
        unsafe {
            (*slot).name = name.into_raw();
            (*slot).value = value.into_raw();
            (*slot).source = *source;
            slot = slot.add(1);
        }
    }
    unsafe { *max_options = count };
    0
}

fn override_page(reply: Result<Vec<u8>, c_int>) -> Result<MetadataEntries, c_int> {
    match reply {
        // GetMetadataRequest accepts pools without an rbd_info object and
        // providers without metadata support as having no overrides.
        Err(status) if status == -libc::ENOENT || status == -libc::EOPNOTSUPP => Ok(Vec::new()),
        Err(status) => Err(status),
        Ok(reply) => page(&reply),
    }
}

/// Read the pool `rbd_info` config-override entries (`conf_` prefix) in
/// pages, stopping once the sorted keys leave the prefix range.
fn list(contexts: &RadosContextPair) -> Result<MetadataEntries, c_int> {
    let mut after = CONF_PREFIX.to_vec();
    let mut result = Vec::new();
    loop {
        let mut input = Vec::new();
        enc(&after, &mut input)?;
        input.extend_from_slice(&64u64.to_le_bytes());
        let reply = contexts
            .read_class_object_in(c"rbd_info", c"rbd", c"metadata_list", &input)
            .map_err(read_errno);
        let entries = override_page(reply)?;
        if entries.is_empty() {
            break;
        }
        if entries
            .iter()
            .any(|(key, _)| key.as_slice() <= after.as_slice())
            || entries.windows(2).any(|pair| pair[0].0 >= pair[1].0)
        {
            return Err(-libc::EIO);
        }
        let in_range = entries.iter().all(|(key, _)| key.starts_with(CONF_PREFIX));
        after = entries.last().ok_or(-libc::EIO)?.0.clone();
        let full = entries.len() == 64;
        result.extend(entries);
        if !full || !in_range {
            break;
        }
    }
    Ok(result)
}

/// Compute the pool option list: the effective local values with the pinned
/// exclusions, overridden by the pool `rbd_info` metadata in the default pool
/// namespace.
fn pool_options(io: *mut c_void) -> Result<Vec<OptionTriple>, c_int> {
    let contexts = unsafe { RadosContextPair::duplicate_from(io) }.map_err(context_errno)?;
    let local = LocalConfig::bind(&contexts)?;
    let local_options = collect_local_options(false, |name| {
        let key = CString::new(name).map_err(|_| -libc::EINVAL)?;
        local.get_bytes(&key)
    })?;
    let (pool, _) = contexts.metadata_location();
    let pool_contexts = contexts
        .for_pool_namespace(pool, &[])
        .map_err(context_errno)?;
    let pool_overrides = list(&pool_contexts)?;
    Ok(build_options(&local_options, false, &pool_overrides, &[]))
}

/// Compute the image option list: the effective local values with the pinned
/// exclusions, overridden by pool metadata in the default pool namespace and
/// then by image metadata in the image namespace.
fn image_options(handle: &ImageHandle) -> Result<Vec<OptionTriple>, c_int> {
    let mut contexts = handle
        ._contexts
        .duplicate_metadata_pair()
        .map_err(context_errno)?;
    let local = LocalConfig::bind(&contexts)?;
    let local_options = collect_local_options(true, |name| {
        let key = CString::new(name).map_err(|_| -libc::EINVAL)?;
        local.get_bytes(&key)
    })?;
    let (pool, _) = contexts.metadata_location();
    let pool_contexts = contexts
        .for_pool_namespace(pool, &[])
        .map_err(context_errno)?;
    let pool_overrides = list(&pool_contexts)?;
    let mut after = CONF_PREFIX.to_vec();
    let mut image_overrides = Vec::new();
    loop {
        let mut input = Vec::new();
        enc(&after, &mut input)?;
        input.extend_from_slice(&64u64.to_le_bytes());
        let reply = contexts
            .read_header_class(&handle.observed.image_id, c"metadata_list", &input)
            .map_err(read_errno);
        let entries = override_page(reply)?;
        if entries.is_empty() {
            break;
        }
        if entries
            .iter()
            .any(|(key, _)| key.as_slice() <= after.as_slice())
            || entries.windows(2).any(|pair| pair[0].0 >= pair[1].0)
        {
            return Err(-libc::EIO);
        }
        let in_range = entries.iter().all(|(key, _)| key.starts_with(CONF_PREFIX));
        after = entries.last().ok_or(-libc::EIO)?.0.clone();
        let full = entries.len() == 64;
        image_overrides.extend(entries);
        if !full || !in_range {
            break;
        }
    }
    Ok(build_options(
        &local_options,
        true,
        &pool_overrides,
        &image_overrides,
    ))
}

/// Effective client cache options of an image: the local config with the pool
/// and image `conf_rbd_cache*` overrides. An option the provider does not know
/// keeps its reference default.
#[cfg(feature = "experimental-write")]
fn client_cache_config(handle: &ImageHandle) -> Result<rustyrbd::write_around::CacheConfig, c_int> {
    let options = image_options(handle)?;
    cache_config_from(|name| {
        options
            .iter()
            .find(|(key, _, _)| key.as_slice() == name.as_bytes())
            .map(|(_, value, _)| value.as_slice())
    })
}

/// Build the client cache configuration from effective option values.
#[cfg(feature = "experimental-write")]
fn cache_config_from<'a>(
    value: impl Fn(&str) -> Option<&'a [u8]>,
) -> Result<rustyrbd::write_around::CacheConfig, c_int> {
    use rustyrbd::write_around::{CacheConfig, CachePolicy};
    let mut config = CacheConfig::DEFAULT;
    if let Some(value) = value("rbd_cache") {
        config.enabled = parse_bool(value)?;
    }
    if let Some(value) = value("rbd_cache_policy") {
        config.policy = CachePolicy::parse(value).ok_or(-libc::EINVAL)?;
    }
    if let Some(value) = value("rbd_cache_writethrough_until_flush") {
        config.writethrough_until_flush = parse_bool(value)?;
    }
    if let Some(value) = value("rbd_cache_max_dirty") {
        config.max_dirty = parse_size(value)?;
    }
    Ok(config)
}

/// Apply the client cache options to a freshly opened public image. An
/// unreadable configuration leaves early acknowledgement off (every write
/// completes on its commit) and says so.
#[cfg(feature = "experimental-write")]
pub(super) fn configure_client_cache(handle: &ImageHandle) {
    match client_cache_config(handle) {
        Ok(config) => handle.activity.configure_client_cache(config),
        Err(status) => diag!(
            "WARNING RBD client cache options unreadable ({status}); writes complete on commit"
        ),
    }
}

#[cfg(all(test, feature = "experimental-write"))]
fn effective_option_value(options: &[OptionTriple], name: &[u8]) -> Result<Option<Vec<u8>>, c_int> {
    let Some((_, value, _)) = options.iter().find(|(key, _, _)| key == name) else {
        return Ok(None);
    };
    let name = std::str::from_utf8(name).map_err(|_| -libc::EINVAL)?;
    validate_config_option_value(name, value)?;
    Ok(Some(value.clone()))
}

/// List the pool's RBD config options.
/// # Safety
/// `io` is a live ioctx and `max_options` is live. If the capacity is
/// sufficient, `options` is writable for `*max_options` slots.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_config_pool_list(
    io: *mut c_void,
    options: *mut c_void,
    max_options: *mut c_int,
) -> c_int {
    if io.is_null() || max_options.is_null() {
        return -libc::EINVAL;
    }
    let computed = match pool_options(io) {
        Ok(computed) => computed,
        Err(status) => return status,
    };
    unsafe { fill(options.cast(), max_options, computed) }
}

/// List an image's RBD config options.
/// # Safety
/// `image` is a live handle and `max_options` is live. If the capacity is
/// sufficient, `options` is writable for `*max_options` slots.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_config_image_list(
    image: *mut c_void,
    options: *mut c_void,
    max_options: *mut c_int,
) -> c_int {
    if image.is_null() || max_options.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _permit = match handle.activity.reserve() {
        Ok(permit) => permit,
        Err(status) => return status,
    };
    let computed = match image_options(handle) {
        Ok(computed) => computed,
        Err(status) => return status,
    };
    unsafe { fill(options.cast(), max_options, computed) }
}

/// Free the strings of `count` list slots.
///
/// # Safety
/// `options` is a live array of at least `count` slots filled by one of the
/// config list entry points.
unsafe fn cleanup_list(options: *mut c_void, count: c_int) {
    if options.is_null() || count <= 0 {
        return;
    }
    let slots =
        unsafe { std::slice::from_raw_parts(options.cast::<RbdConfigOption>(), count as usize) };
    for slot in slots {
        if !slot.name.is_null() {
            unsafe { libc::free(slot.name.cast()) };
        }
        if !slot.value.is_null() {
            unsafe { libc::free(slot.value.cast()) };
        }
    }
}

/// Free the strings of `max_options` list slots.
/// # Safety
/// `options` is a live array of at least `max_options` slots filled by
/// `rbd_config_pool_list`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_config_pool_list_cleanup(options: *mut c_void, max_options: c_int) {
    unsafe { cleanup_list(options, max_options) }
}

/// Free the strings of `max_options` list slots.
/// # Safety
/// `options` is a live array of at least `max_options` slots filled by
/// `rbd_config_image_list`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_config_image_list_cleanup(options: *mut c_void, max_options: c_int) {
    unsafe { cleanup_list(options, max_options) }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_metadata_values_do_not_break_the_override_page() {
        // A user metadata value with an embedded NUL is length-prefixed; the
        // config page decoder accepts it and `apply_overrides` skips it (it is
        // not a `conf_` value, and a NUL cannot be a config value).
        let mut reply = 1u32.to_le_bytes().to_vec();
        reply.extend_from_slice(&2u32.to_le_bytes());
        reply.extend_from_slice(b"k2");
        reply.extend_from_slice(&3u32.to_le_bytes());
        reply.extend_from_slice(b"a\0b");
        assert_eq!(page(&reply), Ok(vec![(b"k2".to_vec(), b"a\0b".to_vec())]));
        let mut options = vec![(b"rbd_cache".to_vec(), b"true".to_vec(), SOURCE_CONFIG)];
        apply_overrides(
            &mut options,
            &[(b"conf_rbd_cache".to_vec(), b"off\0".to_vec())],
            SOURCE_IMAGE,
        );
        assert_eq!(options[0].1, b"true".to_vec());
        assert_eq!(options[0].2, SOURCE_CONFIG);
        // A `conf_` key that carries a NUL cannot name a config option either
        // (metadata keys are binary-safe, config names are not).
        apply_overrides(
            &mut options,
            &[(b"conf_rbd_cache\0x".to_vec(), b"off".to_vec())],
            SOURCE_IMAGE,
        );
        assert_eq!(options[0].1, b"true".to_vec());
        assert_eq!(options[0].2, SOURCE_CONFIG);
    }

    #[test]
    fn missing_or_unsupported_override_metadata_keeps_config_defaults() {
        for status in [-libc::ENOENT, -libc::EOPNOTSUPP] {
            let overrides = override_page(Err(status)).unwrap();
            let local = [(b"rbd_cache".to_vec(), b"true".to_vec())];
            let image = [(b"conf_rbd_cache".to_vec(), b"false".to_vec())];
            assert_eq!(
                build_options(&local, false, &overrides, &[]),
                [(b"rbd_cache".to_vec(), b"true".to_vec(), SOURCE_CONFIG)]
            );
            assert_eq!(
                build_options(&local, true, &overrides, &image),
                [(b"rbd_cache".to_vec(), b"false".to_vec(), SOURCE_IMAGE)]
            );
        }
        assert_eq!(override_page(Err(-libc::EACCES)), Err(-libc::EACCES));
        assert_eq!(override_page(Ok(Vec::new())), Err(-libc::EIO));
        assert_eq!(
            override_page(Ok(0u32.to_le_bytes().to_vec())),
            Ok(Vec::new())
        );
    }

    /// The pinned Ceph bool and size grammars now come from `cephconf`; the
    /// accepted and rejected forms are the same as the local parsers they
    /// replaced.
    #[cfg(feature = "experimental-write")]
    #[test]
    fn bool_and_size_grammar_matches_the_pinned_ceph_forms() {
        for (value, want) in [
            (&b"true"[..], Ok(true)),
            (&b"FALSE"[..], Ok(false)),
            (&b"1"[..], Ok(true)),
            (&b"0"[..], Ok(false)),
            (&b" -2"[..], Ok(true)),
            (&b"2147483648"[..], Err(-libc::EINVAL)),
            (&b"on"[..], Err(-libc::EINVAL)),
            (&b""[..], Err(-libc::EINVAL)),
        ] {
            assert_eq!(parse_bool(value), want, "{value:?}");
        }
        for (value, want) in [
            (&b"4M"[..], Ok(4 << 20)),
            (&b"512"[..], Ok(512)),
            (&b"1KiB"[..], Ok(1024)),
            (&b"1B"[..], Ok(1)),
            (&b"-1"[..], Err(-libc::EINVAL)),
            (&b"4 X"[..], Err(-libc::EINVAL)),
            (&b""[..], Err(-libc::EINVAL)),
            (&b"18014398509481984K"[..], Err(-libc::EINVAL)),
        ] {
            assert_eq!(parse_size(value), want, "{value:?}");
        }
    }

    const LONG_CONFIG_VALUE: [u8; 200] = [b'x'; 200];

    unsafe extern "C" fn long_conf_get(
        _cluster: *mut c_void,
        _key: *const c_char,
        buffer: *mut c_char,
        capacity: usize,
    ) -> c_int {
        if capacity < LONG_CONFIG_VALUE.len() + 1 {
            return -libc::ENAMETOOLONG;
        }
        unsafe {
            std::ptr::copy_nonoverlapping(
                LONG_CONFIG_VALUE.as_ptr(),
                buffer.cast::<u8>(),
                LONG_CONFIG_VALUE.len(),
            );
            *buffer.add(LONG_CONFIG_VALUE.len()) = 0;
        }
        0
    }

    #[test]
    fn local_config_values_are_not_truncated() {
        let local = LocalConfig {
            cluster: ptr::null_mut(),
            conf_get: long_conf_get,
        };
        let value = local.get_bytes(c"rbd_plugins").expect("value");
        assert_eq!(value.len(), LONG_CONFIG_VALUE.len());
        assert!(value.iter().all(|&byte| byte == b'x'));
    }

    #[test]
    #[cfg(feature = "experimental-write")]
    fn unknown_required_provider_option_cannot_be_classified_as_missing_image() {
        unsafe extern "C" fn absent(
            _: *mut c_void,
            _: *const c_char,
            _: *mut c_char,
            _: usize,
        ) -> c_int {
            -libc::ENOENT
        }
        let local = LocalConfig {
            cluster: ptr::null_mut(),
            conf_get: absent,
        };
        assert_eq!(local.get_bytes(c"rbd_plugins"), Err(-libc::ENOENT));
        assert_eq!(local.required_bytes(c"rbd_plugins"), Err(-libc::ENOSYS));
    }

    #[test]
    fn pinned_schema_is_complete_sorted_and_filtered() {
        assert_eq!(PINNED_RBD_SCHEMAS.len(), 121);
        assert!(
            PINNED_RBD_SCHEMAS
                .windows(2)
                .all(|pair| pair[0].name < pair[1].name)
        );
        let pool_count = PINNED_RBD_SCHEMAS
            .iter()
            .filter(|schema| option_visible(schema.name, false))
            .count();
        let image_count = PINNED_RBD_SCHEMAS
            .iter()
            .filter(|schema| option_visible(schema.name, true))
            .count();
        assert_eq!(pool_count, 110);
        assert_eq!(image_count, 78);
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn schema_validation_checks_boolean_values() {
        assert_eq!(validate_config_option_value("rbd_cache", b"false"), Ok(()));
        assert_eq!(validate_config_option_value("rbd_cache", b"TRUE"), Ok(()));
        assert_eq!(
            validate_config_option_value("rbd_cache", b"INVALID"),
            Err(-libc::EINVAL)
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn schema_validation_checks_numeric_types_and_bounds() {
        assert_eq!(
            validate_config_option_value("rbd_atime_update_interval", b"60"),
            Ok(())
        );
        assert_eq!(
            validate_config_option_value("rbd_atime_update_interval", b"-1"),
            Err(-libc::EINVAL)
        );
        assert_eq!(
            validate_config_option_value("rbd_concurrent_management_ops", b"0"),
            Err(-libc::EINVAL)
        );
        assert_eq!(
            validate_config_option_value("rbd_mirror_perf_stats_prio", b"11"),
            Ok(())
        );
        assert_eq!(
            validate_config_option_value("rbd_mirror_perf_stats_prio", b"12"),
            Err(-libc::EINVAL)
        );
        assert_eq!(
            validate_config_option_value("rbd_cache_max_dirty_age", b"1.5"),
            Ok(())
        );
        assert_eq!(
            validate_config_option_value("rbd_cache_max_dirty_age", b"INVALID"),
            Err(-libc::EINVAL)
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn schema_validation_checks_enum_values() {
        assert_eq!(
            validate_config_option_value("rbd_cache_policy", b"writeback"),
            Ok(())
        );
        assert_eq!(
            validate_config_option_value("rbd_cache_policy", b"INVALID"),
            Err(-libc::EINVAL)
        );
        assert_eq!(
            validate_config_option_value("rbd_default_clone_format", b"2"),
            Ok(())
        );
        assert_eq!(
            validate_config_option_value("rbd_default_clone_format", b"3"),
            Err(-libc::EINVAL)
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn schema_validation_checks_size_values() {
        assert_eq!(
            validate_config_option_value("rbd_cache_size", b"32M"),
            Ok(())
        );
        assert_eq!(
            validate_config_option_value("rbd_cache_size", b"32MiB"),
            Ok(())
        );
        assert_eq!(
            validate_config_option_value("rbd_cache_size", b"INVALID"),
            Err(-libc::EINVAL)
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn schema_validation_checks_the_five_custom_validators() {
        assert_eq!(
            validate_config_option_value("rbd_default_pool", b"images"),
            Ok(())
        );
        assert_eq!(
            validate_config_option_value("rbd_default_pool", b"bad@pool"),
            Err(-libc::EINVAL)
        );
        assert_eq!(
            validate_config_option_value("rbd_default_data_pool", b""),
            Ok(())
        );
        assert_eq!(
            validate_config_option_value("rbd_default_data_pool", b"bad/pool"),
            Ok(())
        );
        assert_eq!(
            validate_config_option_value("rbd_default_features", b"layering,exclusive-lock",),
            Ok(())
        );
        assert_eq!(
            validate_config_option_value("rbd_default_features", b"invalid"),
            Err(-libc::EINVAL)
        );
        assert_eq!(
            validate_config_option_value("rbd_discard_granularity_bytes", b"65536"),
            Ok(())
        );
        assert_eq!(
            validate_config_option_value("rbd_discard_granularity_bytes", b"65535"),
            Err(-libc::EINVAL)
        );
        assert_eq!(
            validate_config_option_value("rbd_qos_exclude_ops", b"read,write"),
            Ok(())
        );
        assert_eq!(
            validate_config_option_value("rbd_qos_exclude_ops", b"invalid"),
            Err(-libc::EINVAL)
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn schema_validation_keeps_unknown_and_excluded_names_separate() {
        assert_eq!(
            validate_config_option_value("rbd_unknown", b"value"),
            Err(-libc::EINVAL)
        );
        assert!(config_option_is_excluded("rbd_default_format"));
        assert!(!config_option_is_excluded("rbd_cache"));
    }

    #[test]
    fn local_collection_skips_unknown_options_and_propagates_other_errors() {
        let mut requested = Vec::new();
        let options = collect_local_options(false, |name| {
            requested.push(name.to_owned());
            match name {
                "rbd_cache" => Ok(b"true".to_vec()),
                _ => Err(-libc::ENOENT),
            }
        })
        .expect("collect");
        assert_eq!(options, vec![(b"rbd_cache".to_vec(), b"true".to_vec())]);
        assert!(requested.contains(&"rbd_cache".to_owned()));
        assert!(!requested.contains(&"rbd_default_format".to_owned()));

        let error = collect_local_options(false, |_| Err(-libc::EIO)).expect_err("error");
        assert_eq!(error, -libc::EIO);
    }

    #[test]
    fn build_options_filters_schema_and_preserves_override_sources() {
        let local = vec![
            (b"rbd_atime_update_interval".to_vec(), b"cfg".to_vec()),
            (b"rbd_cache".to_vec(), b"cfg".to_vec()),
            (b"rbd_default_features".to_vec(), b"cfg".to_vec()),
            (b"rbd_default_format".to_vec(), b"cfg".to_vec()),
            (
                b"rbd_mirror_journal_commit_age".to_vec(),
                b"default".to_vec(),
            ),
            (b"other_option".to_vec(), b"cfg".to_vec()),
        ];
        let pool_overrides = vec![
            (b"conf_rbd_atime_update_interval".to_vec(), b"pool".to_vec()),
            (b"conf_rbd_cache".to_vec(), b"pool".to_vec()),
            (b"conf_rbd_unknown".to_vec(), b"pool".to_vec()),
            (b"conf_".to_vec(), b"pool".to_vec()),
        ];
        let image_overrides = vec![(b"conf_rbd_cache".to_vec(), b"image".to_vec())];
        let pool = build_options(&local, false, &pool_overrides, &[]);
        assert_eq!(
            pool,
            vec![
                (
                    b"rbd_atime_update_interval".to_vec(),
                    b"pool".to_vec(),
                    SOURCE_POOL
                ),
                (b"rbd_cache".to_vec(), b"pool".to_vec(), SOURCE_POOL),
                (
                    b"rbd_default_features".to_vec(),
                    b"cfg".to_vec(),
                    SOURCE_CONFIG
                ),
                (
                    b"rbd_mirror_journal_commit_age".to_vec(),
                    b"default".to_vec(),
                    SOURCE_CONFIG
                ),
            ]
        );
        let image = build_options(&local, true, &pool_overrides, &image_overrides);
        assert_eq!(
            image,
            vec![
                (
                    b"rbd_atime_update_interval".to_vec(),
                    b"pool".to_vec(),
                    SOURCE_POOL
                ),
                (b"rbd_cache".to_vec(), b"image".to_vec(), SOURCE_IMAGE),
            ]
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn discard_config_refresh_uses_image_override_then_pool_and_local_fallbacks() {
        let local = vec![(b"rbd_discard_granularity_bytes".to_vec(), b"4096".to_vec())];
        let pool = vec![(
            b"conf_rbd_discard_granularity_bytes".to_vec(),
            b"8192".to_vec(),
        )];
        let image = vec![(
            b"conf_rbd_discard_granularity_bytes".to_vec(),
            b"16384".to_vec(),
        )];
        let configured = build_options(&local, true, &pool, &image);
        assert_eq!(
            effective_option_value(&configured, b"rbd_discard_granularity_bytes"),
            Ok(Some(b"16384".to_vec()))
        );

        // Removing the image override exposes the pool value; removing both
        // exposes the current client configuration again.
        let after_image_remove = build_options(&local, true, &pool, &[]);
        assert_eq!(
            effective_option_value(&after_image_remove, b"rbd_discard_granularity_bytes"),
            Ok(Some(b"8192".to_vec()))
        );
        let after_pool_remove = build_options(&local, true, &[], &[]);
        assert_eq!(
            effective_option_value(&after_pool_remove, b"rbd_discard_granularity_bytes"),
            Ok(Some(b"4096".to_vec()))
        );
    }

    #[test]
    fn fill_allows_null_output_only_for_a_size_probe() {
        let computed = vec![(b"rbd_cache".to_vec(), b"true".to_vec(), SOURCE_CONFIG)];
        let mut max = 0;
        assert_eq!(
            unsafe { fill(ptr::null_mut(), &mut max, computed.clone()) },
            -libc::ERANGE
        );
        assert_eq!(max, 1);

        assert_eq!(
            unsafe { fill(ptr::null_mut(), &mut max, computed) },
            -libc::EINVAL
        );
        assert_eq!(max, 1);
    }

    #[test]
    fn config_pool_list_rejects_missing_arguments() {
        let mut max = 0;
        assert_eq!(
            unsafe { rbd_config_pool_list(ptr::null_mut(), ptr::null_mut(), &mut max) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_config_pool_list(ptr::null_mut(), std::ptr::dangling_mut(), &mut max) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_config_pool_list(ptr::null_mut(), std::ptr::dangling_mut(), ptr::null_mut())
            },
            -libc::EINVAL
        );
    }

    #[test]
    fn config_image_list_rejects_missing_arguments() {
        let mut max = 0;
        assert_eq!(
            unsafe { rbd_config_image_list(ptr::null_mut(), std::ptr::dangling_mut(), &mut max) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_config_image_list(ptr::null_mut(), ptr::null_mut(), &mut max) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe {
                rbd_config_image_list(
                    std::ptr::dangling_mut(),
                    std::ptr::dangling_mut(),
                    ptr::null_mut(),
                )
            },
            -libc::EINVAL
        );
    }

    #[test]
    fn config_cleanup_ignores_missing_arguments() {
        unsafe { rbd_config_pool_list_cleanup(ptr::null_mut(), 4) };
        unsafe { rbd_config_image_list_cleanup(ptr::null_mut(), 4) };
        unsafe { rbd_config_pool_list_cleanup(std::ptr::dangling_mut(), 0) };
        unsafe { rbd_config_image_list_cleanup(std::ptr::dangling_mut(), -1) };
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn cache_config_defaults_and_overrides() {
        use rustyrbd::write_around::{CacheConfig, CachePolicy};
        assert_eq!(cache_config_from(|_| None), Ok(CacheConfig::DEFAULT));
        let values: [(&str, &[u8]); 4] = [
            ("rbd_cache", b"false"),
            ("rbd_cache_policy", b"writethrough"),
            ("rbd_cache_writethrough_until_flush", b"false"),
            ("rbd_cache_max_dirty", b"32M"),
        ];
        let config = cache_config_from(|name| {
            values
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| *value)
        })
        .unwrap();
        assert_eq!(
            config,
            CacheConfig {
                enabled: false,
                policy: CachePolicy::WriteThrough,
                writethrough_until_flush: false,
                max_dirty: 32 << 20,
            }
        );
    }

    #[cfg(feature = "experimental-write")]
    #[test]
    fn cache_config_rejects_an_invalid_policy_and_values() {
        for (name, value) in [
            ("rbd_cache_policy", &b"writethru"[..]),
            ("rbd_cache", b"maybe"),
            ("rbd_cache_max_dirty", b"lots"),
        ] {
            assert_eq!(
                cache_config_from(|key| (key == name).then_some(value)),
                Err(-libc::EINVAL),
                "{name}"
            );
        }
    }
}

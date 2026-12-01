// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Effective break-lock settings and provider-owned blocklist/map fencing.

use super::{ClassReadError, RadosContextPair};
use crate::image_api::{context_errno, parse_config_bool, parse_config_uint, read_errno};
use rustyrados::diag;
use std::ffi::{CStr, CString, c_char, c_void};

/// Locker inspection must distinguish an external lock from actual contention.
/// Both can have errno EBUSY, but only a recognized managed owner participates
/// in cooperative handoff. Neither observation grants local ownership.
#[derive(Debug)]
pub(crate) enum ManagedHeaderProbe {
    Vacant,
    Internal(rustyrbd::ManagedLockHolder),
    External,
}

/// Managed locks capture this value once; the legacy API reloads it per call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct BlocklistSettings {
    pub(crate) enabled: bool,
    pub(crate) expiry: u32,
}

impl Default for BlocklistSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            expiry: 0,
        }
    }
}

fn metadata_value(
    contexts: &RadosContextPair,
    object: &CStr,
    key: &[u8],
) -> Result<Option<Vec<u8>>, i32> {
    let size = u32::try_from(key.len()).map_err(|_| -libc::E2BIG)?;
    let mut input = size.to_le_bytes().to_vec();
    input.extend_from_slice(key);
    let reply = match contexts.read_class_object_in(object, c"rbd", c"metadata_get", &input) {
        Ok(reply) => reply,
        Err(ClassReadError::Remote(status))
            if status == -libc::ENOENT || status == -libc::EOPNOTSUPP =>
        {
            return Ok(None);
        }
        Err(error) => return Err(read_errno(error)),
    };
    let prefix = reply.get(..4).ok_or(-libc::EIO)?;
    let length = u32::from_le_bytes(prefix.try_into().map_err(|_| -libc::EIO)?) as usize;
    let value = reply.get(4..).ok_or(-libc::EIO)?;
    if value.len() != length {
        return Err(-libc::EIO);
    }
    Ok(Some(value.to_vec()))
}

fn effective<T>(
    key: &CStr,
    global: T,
    image: Option<&[u8]>,
    pool: Option<&[u8]>,
    parse: impl FnOnce(&[u8]) -> Result<T, i32>,
) -> T {
    // Select the namespace before parsing. An invalid image value shadows a
    // valid pool value and falls back to GLOBAL, not to the pool override.
    match image.or(pool).map(parse) {
        Some(Ok(value)) => value,
        Some(Err(status)) => {
            diag!("WARNING RBD invalid image/pool override {key:?} ({status}); using global value");
            global
        }
        None => global,
    }
}

fn validated_uint(key: &CStr, value: &[u8]) -> Result<u64, i32> {
    crate::image_api::validate_config_option_value(
        key.to_str().map_err(|_| -libc::EINVAL)?,
        value,
    )?;
    parse_config_uint(value)
}

fn validated_bool(key: &CStr, value: &[u8]) -> Result<bool, i32> {
    crate::image_api::validate_config_option_value(
        key.to_str().map_err(|_| -libc::EINVAL)?,
        value,
    )?;
    parse_config_bool(value)
}

impl RadosContextPair {
    /// Plugin strings are unconstrained bytes, not UTF8. An image override
    /// wins even when empty or non-UTF8; metadata setters truncate at C NUL.
    pub(crate) fn effective_rbd_plugins(&self, image_id: &[u8]) -> Result<Vec<u8>, i32> {
        let mut object = b"rbd_header.".to_vec();
        object.extend_from_slice(image_id);
        let object = CString::new(object).map_err(|_| -libc::EINVAL)?;
        let mut selected = metadata_value(self, &object, b"conf_rbd_plugins")?;
        if selected.is_none() {
            let (pool, namespace) = self.metadata_location();
            // The pool overrides live in the metadata pool's DEFAULT
            // namespace; a pair that already uses it reads directly, a
            // namespaced image needs the default-namespace sibling.
            selected = if namespace.is_empty() {
                metadata_value(self, c"rbd_info", b"conf_rbd_plugins")?
            } else {
                let contexts = self.for_pool_namespace(pool, &[]).map_err(context_errno)?;
                metadata_value(&contexts, c"rbd_info", b"conf_rbd_plugins")?
            };
        }
        let mut selected = match selected {
            Some(selected) => selected,
            // The option's default is the empty string; a provider whose
            // schema does not expose it is an unset global value.
            None => match crate::image_api::local_config_bytes(self, c"rbd_plugins") {
                Ok(value) => value,
                Err(status) if status == -libc::ENOSYS => Vec::new(),
                Err(status) => return Err(status),
            },
        };
        if let Some(end) = selected.iter().position(|&byte| byte == 0) {
            selected.truncate(end);
        }
        Ok(selected)
    }

    /// Resolve a string using the same image/pool/global winning-override
    /// rules as scalar options. An explicit empty image string is a value.
    pub(crate) fn effective_rbd_string(&self, image_id: &[u8], key: &CStr) -> Result<String, i32> {
        let global = self.rbd_config_string(key)?;
        let mut object = b"rbd_header.".to_vec();
        object.extend_from_slice(image_id);
        let object = CString::new(object).map_err(|_| -libc::EINVAL)?;
        let mut metadata_key = b"conf_".to_vec();
        metadata_key.extend_from_slice(key.to_bytes());
        let image = metadata_value(self, &object, &metadata_key)?;
        let pool = if image.is_none() {
            let (pool, _) = self.metadata_location();
            let contexts = self.for_pool_namespace(pool, &[]).map_err(context_errno)?;
            metadata_value(&contexts, c"rbd_info", &metadata_key)?
        } else {
            None
        };
        Ok(effective(
            key,
            global,
            image.as_deref(),
            pool.as_deref(),
            |value| {
                crate::image_api::validate_config_option_value(
                    key.to_str().map_err(|_| -libc::EINVAL)?,
                    value,
                )?;
                String::from_utf8(value.to_vec()).map_err(|_| -libc::EINVAL)
            },
        ))
    }

    /// Image::remove applies pool overrides only, in the default namespace.
    pub(crate) fn removal_options(&self) -> Result<(bool, u64, bool), i32> {
        let (pool, _) = self.metadata_location();
        let pool = self.for_pool_namespace(pool, &[]).map_err(context_errno)?;
        let pool_value = |key: &[u8]| match metadata_value(&pool, c"rbd_info", key) {
            Ok(value) => value,
            Err(status) => {
                diag!(
                    "WARNING RBD removal pool configuration read failed ({status}); using global value"
                );
                None
            }
        };
        let boolean = |key: &CStr| {
            let global = self.rbd_config_bool(key)?;
            let mut metadata_key = b"conf_".to_vec();
            metadata_key.extend_from_slice(key.to_bytes());
            let value = pool_value(&metadata_key);
            Ok::<_, i32>(effective(
                key,
                global,
                None,
                value.as_deref(),
                parse_config_bool,
            ))
        };
        let key = c"rbd_move_to_trash_on_remove_expire_seconds";
        let global = self.rbd_config_u64(key)?;
        let value = pool_value(b"conf_rbd_move_to_trash_on_remove_expire_seconds");
        Ok((
            boolean(c"rbd_move_to_trash_on_remove")?,
            effective(key, global, None, value.as_deref(), |value| {
                validated_uint(key, value)
            }),
            boolean(c"rbd_move_parent_to_trash_on_remove")?,
        ))
    }

    /// The `conf_<key>` overrides of this image's header object and, when the
    /// image has none, of its pool's `rbd_info` object.
    fn image_pool_overrides(&self, image_id: &[u8], key: &CStr) -> Result<OptionOverrides, i32> {
        let mut object = b"rbd_header.".to_vec();
        object.extend_from_slice(image_id);
        let object = CString::new(object).map_err(|_| -libc::EINVAL)?;
        let mut metadata_key = b"conf_".to_vec();
        metadata_key.extend_from_slice(key.to_bytes());
        let image = metadata_value(self, &object, &metadata_key)?;
        let pool = if image.is_none() {
            let (pool, _) = self.metadata_location();
            let contexts = self.for_pool_namespace(pool, &[]).map_err(context_errno)?;
            metadata_value(&contexts, c"rbd_info", &metadata_key)?
        } else {
            None
        };
        Ok(OptionOverrides { image, pool })
    }

    /// Resolve one uint option with the pinned winning-override validation:
    /// invalid image overrides shadow the pool and fall back to global.
    pub(crate) fn effective_rbd_uint(&self, image_id: &[u8], key: &CStr) -> Result<u64, i32> {
        let global = self.rbd_config_u64(key)?;
        let overrides = self.image_pool_overrides(image_id, key)?;
        Ok(effective(
            key,
            global,
            overrides.image.as_deref(),
            overrides.pool.as_deref(),
            |value| validated_uint(key, value),
        ))
    }

    /// Resolve one boolean option under the same override rules as
    /// [`Self::effective_rbd_uint`].
    pub(crate) fn effective_rbd_bool(&self, image_id: &[u8], key: &CStr) -> Result<bool, i32> {
        let global = self.rbd_config_bool(key)?;
        let overrides = self.image_pool_overrides(image_id, key)?;
        Ok(effective(
            key,
            global,
            overrides.image.as_deref(),
            overrides.pool.as_deref(),
            |value| validated_bool(key, value),
        ))
    }
}

/// The image and pool `conf_<key>` override values of one option lookup.
struct OptionOverrides {
    image: Option<Vec<u8>>,
    pool: Option<Vec<u8>>,
}

impl BlocklistSettings {
    /// Resolve the effective settings from the image's header object
    /// (`rbd_header.<id>` for format 2, `<name>.rbd` for format 1), the pool
    /// and the global values.
    pub(crate) fn load(contexts: &RadosContextPair, object: &CStr) -> Result<Self, i32> {
        let enabled = contexts.rbd_config_bool(c"rbd_blocklist_on_break_lock")?;
        let expiry = contexts.rbd_config_u64(c"rbd_blocklist_expire_seconds")?;
        let (pool, _) = contexts.metadata_location();
        let pool_contexts = contexts
            .for_pool_namespace(pool, &[])
            .map_err(context_errno)?;
        let image_enabled = metadata_value(contexts, object, b"conf_rbd_blocklist_on_break_lock")?;
        let image_expiry = metadata_value(contexts, object, b"conf_rbd_blocklist_expire_seconds")?;
        let pool_enabled = metadata_value(
            &pool_contexts,
            c"rbd_info",
            b"conf_rbd_blocklist_on_break_lock",
        )?;
        let pool_expiry = metadata_value(
            &pool_contexts,
            c"rbd_info",
            b"conf_rbd_blocklist_expire_seconds",
        )?;
        Ok(Self {
            enabled: effective(
                c"rbd_blocklist_on_break_lock",
                enabled,
                image_enabled.as_deref(),
                pool_enabled.as_deref(),
                parse_config_bool,
            ),
            // Pinned config is uint64, but ManagedLock and the C provider
            // boundary take uint32. Zero retains the monitor's default expiry.
            expiry: effective(
                c"rbd_blocklist_expire_seconds",
                expiry,
                image_expiry.as_deref(),
                pool_expiry.as_deref(),
                parse_config_uint,
            ) as u32,
        })
    }
}

type BlocklistAdd = unsafe extern "C" fn(*mut c_void, *mut c_char, u32) -> i32;
type LatestMap = unsafe extern "C" fn(*mut c_void) -> i32;

trait BreakDriver {
    type Holder: PartialEq;
    fn alive(&mut self, holder: &Self::Holder) -> Result<bool, i32>;
    fn current(&mut self) -> Result<Self::Holder, i32>;
    fn fence(&mut self, holder: &Self::Holder, expiry: u32) -> i32;
    fn break_lock(&mut self, holder: &Self::Holder) -> i32;
}

fn managed_break<D: BreakDriver>(
    driver: &mut D,
    holder: &D::Holder,
    force: bool,
    settings: BlocklistSettings,
) -> i32 {
    match driver.alive(holder) {
        Ok(true) if !force => return -libc::EAGAIN,
        Ok(_) => {}
        Err(status) => return status,
    }
    match driver.current() {
        Err(status) if status == -libc::ENOENT => return 0,
        Err(status) if status == -libc::EBUSY => return -libc::EAGAIN,
        Err(status) => return status,
        Ok(current) if &current != holder => return -libc::EAGAIN,
        Ok(_) => {}
    }
    if settings.enabled {
        let status = driver.fence(holder, settings.expiry);
        if status != 0 {
            return status;
        }
    }
    driver.break_lock(holder)
}

struct BreakHolder {
    locker: rustyrbd::ManagedLockHolder,
    address: CString,
}
impl BreakHolder {
    fn new(locker: rustyrbd::ManagedLockHolder) -> Self {
        let address = CString::new(locker.legacy_address()).expect("socket rendering has no NUL");
        Self { locker, address }
    }
}
impl PartialEq for BreakHolder {
    fn eq(&self, other: &Self) -> bool {
        // GetLocker retains this tuple, not the advisory description or the
        // transport prefix/scope of its binary address representation.
        self.locker.holder().entity == other.locker.holder().entity
            && self.locker.holder().cookie == other.locker.holder().cookie
            && self.locker.watch_handle() == other.locker.watch_handle()
            && self.address == other.address
    }
}

struct ManagedBreak<'a> {
    contexts: &'a RadosContextPair,
    image_id: &'a [u8],
    object: &'a CStr,
}
impl BreakDriver for ManagedBreak<'_> {
    type Holder = BreakHolder;

    fn alive(&mut self, holder: &BreakHolder) -> Result<bool, i32> {
        let watchers = self.contexts.list_image_watchers(self.image_id)?;
        Ok(watchers.iter().any(|watcher| {
            watcher.cookie == holder.locker.watch_handle()
                && watcher.address == holder.address.to_bytes()
        }))
    }
    fn current(&mut self) -> Result<BreakHolder, i32> {
        self.contexts
            .managed_header_holder(self.object)
            .map(BreakHolder::new)
    }
    fn fence(&mut self, holder: &BreakHolder, expiry: u32) -> i32 {
        type Instance = unsafe extern "C" fn(*mut c_void) -> u64;
        let instance: Instance =
            match unsafe { self.contexts.symbols.get(b"rados_get_instance_id\0") } {
                Ok(instance) => instance,
                Err(error) => return context_errno(error.into()),
            };
        let cluster =
            unsafe { (self.contexts.owner.fns.get_cluster)(self.contexts.owner.metadata) };
        if cluster.is_null() {
            return -libc::EINVAL;
        }
        if self_entity(holder.locker.holder().entity, unsafe { instance(cluster) }) {
            return -libc::EINVAL;
        }
        self.contexts.blocklist_address(&holder.address, expiry)
    }
    fn break_lock(&mut self, holder: &BreakHolder) -> i32 {
        let holder = holder.locker.holder();
        let input = match rustyrbd::HeaderLockWire::break_lock_input(
            &holder.cookie,
            holder.entity.ty,
            holder.entity.num,
        ) {
            Ok(input) => input,
            Err(_) => return -libc::EINVAL,
        };
        self.contexts
            .class_write_exec_op(self.object, c"lock", c"break_lock", &input)
    }
}

/// The connected client's own lock entity must never be fenced: blocklisting
/// it would fence every operation of this process, not only the old lock.
fn self_entity(entity: denc::types::EntityName, instance: u64) -> bool {
    // The entity's signed wire number preserves the provider gid's bits.
    entity.ty == 8 && entity.num as u64 == instance
}

fn fence(
    address: &CStr,
    expiry: u32,
    add: impl FnOnce(&CStr, u32) -> i32,
    latest: impl FnOnce() -> i32,
) -> i32 {
    let status = add(address, expiry);
    if status != 0 { status } else { latest() }
}

impl RadosContextPair {
    pub(crate) fn probe_managed_header(&self, object: &CStr) -> Result<ManagedHeaderProbe, i32> {
        let reply = match self.read_class_object_in(object, c"lock", c"get_info", &rustyrbd::info())
        {
            Ok(reply) => reply,
            Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => {
                return Ok(ManagedHeaderProbe::Vacant);
            }
            Err(error) => return Err(read_errno(error)),
        };
        match rustyrbd::decode_managed_holder(&reply) {
            Ok(holder) => Ok(ManagedHeaderProbe::Internal(holder)),
            Err(rustyrbd::ManagedHolderError::Missing) => Ok(ManagedHeaderProbe::Vacant),
            Err(rustyrbd::ManagedHolderError::Foreign) => Ok(ManagedHeaderProbe::External),
            Err(rustyrbd::ManagedHolderError::Report(_)) => Err(-libc::EBADMSG),
        }
    }

    pub(crate) fn managed_header_holder(
        &self,
        object: &CStr,
    ) -> Result<rustyrbd::ManagedLockHolder, i32> {
        match self.probe_managed_header(object)? {
            ManagedHeaderProbe::Internal(holder) => Ok(holder),
            ManagedHeaderProbe::Vacant => Err(-libc::ENOENT),
            ManagedHeaderProbe::External => Err(-libc::EBUSY),
        }
    }

    /// Revalidate the selected managed holder and fence it before exact break.
    pub(crate) fn break_managed_header(
        &self,
        image_id: &[u8],
        holder: rustyrbd::ManagedLockHolder,
        force: bool,
        settings: BlocklistSettings,
    ) -> i32 {
        let mut name = b"rbd_header.".to_vec();
        name.extend_from_slice(image_id);
        let object = match CString::new(name) {
            Ok(object) => object,
            Err(_) => return -libc::EINVAL,
        };
        managed_break(
            &mut ManagedBreak {
                contexts: self,
                image_id,
                object: &object,
            },
            &BreakHolder::new(holder),
            force,
            settings,
        )
    }

    /// Legacy entity/cookie breaking reloads current image settings. Its
    /// address lookup matches the entity only, never the supplied cookie.
    /// `object` is the image's header object (`rbd_header.<id>` for format 2,
    /// `<name>.rbd` for format 1).
    pub(crate) fn break_legacy_header(
        &self,
        object: &CStr,
        entity_type: u8,
        entity_num: i64,
        cookie: &[u8],
    ) -> i32 {
        let settings = match BlocklistSettings::load(self, object) {
            Ok(settings) => settings,
            Err(status) => return status,
        };
        if settings.enabled {
            let reply =
                match self.read_class_object_in(object, c"lock", c"get_info", &rustyrbd::info()) {
                    Ok(reply) => reply,
                    Err(error) => return read_errno(error),
                };
            let holders = match rustyrbd::decode_holders(&reply) {
                Ok(holders) => holders,
                Err(_) => return -libc::EBADMSG,
            };
            let Some(holder) = holders
                .iter()
                .find(|holder| holder.entity.ty == entity_type && holder.entity.num == entity_num)
            else {
                return -libc::ENOENT;
            };
            let address = match holder
                .legacy_address()
                .and_then(|address| CString::new(address).ok())
            {
                Some(address) => address,
                None => return -libc::EINVAL,
            };
            let status = self.blocklist_address(&address, settings.expiry);
            if status != 0 {
                return status;
            }
        }
        let input =
            match rustyrbd::HeaderLockWire::break_lock_input(cookie, entity_type, entity_num) {
                Ok(input) => input,
                Err(_) => return -libc::EINVAL,
            };
        self.class_write_exec_op(object, c"lock", c"break_lock", &input)
    }

    /// Fence the old connection before a successful caller can break its lock.
    pub(crate) fn blocklist_address(&self, address: &CStr, expiry: u32) -> i32 {
        let symbols = (|| {
            Ok::<_, super::ContextError>((
                unsafe { self.symbols.get::<BlocklistAdd>(b"rados_blocklist_add\0")? },
                unsafe {
                    self.symbols
                        .get::<LatestMap>(b"rados_wait_for_latest_osdmap\0")?
                },
            ))
        })();
        let (add, latest) = match symbols {
            Ok(symbols) => symbols,
            Err(error) => return context_errno(error),
        };
        let cluster = unsafe { (self.owner.fns.get_cluster)(self.owner.metadata) };
        if cluster.is_null() {
            return -libc::EINVAL;
        }
        fence(
            address,
            expiry,
            |address, expiry| unsafe { add(cluster, address.as_ptr().cast_mut(), expiry) },
            || unsafe { latest(cluster) },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct BreakProbe {
        alive: Result<bool, i32>,
        current: Result<u64, i32>,
        fenced: i32,
        broken: i32,
        events: Vec<&'static str>,
    }
    impl Default for BreakProbe {
        fn default() -> Self {
            Self {
                alive: Ok(false),
                current: Ok(42),
                fenced: 0,
                broken: 0,
                events: Vec::new(),
            }
        }
    }
    impl BreakDriver for BreakProbe {
        type Holder = u64;
        fn alive(&mut self, holder: &u64) -> Result<bool, i32> {
            assert_eq!(*holder, 42);
            self.events.push("watch");
            self.alive
        }
        fn current(&mut self) -> Result<u64, i32> {
            self.events.push("reread");
            self.current
        }
        fn fence(&mut self, holder: &u64, expiry: u32) -> i32 {
            assert_eq!(*holder, 42);
            assert_eq!(expiry, 0);
            self.events.push("fence");
            self.fenced
        }
        fn break_lock(&mut self, holder: &u64) -> i32 {
            assert_eq!(*holder, 42);
            self.events.push("break");
            self.broken
        }
    }

    #[test]
    fn invalid_winning_quiesce_attempts_use_global_and_do_not_unshadow_pool() {
        let key = c"rbd_quiesce_notification_attempts";
        for invalid in [b"0".as_slice(), b"bad", b"-1"] {
            assert_eq!(
                effective(key, 10, Some(invalid), Some(b"2"), |value| validated_uint(
                    key, value
                )),
                10
            );
            assert_eq!(
                effective(key, 10, None, Some(invalid), |value| validated_uint(
                    key, value
                )),
                10
            );
        }
        assert_eq!(
            effective(key, 10, Some(b"3"), Some(b"2"), |value| validated_uint(
                key, value
            )),
            3
        );
        assert_eq!(
            effective(key, 10, None, Some(b"2"), |value| validated_uint(
                key, value
            )),
            2
        );
    }

    #[test]
    fn self_entity_is_never_blocklisted() {
        use denc::types::EntityName;
        let instance = 0x1234_5678_9abc_def0;
        assert!(self_entity(EntityName::client(instance as i64), instance));
        // Only the connected client's own instance id is a self fence; other
        // clients and other entity types are ordinary stale owners.
        assert!(!self_entity(
            EntityName::client(instance as i64 + 1),
            instance
        ));
        assert!(!self_entity(EntityName::client(-1), instance));
        assert!(!self_entity(
            denc::types::EntityName {
                ty: 7,
                num: instance as i64,
            },
            instance
        ));
    }

    #[test]
    fn managed_nonforced_break_never_fences_a_live_owner() {
        let mut probe = BreakProbe {
            alive: Ok(true),
            ..BreakProbe::default()
        };
        assert_eq!(
            managed_break(&mut probe, &42, false, BlocklistSettings::default()),
            -libc::EAGAIN
        );
        assert_eq!(probe.events, ["watch"]);
        probe.events.clear();
        assert_eq!(
            managed_break(&mut probe, &42, true, BlocklistSettings::default()),
            0
        );
        assert_eq!(probe.events, ["watch", "reread", "fence", "break"]);
    }

    #[test]
    fn managed_break_revalidates_and_never_breaks_a_replacement_or_external_owner() {
        for (current, expected) in [
            (Err(-libc::ENOENT), 0),
            (Err(-libc::EBUSY), -libc::EAGAIN),
            (Ok(43), -libc::EAGAIN),
            (Err(-libc::EBADMSG), -libc::EBADMSG),
            (Err(-libc::EIO), -libc::EIO),
        ] {
            let mut probe = BreakProbe {
                current,
                ..BreakProbe::default()
            };
            assert_eq!(
                managed_break(&mut probe, &42, true, BlocklistSettings::default()),
                expected
            );
            assert_eq!(probe.events, ["watch", "reread"]);
        }
    }

    #[test]
    fn managed_break_preserves_probe_fence_and_class_errors_without_retries() {
        for force in [false, true] {
            let mut probe = BreakProbe {
                alive: Err(-libc::EIO),
                ..BreakProbe::default()
            };
            assert_eq!(
                managed_break(&mut probe, &42, force, BlocklistSettings::default()),
                -libc::EIO
            );
            assert_eq!(probe.events, ["watch"]);
        }
        let mut probe = BreakProbe {
            fenced: -libc::EPERM,
            ..BreakProbe::default()
        };
        assert_eq!(
            managed_break(&mut probe, &42, false, BlocklistSettings::default()),
            -libc::EPERM
        );
        assert_eq!(probe.events, ["watch", "reread", "fence"]);
        probe.events.clear();
        probe.fenced = 0;
        probe.broken = -libc::ENOENT;
        assert_eq!(
            managed_break(&mut probe, &42, false, BlocklistSettings::default()),
            -libc::ENOENT
        );
        assert_eq!(probe.events, ["watch", "reread", "fence", "break"]);
    }

    #[test]
    fn managed_disabled_blocklist_still_checks_liveness_and_identity() {
        let mut probe = BreakProbe {
            fenced: -libc::EIO,
            ..BreakProbe::default()
        };
        let settings = BlocklistSettings {
            enabled: false,
            expiry: 0,
        };
        assert_eq!(managed_break(&mut probe, &42, false, settings), 0);
        assert_eq!(probe.events, ["watch", "reread", "break"]);
    }

    #[test]
    fn empty_string_image_override_suppresses_nonempty_pool_and_global_selection() {
        let selected = effective(
            c"rbd_plugins",
            String::from("global"),
            Some(b""),
            Some(b"pool"),
            |value| String::from_utf8(value.to_vec()).map_err(|_| -libc::EINVAL),
        );
        assert_eq!(selected, "");
    }

    #[test]
    fn image_override_shadows_pool_before_validation() {
        let key = c"rbd_blocklist_on_break_lock";
        assert!(effective(key, true, None, None, parse_config_bool));
        assert!(!effective(
            key,
            true,
            None,
            Some(b"false"),
            parse_config_bool
        ));
        assert!(effective(
            key,
            true,
            Some(b"true"),
            Some(b"false"),
            parse_config_bool
        ));
        assert!(effective(
            key,
            true,
            Some(b"invalid"),
            Some(b"false"),
            parse_config_bool
        ));
        assert!(!effective(
            key,
            false,
            Some(b"0"),
            Some(b"true"),
            parse_config_bool
        ));
        assert!(effective(key, false, Some(b"-2"), None, parse_config_bool));
    }

    #[test]
    fn expiry_uses_config_parser_then_narrows_to_provider_width() {
        let key = c"rbd_blocklist_expire_seconds";
        assert_eq!(
            effective(key, 17, Some(b"invalid"), Some(b"1K"), parse_config_uint),
            17
        );
        assert_eq!(
            effective(key, 17, None, Some(b"1K"), parse_config_uint),
            1000
        );
        let wide = effective(key, 17, Some(b"4294967296"), None, parse_config_uint);
        assert_eq!(wide as u32, 0);
        assert_eq!(BlocklistSettings::default().expiry, 0);
    }

    #[test]
    fn failed_blocklist_does_not_wait_for_a_map_and_map_failure_is_preserved() {
        let events = RefCell::new(Vec::new());
        for (add_status, map_status, expected) in [
            (-libc::EPERM, 0, -libc::EPERM),
            (0, -libc::EIO, -libc::EIO),
            (0, 0, 0),
        ] {
            events.borrow_mut().clear();
            assert_eq!(
                fence(
                    c"10.0.0.1:0/7",
                    0,
                    |address, expiry| {
                        assert_eq!(address, c"10.0.0.1:0/7");
                        assert_eq!(expiry, 0);
                        events.borrow_mut().push("blocklist");
                        add_status
                    },
                    || {
                        events.borrow_mut().push("map");
                        map_status
                    }
                ),
                expected
            );
            assert_eq!(
                *events.borrow(),
                if add_status == 0 {
                    vec!["blocklist", "map"]
                } else {
                    vec!["blocklist"]
                }
            );
        }
    }
}

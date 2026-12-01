// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Switch one open handle between immutable snapshot views and its head.

use super::{
    ImageHandle, context_errno, head_errno, observe_parent_chain, open_read_only_with_pair,
    query_errno, read_errno, snapshot_errno,
};
use crate::rados_context::{ClassReadError, ImageHeadObserveError, RadosContextPair};
use rustyrbd::DataLocator;
use std::{
    ffi::{CStr, c_char, c_int, c_void},
    sync::Arc,
};

const HEAD_SNAPSHOT_ID: u64 = u64::MAX - 1;

fn requested_snapshot_name(name: Option<&[u8]>) -> Option<&[u8]> {
    name.filter(|name| !name.is_empty())
}

fn publish_selection(
    handle: &ImageHandle,
    replace: Option<Arc<ImageHandle>>,
    _snapshot: bool,
    generation: u64,
) -> c_int {
    #[cfg(feature = "experimental-write")]
    if let Some(writer) = &handle.writer
        && _snapshot
    {
        handle.activity.select_snapshot_after_writes();
        let status = writer
            .lock()
            .unwrap_or_else(|poison| poison.into_inner())
            .release_owner();
        if status != 0 {
            handle.activity.select_head();
            return status;
        }
    }
    let mut current = handle
        .selected_view
        .lock()
        .unwrap_or_else(|poison| poison.into_inner());
    *current = replace;
    handle
        .selected_generation
        .store(generation, std::sync::atomic::Ordering::Release);
    #[cfg(feature = "experimental-write")]
    if handle.writer.is_some() && !_snapshot {
        handle.activity.select_head();
    }
    0
}

pub(super) fn select_named(handle: &ImageHandle, name: Option<&[u8]>) -> c_int {
    let name = requested_snapshot_name(name);
    let generation = handle
        .updates
        .as_ref()
        .map_or(0, |updates| updates.generation());
    let replace = if let Some(name) = name {
        let contexts = match handle._contexts.duplicate_metadata_pair() {
            Ok(contexts) => contexts,
            Err(error) => return context_errno(error),
        };
        let mut view = if handle.is_legacy() {
            match super::open_read_only_legacy(contexts, &handle.image_name, Some(name)) {
                Ok(view) => view,
                Err(status) => return status,
            }
        } else {
            match open_read_only_with_pair(contexts, &handle.observed.image_id, true, Some(name)) {
                Ok(view) => view,
                Err(status) => return status,
            }
        };
        #[cfg(feature = "experimental-write")]
        {
            let Some(snapshot_id) = view.selected_snapshot_id() else {
                return -libc::EIO;
            };
            let source = match crate::migration_api::native_import_view_for_destination_snapshot(
                view.contexts(),
                &view.observed.image_id,
                view.observed.head.header().features,
                snapshot_id,
                handle.native_source_chain.clone(),
            ) {
                Ok(source) => source,
                Err(status) => return status,
            };
            view.set_native_import_view(source);
        }
        view.read_only_cryptor = std::sync::Arc::clone(&handle.read_only_cryptor);
        for new_parent in &mut view.parents {
            if let Some(old_parent) = handle.parents.iter().find(|old_parent| {
                old_parent.pool == new_parent.pool
                    && old_parent.namespace == new_parent.namespace
                    && old_parent.image_id == new_parent.image_id
            }) {
                new_parent.crypto = Arc::clone(&old_parent.crypto);
            }
        }
        Some(Arc::<ImageHandle>::from(view))
    } else {
        None
    };
    publish_selection(handle, replace, name.is_some(), generation)
}

/// Open an immutable view of one exact snapshot ID.
///
/// The ID is used for both metadata observation and data-I/O selection. No
/// snapshot name is resolved or passed through another lookup.
pub(super) fn open_read_only_by_snapshot_id(
    mut contexts: RadosContextPair,
    image_id: &[u8],
    snapshot_id: u64,
) -> Result<Box<ImageHandle>, c_int> {
    let observed = match contexts.observe_read_only_head_by_id_allocated(image_id.to_vec()) {
        Ok(observed) => observed,
        // A missing v2 header object for a format-1 handle (whose `image_id`
        // carries the name) falls back to the legacy `<name>.rbd` view.
        Err(ImageHeadObserveError::Read(ClassReadError::Remote(status)))
            if status == -libc::ENOENT =>
        {
            return super::open_legacy_snapshot_view_by_id(contexts, image_id, snapshot_id);
        }
        Err(error) => return Err(head_errno(error)),
    };
    if !observed.head.snap_context().ids.contains(&snapshot_id) {
        return Err(-libc::ENOENT);
    }
    let selected_snapshot = contexts
        .observe_snapshot_allocated(&observed.head, &observed.image_id, snapshot_id)
        .map_err(snapshot_errno)?;
    let image_name = contexts
        .resolve_open_image_name(&observed.image_id)
        .map_err(read_errno)?;
    let timestamps = contexts
        .observe_image_timestamps(&observed.image_id)
        .map_err(read_errno)?
        .value;
    let (pool, namespace) = contexts.metadata_location();
    let layout =
        DataLocator::from_snapshot(&observed.head, &selected_snapshot, pool, namespace.to_vec())
            .map_err(query_errno)?
            .layout()
            .clone();
    let parent_overlap = selected_snapshot.parent_overlap().unwrap_or(0);
    contexts
        .bind_data_pool_for_header(observed.head.header())
        .map_err(context_errno)?;
    contexts.select_data_snapshot(snapshot_id);
    let parents = observe_parent_chain(&contexts, &observed, parent_overlap)?;
    Ok(Box::new(ImageHandle {
        _contexts: contexts,
        observed,
        image_name,
        #[cfg(feature = "experimental-open")]
        old_format: false,
        timestamps,
        selected_snapshot: Some(selected_snapshot),
        #[cfg(feature = "experimental-open")]
        legacy_snapshots: None,
        layout,
        parent_overlap,
        parents,
        read_only_cryptor: std::sync::Arc::new(arc_swap::ArcSwapOption::empty()),
        selected_view: std::sync::Mutex::new(None),
        #[cfg(feature = "experimental-open")]
        head_view: std::sync::Mutex::new((0, None)),
        #[cfg(feature = "experimental-open")]
        selected_generation: std::sync::atomic::AtomicU64::new(0),
        #[cfg(feature = "experimental-open")]
        open_kind: super::ImageOpenKind::UserReadOnly,
        #[cfg(feature = "experimental-open")]
        updates: None,
        #[cfg(feature = "experimental-open")]
        update_watch: None,
        #[cfg(feature = "experimental-open")]
        event_socket: Arc::new(super::quiesce::ImageEvents::default()),
        #[cfg(feature = "experimental-open")]
        quiesce_watchers: crate::rados_context::QuiesceWatchers::new(0),
        #[cfg(feature = "experimental-write")]
        writer: None,
        #[cfg(all(feature = "experimental-aio", feature = "experimental-write"))]
        read_admission: None,
        #[cfg(feature = "experimental-write")]
        native_source_chain: None,
        #[cfg(feature = "experimental-write")]
        native_import_view: None,
        activity: Arc::new(super::ImageActivity::default()),
        #[cfg(feature = "experimental-aio")]
        strand: Default::default(),
    }))
}

/// Select a user snapshot by name, or the head when `name` is null or empty.
/// # Safety
/// `image` is live and a non-null `name` is NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_snap_set(image: *mut c_void, name: *const c_char) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _pin = match handle.activity.reserve() {
        Ok(pin) => pin,
        Err(status) => return status,
    };
    let name = (!name.is_null()).then(|| unsafe { CStr::from_ptr(name) }.to_bytes());
    select_named(handle, name)
}

/// Select a decoded snapshot in any namespace by its exact stable ID.
/// # Safety
/// `image` is a live image handle.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_snap_set_by_id(image: *mut c_void, id: u64) -> c_int {
    if image.is_null() {
        return -libc::EINVAL;
    }
    let handle = unsafe { &*image.cast::<ImageHandle>() };
    let _pin = match handle.activity.reserve() {
        Ok(pin) => pin,
        Err(status) => return status,
    };
    let generation = handle
        .updates
        .as_ref()
        .map_or(0, |updates| updates.generation());
    if id == HEAD_SNAPSHOT_ID {
        return publish_selection(handle, None, false, generation);
    }
    let contexts = match handle._contexts.duplicate_metadata_pair() {
        Ok(contexts) => contexts,
        Err(error) => return context_errno(error),
    };
    let mut view = match open_read_only_by_snapshot_id(contexts, &handle.observed.image_id, id) {
        Ok(view) => view,
        Err(status) => return status,
    };
    #[cfg(feature = "experimental-write")]
    {
        let source = match crate::migration_api::native_import_view_for_destination_snapshot(
            view.contexts(),
            &view.observed.image_id,
            view.observed.head.header().features,
            id,
            handle.native_source_chain.clone(),
        ) {
            Ok(source) => source,
            Err(status) => return status,
        };
        view.set_native_import_view(source);
    }
    view.read_only_cryptor = std::sync::Arc::clone(&handle.read_only_cryptor);
    publish_selection(
        handle,
        Some(Arc::<ImageHandle>::from(view)),
        true,
        generation,
    )
}

#[cfg(test)]
mod tests {
    use super::requested_snapshot_name;

    #[test]
    fn an_empty_snapshot_name_selects_the_head() {
        assert_eq!(requested_snapshot_name(Some(b"")), None);
        assert_eq!(requested_snapshot_name(None), None);
        assert_eq!(requested_snapshot_name(Some(b"alpha")), Some(&b"alpha"[..]));
    }
}

// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Logical-order reporting over independent physical snapshot histories.
use super::{DiffCallback, ImageHandle};
use crate::image_api::ParentLayer;
use crate::rados_context::RadosContextPair;
use rustyrbd::{ImageLayout, LoadedObjectMap, ObjectDiff, ObjectMapDecodeError, ObjectMapDiff};
use std::{
    collections::BTreeMap,
    ffi::{CString, c_int, c_void},
};

/// Physical revision source of one layer: the consumer's provider, or the
/// fixed histories of a fake-provider test cell.
enum Revisions {
    Provider(Box<RadosContextPair>),
    #[cfg(test)]
    Fixture(BTreeMap<u64, opwire::ObjListSnapResponse>),
}

impl Revisions {
    /// Physical CHILD revisions of one data object. An absent object is an
    /// empty history, never an error.
    fn load(
        &mut self,
        layout: &ImageLayout,
        number: u64,
    ) -> Result<opwire::ObjListSnapResponse, c_int> {
        match self {
            Self::Provider(contexts) => {
                let mut name = Vec::new();
                layout.write_object_name(number, &mut name);
                let name = CString::new(name).map_err(|_| -libc::EIO)?;
                match contexts.list_data_object_revisions(&name) {
                    Ok(history) => Ok(history),
                    Err(status) if status == -libc::ENOENT => {
                        Ok(opwire::ObjListSnapResponse::default())
                    }
                    Err(status) => Err(status),
                }
            }
            #[cfg(test)]
            Self::Fixture(objects) => Ok(objects.get(&number).cloned().unwrap_or_default()),
        }
    }
}

struct Layer {
    revisions: Revisions,
    layout: ImageLayout,
    selected: u64,
    from: Option<u64>,
    /// Crypto data offset of this layer's raw stream: application offset `L`
    /// is raw `data_offset + L` (`ffi-encryption.md` "address mapping").
    data_offset: u64,
    inherited_limit: u64,
    active_set: Option<u64>,
    objects: BTreeMap<u64, ObjectDiff>,
}
impl Layer {
    fn new(
        contexts: &RadosContextPair,
        layout: ImageLayout,
        selected: u64,
        from: Option<u64>,
        data_offset: u64,
        inherited_limit: u64,
    ) -> Result<Self, c_int> {
        let contexts = contexts
            .duplicate_write_pair()
            .map_err(super::super::context_errno)?;
        contexts.select_data_snapshot(opwire::SNAPDIR);
        Ok(Self {
            revisions: Revisions::Provider(Box::new(contexts)),
            layout,
            selected,
            from,
            data_offset,
            inherited_limit,
            active_set: None,
            objects: BTreeMap::new(),
        })
    }
    #[cfg(test)]
    fn fixture(
        layout: ImageLayout,
        selected: u64,
        from: Option<u64>,
        data_offset: u64,
        inherited_limit: u64,
        objects: &[(u64, opwire::ObjListSnapResponse)],
    ) -> Self {
        Self {
            revisions: Revisions::Fixture(objects.iter().cloned().collect()),
            layout,
            selected,
            from,
            data_offset,
            inherited_limit,
            active_set: None,
            objects: BTreeMap::new(),
        }
    }
    fn object(&mut self, number: u64) -> Result<&ObjectDiff, c_int> {
        let set = number / self.layout.stripe_count();
        if self.active_set != Some(set) {
            self.objects.clear();
            self.active_set = Some(set);
        }
        if !self.objects.contains_key(&number) {
            let history = self.revisions.load(&self.layout, number)?;
            let diff = ObjectDiff::new(
                &history,
                self.from,
                self.selected,
                self.layout.object_size(),
            )
            .map_err(|error| match error {
                ObjectMapDecodeError::Allocation => -libc::ENOMEM,
                _ => -libc::EIO,
            })?;
            self.objects.insert(number, diff);
        }
        Ok(self
            .objects
            .get(&number)
            .expect("loaded physical object diff"))
    }
}

/// One coalesced logical callback interval, independent of physical object IDs.
struct Report {
    pending: Option<(u64, u64, bool)>,
    callback: DiffCallback,
    argument: *mut c_void,
}
impl Report {
    fn flush(&mut self) -> Result<(), c_int> {
        let Some((start, end, exists)) = self.pending.take() else {
            return Ok(());
        };
        let length = usize::try_from(end - start).map_err(|_| -libc::EOVERFLOW)?;
        let status = unsafe { (self.callback)(start, length, c_int::from(exists), self.argument) };
        if status == 0 { Ok(()) } else { Err(status) }
    }
    fn push(&mut self, start: u64, end: u64, state: Option<bool>) -> Result<(), c_int> {
        let Some(exists) = state else {
            return self.flush();
        };
        if let Some((_, previous_end, previous_exists)) = &mut self.pending
            && *previous_end == start
            && *previous_exists == exists
        {
            *previous_end = end;
            return Ok(());
        }
        self.flush()?;
        self.pending = Some((start, end, exists));
        Ok(())
    }
}

/// One clipped query in logical coordinates. `reporting_set_size` is the
/// logical span of one physical object set: reference callbacks may stay
/// separate at that boundary even when the state is equal on both sides.
struct Query {
    offset: u64,
    end: u64,
    whole: bool,
    reporting_set_size: u64,
    /// Head-layer crypto data offset: physical object sets start at raw
    /// multiples of `reporting_set_size`.
    data_offset: u64,
}

/// Resolve one logical stripe through local allocated prefixes and inheritance.
/// Histories are cached only within the current physical object set per layer;
/// ascending logical iteration never needs a completed set again.
fn step(
    layers: &mut [Layer],
    offset: u64,
    length: u64,
    whole: bool,
) -> Result<(Option<bool>, u64), c_int> {
    let Some((layer, parents)) = layers.split_first_mut() else {
        return Ok((None, length));
    };
    let Some(raw) = offset.checked_add(layer.data_offset) else {
        return Ok((None, length));
    };
    let Some(extent) = layer.layout.first_extent(raw, length) else {
        return Ok((None, length));
    };
    let from_zero = layer.from.is_none();
    let overlap = layer.inherited_limit;
    let object = layer.object(extent.object_number)?;
    let allocated = object.end_size() != 0;
    let (state, available) = if whole {
        (
            object.has_data_change().then_some(object.end_present()),
            extent.length,
        )
    } else {
        object.span(extent.object_offset, extent.length)
    };
    if from_zero && !allocated && offset < overlap && !parents.is_empty() {
        step(parents, offset, available.min(overlap - offset), whole)
    } else {
        Ok((state, available))
    }
}

/// Report one clipped query over the prepared layer stack.
fn walk(layers: &mut [Layer], query: &Query, report: &mut Report) -> Result<(), c_int> {
    let mut cursor = query.offset;
    while cursor < query.end {
        let Some(raw) = cursor.checked_add(query.data_offset) else {
            return Err(-libc::EOVERFLOW);
        };
        let in_set = raw % query.reporting_set_size;
        let requested = (query.end - cursor).min(query.reporting_set_size - in_set);
        let (state, length) = step(layers, cursor, requested, query.whole)?;
        if length == 0 {
            return Err(-libc::EIO);
        }
        report.push(cursor, cursor + length, state)?;
        cursor += length;
        if cursor
            .checked_add(query.data_offset)
            .is_some_and(|raw| raw.is_multiple_of(query.reporting_set_size))
        {
            report.flush()?;
        }
    }
    report.flush()
}

/// Whole-object fast-diff path (RBDIO-11): bits of the object-map derivation.
const FEATURE_OBJECT_MAP: u64 = 1 << 3;
const FEATURE_FAST_DIFF: u64 = 1 << 4;
/// Image flag bits that mark the object map or its fast-diff state unusable.
const FLAG_OBJECT_MAP_INVALID: u64 = 1;
const FLAG_FAST_DIFF_INVALID: u64 = 2;

/// Whether a head can answer a whole-object diff from its object maps: the
/// object-map and fast-diff features, and one object per object set.
fn fast_diff_admitted(features: u64, stripe_count: u64) -> bool {
    features & (FEATURE_OBJECT_MAP | FEATURE_FAST_DIFF) == FEATURE_OBJECT_MAP | FEATURE_FAST_DIFF
        && stripe_count == 1
}

/// Whether one revision's object map is usable: neither invalid flag set.
fn map_flags_valid(flags: u64) -> bool {
    flags & (FLAG_OBJECT_MAP_INVALID | FLAG_FAST_DIFF_INVALID) == 0
}

/// The whole-object answer from the object maps of `from..=selected`, or
/// `None` when a map is missing, invalid or does not cover the selected
/// revision: the list_snaps walk then answers.
fn fast_diff_answer(
    handle: &ImageHandle,
    from: u64,
    selected: u64,
    data_offset: u64,
) -> Result<Option<ObjectMapDiff>, c_int> {
    #[cfg(feature = "experimental-open")]
    if handle.is_legacy() {
        return Ok(None);
    }
    // Whole-object reporting maps physical object sets to logical spans, so a
    // crypto data offset must keep object boundaries aligned.
    if !fast_diff_admitted(
        handle.observed.head.header().features,
        handle.layout.stripe_count(),
    ) || !data_offset.is_multiple_of(handle.layout.object_size())
    {
        return Ok(None);
    }
    let image_id = handle.observed.image_id.clone();
    let mut contexts = match handle.contexts().duplicate_write_pair() {
        Ok(contexts) => contexts,
        Err(error) => return Err(super::super::context_errno(error)),
    };
    contexts.select_data_snapshot(opwire::SNAPDIR);
    let mut revisions = Vec::new();
    revisions
        .try_reserve(2 + handle.observed.head.snap_context().ids.len())
        .map_err(|_| -libc::ENOMEM)?;
    revisions.push(from);
    revisions.extend(
        handle
            .observed
            .head
            .snap_context()
            .ids
            .iter()
            .copied()
            .filter(|id| *id > from && *id < selected),
    );
    revisions.push(selected);
    let mut maps = Vec::new();
    maps.try_reserve(revisions.len())
        .map_err(|_| -libc::ENOMEM)?;
    for id in revisions {
        let flags = match contexts.read_header_class(&image_id, c"get_flags", &id.to_le_bytes()) {
            Ok(bytes) => bytes,
            Err(error) => match crate::image_api::read_errno(error) {
                status
                    if status == -libc::ENOENT
                        || status == -libc::EINVAL
                        || status == -libc::EOPNOTSUPP =>
                {
                    return Ok(None);
                }
                status => return Err(status),
            },
        };
        let flags = flags
            .get(..8)
            .and_then(|bytes| bytes.try_into().ok())
            .map(u64::from_le_bytes)
            .ok_or(-libc::EIO)?;
        if !map_flags_valid(flags) {
            return Ok(None);
        }
        // A missing or invalid revision map falls back to the walk.
        let map = if id == opwire::NOSNAP {
            contexts
                .read_object_map(&image_id)
                .map_err(crate::image_api::read_errno)
        } else {
            contexts.read_object_map_snapshot(&image_id, id)
        };
        let map = match map {
            Ok(reply) => reply,
            Err(status)
                if status == -libc::ENOENT
                    || status == -libc::EINVAL
                    || status == -libc::EOPNOTSUPP =>
            {
                return Ok(None);
            }
            Err(status) => return Err(status),
        };
        match LoadedObjectMap::decode(&map) {
            Ok(map) => maps.push(map),
            Err(_) => return Ok(None),
        }
    }
    let Some(selected_map) = maps.last() else {
        return Ok(None);
    };
    if selected_map.object_count() != handle.layout.object_count() {
        return Ok(None);
    }
    Ok(ObjectMapDiff::new(&maps, false).ok())
}

/// Report a whole-object map answer: every changed object's logical span,
/// clipped to the query, with the object set boundary kept separate.
fn report_map_diff(
    diff: &ObjectMapDiff,
    layout: &ImageLayout,
    data_offset: u64,
    query: &Query,
    report: &mut Report,
) -> Result<(), c_int> {
    let object_size = layout.object_size();
    if object_size == 0 {
        return Err(-libc::EIO);
    }
    let mut object = query.offset.saturating_add(data_offset) / object_size;
    let last = query.end.saturating_add(data_offset).div_ceil(object_size);
    while object < last {
        let changed = diff.changed(object).ok_or(-libc::EIO)?;
        if changed {
            let exists = diff.exists(object).ok_or(-libc::EIO)?;
            let start = (object * object_size)
                .saturating_sub(data_offset)
                .max(query.offset);
            let end = ((object + 1) * object_size)
                .saturating_sub(data_offset)
                .min(query.end);
            if start < end {
                report.push(start, end, Some(exists))?;
                report.flush()?;
            }
        }
        object += 1;
    }
    Ok(())
}

/// A bound migration source view as one inherited diff layer.
fn source_layer(source: &ImageHandle) -> Result<Layer, c_int> {
    Layer::new(
        source.contexts(),
        source
            .layout
            .clone()
            .with_image_size(selected_raw_size(source)),
        selected_id(source),
        None,
        crypto_data_offset(source),
        source.parent_overlap,
    )
}

/// Append an opened parent chain. A live destination layer ends its chain and
/// continues with its migration source view and that view's own parents, as
/// the read path does (spec migration-lifecycle "Clone child reads through a
/// live destination parent").
fn push_parent_layers(layers: &mut Vec<Layer>, parents: &[ParentLayer]) -> Result<(), c_int> {
    let mut chain = Some(parents);
    while let Some(parents) = chain.take() {
        for parent in parents {
            let parent_data_offset = parent
                .crypto
                .load()
                .as_ref()
                .map_or(0, |crypto| crypto.data_offset());
            let layer = Layer::new(
                &parent.contexts,
                parent.layout.clone(),
                parent.snapshot_id,
                None,
                parent_data_offset,
                parent.parent_overlap,
            )?;
            layers.try_reserve(1).map_err(|_| -libc::ENOMEM)?;
            layers.push(layer);
            #[cfg(feature = "experimental-write")]
            if let Some(source) = parent
                .migration_source
                .as_deref()
                .and_then(|view| view.diff_source_view())
            {
                let layer = source_layer(source)?;
                layers.try_reserve(1).map_err(|_| -libc::ENOMEM)?;
                layers.push(layer);
                chain = Some(&source.parents);
            }
        }
    }
    Ok(())
}

fn selected_id(handle: &ImageHandle) -> u64 {
    handle
        .selected_snapshot
        .as_ref()
        .map_or(opwire::NOSNAP, |snapshot| snapshot.info().id)
}
/// LUKS data offset of a handle's raw stream, or zero without a loaded key.
/// A writable handle keeps its cryptor in the writer, a read-only handle in
/// the published read view; the effective one defines the application stream.
fn crypto_data_offset(handle: &ImageHandle) -> u64 {
    #[cfg(feature = "experimental-write")]
    if let Some(writer) = &handle.writer {
        let writer = writer.lock().unwrap_or_else(|poison| poison.into_inner());
        if let Some(crypto) = writer.cryptor() {
            return crypto.data_offset();
        }
    }
    handle
        .read_only_cryptor
        .load()
        .as_ref()
        .map_or(0, |crypto| crypto.data_offset())
}
/// Raw byte size of the selected version (the stream the data objects hold).
fn selected_raw_size(handle: &ImageHandle) -> u64 {
    handle
        .selected_snapshot
        .as_ref()
        .map_or(handle.layout.image_size(), |snapshot| {
            snapshot.info().image_size
        })
}
/// Application-visible size of the selected version: the raw size minus the
/// loaded crypto data offset, exactly like `rbd_get_size`.
fn selected_size(handle: &ImageHandle) -> u64 {
    selected_raw_size(handle).saturating_sub(crypto_data_offset(handle))
}

/// Whether `id` is a snapshot of the image: a format-1 handle keeps its
/// snapshots in the legacy header, not in the format-2 snap context.
fn snapshot_listed(handle: &ImageHandle, id: u64) -> bool {
    #[cfg(feature = "experimental-open")]
    if let Some(snapshots) = handle.legacy_snapshots() {
        return snapshots.iter().any(|snapshot| snapshot.id == id);
    }
    handle.observed.head.snap_context().ids.contains(&id)
}

/// Validate a finite from-revision against the selected end. Zero is the
/// beginning of time. The name/id is validated before a clipped-empty range
/// can short-cut, so an unknown revision is an error for every length.
fn validate_from(from: u64, selected: u64, listed: impl Fn(u64) -> bool) -> Result<(), c_int> {
    if from == 0 {
        return Ok(());
    }
    if !listed(from) {
        return Err(-libc::ENOENT);
    }
    if from > selected {
        return Err(-libc::EINVAL);
    }
    Ok(())
}

/// The one validation order of a diff-iterate call. Measured v21.2.0: a
/// nonempty query whose start is at or past the selected end is `-EINVAL`
/// (a longer query is clipped to that end later), and the range is checked
/// before the from-revision is resolved, so a removed from-snapshot with the
/// range at EOF is `-EINVAL`, not `-ENOENT`.
fn validate_query(
    from: u64,
    selected: u64,
    offset: u64,
    length: u64,
    image_size: u64,
    listed: impl Fn(u64) -> bool,
) -> Result<(), c_int> {
    if length != 0 && offset >= image_size {
        return Err(-libc::EINVAL);
    }
    validate_from(from, selected, listed)
}

pub(super) fn run(
    handle: &ImageHandle,
    from: u64,
    offset: u64,
    length: u64,
    flags: u32,
    callback: DiffCallback,
    argument: *mut c_void,
) -> c_int {
    let _pin = match handle.activity.reserve() {
        Ok(pin) => pin,
        Err(status) => return status,
    };
    let view = match handle.refreshed_view() {
        Ok(view) => view,
        Err(status) => return status,
    };
    let handle = &*view;
    let selected = selected_id(handle);
    let image_size = selected_size(handle);
    if let Err(status) = validate_query(from, selected, offset, length, image_size, |id| {
        snapshot_listed(handle, id)
    }) {
        return status;
    }
    if from != 0 && from == selected {
        return 0;
    }
    let raw_size = selected_raw_size(handle);
    let length = length.min(image_size.saturating_sub(offset));
    if length == 0 {
        return 0;
    }
    let whole = flags & super::FLAG_WHOLE_OBJECT != 0;
    let include_parent = from == 0 && flags & super::FLAG_INCLUDE_PARENT != 0;
    // Migration sources are actual bound image views, independent of ParentInfo.
    // Inherited allocation is only part of a beginning-of-time request.
    let inherited = if include_parent {
        #[cfg(feature = "experimental-write")]
        let source = handle
            .native_import_view
            .as_ref()
            .and_then(|view| view.diff_source_view());
        #[cfg(not(feature = "experimental-write"))]
        let source: Option<&ImageHandle> = None;
        source
    } else {
        None
    };
    let Some(reporting_set_size) = handle
        .layout
        .object_size()
        .checked_mul(handle.layout.stripe_count())
    else {
        return -libc::EOVERFLOW;
    };
    let inherited_count = if let Some(source) = inherited {
        1usize.checked_add(source.parents.len())
    } else if include_parent {
        Some(handle.parents.len())
    } else {
        Some(0)
    };
    let Some(capacity) = inherited_count.and_then(|count| count.checked_add(1)) else {
        return -libc::EOVERFLOW;
    };
    let mut layers = Vec::new();
    if layers.try_reserve_exact(capacity).is_err() {
        return -libc::ENOMEM;
    }
    let data_offset = crypto_data_offset(handle);
    // Whole-object fast-diff path (RBDIO-11): a finite from-revision on a
    // fast-diff image answers from the object maps instead of one list_snaps
    // call per object. An unusable map (missing, invalid or not covering the
    // selected revision) keeps the list_snaps walk below.
    if whole && from != 0 {
        match fast_diff_answer(handle, from, selected, data_offset) {
            Ok(Some(diff)) => {
                let mut report = Report {
                    pending: None,
                    callback,
                    argument,
                };
                let query = Query {
                    offset,
                    end: offset + length,
                    whole,
                    reporting_set_size,
                    data_offset,
                };
                return report_map_diff(&diff, &handle.layout, data_offset, &query, &mut report)
                    .err()
                    .unwrap_or(0);
            }
            Ok(None) => {}
            Err(status) => return status,
        }
    }
    let inherited_limit = inherited.map_or(handle.parent_overlap, selected_size);
    let head = match Layer::new(
        handle.contexts(),
        handle.layout.clone().with_image_size(raw_size),
        selected,
        (from != 0).then_some(from),
        data_offset,
        inherited_limit,
    ) {
        Ok(layer) => layer,
        Err(status) => return status,
    };
    layers.push(head);
    let parent_owner = inherited.unwrap_or(handle);
    if let Some(source) = inherited {
        match source_layer(source) {
            Ok(layer) => layers.push(layer),
            Err(status) => return status,
        }
    }
    if include_parent && let Err(status) = push_parent_layers(&mut layers, &parent_owner.parents) {
        return status;
    }
    let mut report = Report {
        pending: None,
        callback,
        argument,
    };
    let query = Query {
        offset,
        end: offset + length, // length clipped by image_size.saturating_sub(offset).
        whole,
        reporting_set_size,
        data_offset,
    };
    walk(&mut layers, &query, &mut report).err().unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use opwire::{CloneInfo, NOSNAP, ObjListSnapResponse};
    use rustyrbd::{ImageHeader, StripeGeometry};

    const OBJECT: u64 = 1 << 20;
    const UNIT: u64 = 1 << 16;

    unsafe extern "C" fn callback(
        offset: u64,
        length: usize,
        exists: c_int,
        argument: *mut c_void,
    ) -> c_int {
        let rows = unsafe { &mut *argument.cast::<Vec<(u64, usize, c_int)>>() };
        rows.push((offset, length, exists));
        0
    }

    /// Fake layer with a plain (unencrypted) raw stream.
    fn fixture(
        layout: ImageLayout,
        selected: u64,
        from: Option<u64>,
        inherited_limit: u64,
        objects: &[(u64, ObjListSnapResponse)],
    ) -> Layer {
        Layer::fixture(layout, selected, from, 0, inherited_limit, objects)
    }
    fn clone_info(id: u64, snaps: &[u64], size: u64, overlap: &[(u64, u64)]) -> CloneInfo {
        CloneInfo {
            cloneid: id,
            snaps: snaps.to_vec(),
            size,
            overlap: overlap.to_vec(),
        }
    }
    fn history(seq: u64, clones: Vec<CloneInfo>) -> ObjListSnapResponse {
        ObjListSnapResponse { seq, clones }
    }
    /// Striped layout `unit`/`count` or an unstriped layout when `count` is 1.
    fn layout(unit: u64, count: u64, size: u64) -> ImageLayout {
        let striped = count != 1 || unit != OBJECT;
        ImageLayout::from_header_with_stripe(
            &ImageHeader {
                order: 20,
                size,
                features: if striped { 1 << 1 } else { 0 },
                incompatible_features: 0,
                object_prefix: b"rbd_data.fake".to_vec(),
                data_pool_id: -1,
            },
            striped.then_some(StripeGeometry { unit, count }),
        )
        .expect("fake geometry")
    }
    /// Walk the layer stack exactly as `run` does after it resolved the flags.
    fn run_cell(
        layers: &mut [Layer],
        offset: u64,
        length: u64,
        whole: bool,
    ) -> (c_int, Vec<(u64, usize, c_int)>) {
        let set = layers[0].layout.object_size() * layers[0].layout.stripe_count();
        let mut rows = Vec::new();
        let mut report = Report {
            pending: None,
            callback,
            argument: std::ptr::from_mut(&mut rows).cast(),
        };
        let query = Query {
            offset,
            end: offset + length,
            whole,
            reporting_set_size: set,
            data_offset: layers[0].data_offset,
        };
        let status = walk(layers, &query, &mut report).err().unwrap_or(0);
        (status, rows)
    }

    /// Fine from0 reports each present object's physical prefix mapped to
    /// logical stripe spans, interior zeros included, coalesced inside a set.
    #[test]
    fn fake_from_zero_prefix_maps_to_logical_stripes_and_coalesces_in_a_set() {
        let mut layers = vec![fixture(
            layout(UNIT, 2, 4 * OBJECT + 2 * UNIT + 123),
            NOSNAP,
            None,
            0,
            &[
                (0, history(0, vec![clone_info(NOSNAP, &[], 132_608, &[])])),
                (1, history(0, vec![clone_info(NOSNAP, &[], UNIT, &[])])),
            ],
        )];
        // Object0's three stripes (logical 0, 128 KiB, 256 KiB) and object1's
        // logical stripe 1 coalesce into one interval up to 192 KiB.
        assert_eq!(
            run_cell(&mut layers, 0, 4 * OBJECT + 2 * UNIT + 123, false),
            (0, vec![(0, 196_608, 1), (262_144, 1_536, 1)])
        );
    }

    /// Whole mode reports the queried logical stripe spans of a changed
    /// physical object through its full object size, even past a short prefix.
    #[test]
    fn fake_whole_object_reports_queried_spans_past_the_physical_prefix() {
        let mut layers = vec![fixture(
            layout(UNIT, 2, 4 * OBJECT),
            NOSNAP,
            None,
            0,
            &[(0, history(0, vec![clone_info(NOSNAP, &[], 132_608, &[])]))],
        )];
        let (status, rows) = run_cell(&mut layers, 0, 4 * OBJECT, true);
        assert_eq!(status, 0);
        let expected: Vec<(u64, usize, c_int)> = (0..16)
            .map(|stripe| (stripe * 2 * UNIT, UNIT as usize, 1))
            .collect();
        assert_eq!(rows, expected);
    }

    /// An EOF-tail query reports data in whole mode while fine mode reports
    /// nothing, because the queried span is past the object's short prefix.
    #[test]
    fn fake_eof_tail_query_differs_between_whole_and_fine() {
        let size = 4 * OBJECT + 2 * UNIT + 123;
        let tail = size - 128;
        let mut fine = vec![fixture(
            layout(UNIT, 2, size),
            NOSNAP,
            None,
            0,
            &[(4, history(0, vec![clone_info(NOSNAP, &[], 512, &[])]))],
        )];
        assert_eq!(run_cell(&mut fine, tail, 4096, false), (0, vec![]));
        let mut whole = vec![fixture(
            layout(UNIT, 2, size),
            NOSNAP,
            None,
            0,
            &[(4, history(0, vec![clone_info(NOSNAP, &[], 512, &[])]))],
        )];
        assert_eq!(
            run_cell(&mut whole, tail, 4096, true),
            (0, vec![(tail + 5, 123, 1)])
        );
    }

    /// Zero-length and at/after-EOF ranges produce no callback at all.
    #[test]
    fn fake_zero_length_and_end_of_image_ranges_report_nothing() {
        for (offset, length) in [(0, 0), (4 * OBJECT, 4096), (8 * OBJECT, 4096)] {
            let mut layers = vec![fixture(
                layout(UNIT, 2, 4 * OBJECT),
                NOSNAP,
                None,
                0,
                &[(0, history(0, vec![clone_info(NOSNAP, &[], UNIT, &[])]))],
            )];
            assert_eq!(run_cell(&mut layers, offset, length, false), (0, vec![]));
            let mut whole = vec![fixture(
                layout(UNIT, 2, 4 * OBJECT),
                NOSNAP,
                None,
                0,
                &[(0, history(0, vec![clone_info(NOSNAP, &[], UNIT, &[])]))],
            )];
            assert_eq!(run_cell(&mut whole, offset, length, true), (0, vec![]));
        }
    }

    /// Three generations with an identical-byte overwrite, a discard, a
    /// shrink and a regrow: the diff is history based, so an identical-byte
    /// rewrite is reported and removed bytes are reported absent.
    #[test]
    fn fake_three_generation_history_reports_overwrite_discard_and_resize() {
        let size = 4 * OBJECT;
        let object0 = history(
            3,
            vec![
                clone_info(1, &[1], 8_192, &[(0, 4_096)]),
                clone_info(2, &[2], 8_192, &[(2_048, 6_144)]),
                clone_info(3, &[3], 8_192, &[(0, 8_192)]),
                clone_info(NOSNAP, &[], 8_192, &[]),
            ],
        );
        let object1 = history(
            1,
            vec![
                clone_info(1, &[1], 4_096, &[]),
                clone_info(NOSNAP, &[], 0, &[]),
            ],
        );
        let object2 = history(
            2,
            vec![
                clone_info(1, &[1], 65_536, &[(32_768, 32_768)]),
                clone_info(2, &[2], 32_768, &[(0, 32_768)]),
                clone_info(NOSNAP, &[], 36_864, &[]),
            ],
        );
        let cell = |from: Option<u64>, selected: u64, whole: bool, offset: u64, length: u64| {
            let mut layers = vec![fixture(
                layout(OBJECT, 1, size),
                selected,
                from,
                0,
                &[
                    (0, object0.clone()),
                    (1, object1.clone()),
                    (2, object2.clone()),
                ],
            )];
            run_cell(&mut layers, offset, length, whole)
        };
        assert_eq!(
            cell(Some(1), 2, false, 0, OBJECT),
            (0, vec![(4_096, 4_096, 1)])
        );
        assert_eq!(
            cell(Some(1), 3, false, 0, OBJECT),
            (0, vec![(0, 2_048, 1), (4_096, 4_096, 1)])
        );
        assert_eq!(
            cell(Some(1), NOSNAP, false, 0, OBJECT),
            (0, vec![(0, 2_048, 1), (4_096, 4_096, 1)])
        );
        assert_eq!(
            cell(Some(2), NOSNAP, false, 0, OBJECT),
            (0, vec![(0, 2_048, 1)])
        );
        assert_eq!(cell(Some(3), NOSNAP, false, 0, OBJECT), (0, vec![]));
        assert_eq!(
            cell(Some(1), NOSNAP, true, 0, OBJECT),
            (0, vec![(0, OBJECT as usize, 1)])
        );
        // Snapshot 1 to HEAD of object1: the object became an empty marker.
        assert_eq!(
            cell(Some(1), NOSNAP, false, OBJECT, OBJECT),
            (0, vec![(OBJECT, 4_096, 0)])
        );
        assert_eq!(
            cell(Some(1), NOSNAP, true, OBJECT, OBJECT),
            (0, vec![(OBJECT, OBJECT as usize, 1)])
        );
        // Object2 shrank and regrew: the changed tail is present, the removed
        // tail is absent in fine mode.
        assert_eq!(
            cell(Some(1), NOSNAP, false, 2 * OBJECT, OBJECT),
            (
                0,
                vec![(2 * OBJECT, 36_864, 1), (2 * OBJECT + 36_864, 28_672, 0)]
            )
        );
        assert_eq!(
            cell(Some(1), 2, false, 2 * OBJECT, OBJECT),
            (
                0,
                vec![(2 * OBJECT, 32_768, 1), (2 * OBJECT + 32_768, 32_768, 0)]
            )
        );
    }

    /// `from` equal to the selected end has no difference, and an unknown
    /// from-revision is `-ENOENT` before any clipping can short-cut.
    #[test]
    fn fake_finite_from_end_and_removed_revision_edges() {
        let history = history(1, vec![clone_info(1, &[1], 4_096, &[(0, 4_096)])]);
        let mut layers = vec![fixture(
            layout(OBJECT, 1, OBJECT),
            7,
            Some(7),
            0,
            &[(0, history.clone())],
        )];
        assert_eq!(run_cell(&mut layers, 0, OBJECT, false), (0, vec![]));
        let mut whole = vec![fixture(
            layout(OBJECT, 1, OBJECT),
            7,
            Some(7),
            0,
            &[(0, history)],
        )];
        assert_eq!(run_cell(&mut whole, 0, OBJECT, true), (0, vec![]));
        assert_eq!(validate_from(0, 7, |_| false), Ok(()));
        assert_eq!(validate_from(5, 7, |id| id == 5), Ok(()));
        assert_eq!(validate_from(5, 7, |id| id == 7), Err(-libc::ENOENT));
        assert_eq!(validate_from(9, 7, |_| true), Err(-libc::EINVAL));
    }

    /// A removed from-snapshot with the range at EOF is `-EINVAL`: the range
    /// is validated before the from-revision lookup (observed stock v21.2.0).
    #[test]
    fn fake_range_is_validated_before_the_from_revision() {
        let removed = |id: u64| id == 7;
        assert_eq!(
            validate_query(5, 7, OBJECT, 4_096, OBJECT, removed),
            Err(-libc::EINVAL)
        );
        assert_eq!(
            validate_query(5, 7, 0, 4_096, OBJECT, removed),
            Err(-libc::ENOENT)
        );
        // An empty query at EOF is not a range error: the lookup still runs.
        assert_eq!(
            validate_query(5, 7, OBJECT, 0, OBJECT, removed),
            Err(-libc::ENOENT)
        );
        assert_eq!(validate_query(0, 7, 0, 4_096, OBJECT, removed), Ok(()));
    }

    /// A parented child reports inherited extents in the parent's own
    /// geometry (128 KiB/3), not the child's 64 KiB/2 stripe approximation.
    #[test]
    fn fake_parent_geometry_governs_inherited_reporting() {
        let size = 6 * OBJECT;
        let parent = history(0, vec![clone_info(NOSNAP, &[], 132_608, &[])]);
        let layers = || {
            vec![
                fixture(layout(UNIT, 2, size), NOSNAP, None, size, &[]),
                fixture(
                    layout(2 * UNIT, 3, size),
                    11,
                    None,
                    size,
                    &[(0, parent.clone())],
                ),
            ]
        };
        let mut fine = layers();
        assert_eq!(
            run_cell(&mut fine, 0, size, false),
            (0, vec![(0, 131_072, 1), (393_216, 1_536, 1)])
        );
        let mut whole = layers();
        let (status, rows) = run_cell(&mut whole, 0, size, true);
        assert_eq!(status, 0);
        // Parent object 0 covers the logical stripes 0, 3 .. 21 of the first
        // 3 MiB set; the parent's own set boundary ends its spans there.
        let expected: Vec<(u64, usize, c_int)> = (0..8)
            .map(|stripe| (stripe * 3 * 2 * UNIT, (2 * UNIT) as usize, 1))
            .collect();
        assert_eq!(rows, expected);
    }

    /// A removed parent snapshot leaves no fabricated inheritance, and a
    /// flattened child reports only its own local allocation.
    #[test]
    fn fake_removed_parent_snapshot_and_flattened_parent() {
        let size = 6 * OBJECT;
        let mut removed = vec![
            fixture(layout(UNIT, 2, size), NOSNAP, None, size, &[]),
            fixture(
                layout(2 * UNIT, 3, size),
                11,
                None,
                size,
                &[(0, history(20, vec![clone_info(NOSNAP, &[], 132_608, &[])]))],
            ),
        ];
        assert_eq!(run_cell(&mut removed, 0, size, false), (0, vec![]));
        assert_eq!(run_cell(&mut removed, 0, size, true), (0, vec![]));
        let mut flattened = vec![fixture(
            layout(UNIT, 2, size),
            NOSNAP,
            None,
            0,
            &[
                (0, history(0, vec![clone_info(NOSNAP, &[], 198_144, &[])])),
                (1, history(0, vec![clone_info(NOSNAP, &[], UNIT, &[])])),
            ],
        )];
        assert_eq!(
            run_cell(&mut flattened, 0, size, false),
            (
                0,
                vec![(0, 196_608, 1), (262_144, 65_536, 1), (393_216, 1_536, 1)]
            )
        );
        let mut flattened = vec![fixture(
            layout(UNIT, 2, size),
            NOSNAP,
            None,
            0,
            &[
                (0, history(0, vec![clone_info(NOSNAP, &[], 198_144, &[])])),
                (1, history(0, vec![clone_info(NOSNAP, &[], UNIT, &[])])),
            ],
        )];
        assert_eq!(
            run_cell(&mut flattened, 0, size, true),
            (0, vec![(0, 2 * OBJECT as usize, 1)])
        );
    }

    /// A migration destination with no local DATA reports the bound source
    /// allocation only for a beginning-of-time request that includes it, and
    /// a mapped from-snapshot reports nothing until local DATA exists.
    #[test]
    fn fake_migration_destination_source_and_materialized_states() {
        let size = 6 * OBJECT;
        let source = history(0, vec![clone_info(NOSNAP, &[], 132_608, &[])]);
        let mut excluded = vec![fixture(layout(UNIT, 2, size), NOSNAP, None, size, &[])];
        assert_eq!(run_cell(&mut excluded, 0, size, false), (0, vec![]));
        assert_eq!(run_cell(&mut excluded, 0, size, true), (0, vec![]));
        let mut included = vec![
            fixture(layout(UNIT, 2, size), NOSNAP, None, size, &[]),
            fixture(layout(2 * UNIT, 3, size), 3, None, size, &[(0, source)]),
        ];
        assert_eq!(
            run_cell(&mut included, 0, size, false),
            (0, vec![(0, 131_072, 1), (393_216, 1_536, 1)])
        );
        let mut mapped = vec![fixture(layout(UNIT, 2, size), NOSNAP, Some(2), size, &[])];
        assert_eq!(run_cell(&mut mapped, 0, size, false), (0, vec![]));
        let mut materialized = vec![fixture(
            layout(UNIT, 2, size),
            NOSNAP,
            None,
            0,
            &[(0, history(0, vec![clone_info(NOSNAP, &[], 2 * UNIT, &[])]))],
        )];
        assert_eq!(
            run_cell(&mut materialized, 0, size, false),
            (0, vec![(0, 65_536, 1), (131_072, 65_536, 1)])
        );
    }

    /// An empty local marker still inherits allocation; a nonzero local prefix
    /// suppresses the parent even past that prefix.
    #[test]
    fn fake_inherited_allocation_through_empty_marker_and_short_prefix() {
        let size = 6 * OBJECT;
        let parent = history(0, vec![clone_info(NOSNAP, &[], 132_608, &[])]);
        let cell = |local: Option<u64>, whole: bool| {
            let mut layers = vec![
                fixture(
                    layout(UNIT, 2, size),
                    NOSNAP,
                    None,
                    size,
                    &[(
                        0,
                        history(0, vec![clone_info(NOSNAP, &[], local.unwrap_or(0), &[])]),
                    )],
                ),
                fixture(
                    layout(2 * UNIT, 3, size),
                    11,
                    None,
                    size,
                    &[(0, parent.clone())],
                ),
            ];
            run_cell(&mut layers, 0, UNIT, whole)
        };
        assert_eq!(
            cell(None, false),
            (0, vec![(0, 65_536, 1)]),
            "empty marker inherits parent allocation"
        );
        assert_eq!(cell(None, true), (0, vec![(0, 65_536, 1)]));
        assert_eq!(
            cell(Some(512), false),
            (0, vec![(0, 512, 1)]),
            "a nonzero local prefix suppresses the parent"
        );
        assert_eq!(cell(Some(512), true), (0, vec![(0, 65_536, 1)]));
    }

    /// The per-view parent overlap bounds inherited reporting.
    #[test]
    fn fake_parent_overlap_bounds_inherited_reporting() {
        let size = 6 * OBJECT;
        let mut layers = vec![
            fixture(layout(UNIT, 2, size), NOSNAP, None, UNIT, &[]),
            fixture(
                layout(2 * UNIT, 3, size),
                11,
                None,
                size,
                &[(0, history(0, vec![clone_info(NOSNAP, &[], 132_608, &[])]))],
            ),
        ];
        assert_eq!(
            run_cell(&mut layers, 0, 8 * UNIT, false),
            (0, vec![(0, UNIT as usize, 1)])
        );
    }

    /// A deleted physical object reports its former prefix as absent in fine
    /// mode and its queried spans as absent in whole mode.
    #[test]
    fn fake_deleted_object_reports_absent_prefix_and_spans() {
        let deleted = history(1, vec![clone_info(1, &[1], 4_096, &[])]);
        let cell = |whole: bool| {
            let mut layers = vec![fixture(
                layout(OBJECT, 1, OBJECT),
                NOSNAP,
                Some(1),
                0,
                &[(0, deleted.clone())],
            )];
            run_cell(&mut layers, 0, OBJECT, whole)
        };
        assert_eq!(cell(false), (0, vec![(0, 4_096, 0)]));
        assert_eq!(cell(true), (0, vec![(0, OBJECT as usize, 0)]));
    }

    /// A query outside the changed bytes but inside the same physical object
    /// yields no fine callback and a whole-object callback for the query.
    #[test]
    fn fake_query_outside_the_change_inside_the_changed_object() {
        let history = history(
            2,
            vec![
                clone_info(1, &[1], 4_096, &[(512, 3_584)]),
                clone_info(2, &[2], 4_096, &[(0, 4_096)]),
            ],
        );
        let cell = |whole: bool| {
            let mut layers = vec![fixture(
                layout(UNIT, 2, 4 * OBJECT),
                2,
                Some(1),
                0,
                &[(0, history.clone())],
            )];
            run_cell(&mut layers, 2 * UNIT, UNIT, whole)
        };
        assert_eq!(cell(false), (0, vec![]));
        assert_eq!(cell(true), (0, vec![(2 * UNIT, UNIT as usize, 1)]));
    }

    /// A mapped destination snapshot without local DATA reports nothing, just
    /// like a beginning-of-time request that excludes the source.
    #[test]
    fn fake_mapped_destination_snapshot_without_local_data_reports_nothing() {
        let mut layers = vec![fixture(layout(UNIT, 2, 6 * OBJECT), 2, None, 0, &[])];
        assert_eq!(run_cell(&mut layers, 0, 6 * OBJECT, false), (0, vec![]));
        assert_eq!(run_cell(&mut layers, 0, 6 * OBJECT, true), (0, vec![]));
    }

    /// Encrypted images report application (data-area) coordinates: the raw
    /// stream is `data_offset + application offset`, so the LUKS header region
    /// is never reported and the selected end clips at the application size.
    #[test]
    fn fake_encrypted_data_area_offsets_and_end_clipping() {
        let raw_size = 4 * OBJECT;
        let data_offset = 4_096;
        let cell = |offset: u64, length: u64, whole: bool| {
            let mut layers = vec![Layer::fixture(
                layout(OBJECT, 1, raw_size),
                NOSNAP,
                None,
                data_offset,
                0,
                &[
                    (0, history(0, vec![clone_info(NOSNAP, &[], 8_192, &[])])),
                    (3, history(0, vec![clone_info(NOSNAP, &[], OBJECT, &[])])),
                ],
            )];
            run_cell(&mut layers, offset, length, whole)
        };
        assert_eq!(cell(0, 4_096, false), (0, vec![(0, 4_096, 1)]));
        assert_eq!(cell(0, 4_096, true), (0, vec![(0, 4_096, 1)]));
        assert_eq!(cell(0, 8_192, false), (0, vec![(0, 4_096, 1)]));
        assert_eq!(cell(4_096, 4_096, false), (0, vec![]));
        let app_end = raw_size - data_offset;
        assert_eq!(
            cell(app_end - 16, 4_096, false),
            (0, vec![(app_end - 16, 16, 1)])
        );
    }

    /// With a data offset the physical object-set boundary moves by that
    /// offset in application coordinates, and the reference callback partition
    /// still follows the physical boundary.
    #[test]
    fn fake_encrypted_set_boundary_follows_the_physical_offset() {
        let size = 4 * OBJECT;
        let mut layers = vec![Layer::fixture(
            layout(UNIT, 2, size),
            NOSNAP,
            None,
            4_096,
            0,
            &[
                (1, history(0, vec![clone_info(NOSNAP, &[], OBJECT, &[])])),
                (2, history(0, vec![clone_info(NOSNAP, &[], UNIT, &[])])),
            ],
        )];
        assert_eq!(
            run_cell(&mut layers, 2 * OBJECT - 4_096 - UNIT, 2 * UNIT, false),
            (
                0,
                vec![
                    (2 * OBJECT - 4_096 - UNIT, UNIT as usize, 1),
                    (2 * OBJECT - 4_096, UNIT as usize, 1)
                ]
            )
        );
    }

    /// A negative callback return stops the walk and is propagated; the
    /// extent after the stop is never reported.
    #[test]
    fn fake_callback_stop_propagates_the_errno() {
        unsafe extern "C" fn stop(
            offset: u64,
            length: usize,
            exists: c_int,
            argument: *mut c_void,
        ) -> c_int {
            let rows = unsafe { &mut *argument.cast::<Vec<(u64, usize, c_int)>>() };
            rows.push((offset, length, exists));
            -libc::ECANCELED
        }
        let mut rows = Vec::<(u64, usize, c_int)>::new();
        let mut layers = vec![fixture(
            layout(OBJECT, 1, 4 * OBJECT),
            NOSNAP,
            None,
            0,
            &[
                (0, history(0, vec![clone_info(NOSNAP, &[], 4_096, &[])])),
                (1, history(0, vec![clone_info(NOSNAP, &[], 4_096, &[])])),
            ],
        )];
        let mut report = Report {
            pending: None,
            callback: stop,
            argument: std::ptr::from_mut(&mut rows).cast(),
        };
        let query = Query {
            offset: 0,
            end: 4 * OBJECT,
            whole: false,
            reporting_set_size: OBJECT,
            data_offset: 0,
        };
        assert_eq!(
            walk(&mut layers, &query, &mut report),
            Err(-libc::ECANCELED)
        );
        assert_eq!(rows, [(0, 4_096, 1)]);
    }

    /// Adjacent same-state extents across a physical object-set boundary stay
    /// separate, matching the measured reference callback partition.
    #[test]
    fn fake_object_set_boundary_keeps_equal_state_intervals_separate() {
        let cell = || {
            vec![fixture(
                layout(UNIT, 2, 4 * OBJECT),
                NOSNAP,
                None,
                0,
                &[
                    (1, history(0, vec![clone_info(NOSNAP, &[], OBJECT, &[])])),
                    (2, history(0, vec![clone_info(NOSNAP, &[], UNIT, &[])])),
                ],
            )]
        };
        let mut clipped = cell();
        assert_eq!(
            run_cell(&mut clipped, 2 * OBJECT - UNIT, UNIT + 4_096, false),
            (
                0,
                vec![
                    (2 * OBJECT - UNIT, UNIT as usize, 1),
                    (2 * OBJECT, 4_096, 1)
                ]
            )
        );
        let mut both = cell();
        assert_eq!(
            run_cell(&mut both, 2 * OBJECT - UNIT, 2 * UNIT, false),
            (
                0,
                vec![
                    (2 * OBJECT - UNIT, UNIT as usize, 1),
                    (2 * OBJECT, UNIT as usize, 1)
                ]
            )
        );
    }

    #[test]
    fn adjacent_logical_spans_coalesce_across_physical_object_boundaries() {
        let mut rows = Vec::<(u64, usize, c_int)>::new();
        let mut report = Report {
            pending: None,
            callback,
            argument: std::ptr::from_mut(&mut rows).cast(),
        };
        report.push(0, 65536, Some(true)).unwrap();
        report.push(65536, 67072, Some(true)).unwrap();
        report.push(67072, 131072, None).unwrap();
        report.push(131072, 196608, Some(true)).unwrap();
        report.flush().unwrap();
        assert_eq!(rows, [(0, 67072, 1), (131072, 65536, 1)]);
    }
    #[test]
    fn holes_and_unchanged_gaps_have_different_reporting_semantics() {
        let mut rows = Vec::<(u64, usize, c_int)>::new();
        let mut report = Report {
            pending: None,
            callback,
            argument: std::ptr::from_mut(&mut rows).cast(),
        };
        report.push(0, 4, Some(false)).unwrap();
        report.push(4, 8, None).unwrap();
        report.push(8, 12, Some(true)).unwrap();
        report.flush().unwrap();
        assert_eq!(rows, [(0, 4, 0), (8, 4, 1)]);
    }
    /// RBDIO-11: the whole-object map answer reports every changed object's
    /// queried logical span in ascending order, with the absence of a removed
    /// object and the map-validity gate the fast path requires.
    #[test]
    fn whole_object_map_answer_reports_changed_spans_in_logical_order() {
        use rustyrbd::ObjectState;
        let layout = layout(OBJECT, 1, 4 * OBJECT);
        let mut from = LoadedObjectMap::filled(4, ObjectState::Nonexistent).unwrap();
        let mut selected = LoadedObjectMap::filled(4, ObjectState::Nonexistent).unwrap();
        for (index, state) in [
            ObjectState::Exists,
            ObjectState::Nonexistent,
            ObjectState::ExistsClean,
            ObjectState::Exists,
        ]
        .into_iter()
        .enumerate()
        {
            from.note_confirmed_state(index as u64, state).unwrap();
        }
        for (index, state) in [
            ObjectState::ExistsClean,
            ObjectState::Exists,
            ObjectState::Nonexistent,
            ObjectState::ExistsClean,
        ]
        .into_iter()
        .enumerate()
        {
            selected.note_confirmed_state(index as u64, state).unwrap();
        }
        let diff = ObjectMapDiff::new([&from, &selected], false).unwrap();
        let rows_of = |offset: u64, length: u64| {
            let mut rows = Vec::<(u64, usize, c_int)>::new();
            let mut report = Report {
                pending: None,
                callback,
                argument: std::ptr::from_mut(&mut rows).cast(),
            };
            let query = Query {
                offset,
                end: offset + length,
                whole: true,
                reporting_set_size: OBJECT,
                data_offset: 0,
            };
            report_map_diff(&diff, &layout, 0, &query, &mut report).unwrap();
            rows
        };
        // Object 0 is untouched (clean in the newer revision), 1 was created,
        // 2 was removed and 3 is untouched.
        assert_eq!(
            rows_of(0, 4 * OBJECT),
            [
                (OBJECT, OBJECT as usize, 1),
                (2 * OBJECT, OBJECT as usize, 0)
            ]
        );
        // The query clips to its own range.
        assert_eq!(
            rows_of(OBJECT / 2, OBJECT),
            [(OBJECT, (OBJECT / 2) as usize, 1)]
        );
        assert!(rows_of(3 * OBJECT, OBJECT).is_empty());

        assert!(fast_diff_admitted((1 << 3) | (1 << 4), 1));
        assert!(!fast_diff_admitted(1 << 4, 1), "object-map feature");
        assert!(!fast_diff_admitted(1 << 3, 1), "fast-diff feature");
        assert!(!fast_diff_admitted((1 << 3) | (1 << 4), 2), "striped");
        assert!(map_flags_valid(0));
        assert!(!map_flags_valid(FLAG_OBJECT_MAP_INVALID));
        assert!(!map_flags_valid(FLAG_FAST_DIFF_INVALID));
    }

    /// RBDIO-11: an image grown after the from-snapshot answers from the
    /// selected map, which covers the objects the grow added (RBD-3). The
    /// from-map alone does not span them.
    #[test]
    fn whole_object_map_answer_covers_objects_added_by_a_grow() {
        use rustyrbd::ObjectState;
        let layout = layout(OBJECT, 1, 4 * OBJECT);
        let from = LoadedObjectMap::filled(2, ObjectState::ExistsClean).unwrap();
        let mut selected = LoadedObjectMap::filled(4, ObjectState::Nonexistent).unwrap();
        selected
            .note_confirmed_state(0, ObjectState::ExistsClean)
            .unwrap();
        selected
            .note_confirmed_state(1, ObjectState::ExistsClean)
            .unwrap();
        selected
            .note_confirmed_state(3, ObjectState::Exists)
            .unwrap();
        let diff = ObjectMapDiff::new([&from, &selected], false).unwrap();
        let mut rows = Vec::<(u64, usize, c_int)>::new();
        let mut report = Report {
            pending: None,
            callback,
            argument: std::ptr::from_mut(&mut rows).cast(),
        };
        let query = Query {
            offset: 0,
            end: 4 * OBJECT,
            whole: true,
            reporting_set_size: OBJECT,
            data_offset: 0,
        };
        report_map_diff(&diff, &layout, 0, &query, &mut report).unwrap();
        assert_eq!(rows, [(3 * OBJECT, OBJECT as usize, 1)]);
    }

    #[test]
    fn callback_failure_prevents_publication_of_the_next_pending_extent() {
        unsafe extern "C" fn fail(
            _offset: u64,
            _length: usize,
            _exists: c_int,
            argument: *mut c_void,
        ) -> c_int {
            let calls = unsafe { &mut *argument.cast::<usize>() };
            *calls += 1;
            -libc::ECANCELED
        }
        let mut calls = 0usize;
        let mut report = Report {
            pending: None,
            callback: fail,
            argument: std::ptr::from_mut(&mut calls).cast(),
        };
        report.push(0, 4, Some(true)).unwrap();
        assert_eq!(report.push(8, 12, Some(true)), Err(-libc::ECANCELED));
        assert!(report.pending.is_none());
        assert_eq!(calls, 1);
    }
}

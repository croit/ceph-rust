// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Saved primary mirror state, published within the snapshot owner's transaction.

use super::*;
use crate::image_api::wire::enc;
use std::collections::BTreeMap;

const IMPLICIT_FEATURES: u64 =
    (1 << 1) | (1 << 4) | (1 << 7) | (1 << 8) | (1 << 9) | (1 << 10) | (1 << 11);

type Metadata = BTreeMap<Vec<u8>, Vec<u8>>;

fn frame(body: &[u8]) -> Result<Vec<u8>, c_int> {
    let mut output = vec![1, 1];
    enc(body, &mut output)?;
    Ok(output)
}

fn take_bytes(input: &mut &[u8]) -> Result<Vec<u8>, c_int> {
    let length = input.get(..4).ok_or(-libc::EBADMSG)?;
    let length = u32::from_le_bytes(length.try_into().map_err(|_| -libc::EBADMSG)?) as usize;
    let value = input.get(4..4 + length).ok_or(-libc::EBADMSG)?.to_vec();
    *input = &input[4 + length..];
    Ok(value)
}

fn metadata_page(input: &[u8]) -> Result<Metadata, c_int> {
    let count = input.get(..4).ok_or(-libc::EBADMSG)?;
    let count = u32::from_le_bytes(count.try_into().map_err(|_| -libc::EBADMSG)?);
    if count > 64 {
        return Err(-libc::EBADMSG);
    }
    let mut input = &input[4..];
    let mut entries = BTreeMap::new();
    for _ in 0..count {
        let key = take_bytes(&mut input)?;
        let value = take_bytes(&mut input)?;
        if entries
            .last_key_value()
            .is_some_and(|(last, _)| last >= &key)
        {
            return Err(-libc::EBADMSG);
        }
        entries.insert(key, value);
    }
    if !input.is_empty() {
        return Err(-libc::EBADMSG);
    }
    Ok(entries)
}

fn encode_state(
    name: &[u8],
    features: u64,
    limit: u64,
    snapshots: &BTreeMap<u64, (Vec<u8>, u8)>,
    metadata: &Metadata,
) -> Result<Vec<u8>, c_int> {
    let mut body = Vec::new();
    enc(name, &mut body)?;
    body.extend_from_slice(&(features & !IMPLICIT_FEATURES).to_le_bytes());
    body.extend_from_slice(&limit.to_le_bytes());
    body.extend_from_slice(
        &u32::try_from(snapshots.len())
            .map_err(|_| -libc::E2BIG)?
            .to_le_bytes(),
    );
    for (id, (name, protection)) in snapshots {
        body.extend_from_slice(&id.to_le_bytes());
        let mut snap = frame(&0u32.to_le_bytes())?; // USER namespace
        enc(name, &mut snap)?;
        snap.push(*protection);
        body.extend_from_slice(&frame(&snap)?);
    }
    body.extend_from_slice(
        &u32::try_from(metadata.len())
            .map_err(|_| -libc::E2BIG)?
            .to_le_bytes(),
    );
    for (key, value) in metadata {
        enc(key, &mut body)?;
        enc(value, &mut body)?;
    }
    frame(&body)
}

/// Object zero publishes the count only after every higher object is written.
fn write_chunks(
    state: &[u8],
    object_size: usize,
    mut write: impl FnMut(usize, &[u8]) -> Result<(), c_int>,
) -> Result<(), c_int> {
    let total = state.len().checked_add(10).ok_or(-libc::E2BIG)?;
    let count = 1 + total / object_size;
    let mut blob = frame(
        &u32::try_from(count)
            .map_err(|_| -libc::E2BIG)?
            .to_le_bytes(),
    )?;
    blob.extend_from_slice(state);
    for index in (0..count).rev() {
        let start = index * object_size;
        write(index, &blob[start..blob.len().min(start + object_size)])?;
    }
    Ok(())
}

impl FlatImageWriter {
    pub(super) fn publish_mirror_image_state(
        &mut self,
        image_id: &[u8],
        snapshot_id: u64,
        check: &impl Fn(&mut Self) -> Result<(), c_int>,
    ) -> Result<(), c_int> {
        check(self)?;
        // The pinned image context names a trashed image from its trash
        // record (open by ID falls back there), so a forced promotion during
        // trash removal still publishes the original name.
        let name = self
            .contexts
            .resolve_open_image_name(image_id)
            .map_err(read_errno)?;
        check(self)?;
        let limit = self
            .contexts
            .read_header_class(image_id, c"snapshot_get_limit", &[])
            .map_err(read_errno)?;
        let limit = u64::from_le_bytes(limit.as_slice().try_into().map_err(|_| -libc::EBADMSG)?);
        check(self)?;
        let mut metadata = BTreeMap::new();
        let mut after = Vec::new();
        loop {
            let mut input = Vec::new();
            enc(&after, &mut input)?;
            input.extend_from_slice(&64u64.to_le_bytes());
            let reply = self
                .contexts
                .read_header_class(image_id, c"metadata_list", &input);
            check(self)?;
            let entries = match reply {
                Ok(reply) => metadata_page(&reply)?,
                Err(crate::rados_context::ClassReadError::Remote(status))
                    if status == -libc::ENOENT || status == -libc::EOPNOTSUPP =>
                {
                    metadata.clear();
                    break;
                }
                Err(error) => return Err(read_errno(error)),
            };
            let Some((last, _)) = entries.last_key_value() else {
                break;
            };
            if entries
                .first_key_value()
                .is_some_and(|(first, _)| first <= &after)
            {
                return Err(-libc::EBADMSG);
            }
            after = last.clone();
            let full = entries.len() == 64;
            metadata.extend(
                entries
                    .into_iter()
                    .filter(|(key, _)| !key.starts_with(b".rbd")),
            );
            if !full {
                break;
            }
        }
        // This is the pre-publication local SnapContext. The new mirror ID is
        // deliberately absent; query each old record only for USER fields.
        let ids = self.observed.observed.head.snap_context().ids.clone();
        let features = self.observed.observed.head.header().features;
        let mut snapshots = BTreeMap::new();
        for id in ids {
            check(self)?;
            let info = self
                .contexts
                .observe_snapshot_info_allocated(image_id, id)
                .map_err(read_errno)?
                .value;
            check(self)?;
            if info.namespace == SnapshotNamespace::User {
                let protection = self.protection_status(image_id, id)?;
                check(self)?;
                snapshots.insert(id, (info.name, protection));
            }
        }
        let state = encode_state(&name, features, limit, &snapshots, &metadata)?;
        let order = self.contexts.rbd_config_u64(c"rbd_default_order")?;
        if !(12..=25).contains(&order) {
            return Err(-libc::EINVAL);
        }
        check(self)?;
        write_chunks(&state, 1usize << order, |index, bytes| {
            check(self)?;
            let image_id = std::str::from_utf8(image_id).map_err(|_| -libc::EINVAL)?;
            let object = CString::new(format!(
                "rbd_mirror_snapshot.{image_id}.{snapshot_id}.{index}"
            ))
            .map_err(|_| -libc::EINVAL)?;
            let status = self.contexts.write_full_pool_object(&object, bytes);
            if status != 0 {
                return Err(status);
            }
            check(self)
        })?;
        check(self)?;
        let mut input = snapshot_id.to_le_bytes().to_vec();
        input.push(1);
        input.extend_from_slice(&0u64.to_le_bytes());
        let status = self.mutate_header(c"mirror_image_snapshot_set_copy_progress", &input);
        if status != 0 {
            return Err(status);
        }
        check(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunks_publish_zero_last_and_keep_boundary_empty_object() {
        let mut writes = Vec::new();
        write_chunks(&[7; 22], 16, |index, data| {
            writes.push((index, data.to_vec()));
            Ok(())
        })
        .unwrap();
        assert_eq!(
            writes.iter().map(|(id, _)| *id).collect::<Vec<_>>(),
            [2, 1, 0]
        );
        assert!(writes[0].1.is_empty());
        assert_eq!(&writes[2].1[..10], &[1, 1, 4, 0, 0, 0, 3, 0, 0, 0]);
        let mut seen = Vec::new();
        assert_eq!(
            write_chunks(&[7; 22], 16, |index, _| {
                seen.push(index);
                Err(-libc::EIO)
            }),
            Err(-libc::EIO)
        );
        assert_eq!(seen, [2]);
    }

    #[test]
    fn state_has_nested_frames_binary_metadata_and_implicit_mask() {
        let state = encode_state(
            b"image",
            u64::MAX,
            42,
            &BTreeMap::from([(7, (b"snap".to_vec(), 2))]),
            &BTreeMap::from([(b"key".to_vec(), vec![0, 255])]),
        )
        .unwrap();
        assert_eq!(&state[..2], &[1, 1]);
        assert_eq!(
            u32::from_le_bytes(state[2..6].try_into().unwrap()) as usize,
            state.len() - 6
        );
        assert_eq!(
            u64::from_le_bytes(state[15..23].try_into().unwrap()),
            !IMPLICIT_FEATURES
        );
        // SnapState and nested USER namespace frames.
        assert_eq!(
            &state[43..59],
            &[1, 1, 19, 0, 0, 0, 1, 1, 4, 0, 0, 0, 0, 0, 0, 0]
        );
        assert_eq!(&state[state.len() - 6..], &[2, 0, 0, 0, 0, 255]);
        let mut page = 1u32.to_le_bytes().to_vec();
        enc(b"key", &mut page).unwrap();
        enc(&[0, 255], &mut page).unwrap();
        assert_eq!(metadata_page(&page).unwrap()[b"key".as_slice()], [0, 255]);
    }
}

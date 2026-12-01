// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Paged RBD directory listing through the pinned public librados ABI.

use super::RadosContextPair;
use std::{
    ffi::{c_char, c_void},
    ptr,
};

type Create = unsafe extern "C" fn() -> *mut c_void;
type Release = unsafe extern "C" fn(*mut c_void);
type Exec = unsafe extern "C" fn(
    *mut c_void,
    *const c_char,
    *const c_char,
    *const c_char,
    usize,
    *mut *mut c_char,
    *mut usize,
    *mut i32,
);
type Operate = unsafe extern "C" fn(*mut c_void, *mut c_void, *const c_char, i32) -> i32;
type Free = unsafe extern "C" fn(*mut c_char);
pub(crate) type DirectoryEntries = Vec<(Vec<u8>, Vec<u8>)>;

/// Entries per `dir_list` class call. Stock `Image::list_images_v2` reads 1024
/// entries per round trip; the cls method loops internally in 64-key omap
/// chunks, so one call returns up to this bound.
const DIRECTORY_PAGE: u64 = 1024;

/// The pinned trash source of an image that is being removed right now.
const TRASH_SOURCE_REMOVING: u8 = 3;

/// Append the trash records of an interrupted removal. They stay public images
/// until the removal finishes, in the trash's image-ID order after the active
/// directory entries.
fn append_removing(
    entries: &mut DirectoryEntries,
    records: Vec<crate::image_api::trash_write::TrashRecord>,
) {
    for record in records {
        if record.source == TRASH_SOURCE_REMOVING {
            entries.push((record.name, record.image_id));
        }
    }
}

fn visible_images(
    mut entries: DirectoryEntries,
    records: Vec<crate::image_api::trash_write::TrashRecord>,
) -> DirectoryEntries {
    append_removing(&mut entries, records);
    entries
}

/// Read bound of the default-namespace `rbd_directory` data: the OSD default
/// object size limit (`osd_max_object_size`, 128 MiB); larger is malformed.
pub(crate) const FORMAT1_DIRECTORY_MAX: u64 = 128 << 20;

/// Format-1 image names held in the `rbd_directory` data as a tmap. The
/// codec is `rustyrbd::decode_legacy_directory`; names come in stored
/// (ascending) order and carry no image ID.
fn format1_entries(data: &[u8]) -> Result<DirectoryEntries, i32> {
    rustyrbd::decode_legacy_directory(data)
        .map(|entries| {
            entries
                .into_iter()
                .map(|entry| (entry.name, Vec::new()))
                .collect()
        })
        .map_err(|_| -libc::EIO)
}

fn take_u32(input: &mut &[u8]) -> Result<u32, i32> {
    let Some(bytes) = input.get(..4) else {
        return Err(-libc::EIO);
    };
    *input = &input[4..];
    Ok(u32::from_le_bytes(
        bytes.try_into().map_err(|_| -libc::EIO)?,
    ))
}

fn take_string(input: &mut &[u8]) -> Result<Vec<u8>, i32> {
    let length = take_u32(input)? as usize;
    let Some(bytes) = input.get(..length) else {
        return Err(-libc::EIO);
    };
    let value = bytes.to_vec();
    *input = &input[length..];
    Ok(value)
}

/// Decode one `dir_list` reply: at most `max` entries (the requested page
/// bound), each a name/ID string pair, with no trailing bytes. A short reply
/// fails inside `take_string`, so the remaining bytes bound every read.
fn decode_directory_page(reply: &[u8], max: usize) -> Result<DirectoryEntries, i32> {
    let mut input = reply;
    let count = take_u32(&mut input)? as usize;
    if count > max {
        return Err(-libc::EIO);
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let name = take_string(&mut input)?;
        let id = take_string(&mut input)?;
        if name.is_empty() || id.is_empty() || name.contains(&0) || id.contains(&0) {
            return Err(-libc::EIO);
        }
        entries.push((name, id));
    }
    if !input.is_empty() {
        return Err(-libc::EIO);
    }
    Ok(entries)
}

/// Walk the active directory pages in ascending name order: a page is read
/// after the last name of the previous one, must advance, and a short page
/// ends the walk.
fn list_directory_pages(
    mut read: impl FnMut(&[u8]) -> Result<DirectoryEntries, i32>,
) -> Result<DirectoryEntries, i32> {
    let mut entries = Vec::new();
    let mut after = Vec::new();
    loop {
        let page = read(&after)?;
        if page.is_empty() {
            break;
        }
        if page
            .iter()
            .any(|(name, _)| name.as_slice() <= after.as_slice())
            || page.windows(2).any(|pair| pair[0].0 >= pair[1].0)
        {
            return Err(-libc::EIO);
        }
        after = page.last().ok_or(-libc::EIO)?.0.clone();
        let full = page.len() == DIRECTORY_PAGE as usize;
        entries.extend(page);
        if !full {
            break;
        }
    }
    Ok(entries)
}

impl RadosContextPair {
    fn directory_page(&self, after: &[u8]) -> Result<DirectoryEntries, i32> {
        let create: Create =
            unsafe { self.symbols.get(b"rados_create_read_op\0") }.map_err(|_| -libc::ENOSYS)?;
        let release: Release =
            unsafe { self.symbols.get(b"rados_release_read_op\0") }.map_err(|_| -libc::ENOSYS)?;
        let exec: Exec =
            unsafe { self.symbols.get(b"rados_read_op_exec\0") }.map_err(|_| -libc::ENOSYS)?;
        let operate: Operate =
            unsafe { self.symbols.get(b"rados_read_op_operate\0") }.map_err(|_| -libc::ENOSYS)?;
        let free: Free =
            unsafe { self.symbols.get(b"rados_buffer_free\0") }.map_err(|_| -libc::ENOSYS)?;
        let length = u32::try_from(after.len()).map_err(|_| -libc::E2BIG)?;
        let mut input = Vec::with_capacity(4 + after.len() + 8);
        input.extend_from_slice(&length.to_le_bytes());
        input.extend_from_slice(after);
        input.extend_from_slice(&DIRECTORY_PAGE.to_le_bytes());
        let op = unsafe { create() };
        if op.is_null() {
            return Err(-libc::ENOMEM);
        }
        let mut output = ptr::null_mut();
        let mut output_length = 0usize;
        let mut class_status = 0;
        unsafe {
            exec(
                op,
                c"rbd".as_ptr(),
                c"dir_list".as_ptr(),
                input.as_ptr().cast(),
                input.len(),
                &mut output,
                &mut output_length,
                &mut class_status,
            );
        }
        let status = unsafe { operate(op, self.owner.metadata, c"rbd_directory".as_ptr(), 0) };
        unsafe { release(op) };
        let reply = if output.is_null() {
            if output_length != 0 {
                return Err(-libc::EIO);
            }
            Vec::new()
        } else {
            let bytes =
                unsafe { std::slice::from_raw_parts(output.cast::<u8>(), output_length) }.to_vec();
            unsafe { free(output) };
            bytes
        };
        if status == -libc::ENOENT || class_status == -libc::ENOENT {
            return Ok(Vec::new());
        }
        if status != 0 {
            return Err(status);
        }
        if class_status != 0 {
            return Err(class_status);
        }
        decode_directory_page(&reply, DIRECTORY_PAGE as usize)
    }

    /// Return all active image directory entries in ascending name order.
    /// Each class call is bounded to a [DIRECTORY_PAGE]-entry page.
    pub fn list_images(&self) -> Result<DirectoryEntries, i32> {
        list_directory_pages(|after| self.directory_page(after))
    }

    /// Public image enumeration (`rbd_list`, `rbd_list2`): in the default
    /// namespace the format-1 names first (an absent `rbd_directory` there
    /// ends the listing empty), then the format-2 directory, then interrupted
    /// removals. Internal directory-only consumers use `list_images`.
    pub fn list_visible_images(&self) -> Result<DirectoryEntries, i32> {
        let mut entries = Vec::new();
        if self.metadata_location().1.is_empty() {
            match self.read_metadata_object_to_end(c"rbd_directory", FORMAT1_DIRECTORY_MAX) {
                Err(status) if status == -libc::ENOENT => return Ok(Vec::new()),
                Err(status) => return Err(status),
                Ok(data) => entries = format1_entries(&data)?,
            }
        }
        entries.extend(self.list_images()?);
        let trash = match crate::image_api::trash_write::trash_list_all(self) {
            Ok(trash) => trash,
            // An unsupported trash leaves the directory entries listed
            // (ffi-list.md: public listing tolerates -EOPNOTSUPP there).
            Err(status) if status == -libc::EOPNOTSUPP => Vec::new(),
            Err(status) => return Err(status),
        };
        Ok(visible_images(entries, trash))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use denc::Encoder;

    fn directory_page_reply(names: &[Vec<u8>]) -> Vec<u8> {
        let mut reply = (names.len() as u32).to_le_bytes().to_vec();
        for name in names {
            let id = [b"id-".as_slice(), name].concat();
            reply.extend_from_slice(&(name.len() as u32).to_le_bytes());
            reply.extend_from_slice(name);
            reply.extend_from_slice(&(id.len() as u32).to_le_bytes());
            reply.extend_from_slice(&id);
        }
        reply
    }

    /// Stock reads 1024 entries per `dir_list` call: a 2049-image directory is
    /// three calls (1024 + 1024 + 1), not 33.
    #[test]
    fn directory_paging_reads_a_thousand_entries_per_call() {
        let names: Vec<Vec<u8>> = (0..2049)
            .map(|i| format!("img{i:05}").into_bytes())
            .collect();
        let mut calls = 0usize;
        let entries = list_directory_pages(|after| {
            calls += 1;
            let start = match after.is_empty() {
                true => 0,
                false => {
                    names
                        .iter()
                        .position(|name| name.as_slice() == after)
                        .expect("after is one of the names")
                        + 1
                }
            };
            let end = (start + DIRECTORY_PAGE as usize).min(names.len());
            let page = &names[start..end];
            decode_directory_page(&directory_page_reply(page), DIRECTORY_PAGE as usize)
        })
        .unwrap();
        assert_eq!(calls, 3);
        assert_eq!(entries.len(), names.len());
        assert_eq!(entries[2048].0, names[2048]);
    }

    /// The decoder is bounded by the requested page size and by the reply
    /// bytes left.
    #[test]
    fn directory_page_decoder_bounds_count_and_bytes() {
        let names: Vec<Vec<u8>> = (0..3).map(|i| format!("img{i}").into_bytes()).collect();
        let reply = directory_page_reply(&names);
        assert_eq!(decode_directory_page(&reply, 3).unwrap().len(), 3);
        assert_eq!(decode_directory_page(&reply, 2), Err(-libc::EIO));
        let mut truncated = reply.clone();
        truncated.pop();
        assert_eq!(decode_directory_page(&truncated, 3), Err(-libc::EIO));
        let mut trailing = reply;
        trailing.push(0);
        assert_eq!(decode_directory_page(&trailing, 3), Err(-libc::EIO));
    }

    fn trash_record(
        id: &[u8],
        name: &[u8],
        source: u8,
    ) -> crate::image_api::trash_write::TrashRecord {
        crate::image_api::trash_write::TrashRecord {
            image_id: id.to_vec(),
            source,
            name: name.to_vec(),
            deletion_time: 0,
            deferment_end_time: 0,
            deferment_end_nsec: 0,
            state: 0,
        }
    }

    /// Only an interrupted removal (source 3) is appended as a public image,
    /// after the directory entries and in trash order.
    #[test]
    fn public_listing_keeps_only_the_removing_trash_records() {
        let active = vec![(b"same".to_vec(), b"active-id".to_vec())];
        let records = vec![
            trash_record(b"a", b"hidden", 0),
            trash_record(b"b", b"same", 3),
            trash_record(b"c", b"first", 3),
        ];
        assert_eq!(
            visible_images(active, records),
            vec![
                (b"same".to_vec(), b"active-id".to_vec()),
                (b"same".to_vec(), b"b".to_vec()),
                (b"first".to_vec(), b"c".to_vec()),
            ]
        );
        assert_eq!(visible_images(vec![], vec![]), vec![]);
    }

    fn tmap(header: &[u8], names: &[&[u8]]) -> Vec<u8> {
        let mut e = Encoder::new();
        e.bytes(header).unwrap();
        e.u32(names.len() as u32).unwrap();
        for name in names {
            e.bytes(name).unwrap();
            e.bytes(b"").unwrap();
        }
        e.into_vec()
    }

    #[test]
    fn format1_directory_names_have_empty_ids() {
        assert_eq!(format1_entries(&[]), Ok(vec![]));
        let mut data = tmap(b"", &[b"alpha", b"beta"]);
        data.extend_from_slice(b"trailing");
        assert_eq!(
            format1_entries(&data),
            Ok(vec![
                (b"alpha".to_vec(), vec![]),
                (b"beta".to_vec(), vec![])
            ])
        );
    }

    #[test]
    fn format1_directory_codec_errors_map_to_eio() {
        // The codec itself is tested in rustyrbd; this pins the errno the
        // listing path reports.
        let good = tmap(b"h", &[b"alpha"]);
        assert_eq!(format1_entries(&good[..good.len() - 1]), Err(-libc::EIO));
        assert_eq!(format1_entries(&tmap(b"", &[b""])), Err(-libc::EIO));
        assert_eq!(format1_entries(&tmap(b"", &[b"a\0b"])), Err(-libc::EIO));
    }
}

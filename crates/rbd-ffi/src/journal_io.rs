// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! RADOS implementation of rustyrbd's [`JournalBackend`] (step S6 of
//! `doc/spec/rustyrbd/ffi-journal-io.md`).
//!
//! The journal header object `journal.<image_id>` lives in the image's
//! metadata pool and namespace. Journal data objects
//! `journal_data.<metadata_pool_id>.<image_id>.<n>` live in the journal pool
//! named by the header's `pool_id` (`-1` selects the metadata pool) and the
//! same namespace, reached through
//! [`RadosContextPair::for_pool_namespace`]. Appends are class
//! `journal`/`append` writes on the journal pool; data-object reads are raw
//! reads on the journal pool context, never on the image data pool. All
//! calls are synchronous and durable on `Ok`; cls errors pass through
//! unchanged.

use crate::image_api::{context_errno, journal_codec_errno, read_errno};
use crate::rados_context::RadosContextPair;
use rustyrbd::{
    JournalBackend, JournalGeometry, JournalObjectPosition, decode_journal_tag_set,
    journal_append_input, journal_client_commit_input, journal_client_list_input,
    journal_client_register_input, journal_create_input, journal_get_client_input,
    journal_get_tag_input, journal_set_active_set_input, journal_set_minimum_set_input,
    journal_tag_create_input, journal_tag_list_input,
};
use std::ffi::{CStr, CString, c_int};

const JOURNAL_CLASS: &CStr = c"journal";

/// Pinned journal tag-list page size.
const TAG_LIST_MAX_RETURN: u64 = 64;

/// Build the journal header object name (`journal.<image_id>`).
pub(crate) fn header_object_name(image_id: &[u8]) -> Result<CString, c_int> {
    let mut name = b"journal.".to_vec();
    name.extend_from_slice(image_id);
    CString::new(name).map_err(|_| -libc::EINVAL)
}

/// Build one journal data object name:
/// `journal_data.<metadata_pool_id>.<image_id>.<object_number>`. The name
/// always carries the METADATA pool id, whatever the journal pool is.
pub(crate) fn data_object_name(
    metadata_pool: i64,
    image_id: &[u8],
    object_number: u64,
) -> Result<CString, c_int> {
    let mut name = Vec::with_capacity(13 + 20 + image_id.len() + 20);
    name.extend_from_slice(b"journal_data.");
    name.extend_from_slice(metadata_pool.to_string().as_bytes());
    name.push(b'.');
    name.extend_from_slice(image_id);
    name.push(b'.');
    name.extend_from_slice(object_number.to_string().as_bytes());
    CString::new(name).map_err(|_| -libc::EINVAL)
}

/// The journal data pool: `-1` selects the metadata pool.
pub(crate) fn journal_pool(metadata_pool: i64, journal_pool_id: i64) -> i64 {
    if journal_pool_id < 0 {
        metadata_pool
    } else {
        journal_pool_id
    }
}

/// The owned RADOS journal backend: one context pair for the header object
/// in the metadata pool, one for the journal data pool, and the names.
pub(crate) struct RadosJournalBackend {
    header: RadosContextPair,
    journal: RadosContextPair,
    image_id: Vec<u8>,
    metadata_pool: i64,
    header_object: CString,
}

impl RadosJournalBackend {
    /// Open the image journal: duplicate the metadata context, read and
    /// validate the header geometry, and bind the journal data pool
    /// (`-1` = metadata pool) in the image namespace. `-ENOENT` when the
    /// header is absent.
    pub(crate) fn open(contexts: &RadosContextPair, image_id: &[u8]) -> Result<Self, c_int> {
        let header = contexts.duplicate_metadata_pair().map_err(context_errno)?;
        let header_object = header_object_name(image_id)?;
        let geometry = read_geometry(&header, &header_object)?;
        let (metadata_pool, namespace) = header.metadata_location();
        let journal = header
            .for_pool_namespace(journal_pool(metadata_pool, geometry.pool_id), namespace)
            .map_err(context_errno)?;
        Ok(Self {
            header,
            journal,
            image_id: image_id.to_vec(),
            metadata_pool,
            header_object,
        })
    }

    /// Execute one class write method on the journal header object
    /// (metadata pool), returning the raw status.
    pub(crate) fn class_write(&self, method: &CStr, input: &[u8]) -> c_int {
        self.header
            .class_write_exec_op(&self.header_object, JOURNAL_CLASS, method, input)
    }

    /// Append one record to splay 0 of the current active set (the pinned
    /// mirror promote/demote marker position), rolling the active set
    /// forward on `-EOVERFLOW` and following a concurrent `-ESTALE`
    /// advance. Returns the object number that received the record.
    pub(crate) fn append_active(&self, entry: &[u8]) -> Result<u64, c_int> {
        let geometry = self.get_geometry()?;
        let soft_max = 1u64 << geometry.order;
        let mut active_set = geometry.active_set;
        loop {
            let object_number = geometry
                .object_number(active_set, 0)
                .map_err(journal_codec_errno)?;
            match self.append(object_number, soft_max, entry) {
                Ok(()) => return Ok(object_number),
                Err(errno) if errno != -libc::EOVERFLOW => return Err(errno),
                Err(_) => {
                    let next = active_set.checked_add(1).ok_or(-libc::EOVERFLOW)?;
                    active_set = self.advance_active_set(next)?;
                    if active_set < next {
                        return Err(-libc::EIO);
                    }
                }
            }
        }
    }

    /// The journal data-object name of one object number.
    fn data_object(&self, object_number: u64) -> Result<CString, c_int> {
        data_object_name(self.metadata_pool, &self.image_id, object_number)
    }

    /// Move the active set forward after the recorder's soft-limit guard
    /// reports overflow. A concurrently completed advance may return
    /// `-ESTALE`; in that case follow the active set already committed by
    /// it.
    fn advance_active_set(&self, next: u64) -> Result<u64, c_int> {
        match self.set_active_set(next) {
            Ok(()) => Ok(next),
            Err(errno) if errno == -libc::ESTALE => Ok(self.get_geometry()?.active_set),
            Err(errno) => Err(errno),
        }
    }

    fn header_write(&self, method: &CStr, input: &[u8]) -> Result<(), i32> {
        let status =
            self.header
                .class_write_exec_op(&self.header_object, JOURNAL_CLASS, method, input);
        if status == 0 { Ok(()) } else { Err(status) }
    }
}

/// Read the five header geometry fields and validate them; a malformed
/// reply is `-EBADMSG`.
fn read_geometry(contexts: &RadosContextPair, object: &CStr) -> Result<JournalGeometry, c_int> {
    let header_reply = |method: &CStr| -> Result<Vec<u8>, c_int> {
        contexts
            .read_class_object_in(object, JOURNAL_CLASS, method, &[])
            .map_err(read_errno)
    };
    let order_reply = header_reply(c"get_order")?;
    let [order] = order_reply.as_slice() else {
        return Err(-libc::EBADMSG);
    };
    let splay_reply = header_reply(c"get_splay_width")?;
    let [splay_width] = splay_reply.as_slice() else {
        return Err(-libc::EBADMSG);
    };
    let pool_id = i64::from_le_bytes(
        header_reply(c"get_pool_id")?
            .as_slice()
            .try_into()
            .map_err(|_| -libc::EBADMSG)?,
    );
    let minimum_set = u64::from_le_bytes(
        header_reply(c"get_minimum_set")?
            .as_slice()
            .try_into()
            .map_err(|_| -libc::EBADMSG)?,
    );
    let active_set = u64::from_le_bytes(
        header_reply(c"get_active_set")?
            .as_slice()
            .try_into()
            .map_err(|_| -libc::EBADMSG)?,
    );
    let geometry = JournalGeometry {
        order: *order,
        splay_width: *splay_width,
        pool_id,
        minimum_set,
        active_set,
    };
    geometry.validate().map_err(|_| -libc::EBADMSG)?;
    Ok(geometry)
}

/// The newest tag of `tag_class`: its TID and raw TagData, paging the class
/// `tag_list` with a monotonic cursor. `-ENOENT` when the class lists no
/// tag.
pub(crate) fn newest_tag_of_class(
    backend: &RadosJournalBackend,
    tag_class: u64,
) -> Result<(u64, Vec<u8>), c_int> {
    let mut cursor = 0u64;
    let mut first_page = true;
    let mut newest = None;
    loop {
        let raw = backend.tag_list(cursor, TAG_LIST_MAX_RETURN, b"", Some(tag_class))?;
        let tags = decode_journal_tag_set(&raw).map_err(|error| {
            if error == denc::Error::NoSpace {
                -libc::ENOMEM
            } else {
                -libc::EBADMSG
            }
        })?;
        if tags.len() > TAG_LIST_MAX_RETURN as usize {
            return Err(-libc::EBADMSG);
        }
        if !(first_page || tags.iter().all(|tag| tag.tid > cursor))
            || !tags.windows(2).all(|pair| pair[0].tid < pair[1].tid)
        {
            return Err(-libc::EBADMSG);
        }
        first_page = false;
        if let Some(last) = tags.last() {
            cursor = last.tid;
            newest = Some((last.tid, last.data.to_vec()));
        }
        if tags.len() < TAG_LIST_MAX_RETURN as usize {
            return newest.ok_or(-libc::ENOENT);
        }
    }
}

impl JournalBackend for RadosJournalBackend {
    fn get_geometry(&self) -> Result<JournalGeometry, i32> {
        read_geometry(&self.header, &self.header_object)
    }

    fn get_client(&self, id: &[u8]) -> Result<Vec<u8>, i32> {
        let input = journal_get_client_input(id).map_err(journal_codec_errno)?;
        self.header
            .read_class_object_in(&self.header_object, JOURNAL_CLASS, c"get_client", &input)
            .map_err(read_errno)
    }

    fn client_list(&self, start_after: &[u8], max: u64) -> Result<Vec<u8>, i32> {
        let input = journal_client_list_input(start_after, max).map_err(journal_codec_errno)?;
        self.header
            .read_class_object_in(&self.header_object, JOURNAL_CLASS, c"client_list", &input)
            .map_err(read_errno)
    }

    fn client_register(&self, id: &[u8], data: &[u8]) -> Result<(), i32> {
        let input = journal_client_register_input(id, data).map_err(journal_codec_errno)?;
        self.header_write(c"client_register", &input)
    }

    fn client_commit(&self, id: &[u8], positions: &[JournalObjectPosition]) -> Result<(), i32> {
        let input = journal_client_commit_input(id, positions).map_err(journal_codec_errno)?;
        self.header_write(c"client_commit", &input)
    }

    fn tag_list(
        &self,
        start_after: u64,
        max: u64,
        client_id: &[u8],
        tag_class: Option<u64>,
    ) -> Result<Vec<u8>, i32> {
        let input = journal_tag_list_input(start_after, max, client_id, tag_class)
            .map_err(journal_codec_errno)?;
        self.header
            .read_class_object_in(&self.header_object, JOURNAL_CLASS, c"tag_list", &input)
            .map_err(read_errno)
    }

    fn get_tag(&self, tid: u64) -> Result<Vec<u8>, i32> {
        let input = journal_get_tag_input(tid);
        self.header
            .read_class_object_in(&self.header_object, JOURNAL_CLASS, c"get_tag", &input)
            .map_err(read_errno)
    }

    fn tag_create(&self, tid: u64, tag_class: u64, data: &[u8]) -> Result<(), i32> {
        let input = journal_tag_create_input(tid, tag_class, data).map_err(journal_codec_errno)?;
        self.header_write(c"tag_create", &input)
    }

    fn get_next_tag_tid(&self) -> Result<u64, i32> {
        let reply = self
            .header
            .read_class_object_in(&self.header_object, JOURNAL_CLASS, c"get_next_tag_tid", &[])
            .map_err(read_errno)?;
        let reply = reply.as_slice();
        if reply.len() != 8 {
            return Err(-libc::EIO);
        }
        Ok(u64::from_le_bytes(
            reply.try_into().map_err(|_| -libc::EIO)?,
        ))
    }

    fn set_active_set(&self, set: u64) -> Result<(), i32> {
        let input = journal_set_active_set_input(set);
        self.header_write(c"set_active_set", &input)
    }

    fn set_minimum_set(&self, set: u64) -> Result<(), i32> {
        let input = journal_set_minimum_set_input(set);
        self.header_write(c"set_minimum_set", &input)
    }

    fn append(&self, object_number: u64, soft_max: u64, bytes: &[u8]) -> Result<(), i32> {
        let name = self.data_object(object_number)?;
        let input = journal_append_input(soft_max, bytes).map_err(journal_codec_errno)?;
        let status = self
            .journal
            .class_write_exec_op_data(&name, JOURNAL_CLASS, c"append", &input);
        if status == 0 { Ok(()) } else { Err(status) }
    }

    fn read_object(&self, object_number: u64, offset: u64, buf: &mut [u8]) -> Result<usize, i32> {
        let name = self.data_object(object_number)?;
        self.journal.read_data_object_at(&name, buf, offset)
    }

    fn remove_object(&self, object_number: u64) -> Result<(), i32> {
        let name = self.data_object(object_number)?;
        let status = self.journal.remove_data_object_raw(&name);
        if status == 0 { Ok(()) } else { Err(status) }
    }

    fn create(&self, order: u8, splay_width: u8, pool_id: i64) -> Result<(), i32> {
        let input = journal_create_input(order, splay_width, pool_id);
        self.header_write(c"create", &input)
    }

    fn remove_header(&self) -> Result<(), i32> {
        let status = self.header.remove_pool_object_raw(&self.header_object);
        if status == 0 { Ok(()) } else { Err(status) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_object_name_uses_the_image_id() {
        assert_eq!(
            header_object_name(b"b693f42c9d74").unwrap().to_bytes(),
            b"journal.b693f42c9d74"
        );
        assert_eq!(header_object_name(b"").unwrap().to_bytes(), b"journal.");
        assert_eq!(header_object_name(b"a\0b"), Err(-libc::EINVAL));
    }

    #[test]
    fn data_object_name_carries_the_metadata_pool_id() {
        assert_eq!(
            data_object_name(7, b"b693f42c9d74", 9).unwrap().to_bytes(),
            b"journal_data.7.b693f42c9d74.9"
        );
        // The name carries the METADATA pool id even when the journal pool
        // is the metadata pool itself (-1).
        assert_eq!(
            data_object_name(-1, b"b693f42c9d74", 0).unwrap().to_bytes(),
            b"journal_data.-1.b693f42c9d74.0"
        );
        assert_eq!(
            data_object_name(7, b"b693f42c9d74", 4294967296)
                .unwrap()
                .to_bytes(),
            b"journal_data.7.b693f42c9d74.4294967296"
        );
    }

    #[test]
    fn journal_pool_selection_resolves_minus_one_to_the_metadata_pool() {
        // -1 = metadata pool; a positive id selects the journal pool even
        // when it differs from the metadata (and image data) pool.
        assert_eq!(journal_pool(5, -1), 5);
        assert_eq!(journal_pool(5, 9), 9);
        assert_eq!(journal_pool(5, 5), 5);
    }

    #[test]
    fn append_input_is_the_shared_cls_append_encoding() {
        // The backend must pass the rustyrbd encoder's cls `append` input:
        // soft maximum (u64 LE, 1 << order) then the record bufferlist.
        let entry = [0x93u8, 0x97, 0x58, 0x53, 0x26, 0x59, 0x41, 0x31];
        let input = journal_append_input(1u64 << 24, &entry).unwrap();
        assert_eq!(
            input,
            [
                (1u64 << 24).to_le_bytes().as_slice(),
                (entry.len() as u32).to_le_bytes().as_slice(),
                entry.as_slice(),
            ]
            .concat()
        );
    }
}

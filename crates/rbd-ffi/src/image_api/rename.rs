// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Image rename through the loaded librados ABI: the directory-backed v2 move
//! and the format-1 header/directory move of doc/spec/rustyrbd/
//! ffi-format1-image.md, "Rename (`rbd_rename`)" steps 1-10.

use super::{context_errno, read_errno, write::open_with_pairs};
use crate::rados_context::{ClassReadError, RadosContextPair, legacy_directory::LegacyDirectoryIo};
use rustyrados::diag;
use std::ffi::{CStr, CString, c_char, c_int, c_void};

/// Step 2 of a format-1 rename: an occupied destination is `-EEXIST`. The
/// pinned order probes `<dst>.rbd` first and `rbd_id.<dst>` second; only the
/// precedence of other stat errors differs from the format-2 path
/// ([ffi-rename.md](../../../doc/spec/rustyrbd/ffi-rename.md) "Deviations").
fn destination_check(
    legacy_present: impl FnOnce() -> Result<bool, c_int>,
    id_present: impl FnOnce() -> Result<bool, c_int>,
) -> Result<(), c_int> {
    if legacy_present()? {
        return Err(-libc::EEXIST);
    }
    if id_present()? {
        return Err(-libc::EEXIST);
    }
    Ok(())
}

/// The persistent steps of a format-1 rename, steps 3-10. [`LegacyRenameTarget`]
/// implements them against the cluster; the tests use an in-memory provider.
trait LegacyRenameIo {
    /// Step 3: refresh the source header (the format-1 open). A malformed,
    /// truncated or migration-marker header fails here with the open errno.
    fn observe_source(&mut self) -> Result<(), c_int>;
    /// The cached source name of step 3 and the name the header carries.
    fn source_name(&self) -> &[u8];
    /// The requested destination name.
    fn destination_name(&self) -> &[u8];
    /// Step 5: all bytes of `<src>.rbd`.
    fn read_source_header(&mut self) -> Result<Vec<u8>, c_int>;
    /// Step 6: exclusive create + write-full of `<dst>.rbd`, one op.
    fn create_destination_header(&mut self, data: &[u8]) -> c_int;
    /// Step 7: TMAPUP `'s' dst`, `'r' src` on `rbd_directory`.
    fn update_directory(&mut self) -> c_int;
    /// Step 9: remove `<src>.rbd`; every result is ignored.
    fn remove_source_header(&mut self) -> c_int;
    /// D1: best-effort removal of the `<dst>.rbd` step 6 created.
    fn remove_destination_header(&mut self) -> c_int;
    /// Step 10: the header-update notification on `<dst>.rbd`.
    fn notify_destination(&mut self) -> c_int;
}

/// Whether a step-7 TMAPUP error is a definite OSD reply, i.e. the object was
/// rejected without a write. Anything else (a timeout or a transport error
/// such as `-EIO`) leaves the commit unknown; D1 must then keep the duplicate
/// header, because removing it after a committed TMAPUP would leave the
/// destination name without a header.
fn definite_directory_error(status: c_int) -> bool {
    [
        -libc::ENOENT,
        -libc::EINVAL,
        -libc::EEXIST,
        -libc::EOPNOTSUPP,
        -libc::EPERM,
        -libc::EDQUOT,
        -libc::ENOSPC,
    ]
    .contains(&status)
}

/// Steps 3-10 of a format-1 rename.
///
/// Own deviations from the pinned reference (both recorded in
/// ffi-format1-image.md, "WP-5 S7 implementation note"):
/// - The stock continuation drops the storage result, so a failure in steps
///   5-7 is reported as the watch/notify result. This returns the first error
///   of steps 5-7 (adr/0256) and still runs step 10.
/// - D1: a definite step-7 error removes the `<dst>.rbd` this call created in
///   step 6, best effort. An uncertain result keeps it (see
///   [`definite_directory_error`]).
/// - Step 4 is a no-op and step 10 only notifies: this call opens no writable
///   handle (S4 is not merged), so it owns no watch to unregister or re-point.
fn rename_legacy_image(io: &mut impl LegacyRenameIo) -> c_int {
    // Step 3: refresh, then the cached-name guard. The guard keeps the step-7
    // stream from setting and removing the same key, which would delete the
    // entry; step 2 already refuses an occupied destination with -EEXIST.
    if let Err(status) = io.observe_source() {
        return status;
    }
    if io.source_name() == io.destination_name() {
        return -libc::EEXIST;
    }
    // Steps 5-7: the first error stops the persistent sequence and is the
    // result unless step 10 fails after a successful move.
    let storage = (|| -> Result<(), c_int> {
        // Step 5: the header bytes are copied verbatim, so the block prefix,
        // the size and the whole snapshot array move with the name.
        let data = io.read_source_header()?;
        // Step 6: one exclusive create + write-full op. `-EEXIST` means
        // another name allocation won the race and is not ours to clean up.
        let status = io.create_destination_header(&data);
        if status != 0 {
            return Err(status);
        }
        // Step 7: one atomic TMAPUP. A definite error leaves both headers
        // with the same prefix; remove the one this call created (D1).
        let status = io.update_directory();
        if status != 0 {
            if definite_directory_error(status) {
                let cleanup = io.remove_destination_header();
                if cleanup != 0 && cleanup != -libc::ENOENT {
                    diag!(
                        "WARNING format1 rename: removing the created destination header failed ({cleanup})"
                    );
                }
            }
            return Err(status);
        }
        Ok(())
    })();
    if storage.is_ok() {
        // Step 8 is the in-memory cached name; this call owns no handle.
        // Step 9: every error is ignored - the name already moved.
        io.remove_source_header();
    }
    // Step 10: the destination header is the current header object. No watch
    // registration exists to gate the notification; timeout and absence of
    // the header count as success in the shared helper.
    let notify = io.notify_destination();
    storage.err().unwrap_or(notify)
}

/// A format-1 image name in one image ioctx: `<src>.rbd`, `<dst>.rbd` and the
/// legacy directory entry, all in the image's pool and namespace.
struct LegacyRenameTarget<'a> {
    contexts: &'a mut RadosContextPair,
    source: &'a [u8],
    destination: &'a [u8],
    source_header: CString,
    destination_header: CString,
}

impl<'a> LegacyRenameTarget<'a> {
    fn new(
        contexts: &'a mut RadosContextPair,
        source: &'a [u8],
        destination: &'a [u8],
    ) -> Result<Self, c_int> {
        let header =
            |name: &[u8]| CString::new([name, b".rbd"].concat()).map_err(|_| -libc::EINVAL);
        Ok(Self {
            contexts,
            source,
            destination,
            source_header: header(source)?,
            destination_header: header(destination)?,
        })
    }
}

impl LegacyRenameIo for LegacyRenameTarget<'_> {
    fn observe_source(&mut self) -> Result<(), c_int> {
        let legacy = self
            .contexts
            .observe_legacy_head(self.source)
            .map_err(super::legacy_errno)?;
        // Only the abort revert may write a marker header.
        legacy.writable_admission()
    }

    fn source_name(&self) -> &[u8] {
        self.source
    }

    fn destination_name(&self) -> &[u8] {
        self.destination
    }

    fn read_source_header(&mut self) -> Result<Vec<u8>, c_int> {
        self.contexts
            .read_pool_object(&self.source_header)?
            .ok_or(-libc::ENOENT)
    }

    fn create_destination_header(&mut self, data: &[u8]) -> c_int {
        self.contexts
            .create_metadata_object_exclusive(&self.destination_header, data)
    }

    fn update_directory(&mut self) -> c_int {
        match rustyrbd::encode_tmap_set_and_remove(self.destination, self.source) {
            Ok(commands) => LegacyDirectoryIo::tmap_update(self.contexts, &commands),
            Err(_) => -libc::EINVAL,
        }
    }

    fn remove_source_header(&mut self) -> c_int {
        self.contexts.remove_pool_object_raw(&self.source_header)
    }

    fn remove_destination_header(&mut self) -> c_int {
        self.contexts
            .remove_pool_object_raw(&self.destination_header)
    }

    fn notify_destination(&mut self) -> c_int {
        self.contexts
            .notify_committed_image_object(&self.destination_header)
    }
}

/// Step 2 for a format-1 destination: `<dst>.rbd`, then `rbd_id.<dst>`.
fn legacy_destination_taken(contexts: &RadosContextPair, destination: &CStr) -> Result<(), c_int> {
    let id_object = CString::new([b"rbd_id.".as_slice(), destination.to_bytes()].concat())
        .map_err(|_| -libc::EINVAL)?;
    destination_check(
        || super::trash_write::legacy_header_present(contexts, destination),
        || match contexts.metadata_object_exists(&id_object) {
            0 => Ok(true),
            status if status == -libc::ENOENT => Ok(false),
            status => Err(status),
        },
    )
}

/// Steps 2-10 of a format-1 rename against the cluster.
fn rename_legacy(contexts: &mut RadosContextPair, source: &[u8], destination: &[u8]) -> c_int {
    let Ok(destination_name) = CString::new(destination) else {
        return -libc::EINVAL;
    };
    if let Err(status) = legacy_destination_taken(contexts, &destination_name) {
        return status;
    }
    match LegacyRenameTarget::new(contexts, source, destination) {
        Ok(mut target) => rename_legacy_image(&mut target),
        Err(status) => status,
    }
}

unsafe fn rename(io: *mut c_void, srcname: *const c_char, destname: *const c_char) -> c_int {
    if io.is_null() || srcname.is_null() || destname.is_null() {
        return -libc::EINVAL;
    }
    let source = unsafe { CStr::from_ptr(srcname) };
    let destination = unsafe { CStr::from_ptr(destname) };
    if source.to_bytes().is_empty() || destination.to_bytes().is_empty() {
        return -libc::EINVAL;
    }
    let mut contexts = match unsafe { RadosContextPair::duplicate_from(io) } {
        Ok(contexts) => contexts,
        Err(error) => return context_errno(error),
    };
    // Format detection of the addendum's open: the directory identity wins;
    // only its absence probes the format-1 `<src>.rbd` header.
    match contexts.image_directory_id(source) {
        Ok(_) => {}
        Err(status) if status == -libc::ENOENT => {
            return match super::trash_write::legacy_header_present(&contexts, source) {
                Ok(true) => rename_legacy(&mut contexts, source.to_bytes(), destination.to_bytes()),
                Ok(false) => -libc::ENOENT,
                Err(status) => status,
            };
        }
        Err(status) => return status,
    }
    let reader_contexts = match unsafe { RadosContextPair::duplicate_from(io) } {
        Ok(contexts) => contexts,
        Err(error) => return context_errno(error),
    };
    let mut handle = match open_with_pairs(
        contexts,
        Some(reader_contexts),
        source.to_bytes(),
        None,
        false,
    ) {
        Ok(handle) => handle,
        Err(status) => return status,
    };
    match handle._contexts.observe_image_id(destination.to_bytes()) {
        Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => {
            let mut legacy = destination.to_bytes().to_vec();
            legacy.extend_from_slice(b".rbd");
            let legacy = match CString::new(legacy) {
                Ok(legacy) => legacy,
                Err(_) => return -libc::EINVAL,
            };
            match handle._contexts.metadata_object_exists(&legacy) {
                0 => return -libc::EEXIST,
                status if status == -libc::ENOENT => {}
                status => return status,
            }
        }
        Err(error) => return read_errno(error),
        Ok(_) => return -libc::EEXIST,
    }
    let destination = destination.to_bytes();
    super::drive_forwardable_admin(
        &handle,
        |activity| activity.reserve_snapshot_metadata_write(),
        |writer| {
            writer.refresh()?;
            // The destination-exists `-EEXIST` above precedes this
            // async-request gate (gate table `rbd_rename`).
            writer.refuse_read_only()
        },
        || Ok(()),
        super::AdminForwardSpec {
            operation: Some(&rustyrbd::AdminOperation::ImageRename { destination }),
            label: "image rename",
            admission: super::AdminOp::ImageRename,
            forward_if_features: 0,
            rebuild: false,
            disabled_journal_policy: false,
        },
        |_, _| {},
        |writer, _turn| match writer
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .commit_local_image_rename(destination)
        {
            status if status == -crate::ERESTART => super::AdminLocal::Restart,
            status => super::AdminLocal::Settled(status),
        },
    )
}

/// Rename one image, moving its header and directory entry (format 1) or its
/// ID object and directory entry (format 2).
/// # Safety
/// `io` is a live ioctx and both names are NUL-terminated.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn rbd_rename(
    io: *mut c_void,
    srcname: *const c_char,
    destname: *const c_char,
) -> c_int {
    unsafe { rename(io, srcname, destname) }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rados_context::legacy_directory::fake::FakeDirectory;
    use std::ptr;

    #[test]
    fn rename_rejects_missing_arguments() {
        assert_eq!(
            unsafe { rbd_rename(ptr::null_mut(), c"src".as_ptr(), c"dest".as_ptr()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_rename(ptr::null_mut(), ptr::null(), c"dest".as_ptr()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_rename(ptr::null_mut(), c"src".as_ptr(), ptr::null()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_rename(ptr::null_mut(), c"".as_ptr(), c"dest".as_ptr()) },
            -libc::EINVAL
        );
        assert_eq!(
            unsafe { rbd_rename(ptr::null_mut(), c"src".as_ptr(), c"".as_ptr()) },
            -libc::EINVAL
        );
    }

    #[test]
    fn a_destination_with_a_legacy_header_or_an_id_object_is_eexist() {
        let order = std::cell::RefCell::new(Vec::new());
        let check = |legacy: Result<bool, c_int>, id: Result<bool, c_int>| {
            destination_check(
                || {
                    order.borrow_mut().push("legacy");
                    legacy
                },
                || {
                    order.borrow_mut().push("id");
                    id
                },
            )
        };
        // The legacy probe runs first and short-circuits the ID probe.
        assert_eq!(check(Ok(true), Ok(false)), Err(-libc::EEXIST));
        assert_eq!(*order.borrow(), ["legacy"]);
        order.borrow_mut().clear();
        // Only an absent legacy header reaches the ID probe.
        assert_eq!(check(Ok(false), Ok(true)), Err(-libc::EEXIST));
        assert_eq!(*order.borrow(), ["legacy", "id"]);
        order.borrow_mut().clear();
        assert_eq!(check(Ok(false), Ok(false)), Ok(()));
        assert_eq!(*order.borrow(), ["legacy", "id"]);
        order.borrow_mut().clear();
        // A stat error is returned without consulting the second probe.
        assert_eq!(check(Err(-libc::EIO), Ok(true)), Err(-libc::EIO));
        assert_eq!(*order.borrow(), ["legacy"]);
        order.borrow_mut().clear();
        assert_eq!(check(Ok(false), Err(-libc::EPERM)), Err(-libc::EPERM));
        assert_eq!(*order.borrow(), ["legacy", "id"]);
    }

    /// In-memory format-1 rename provider: the `rbd_directory` TMAP, the two
    /// header objects and one-shot failures per step.
    struct FakeLegacyRename {
        directory: FakeDirectory,
        source: Vec<u8>,
        destination: Vec<u8>,
        source_header: Option<Vec<u8>>,
        destination_header: Option<Vec<u8>>,
        observe_status: Option<c_int>,
        read_status: Option<c_int>,
        create_status: Option<c_int>,
        directory_status: Option<c_int>,
        remove_source_status: Option<c_int>,
        cleanup_status: Option<c_int>,
        notify_status: Option<c_int>,
        events: Vec<&'static str>,
    }

    impl FakeLegacyRename {
        fn new() -> Self {
            let mut directory = FakeDirectory::default();
            assert_eq!(
                directory.tmap_update(&rustyrbd::encode_tmap_set(b"img").unwrap()),
                0
            );
            Self {
                directory,
                source: b"img".to_vec(),
                destination: b"renamed".to_vec(),
                source_header: Some(b"header bytes".to_vec()),
                destination_header: None,
                observe_status: None,
                read_status: None,
                create_status: None,
                directory_status: None,
                remove_source_status: None,
                cleanup_status: None,
                notify_status: None,
                events: Vec::new(),
            }
        }

        fn directory_names(&self) -> Vec<Vec<u8>> {
            self.directory.names()
        }
    }

    impl LegacyRenameIo for FakeLegacyRename {
        fn observe_source(&mut self) -> Result<(), c_int> {
            self.events.push("observe");
            match self.observe_status.take() {
                Some(status) => Err(status),
                None => Ok(()),
            }
        }

        fn source_name(&self) -> &[u8] {
            &self.source
        }

        fn destination_name(&self) -> &[u8] {
            &self.destination
        }

        fn read_source_header(&mut self) -> Result<Vec<u8>, c_int> {
            self.events.push("read");
            match self.read_status.take() {
                Some(status) => Err(status),
                None => self.source_header.clone().ok_or(-libc::ENOENT),
            }
        }

        fn create_destination_header(&mut self, data: &[u8]) -> c_int {
            self.events.push("create");
            match self.create_status.take() {
                Some(status) => status,
                None => {
                    self.destination_header = Some(data.to_vec());
                    0
                }
            }
        }

        fn update_directory(&mut self) -> c_int {
            self.events.push("directory");
            if let Some(status) = self.directory_status.take() {
                return status;
            }
            LegacyDirectoryIo::tmap_update(
                &mut self.directory,
                &rustyrbd::encode_tmap_set_and_remove(&self.destination, &self.source).unwrap(),
            )
        }

        fn remove_source_header(&mut self) -> c_int {
            self.events.push("remove-source");
            self.source_header = None;
            self.remove_source_status.take().unwrap_or(0)
        }

        fn remove_destination_header(&mut self) -> c_int {
            self.events.push("cleanup");
            match self.cleanup_status.take() {
                Some(status) => status,
                None => {
                    self.destination_header = None;
                    0
                }
            }
        }

        fn notify_destination(&mut self) -> c_int {
            self.events.push("notify");
            self.notify_status.take().unwrap_or(0)
        }
    }

    #[test]
    fn a_rename_moves_the_directory_entry_and_the_header_bytes_verbatim() {
        let mut io = FakeLegacyRename::new();
        // The copied header keeps a snapshot array: the whole object moves.
        io.source_header = Some(b"header\x00snapshot tail".to_vec());
        assert_eq!(rename_legacy_image(&mut io), 0);
        assert_eq!(
            io.events,
            [
                "observe",
                "read",
                "create",
                "directory",
                "remove-source",
                "notify"
            ]
        );
        assert_eq!(io.directory_names(), vec![b"renamed".to_vec()]);
        assert!(io.source_header.is_none());
        assert_eq!(
            io.destination_header.as_deref(),
            Some(b"header\x00snapshot tail".as_slice())
        );
    }

    #[test]
    fn a_read_failure_of_step_5_leaves_every_object_unchanged() {
        let mut io = FakeLegacyRename::new();
        io.read_status = Some(-libc::EIO);
        assert_eq!(rename_legacy_image(&mut io), -libc::EIO);
        assert_eq!(io.events, ["observe", "read", "notify"]);
        assert_eq!(io.directory_names(), vec![b"img".to_vec()]);
        assert!(io.destination_header.is_none());
        assert!(io.source_header.is_some());
    }

    #[test]
    fn a_create_failure_of_step_6_keeps_the_source_name() {
        let mut io = FakeLegacyRename::new();
        io.create_status = Some(-libc::EEXIST);
        assert_eq!(rename_legacy_image(&mut io), -libc::EEXIST);
        // The existing destination header is not ours, so D1 never runs.
        assert_eq!(io.events, ["observe", "read", "create", "notify"]);
        assert_eq!(io.directory_names(), vec![b"img".to_vec()]);
        assert!(io.destination_header.is_none());
        assert!(io.source_header.is_some());
    }

    #[test]
    fn a_definite_directory_failure_of_step_7_removes_the_created_destination_header() {
        let mut io = FakeLegacyRename::new();
        io.directory_status = Some(-libc::ENOENT);
        assert_eq!(rename_legacy_image(&mut io), -libc::ENOENT);
        assert_eq!(
            io.events,
            [
                "observe",
                "read",
                "create",
                "directory",
                "cleanup",
                "notify"
            ]
        );
        assert_eq!(io.directory_names(), vec![b"img".to_vec()]);
        assert!(io.destination_header.is_none(), "D1 removed the duplicate");
        assert!(io.source_header.is_some());
    }

    #[test]
    fn an_uncertain_directory_failure_keeps_both_headers() {
        // A timeout or a transport error is not an OSD reply: the TMAPUP may
        // have committed, so D1 must not remove the destination header.
        for status in [-libc::ETIMEDOUT, -libc::EIO] {
            let mut io = FakeLegacyRename::new();
            io.directory_status = Some(status);
            assert_eq!(rename_legacy_image(&mut io), status);
            // Crash state after step 6: both headers, only the source in the
            // directory.
            assert_eq!(
                io.events,
                ["observe", "read", "create", "directory", "notify"]
            );
            assert_eq!(io.directory_names(), vec![b"img".to_vec()]);
            assert!(io.destination_header.is_some());
            assert!(io.source_header.is_some());
        }
    }

    #[test]
    fn a_failed_d1_cleanup_still_returns_the_step_7_error() {
        let mut io = FakeLegacyRename::new();
        io.directory_status = Some(-libc::ENOENT);
        io.cleanup_status = Some(-libc::EPERM);
        assert_eq!(rename_legacy_image(&mut io), -libc::ENOENT);
        // The cleanup failure only prints a WARNING; the duplicate stays.
        assert_eq!(
            io.events,
            [
                "observe",
                "read",
                "create",
                "directory",
                "cleanup",
                "notify"
            ]
        );
        assert_eq!(io.directory_names(), vec![b"img".to_vec()]);
        assert!(io.destination_header.is_some());
    }

    #[test]
    fn a_removal_failure_of_step_9_is_ignored_and_leaves_the_stale_header() {
        let mut io = FakeLegacyRename::new();
        io.remove_source_status = Some(-libc::EIO);
        assert_eq!(rename_legacy_image(&mut io), 0);
        // Crash state after step 7: the name moved, the stale header remains.
        assert_eq!(
            io.events,
            [
                "observe",
                "read",
                "create",
                "directory",
                "remove-source",
                "notify"
            ]
        );
        assert_eq!(io.directory_names(), vec![b"renamed".to_vec()]);
        assert!(io.destination_header.is_some());
    }

    #[test]
    fn the_first_storage_error_is_returned_instead_of_the_notify_result() {
        let mut io = FakeLegacyRename::new();
        io.create_status = Some(-libc::ENOSPC);
        io.notify_status = Some(-libc::EIO);
        // Stock would report the notify result here; own reports step 6.
        assert_eq!(rename_legacy_image(&mut io), -libc::ENOSPC);
        assert_eq!(io.events, ["observe", "read", "create", "notify"]);
    }

    #[test]
    fn a_notify_failure_after_a_committed_move_is_the_result() {
        let mut io = FakeLegacyRename::new();
        io.notify_status = Some(-libc::EIO);
        assert_eq!(rename_legacy_image(&mut io), -libc::EIO);
        assert_eq!(io.directory_names(), vec![b"renamed".to_vec()]);
        assert!(io.source_header.is_none());
    }

    #[test]
    fn the_cached_name_equal_to_the_destination_is_eexist_and_mutates_nothing() {
        let mut io = FakeLegacyRename::new();
        io.destination = b"img".to_vec();
        assert_eq!(rename_legacy_image(&mut io), -libc::EEXIST);
        assert_eq!(io.events, ["observe"]);
        assert_eq!(io.directory_names(), vec![b"img".to_vec()]);
        assert!(io.source_header.is_some());
    }

    #[test]
    fn a_source_refresh_failure_returns_the_open_errno_before_any_mutation() {
        // A migration-marker header opens -EOPNOTSUPP; a truncated one -EIO.
        for status in [-libc::EOPNOTSUPP, -libc::EIO, -libc::ENOENT] {
            let mut io = FakeLegacyRename::new();
            io.observe_status = Some(status);
            assert_eq!(rename_legacy_image(&mut io), status);
            assert_eq!(io.events, ["observe"]);
            assert_eq!(io.directory_names(), vec![b"img".to_vec()]);
            assert!(io.destination_header.is_none());
            assert!(io.source_header.is_some());
        }
    }
}

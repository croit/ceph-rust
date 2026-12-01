// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Native fake-provider tests for the parent getters and overlap of a live
//! migration destination (WP-4 A).

#[cfg(all(feature = "experimental-open", feature = "experimental-write"))]
mod tests {
    use super::super::{ContextOwner, RadosContextPair, Symbols, class_read::ReadFns};
    use crate::image_api::ImageHandle;
    use std::{
        cell::RefCell,
        ffi::{c_char, c_void},
        ptr,
        sync::atomic::{AtomicUsize, Ordering},
    };

    const DEST_ID: &[u8] = b"dest1";
    const SRC_ID: &[u8] = b"src1";
    const SIZE: u64 = 8192;
    const DEST_FEATURES: u64 = 1 | (1 << 9); // LAYERING | MIGRATING
    const SRC_FEATURES: u64 = 1; // LAYERING

    static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
    static FREES: AtomicUsize = AtomicUsize::new(0);

    #[derive(Clone, Default)]
    struct State {
        /// The destination migration spec uses a non-native import source.
        non_native_import: bool,
        /// The destination snap-context IDs, newest first.
        dest_snap_ids: Vec<u64>,
        /// The destination migration spec state.
        dest_state: u8,
    }

    impl State {
        fn prepared() -> Self {
            Self {
                dest_state: 2, // PREPARED
                ..Default::default()
            }
        }
    }

    thread_local! {
        static STATE: RefCell<State> = RefCell::new(State::default());
    }

    struct FakeCall {
        class: Vec<u8>,
        method: Vec<u8>,
        input: Vec<u8>,
        output: *mut c_char,
        capacity: usize,
        used: *mut usize,
        rval: *mut i32,
        allocated: bool,
    }

    unsafe extern "C" fn create() -> *mut std::ffi::c_void {
        Box::into_raw(Box::new(Vec::<FakeCall>::new())).cast()
    }
    unsafe extern "C" fn release(handle: *mut std::ffi::c_void) {
        unsafe { drop(Box::from_raw(handle.cast::<Vec<FakeCall>>())) };
    }
    unsafe extern "C" fn exec_user_buf(
        handle: *mut std::ffi::c_void,
        class: *const c_char,
        method: *const c_char,
        input: *const c_char,
        length: usize,
        output: *mut c_char,
        capacity: usize,
        used: *mut usize,
        rval: *mut i32,
    ) {
        let input = if length == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(input.cast(), length) }
        };
        unsafe { &mut *handle.cast::<Vec<FakeCall>>() }.push(FakeCall {
            class: unsafe { std::ffi::CStr::from_ptr(class) }
                .to_bytes()
                .to_vec(),
            method: unsafe { std::ffi::CStr::from_ptr(method) }
                .to_bytes()
                .to_vec(),
            input: input.to_vec(),
            output,
            capacity,
            used,
            rval,
            allocated: false,
        });
    }
    unsafe extern "C" fn exec_allocated(
        handle: *mut std::ffi::c_void,
        class: *const c_char,
        method: *const c_char,
        input: *const c_char,
        length: usize,
        output: *mut *mut c_char,
        used: *mut usize,
        rval: *mut i32,
    ) {
        unsafe {
            exec_user_buf(
                handle,
                class,
                method,
                input,
                length,
                output.cast(),
                usize::MAX,
                used,
                rval,
            );
        }
        unsafe { &mut *handle.cast::<Vec<FakeCall>>() }
            .last_mut()
            .unwrap()
            .allocated = true;
    }
    unsafe extern "C" fn buffer_free(pointer: *mut c_char) {
        unsafe { libc::free(pointer.cast()) };
        FREES.fetch_add(1, Ordering::SeqCst);
    }

    fn envelope(body: &[u8]) -> Vec<u8> {
        let mut value = vec![1, 1];
        value.extend_from_slice(&(body.len() as u32).to_le_bytes());
        value.extend_from_slice(body);
        value
    }

    fn absent_parent() -> Vec<u8> {
        let mut parent = (-1i64).to_le_bytes().to_vec();
        parent.extend_from_slice(&0u32.to_le_bytes());
        parent.extend_from_slice(&0u32.to_le_bytes());
        parent.extend_from_slice(&opwire::NOSNAP.to_le_bytes());
        parent
    }

    fn absent_group() -> Vec<u8> {
        let mut group = (-1i64).to_le_bytes().to_vec();
        group.extend_from_slice(&0u32.to_le_bytes());
        group
    }

    /// A valid user-namespace SnapshotInfo dencoder with the given ID and size.
    fn snapshot_info(id: u64, size: u64) -> Vec<u8> {
        let mut bytes =
            include_bytes!("../../../../testdata/cls/dencoder/SnapshotInfo/1.bin").to_vec();
        bytes[6..14].copy_from_slice(&id.to_le_bytes());
        bytes[33..41].copy_from_slice(&size.to_le_bytes());
        bytes
    }

    fn header_outputs(features: u64, prefix: &[u8]) -> [Vec<u8>; 4] {
        let mut size = vec![22];
        size.extend_from_slice(&SIZE.to_le_bytes());
        let mut feats = features.to_le_bytes().to_vec();
        feats.extend_from_slice(&0u64.to_le_bytes());
        let mut prefix_out = (prefix.len() as u32).to_le_bytes().to_vec();
        prefix_out.extend_from_slice(prefix);
        [size, feats, prefix_out, (-1i64).to_le_bytes().to_vec()]
    }

    fn refresh_outputs(snap_ids: &[u64], parent: &[u8], parent_overlap: &[u8]) -> Vec<Vec<u8>> {
        // The sequence must be >= the greatest ID (strictly descending IDs).
        let sequence = snap_ids.iter().copied().max().unwrap_or(0);
        let mut snapcontext = sequence.to_le_bytes().to_vec();
        snapcontext.extend_from_slice(&(snap_ids.len() as u32).to_le_bytes());
        for id in snap_ids {
            snapcontext.extend_from_slice(&id.to_le_bytes());
        }
        vec![
            0u64.to_le_bytes().to_vec(),
            snapcontext,
            envelope(parent),
            if parent_overlap.is_empty() {
                vec![0]
            } else {
                parent_overlap.to_vec()
            },
            envelope(&absent_group()),
        ]
    }

    fn timestamp_outputs() -> Vec<Vec<u8>> {
        [11u32, 12, 13]
            .into_iter()
            .map(|second| {
                let mut bytes = second.to_le_bytes().to_vec();
                bytes.extend_from_slice(&345u32.to_le_bytes());
                bytes
            })
            .collect()
    }

    fn spec_bytes(
        header_type: u8,
        state: u8,
        pool_id: i64,
        image_name: &[u8],
        image_id: &[u8],
        snap_seqs: &[(u64, u64)],
        source_spec: Vec<u8>,
    ) -> Vec<u8> {
        use crate::image_api::migration::{
            MIRROR_IMAGE_MODE_JOURNAL, MigrationSpec, enc_migration_spec,
        };
        let spec = MigrationSpec {
            header_type,
            pool_id,
            pool_namespace: b"ns".to_vec(),
            image_name: image_name.to_vec(),
            image_id: image_id.to_vec(),
            snap_seqs: snap_seqs.to_vec(),
            overlap: 4096,
            flatten: false,
            mirroring: false,
            state,
            state_description: Vec::new(),
            mirror_image_mode: MIRROR_IMAGE_MODE_JOURNAL,
            source_spec,
        };
        enc_migration_spec(&spec).unwrap()
    }

    fn non_native_source_spec() -> Vec<u8> {
        // A real `raw` codec source: the view reopens the persisted spec, so
        // the fixture must be a valid file-backed spec (spec
        // migration-source-raw-qcow-file).
        static FILE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
        let path = FILE.get_or_init(|| {
            let path = std::env::temp_dir()
                .join(format!("rbd-migration-parent-{}.img", std::process::id()));
            std::fs::write(&path, vec![0x41u8; SIZE as usize]).expect("raw source file");
            path.to_string_lossy().into_owned()
        });
        format!(r#"{{"type":"raw","stream":{{"type":"file","file_path":"{path}"}}}}"#).into_bytes()
    }

    #[rustfmt::skip]
    unsafe extern "C" fn operate(
        handle: *mut std::ffi::c_void,
        _: *mut c_void,
        object: *const c_char,
        flags: i32,
    ) -> i32 {
        let calls = unsafe { &mut *handle.cast::<Vec<FakeCall>>() };
        let object = unsafe { std::ffi::CStr::from_ptr(object) }.to_bytes();
        if flags != 0 || calls.iter().any(|call| call.class != b"rbd") {
            return -22;
        }
        let state = STATE.with(|state| state.borrow().clone());
        let outputs: Option<Vec<Vec<u8>>> = if object == b"rbd_directory"
            && calls.len() == 1
            && calls[0].method == b"dir_get_name"
        {
            let id = &calls[0].input[4..];
            let name: &[u8] = if id == DEST_ID {
                b"dest"
            } else if id == SRC_ID {
                b"src"
            } else {
                return -2;
            };
            let mut out = (name.len() as u32).to_le_bytes().to_vec();
            out.extend_from_slice(name);
            Some(vec![out])
        } else if object == b"rbd_header.dest1" {
            if calls.len() == 4 && calls[0].method == b"get_size" {
                Some(header_outputs(DEST_FEATURES, b"dest.img").into())
            } else if calls.len() == 5 && calls[0].method == b"get_flags" {
                Some(refresh_outputs(&state.dest_snap_ids, &absent_parent(), &[]))
            } else if calls.len() == 3 && calls[0].method == b"get_create_timestamp" {
                Some(timestamp_outputs())
            } else if calls.len() == 1 && calls[0].method == b"snapshot_get" {
                // The destination's unmapped local snapshot 2 (size = own size).
                Some(vec![snapshot_info(2, SIZE)])
            } else if calls.len() == 1 && calls[0].method == b"migration_get" {
                if state.non_native_import {
                    Some(vec![spec_bytes(
                        2,
                        state.dest_state,
                        -1,
                        b"",
                        &[],
                        &[],
                        non_native_source_spec(),
                    )])
                } else {
                    Some(vec![spec_bytes(
                        2,
                        state.dest_state,
                        7,
                        b"src",
                        SRC_ID,
                        &[(11, 1)],
                        Vec::new(),
                    )])
                }
            } else {
                None
            }
        } else if object == b"rbd_header.src1" {
            if calls.len() == 4 && calls[0].method == b"get_size" {
                Some(header_outputs(SRC_FEATURES, b"src.img").into())
            } else if calls.len() == 5 && calls[0].method == b"get_flags" {
                // The source carries snapshot 11, the version mapped by the
                // destination spec's `snap_seqs`.
                Some(refresh_outputs(&[11], &absent_parent(), &[]))
            } else if calls.len() == 3 && calls[0].method == b"get_create_timestamp" {
                Some(timestamp_outputs())
            } else if calls.len() == 4 && calls[0].method == b"snapshot_get" {
                // The source snapshot 11 refresh: info, flags, overlap, protection.
                Some(vec![
                    snapshot_info(11, SIZE),
                    0u64.to_le_bytes().to_vec(),
                    vec![0],
                    vec![2],
                ])
            } else if calls.len() == 1 && calls[0].method == b"snapshot_get" {
                Some(vec![snapshot_info(11, SIZE)])
            } else if calls.len() == 1 && calls[0].method == b"migration_get" {
                Some(vec![spec_bytes(1, 2, 7, b"dest", DEST_ID, &[(11, 1)], Vec::new())])
            } else {
                None
            }
        } else {
            return -2;
        };
        let Some(outputs) = outputs else {
            return -2;
        };
        for (call, output) in calls.iter_mut().zip(outputs) {
            if !call.allocated && output.len() > call.capacity {
                return -34;
            }
            unsafe {
                if call.allocated {
                    let pointer = if output.is_empty() {
                        ptr::null_mut()
                    } else {
                        let pointer = libc::malloc(output.len()).cast::<c_char>();
                        if pointer.is_null() {
                            return -12;
                        }
                        ALLOCATIONS.fetch_add(1, Ordering::SeqCst);
                        ptr::copy_nonoverlapping(output.as_ptr().cast(), pointer, output.len());
                        pointer
                    };
                    call.output.cast::<*mut c_char>().write(pointer);
                } else {
                    ptr::copy_nonoverlapping(output.as_ptr().cast(), call.output, output.len());
                }
                call.used.write(output.len());
                call.rval.write(0);
            }
        }
        0
    }

    unsafe extern "C" fn last_version(_: *mut c_void) -> u64 {
        37
    }

    fn fns() -> ReadFns {
        ReadFns {
            create,
            release,
            exec_user_buf,
            exec_allocated,
            buffer_free,
            operate,
            last_version,
        }
    }

    fn pair() -> RadosContextPair {
        RadosContextPair {
            owner: ContextOwner {
                fns: super::super::tests::fns(),
                metadata: Box::into_raw(Box::new(0u8)).cast(),
                data: Box::into_raw(Box::new(0u8)).cast(),
                pool: 7,
                data_pool: 7,
                namespace: b"ns".to_vec(),
            },
            read_fns: fns(),
            symbols: Symbols,
            #[cfg(all(
                feature = "experimental-open",
                target_os = "linux",
                target_env = "gnu",
                target_pointer_width = "64"
            ))]
            sparse_provider: std::sync::Arc::new(std::sync::OnceLock::new()),
        }
    }

    fn set_state(state: State) {
        STATE.with(|slot| *slot.borrow_mut() = state);
    }

    fn open(id: &[u8]) -> Box<ImageHandle> {
        crate::image_api::open_read_only_with_pair(pair(), id, true, None).unwrap()
    }

    fn open_dest() -> Box<ImageHandle> {
        open(DEST_ID)
    }

    fn get_parent_errno(image: *mut ImageHandle) -> i32 {
        let mut parent_image = crate::RbdLinkedImageSpec {
            pool_id: 0,
            pool_name: ptr::null_mut(),
            pool_namespace: ptr::null_mut(),
            image_id: ptr::null_mut(),
            image_name: ptr::null_mut(),
            trash: false,
        };
        let mut parent_snap = crate::RbdSnapSpec {
            id: 0,
            namespace_type: 0,
            name: ptr::null_mut(),
        };
        let status =
            unsafe { crate::rbd_get_parent(image.cast(), &mut parent_image, &mut parent_snap) };
        if status == 0 {
            unsafe {
                crate::rbd_linked_image_spec_cleanup(&mut parent_image);
                crate::rbd_snap_spec_cleanup(&mut parent_snap);
            }
        }
        status
    }

    /// The overlap value on success, or the negative status on failure.
    fn get_overlap(image: *mut ImageHandle) -> i64 {
        let mut value = 0u64;
        let status = unsafe { crate::rbd_get_overlap(image.cast(), &mut value) };
        if status == 0 {
            i64::try_from(value).unwrap_or(-1)
        } else {
            status as i64
        }
    }

    #[test]
    fn live_destination_reports_source_parent_enoent_when_source_unparented() {
        set_state(State {
            dest_snap_ids: vec![2, 1],
            ..State::prepared()
        });
        let handle = Box::into_raw(open_dest());
        // The source has no parent: the live destination reports -ENOENT.
        assert_eq!(get_parent_errno(handle), -libc::ENOENT);
        unsafe { drop(Box::from_raw(handle)) };
    }

    #[test]
    fn flatten_prepared_reports_source_parent_enoent_but_nonzero_overlap() {
        set_state(State {
            dest_snap_ids: vec![2, 1],
            ..State::prepared()
        });
        let handle = Box::into_raw(open_dest());
        // A flatten-prepared destination whose source has no parent reports
        // `rbd_get_parent` -ENOENT but a non-zero `rbd_get_overlap`: S = 8192,
        // M = 4096, run = 4096; the unmapped snapshot 2 (size 8192) keeps run;
        // HEAD raw = 4096; reduced by the source HEAD size 8192 -> 4096.
        assert_eq!(get_parent_errno(handle), -libc::ENOENT);
        assert_eq!(get_overlap(handle), 4096);
        unsafe { drop(Box::from_raw(handle)) };
    }

    #[test]
    fn live_destination_non_native_import_reports_the_prepared_overlap() {
        set_state(State {
            non_native_import: true,
            ..State::prepared()
        });
        let handle = Box::into_raw(open_dest());
        // A codec source has no RBD parent; its persisted overlap is the
        // source HEAD size, so the live overlap is min(destination, overlap).
        assert_eq!(get_parent_errno(handle), -libc::ENOENT);
        assert_eq!(get_overlap(handle), 4096);
        unsafe { drop(Box::from_raw(handle)) };
    }

    #[test]
    fn unmapped_local_snapshot_caps_the_live_overlap() {
        // Destination snapshots [2, 1]; snap_seqs maps destination 1. The
        // earliest local snapshot (1) is mapped; snapshot 2 is unmapped.
        set_state(State {
            dest_snap_ids: vec![2, 1],
            ..State::prepared()
        });
        let handle = Box::into_raw(open_dest());
        // S = 8192, M = 4096, run = 4096. Snapshot 2 (unmapped, size 8192)
        // keeps run = 4096. HEAD raw = 4096. Reduced by source 8192 -> 4096.
        assert_eq!(get_overlap(handle), 4096);
        unsafe { drop(Box::from_raw(handle)) };
    }

    #[test]
    fn executed_destination_falls_back_to_the_ordinary_header_parent() {
        // After EXECUTED the destination is an ordinary image: its parent is
        // its own header parent, and the HEAD overlap record is consulted. The
        // fake destination has no parent and no overlap record, so -ENOENT.
        set_state(State {
            dest_state: 4, // EXECUTED
            ..State::prepared()
        });
        let handle = Box::into_raw(open_dest());
        assert_eq!(get_parent_errno(handle), -libc::ENOENT);
        // The ordinary overlap is the header record (absent -> 0).
        assert_eq!(get_overlap(handle), 0);
        unsafe { drop(Box::from_raw(handle)) };
    }

    #[test]
    fn ordinary_unparented_head_is_enoent() {
        // A non-migrating head whose parent overlap record is absent must give
        // -ENOENT (the adjacent ordinary-path check).
        let handle = open(SRC_ID);
        let raw = Box::into_raw(handle);
        assert_eq!(get_parent_errno(raw), -libc::ENOENT);
        unsafe { drop(Box::from_raw(raw)) };
    }
}

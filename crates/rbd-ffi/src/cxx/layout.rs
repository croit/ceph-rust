// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! `#[repr(C)]` mirrors of every librbd.hpp struct (spec section 4), with
//! const size and offset asserts.
//!
//! The asserts are the Rust half of the layout contract: the stock half is
//! printed by `crates/rbd-ffi/tests/cxx/layout-probe.cc` (via
//! `internal/rustyrbd/cxx-layout-probe.sh`) from the pinned `librbd.hpp`, and the
//! two must agree on Linux x86_64 and aarch64 (LP64, GNU libstdc++,
//! `_GLIBCXX_USE_CXX11_ABI=1`). `time_t` is `i64`, C enums are `i32`, and
//! `std::string`/containers are the in-place gnucxx mirrors.
//!
//! The probe script parses this file: each mirror carries the doc line
//! `` /// `<C++ name>` `` right above `pub struct`, and the assert block below
//! uses only `size_of::<T>() == N` and `offset_of!(T, member) == N`, one per
//! line, with the C++ member names. Classes with private members are size-only.
use core::ffi::c_void;
use gnucxx::{GnuElement, GnuList, GnuMap, GnuPair, GnuSet, GnuString, GnuVector};

/// `librbd::image_spec_t`.
#[derive(Debug)]
#[repr(C)]
pub struct ImageSpec {
    pub id: GnuString,
    pub name: GnuString,
}

// `image_spec_t` moves through `std::vector` relocation: move the two
// strings in place and destroy the moved-from source.
unsafe impl GnuElement for ImageSpec {
    unsafe fn relocate(dst: *mut Self, src: *mut Self) {
        unsafe {
            GnuString::relocate(&raw mut (*dst).id, &raw mut (*src).id);
            GnuString::relocate(&raw mut (*dst).name, &raw mut (*src).name);
        }
    }

    unsafe fn destroy(this: *mut Self) {
        unsafe {
            GnuString::destroy(&raw mut (*this).id);
            GnuString::destroy(&raw mut (*this).name);
        }
    }
}

/// `librbd::linked_image_spec_t`.
#[derive(Debug)]
#[repr(C)]
pub struct LinkedImageSpec {
    pub pool_id: i64,
    pub pool_name: GnuString,
    pub pool_namespace: GnuString,
    pub image_id: GnuString,
    pub image_name: GnuString,
    pub trash: bool,
}

// `linked_image_spec_t` moves through `std::vector` relocation: the scalars are
// copied and the four strings are moved in place.
unsafe impl GnuElement for LinkedImageSpec {
    unsafe fn relocate(dst: *mut Self, src: *mut Self) {
        unsafe {
            (*dst).pool_id = (*src).pool_id;
            GnuString::relocate(&raw mut (*dst).pool_name, &raw mut (*src).pool_name);
            GnuString::relocate(
                &raw mut (*dst).pool_namespace,
                &raw mut (*src).pool_namespace,
            );
            GnuString::relocate(&raw mut (*dst).image_id, &raw mut (*src).image_id);
            GnuString::relocate(&raw mut (*dst).image_name, &raw mut (*src).image_name);
            (*dst).trash = (*src).trash;
        }
    }

    unsafe fn destroy(this: *mut Self) {
        unsafe {
            GnuString::destroy(&raw mut (*this).pool_name);
            GnuString::destroy(&raw mut (*this).pool_namespace);
            GnuString::destroy(&raw mut (*this).image_id);
            GnuString::destroy(&raw mut (*this).image_name);
        }
    }
}

/// `librbd::snap_spec_t`.
#[derive(Debug)]
#[repr(C)]
pub struct SnapSpec {
    pub id: u64,
    pub namespace_type: i32,
    pub name: GnuString,
}

/// `librbd::snap_info_t`.
#[derive(Debug)]
#[repr(C)]
pub struct SnapInfo {
    pub id: u64,
    pub size: u64,
    pub name: GnuString,
}

// `snap_info_t` moves through `std::vector` relocation: the scalars are
// copied and the name is moved in place.
unsafe impl GnuElement for SnapInfo {
    unsafe fn relocate(dst: *mut Self, src: *mut Self) {
        unsafe {
            (*dst).id = (*src).id;
            (*dst).size = (*src).size;
            GnuString::relocate(&raw mut (*dst).name, &raw mut (*src).name);
        }
    }

    unsafe fn destroy(this: *mut Self) {
        unsafe { GnuString::destroy(&raw mut (*this).name) };
    }
}

/// `librbd::snap_group_namespace_t`.
#[derive(Debug)]
#[repr(C)]
pub struct SnapGroupNamespace {
    pub group_pool: i64,
    pub group_name: GnuString,
    pub group_snap_name: GnuString,
}

/// `librbd::snap_trash_namespace_t`.
#[derive(Debug)]
#[repr(C)]
pub struct SnapTrashNamespace {
    pub original_namespace_type: i32,
    pub original_name: GnuString,
}

/// `librbd::snap_mirror_namespace_t`.
#[derive(Debug)]
#[repr(C)]
pub struct SnapMirrorNamespace {
    pub state: i32,
    pub mirror_peer_uuids: GnuSet<GnuString>,
    pub complete: bool,
    pub primary_mirror_uuid: GnuString,
    pub primary_snap_id: u64,
    pub last_copied_object_number: u64,
}

/// `librbd::locker_t`.
#[derive(Debug)]
#[repr(C)]
pub struct Locker {
    pub client: GnuString,
    pub cookie: GnuString,
    pub address: GnuString,
}
/// `librbd::encryption_luks1_format_options_t`.
#[derive(Debug)]
#[repr(C)]
pub struct EncryptionLuks1FormatOptions {
    pub alg: i32,
    pub passphrase: GnuString,
}

/// `librbd::encryption_luks2_format_options_t`.
#[derive(Debug)]
#[repr(C)]
pub struct EncryptionLuks2FormatOptions {
    pub alg: i32,
    pub passphrase: GnuString,
}

/// `librbd::encryption_luks_format_options_t`.
#[derive(Debug)]
#[repr(C)]
pub struct EncryptionLuksFormatOptions {
    pub passphrase: GnuString,
}

// `locker_t` moves through `std::list` relocation: move the three strings in
// place and destroy the moved-from source.
unsafe impl GnuElement for Locker {
    unsafe fn relocate(dst: *mut Self, src: *mut Self) {
        unsafe {
            GnuString::relocate(&raw mut (*dst).client, &raw mut (*src).client);
            GnuString::relocate(&raw mut (*dst).cookie, &raw mut (*src).cookie);
            GnuString::relocate(&raw mut (*dst).address, &raw mut (*src).address);
        }
    }

    unsafe fn destroy(this: *mut Self) {
        unsafe {
            GnuString::destroy(&raw mut (*this).client);
            GnuString::destroy(&raw mut (*this).cookie);
            GnuString::destroy(&raw mut (*this).address);
        }
    }
}

/// `librbd::mirror_peer_t`.
#[derive(Debug)]
#[repr(C)]
pub struct MirrorPeer {
    pub uuid: GnuString,
    pub cluster_name: GnuString,
    pub client_name: GnuString,
}

/// `librbd::mirror_peer_site_t`.
#[derive(Debug)]
#[repr(C)]
pub struct MirrorPeerSite {
    pub uuid: GnuString,
    pub direction: i32,
    pub site_name: GnuString,
    pub mirror_uuid: GnuString,
    pub client_name: GnuString,
    pub last_seen: i64,
}

/// `librbd::mirror_image_info_t`.
#[derive(Debug)]
#[repr(C)]
pub struct MirrorImageInfo {
    pub global_id: GnuString,
    pub state: i32,
    pub primary: bool,
}

/// `librbd::mirror_image_status_t`.
#[derive(Debug)]
#[repr(C)]
pub struct MirrorImageStatus {
    pub name: GnuString,
    pub info: MirrorImageInfo,
    pub state: i32,
    pub description: GnuString,
    pub last_update: i64,
    pub up: bool,
}

/// `librbd::mirror_image_site_status_t`.
#[derive(Debug)]
#[repr(C)]
pub struct MirrorImageSiteStatus {
    pub mirror_uuid: GnuString,
    pub state: i32,
    pub description: GnuString,
    pub last_update: i64,
    pub up: bool,
}

/// `librbd::mirror_image_global_status_t`.
#[derive(Debug)]
#[repr(C)]
pub struct MirrorImageGlobalStatus {
    pub name: GnuString,
    pub info: MirrorImageInfo,
    pub site_statuses: GnuVector<MirrorImageSiteStatus>,
}

/// `librbd::group_image_info_t`.
#[derive(Debug)]
#[repr(C)]
pub struct GroupImageInfo {
    pub name: GnuString,
    pub pool: i64,
    pub state: i32,
}

/// `librbd::group_info_t`.
#[derive(Debug)]
#[repr(C)]
pub struct GroupInfo {
    pub name: GnuString,
    pub pool: i64,
}

/// `librbd::group_image_snap_info_t`.
#[derive(Debug)]
#[repr(C)]
pub struct GroupImageSnapInfo {
    pub image_name: GnuString,
    pub pool_id: i64,
    pub snap_id: u64,
}

/// `librbd::group_snap_info_t`.
#[derive(Debug)]
#[repr(C)]
pub struct GroupSnapInfo {
    pub name: GnuString,
    pub state: i32,
}

/// `librbd::group_snap_info2_t`.
#[derive(Debug)]
#[repr(C)]
pub struct GroupSnapInfo2 {
    pub id: GnuString,
    pub name: GnuString,
    pub image_snap_name: GnuString,
    pub state: i32,
    pub namespace_type: i32,
    pub image_snaps: GnuVector<GroupImageSnapInfo>,
}

/// `librbd::trash_image_info_t`.
#[derive(Debug)]
#[repr(C)]
pub struct TrashImageInfo {
    pub id: GnuString,
    pub name: GnuString,
    pub source: i32,
    pub deletion_time: i64,
    pub deferment_end_time: i64,
}

// `trash_image_info_t` moves through `std::vector` relocation: the two strings
// are moved in place and the scalars are copied.
unsafe impl GnuElement for TrashImageInfo {
    unsafe fn relocate(dst: *mut Self, src: *mut Self) {
        unsafe {
            GnuString::relocate(&raw mut (*dst).id, &raw mut (*src).id);
            GnuString::relocate(&raw mut (*dst).name, &raw mut (*src).name);
            (*dst).source = (*src).source;
            (*dst).deletion_time = (*src).deletion_time;
            (*dst).deferment_end_time = (*src).deferment_end_time;
        }
    }

    unsafe fn destroy(this: *mut Self) {
        unsafe {
            GnuString::destroy(&raw mut (*this).id);
            GnuString::destroy(&raw mut (*this).name);
        }
    }
}

/// `librbd::child_info_t`.
#[derive(Debug)]
#[repr(C)]
pub struct ChildInfo {
    pub pool_name: GnuString,
    pub image_name: GnuString,
    pub image_id: GnuString,
    pub trash: bool,
}

// `child_info_t` moves through `std::vector` relocation: the three strings are
// moved in place and the trash flag is copied.
unsafe impl GnuElement for ChildInfo {
    unsafe fn relocate(dst: *mut Self, src: *mut Self) {
        unsafe {
            GnuString::relocate(&raw mut (*dst).pool_name, &raw mut (*src).pool_name);
            GnuString::relocate(&raw mut (*dst).image_name, &raw mut (*src).image_name);
            GnuString::relocate(&raw mut (*dst).image_id, &raw mut (*src).image_id);
            (*dst).trash = (*src).trash;
        }
    }

    unsafe fn destroy(this: *mut Self) {
        unsafe {
            GnuString::destroy(&raw mut (*this).pool_name);
            GnuString::destroy(&raw mut (*this).image_name);
            GnuString::destroy(&raw mut (*this).image_id);
        }
    }
}

/// `librbd::image_watcher_t`.
#[derive(Debug)]
#[repr(C)]
pub struct ImageWatcher {
    pub addr: GnuString,
    pub id: i64,
    pub cookie: u64,
}

// `image_watcher_t` moves through `std::list` relocation: the address string is
// moved in place and the two scalars are copied.
unsafe impl GnuElement for ImageWatcher {
    unsafe fn relocate(dst: *mut Self, src: *mut Self) {
        unsafe {
            GnuString::relocate(&raw mut (*dst).addr, &raw mut (*src).addr);
            (*dst).id = (*src).id;
            (*dst).cookie = (*src).cookie;
        }
    }

    unsafe fn destroy(this: *mut Self) {
        unsafe { GnuString::destroy(&raw mut (*this).addr) };
    }
}

/// `librbd::config_option_t`.
#[derive(Debug)]
#[repr(C)]
pub struct ConfigOption {
    pub name: GnuString,
    pub value: GnuString,
    pub source: i32,
}

// `config_option_t` moves through `std::vector` relocation: the two strings are
// moved in place and the source enum is copied.
unsafe impl GnuElement for ConfigOption {
    unsafe fn relocate(dst: *mut Self, src: *mut Self) {
        unsafe {
            GnuString::relocate(&raw mut (*dst).name, &raw mut (*src).name);
            GnuString::relocate(&raw mut (*dst).value, &raw mut (*src).value);
            (*dst).source = (*src).source;
        }
    }

    unsafe fn destroy(this: *mut Self) {
        unsafe {
            GnuString::destroy(&raw mut (*this).name);
            GnuString::destroy(&raw mut (*this).value);
        }
    }
}

/// `librbd::image_migration_status_t`.
#[derive(Debug)]
#[repr(C)]
pub struct ImageMigrationStatus {
    pub source_pool_id: i64,
    pub source_pool_namespace: GnuString,
    pub source_image_name: GnuString,
    pub source_image_id: GnuString,
    pub dest_pool_id: i64,
    pub dest_pool_namespace: GnuString,
    pub dest_image_name: GnuString,
    pub dest_image_id: GnuString,
    pub state: i32,
    pub state_description: GnuString,
}

/// `ceph::bufferlist` (opaque here; spec section 8 reads it through the
/// loaded librados).
#[derive(Debug)]
#[repr(C)]
pub struct BufferList {
    pub words: [*mut c_void; 4],
}

/// `librbd::RBD` (empty class, size 1; the ctor/dtor are no-ops).
#[derive(Debug)]
#[repr(C)]
pub struct Rbd {
    pub empty: u8,
}

/// `librbd::Image`: one word, the C `rbd_image_t` (null when closed).
#[derive(Debug)]
#[repr(C)]
pub struct Image {
    pub ctx: *mut c_void,
}

/// `librbd::ImageOptions`: one word, the C `rbd_image_options_t`.
#[derive(Debug)]
#[repr(C)]
pub struct ImageOptions {
    pub opts: *mut c_void,
}

/// `librbd::PoolStats`: one word, the C `rbd_pool_stats_t`.
#[derive(Debug)]
#[repr(C)]
pub struct PoolStats {
    pub pool_stats: *mut c_void,
}

/// `librbd::RBD::AioCompletion`: one word, the C completion handle.
#[derive(Debug)]
#[repr(C)]
pub struct AioCompletion {
    pub pc: *mut c_void,
}

/// `librbd::ProgressContext` (app-owned; we never touch the vtable slots).
#[derive(Debug)]
#[repr(C)]
pub struct ProgressContext {
    pub vptr: *const c_void,
}

/// `librbd::UpdateWatchCtx` (app-owned; we never touch the vtable slots).
#[derive(Debug)]
#[repr(C)]
pub struct UpdateWatchCtx {
    pub vptr: *const c_void,
}

/// `librbd::QuiesceWatchCtx` (app-owned; we never touch the vtable slots).
#[derive(Debug)]
#[repr(C)]
pub struct QuiesceWatchCtx {
    pub vptr: *const c_void,
}

const _: () = {
    use core::mem::offset_of;
    use core::mem::size_of;

    assert!(size_of::<ImageSpec>() == 64);
    assert!(offset_of!(ImageSpec, id) == 0);
    assert!(offset_of!(ImageSpec, name) == 32);

    assert!(size_of::<LinkedImageSpec>() == 144);
    assert!(offset_of!(LinkedImageSpec, pool_id) == 0);
    assert!(offset_of!(LinkedImageSpec, pool_name) == 8);
    assert!(offset_of!(LinkedImageSpec, pool_namespace) == 40);
    assert!(offset_of!(LinkedImageSpec, image_id) == 72);
    assert!(offset_of!(LinkedImageSpec, image_name) == 104);
    assert!(offset_of!(LinkedImageSpec, trash) == 136);

    assert!(size_of::<SnapSpec>() == 48);
    assert!(offset_of!(SnapSpec, id) == 0);
    assert!(offset_of!(SnapSpec, namespace_type) == 8);
    assert!(offset_of!(SnapSpec, name) == 16);

    assert!(size_of::<SnapInfo>() == 48);
    assert!(offset_of!(SnapInfo, id) == 0);
    assert!(offset_of!(SnapInfo, size) == 8);
    assert!(offset_of!(SnapInfo, name) == 16);

    assert!(size_of::<SnapGroupNamespace>() == 72);
    assert!(offset_of!(SnapGroupNamespace, group_pool) == 0);
    assert!(offset_of!(SnapGroupNamespace, group_name) == 8);
    assert!(offset_of!(SnapGroupNamespace, group_snap_name) == 40);

    assert!(size_of::<SnapTrashNamespace>() == 40);
    assert!(offset_of!(SnapTrashNamespace, original_namespace_type) == 0);
    assert!(offset_of!(SnapTrashNamespace, original_name) == 8);

    assert!(size_of::<SnapMirrorNamespace>() == 112);
    assert!(offset_of!(SnapMirrorNamespace, state) == 0);
    assert!(offset_of!(SnapMirrorNamespace, mirror_peer_uuids) == 8);
    assert!(offset_of!(SnapMirrorNamespace, complete) == 56);
    assert!(offset_of!(SnapMirrorNamespace, primary_mirror_uuid) == 64);
    assert!(offset_of!(SnapMirrorNamespace, primary_snap_id) == 96);
    assert!(offset_of!(SnapMirrorNamespace, last_copied_object_number) == 104);

    assert!(size_of::<Locker>() == 96);
    assert!(offset_of!(Locker, client) == 0);
    assert!(offset_of!(Locker, cookie) == 32);
    assert!(offset_of!(Locker, address) == 64);

    assert!(size_of::<MirrorPeer>() == 96);
    assert!(offset_of!(MirrorPeer, uuid) == 0);
    assert!(offset_of!(MirrorPeer, cluster_name) == 32);
    assert!(offset_of!(MirrorPeer, client_name) == 64);

    assert!(size_of::<MirrorPeerSite>() == 144);
    assert!(offset_of!(MirrorPeerSite, uuid) == 0);
    assert!(offset_of!(MirrorPeerSite, direction) == 32);
    assert!(offset_of!(MirrorPeerSite, site_name) == 40);
    assert!(offset_of!(MirrorPeerSite, mirror_uuid) == 72);
    assert!(offset_of!(MirrorPeerSite, client_name) == 104);
    assert!(offset_of!(MirrorPeerSite, last_seen) == 136);

    assert!(size_of::<MirrorImageInfo>() == 40);
    assert!(offset_of!(MirrorImageInfo, global_id) == 0);
    assert!(offset_of!(MirrorImageInfo, state) == 32);
    assert!(offset_of!(MirrorImageInfo, primary) == 36);

    assert!(size_of::<MirrorImageStatus>() == 128);
    assert!(offset_of!(MirrorImageStatus, name) == 0);
    assert!(offset_of!(MirrorImageStatus, info) == 32);
    assert!(offset_of!(MirrorImageStatus, state) == 72);
    assert!(offset_of!(MirrorImageStatus, description) == 80);
    assert!(offset_of!(MirrorImageStatus, last_update) == 112);
    assert!(offset_of!(MirrorImageStatus, up) == 120);

    assert!(size_of::<MirrorImageSiteStatus>() == 88);
    assert!(offset_of!(MirrorImageSiteStatus, mirror_uuid) == 0);
    assert!(offset_of!(MirrorImageSiteStatus, state) == 32);
    assert!(offset_of!(MirrorImageSiteStatus, description) == 40);
    assert!(offset_of!(MirrorImageSiteStatus, last_update) == 72);
    assert!(offset_of!(MirrorImageSiteStatus, up) == 80);

    assert!(size_of::<MirrorImageGlobalStatus>() == 96);
    assert!(offset_of!(MirrorImageGlobalStatus, name) == 0);
    assert!(offset_of!(MirrorImageGlobalStatus, info) == 32);
    assert!(offset_of!(MirrorImageGlobalStatus, site_statuses) == 72);

    assert!(size_of::<GroupImageInfo>() == 48);
    assert!(offset_of!(GroupImageInfo, name) == 0);
    assert!(offset_of!(GroupImageInfo, pool) == 32);
    assert!(offset_of!(GroupImageInfo, state) == 40);

    assert!(size_of::<GroupInfo>() == 40);
    assert!(offset_of!(GroupInfo, name) == 0);
    assert!(offset_of!(GroupInfo, pool) == 32);

    assert!(size_of::<GroupImageSnapInfo>() == 48);
    assert!(offset_of!(GroupImageSnapInfo, image_name) == 0);
    assert!(offset_of!(GroupImageSnapInfo, pool_id) == 32);
    assert!(offset_of!(GroupImageSnapInfo, snap_id) == 40);

    assert!(size_of::<GroupSnapInfo>() == 40);
    assert!(offset_of!(GroupSnapInfo, name) == 0);
    assert!(offset_of!(GroupSnapInfo, state) == 32);

    assert!(size_of::<GroupSnapInfo2>() == 128);
    assert!(offset_of!(GroupSnapInfo2, id) == 0);
    assert!(offset_of!(GroupSnapInfo2, name) == 32);
    assert!(offset_of!(GroupSnapInfo2, image_snap_name) == 64);
    assert!(offset_of!(GroupSnapInfo2, state) == 96);
    assert!(offset_of!(GroupSnapInfo2, namespace_type) == 100);
    assert!(offset_of!(GroupSnapInfo2, image_snaps) == 104);

    assert!(size_of::<TrashImageInfo>() == 88);
    assert!(offset_of!(TrashImageInfo, id) == 0);
    assert!(offset_of!(TrashImageInfo, name) == 32);
    assert!(offset_of!(TrashImageInfo, source) == 64);
    assert!(offset_of!(TrashImageInfo, deletion_time) == 72);
    assert!(offset_of!(TrashImageInfo, deferment_end_time) == 80);

    assert!(size_of::<ChildInfo>() == 104);
    assert!(offset_of!(ChildInfo, pool_name) == 0);
    assert!(offset_of!(ChildInfo, image_name) == 32);
    assert!(offset_of!(ChildInfo, image_id) == 64);
    assert!(offset_of!(ChildInfo, trash) == 96);

    assert!(size_of::<ImageWatcher>() == 48);
    assert!(offset_of!(ImageWatcher, addr) == 0);
    assert!(offset_of!(ImageWatcher, id) == 32);
    assert!(offset_of!(ImageWatcher, cookie) == 40);

    assert!(size_of::<ConfigOption>() == 72);
    assert!(offset_of!(ConfigOption, name) == 0);
    assert!(offset_of!(ConfigOption, value) == 32);
    assert!(offset_of!(ConfigOption, source) == 64);

    assert!(size_of::<ImageMigrationStatus>() == 248);
    assert!(offset_of!(ImageMigrationStatus, source_pool_id) == 0);
    assert!(offset_of!(ImageMigrationStatus, source_pool_namespace) == 8);
    assert!(offset_of!(ImageMigrationStatus, source_image_name) == 40);
    assert!(offset_of!(ImageMigrationStatus, source_image_id) == 72);
    assert!(offset_of!(ImageMigrationStatus, dest_pool_id) == 104);
    assert!(offset_of!(ImageMigrationStatus, dest_pool_namespace) == 112);
    assert!(offset_of!(ImageMigrationStatus, dest_image_name) == 144);
    assert!(offset_of!(ImageMigrationStatus, dest_image_id) == 176);
    assert!(offset_of!(ImageMigrationStatus, state) == 208);
    assert!(offset_of!(ImageMigrationStatus, state_description) == 216);

    assert!(size_of::<EncryptionLuks1FormatOptions>() == 40);
    assert!(offset_of!(EncryptionLuks1FormatOptions, alg) == 0);
    assert!(offset_of!(EncryptionLuks1FormatOptions, passphrase) == 8);

    assert!(size_of::<EncryptionLuks2FormatOptions>() == 40);
    assert!(offset_of!(EncryptionLuks2FormatOptions, alg) == 0);
    assert!(offset_of!(EncryptionLuks2FormatOptions, passphrase) == 8);
    assert!(size_of::<EncryptionLuksFormatOptions>() == 32);
    assert!(offset_of!(EncryptionLuksFormatOptions, passphrase) == 0);

    assert!(size_of::<Rbd>() == 1);
    assert!(size_of::<Image>() == 8);
    assert!(size_of::<ImageOptions>() == 8);
    assert!(size_of::<PoolStats>() == 8);
    assert!(size_of::<AioCompletion>() == 8);
    assert!(size_of::<ProgressContext>() == 8);
    assert!(size_of::<UpdateWatchCtx>() == 8);
    assert!(size_of::<QuiesceWatchCtx>() == 8);

    assert!(size_of::<GnuString>() == 32);
    assert!(size_of::<GnuVector<u64>>() == 24);
    assert!(size_of::<GnuList<u64>>() == 24);
    assert!(size_of::<GnuSet<u64>>() == 48);
    assert!(size_of::<GnuMap<u64, u64>>() == 48);
    assert!(size_of::<GnuPair<GnuString, GnuString>>() == 64);
    assert!(size_of::<BufferList>() == 32);
};

// The group structs move through `std::vector` relocation (spec section 13,
// step S12): the scalars are copied and every string and nested vector is
// moved in place. The C++ sizes their `Z` rows compare against are asserted
// above; the C core receives its own C struct size (section 9).
unsafe impl GnuElement for GroupImageSnapInfo {
    unsafe fn relocate(dst: *mut Self, src: *mut Self) {
        unsafe {
            GnuString::relocate(&raw mut (*dst).image_name, &raw mut (*src).image_name);
            (*dst).pool_id = (*src).pool_id;
            (*dst).snap_id = (*src).snap_id;
        }
    }

    unsafe fn destroy(this: *mut Self) {
        unsafe { GnuString::destroy(&raw mut (*this).image_name) };
    }
}

unsafe impl GnuElement for GroupSnapInfo {
    unsafe fn relocate(dst: *mut Self, src: *mut Self) {
        unsafe {
            GnuString::relocate(&raw mut (*dst).name, &raw mut (*src).name);
            (*dst).state = (*src).state;
        }
    }

    unsafe fn destroy(this: *mut Self) {
        unsafe { GnuString::destroy(&raw mut (*this).name) };
    }
}

unsafe impl GnuElement for GroupImageInfo {
    unsafe fn relocate(dst: *mut Self, src: *mut Self) {
        unsafe {
            GnuString::relocate(&raw mut (*dst).name, &raw mut (*src).name);
            (*dst).pool = (*src).pool;
            (*dst).state = (*src).state;
        }
    }

    unsafe fn destroy(this: *mut Self) {
        unsafe { GnuString::destroy(&raw mut (*this).name) };
    }
}

unsafe impl GnuElement for GroupSnapInfo2 {
    unsafe fn relocate(dst: *mut Self, src: *mut Self) {
        unsafe {
            GnuString::relocate(&raw mut (*dst).id, &raw mut (*src).id);
            GnuString::relocate(&raw mut (*dst).name, &raw mut (*src).name);
            GnuString::relocate(
                &raw mut (*dst).image_snap_name,
                &raw mut (*src).image_snap_name,
            );
            (*dst).state = (*src).state;
            (*dst).namespace_type = (*src).namespace_type;
            <GnuVector<GroupImageSnapInfo> as GnuElement>::relocate(
                &raw mut (*dst).image_snaps,
                &raw mut (*src).image_snaps,
            );
        }
    }

    unsafe fn destroy(this: *mut Self) {
        unsafe {
            GnuString::destroy(&raw mut (*this).id);
            GnuString::destroy(&raw mut (*this).name);
            GnuString::destroy(&raw mut (*this).image_snap_name);
            GnuVector::destroy(&raw mut (*this).image_snaps);
        }
    }
}

// S13 (doc/spec/rustyrbd/cxx-abi.md): the mirror structs move through
// `std::vector` / `std::map` relocation (the S13 list/summary/status
// outputs). The scalars are copied and the strings, and the nested
// `site_statuses` vector, are moved in place; the moved-from source needs
// no destructor.
unsafe impl GnuElement for MirrorPeer {
    unsafe fn relocate(dst: *mut Self, src: *mut Self) {
        unsafe {
            GnuString::relocate(&raw mut (*dst).uuid, &raw mut (*src).uuid);
            GnuString::relocate(&raw mut (*dst).cluster_name, &raw mut (*src).cluster_name);
            GnuString::relocate(&raw mut (*dst).client_name, &raw mut (*src).client_name);
        }
    }

    unsafe fn destroy(this: *mut Self) {
        unsafe {
            GnuString::destroy(&raw mut (*this).uuid);
            GnuString::destroy(&raw mut (*this).cluster_name);
            GnuString::destroy(&raw mut (*this).client_name);
        }
    }
}

unsafe impl GnuElement for MirrorPeerSite {
    unsafe fn relocate(dst: *mut Self, src: *mut Self) {
        unsafe {
            GnuString::relocate(&raw mut (*dst).uuid, &raw mut (*src).uuid);
            (*dst).direction = (*src).direction;
            GnuString::relocate(&raw mut (*dst).site_name, &raw mut (*src).site_name);
            GnuString::relocate(&raw mut (*dst).mirror_uuid, &raw mut (*src).mirror_uuid);
            GnuString::relocate(&raw mut (*dst).client_name, &raw mut (*src).client_name);
            (*dst).last_seen = (*src).last_seen;
        }
    }

    unsafe fn destroy(this: *mut Self) {
        unsafe {
            GnuString::destroy(&raw mut (*this).uuid);
            GnuString::destroy(&raw mut (*this).site_name);
            GnuString::destroy(&raw mut (*this).mirror_uuid);
            GnuString::destroy(&raw mut (*this).client_name);
        }
    }
}

unsafe impl GnuElement for MirrorImageInfo {
    unsafe fn relocate(dst: *mut Self, src: *mut Self) {
        unsafe {
            GnuString::relocate(&raw mut (*dst).global_id, &raw mut (*src).global_id);
            (*dst).state = (*src).state;
            (*dst).primary = (*src).primary;
        }
    }

    unsafe fn destroy(this: *mut Self) {
        unsafe { GnuString::destroy(&raw mut (*this).global_id) };
    }
}

unsafe impl GnuElement for MirrorImageSiteStatus {
    unsafe fn relocate(dst: *mut Self, src: *mut Self) {
        unsafe {
            GnuString::relocate(&raw mut (*dst).mirror_uuid, &raw mut (*src).mirror_uuid);
            (*dst).state = (*src).state;
            GnuString::relocate(&raw mut (*dst).description, &raw mut (*src).description);
            (*dst).last_update = (*src).last_update;
            (*dst).up = (*src).up;
        }
    }

    unsafe fn destroy(this: *mut Self) {
        unsafe {
            GnuString::destroy(&raw mut (*this).mirror_uuid);
            GnuString::destroy(&raw mut (*this).description);
        }
    }
}

unsafe impl GnuElement for MirrorImageStatus {
    unsafe fn relocate(dst: *mut Self, src: *mut Self) {
        unsafe {
            GnuString::relocate(&raw mut (*dst).name, &raw mut (*src).name);
            MirrorImageInfo::relocate(&raw mut (*dst).info, &raw mut (*src).info);
            (*dst).state = (*src).state;
            GnuString::relocate(&raw mut (*dst).description, &raw mut (*src).description);
            (*dst).last_update = (*src).last_update;
            (*dst).up = (*src).up;
        }
    }

    unsafe fn destroy(this: *mut Self) {
        unsafe {
            GnuString::destroy(&raw mut (*this).name);
            MirrorImageInfo::destroy(&raw mut (*this).info);
            GnuString::destroy(&raw mut (*this).description);
        }
    }
}

unsafe impl GnuElement for MirrorImageGlobalStatus {
    unsafe fn relocate(dst: *mut Self, src: *mut Self) {
        unsafe {
            GnuString::relocate(&raw mut (*dst).name, &raw mut (*src).name);
            MirrorImageInfo::relocate(&raw mut (*dst).info, &raw mut (*src).info);
            GnuVector::relocate(&raw mut (*dst).site_statuses, &raw mut (*src).site_statuses);
        }
    }

    unsafe fn destroy(this: *mut Self) {
        unsafe {
            GnuString::destroy(&raw mut (*this).name);
            MirrorImageInfo::destroy(&raw mut (*this).info);
            GnuVector::destroy(&raw mut (*this).site_statuses);
        }
    }
}

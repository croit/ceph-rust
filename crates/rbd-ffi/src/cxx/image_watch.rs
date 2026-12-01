// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! `librbd::Image` locks, watchers and the update/quiesce watch family
//! (spec section 13, step S10): `lock_exclusive`/`lock_shared`/`unlock`/
//! `break_lock`, `lock_acquire`/`lock_release`/`lock_get_owners`/`lock_break`,
//! `list_lockers` (L R0 rep-ok), `update_watch`/`update_unwatch`,
//! `quiesce_watch`/`quiesce_unwatch`/`quiesce_complete` (U/Q trampolines) and
//! `list_watchers` (L rep-ok).
//!
//! Every one is a non-static member: the implicit `this` (the `Image` object,
//! one word: the C handle) comes first, and the body helpers take that handle
//! as a parameter, so a body that drops it fails in the unit tests, not only on
//! a cluster. A closed image (`ctx == null`) answers the section 12 values:
//! -EINVAL, and every out-parameter stays untouched on every error.

use super::layout::{
    Image, ImageWatcher as ImageWatcherRow, Locker, QuiesceWatchCtx, UpdateWatchCtx,
};
use super::{ReadRound, cstr_input, guarded, image_ctx, probe_rounds, read_growing};
use crate::image_api::{
    RbdImageWatcher, rbd_break_lock, rbd_list_lockers, rbd_lock_acquire, rbd_lock_break,
    rbd_lock_exclusive, rbd_lock_get_owners, rbd_lock_get_owners_cleanup, rbd_lock_release,
    rbd_lock_shared, rbd_quiesce_complete, rbd_quiesce_unwatch, rbd_quiesce_watch, rbd_unlock,
    rbd_update_unwatch, rbd_update_watch, rbd_watchers_list, rbd_watchers_list_cleanup,
};
use crate::rados_context::UpdateCallback;
use core::ffi::{c_char, c_int, c_void};
use core::ptr::null_mut;
use gnucxx::{GnuList, GnuString};

// ---- bodies (testable through fakes standing in for the C core) ----

/// The C core signature of `rbd_break_lock`.
type BreakLock = unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> c_int;

/// Body of `break_lock` (S-in x2): the client name and the cookie reach the
/// core as C strings; an interior NUL is -EINVAL (spec section 9).
fn break_lock_body(ctx: *mut c_void, client: &[u8], cookie: &[u8], break_lock: BreakLock) -> c_int {
    let Ok(client) = cstr_input(client) else {
        return -libc::EINVAL;
    };
    let Ok(cookie) = cstr_input(cookie) else {
        return -libc::EINVAL;
    };
    unsafe {
        break_lock(
            ctx,
            client.as_ptr().cast::<c_char>(),
            cookie.as_ptr().cast::<c_char>(),
        )
    }
}

/// The C core signature of `rbd_lock_break`.
type LockBreak = unsafe extern "C" fn(*mut c_void, c_int, *const c_char) -> c_int;

/// Body of `lock_break` (S-in): the owner address reaches the core as a C
/// string; an interior NUL is -EINVAL (spec section 9).
fn lock_break_body(ctx: *mut c_void, mode: c_int, owner: &[u8], break_lock: LockBreak) -> c_int {
    let Ok(owner) = cstr_input(owner) else {
        return -libc::EINVAL;
    };
    unsafe { break_lock(ctx, mode, owner.as_ptr().cast::<c_char>()) }
}

/// The C core signature of `rbd_lock_shared`.
type LockShared = unsafe extern "C" fn(*mut c_void, *const c_char, *const c_char) -> c_int;

/// Body of `lock_shared` (S-in x2): cookie and tag reach the core as C
/// strings; an interior NUL in either is -EINVAL (spec section 9).
fn lock_shared_body(ctx: *mut c_void, cookie: &[u8], tag: &[u8], lock_shared: LockShared) -> c_int {
    let Ok(cookie) = cstr_input(cookie) else {
        return -libc::EINVAL;
    };
    let Ok(tag) = cstr_input(tag) else {
        return -libc::EINVAL;
    };
    unsafe {
        lock_shared(
            ctx,
            cookie.as_ptr().cast::<c_char>(),
            tag.as_ptr().cast::<c_char>(),
        )
    }
}

/// The C core signature of `rbd_lock_exclusive` / `rbd_unlock`.
type LockCookie = unsafe extern "C" fn(*mut c_void, *const c_char) -> c_int;

/// Body of `lock_exclusive` and `unlock` (S-in): the cookie reaches the core
/// as a C string; an interior NUL is -EINVAL (spec section 9).
fn lock_cookie_body(ctx: *mut c_void, cookie: &[u8], call: LockCookie) -> c_int {
    let Ok(cookie) = cstr_input(cookie) else {
        return -libc::EINVAL;
    };
    unsafe { call(ctx, cookie.as_ptr().cast::<c_char>()) }
}

/// The C core signature of `rbd_list_lockers` (returns the item count).
type ListLockers = unsafe extern "C" fn(
    *mut c_void,
    *mut c_int,
    *mut c_char,
    *mut usize,
    *mut c_char,
    *mut usize,
    *mut c_char,
    *mut usize,
    *mut c_char,
    *mut usize,
) -> isize;

/// The NUL-separated entries of one lockers buffer, at most `count`.
fn nul_entries(bytes: &[u8], count: usize) -> Vec<&[u8]> {
    let mut entries = Vec::with_capacity(count);
    let mut rest = bytes;
    for _ in 0..count {
        let Some(end) = rest.iter().position(|byte| *byte == 0) else {
            break;
        };
        entries.push(&rest[..end]);
        rest = &rest[end + 1..];
    }
    entries
}

/// One entry of a NUL-separated buffer, empty when the core reported fewer.
fn pick<'a>(entries: &[&'a [u8]], index: usize) -> &'a [u8] {
    entries.get(index).copied().unwrap_or(&[])
}

/// The null-buffer convention of the list entry points at capacity zero.
fn buffer_ptr(buffer: &mut [u8]) -> *mut c_char {
    if buffer.is_empty() {
        null_mut()
    } else {
        buffer.as_mut_ptr().cast::<c_char>()
    }
}

/// Body of `list_lockers` (L R0 rep-ok): read the four buffers through
/// [probe_rounds], then replace the caller's list on success. `exclusive`, the
/// tag and the list stay untouched on every error (spec section 13, S10).
fn list_lockers_body(
    ctx: *mut c_void,
    lockers: *mut GnuList<Locker>,
    exclusive: *mut bool,
    tag: *mut GnuString,
    get: ListLockers,
) -> c_int {
    let mut tag_len = 0usize;
    let mut clients_len = 0usize;
    let mut cookies_len = 0usize;
    let mut addrs_len = 0usize;
    let filled = probe_rounds("locker list", || {
        let mut tag_buffer = vec![0u8; tag_len];
        let mut clients_buffer = vec![0u8; clients_len];
        let mut cookies_buffer = vec![0u8; cookies_len];
        let mut addrs_buffer = vec![0u8; addrs_len];
        let mut core_exclusive: c_int = 0;
        let status = unsafe {
            get(
                ctx,
                &mut core_exclusive,
                buffer_ptr(&mut tag_buffer),
                &mut tag_len,
                buffer_ptr(&mut clients_buffer),
                &mut clients_len,
                buffer_ptr(&mut cookies_buffer),
                &mut cookies_len,
                buffer_ptr(&mut addrs_buffer),
                &mut addrs_len,
            )
        };
        if status == -(libc::ERANGE as isize) {
            return Ok(ReadRound::Grow(
                tag_len + clients_len + cookies_len + addrs_len,
            ));
        }
        if status < 0 {
            return Err(status as c_int);
        }
        Ok(ReadRound::Done((
            core_exclusive,
            tag_buffer,
            clients_buffer,
            cookies_buffer,
            addrs_buffer,
            status as usize,
        )))
    });
    let (core_exclusive, tag_buffer, clients_buffer, cookies_buffer, addrs_buffer, count) =
        match filled {
            Ok(filled) => filled,
            // Untouched, all three.
            Err(rc) => return rc,
        };
    let tag_bytes = nul_entries(&tag_buffer, 1);
    let clients = nul_entries(&clients_buffer, count);
    let cookies = nul_entries(&cookies_buffer, count);
    let addrs = nul_entries(&addrs_buffer, count);
    unsafe {
        GnuList::clear(lockers);
        for index in 0..count {
            GnuList::push_back_with(lockers, |slot| {
                GnuString::construct_from(&raw mut (*slot).client, pick(&clients, index));
                GnuString::construct_from(&raw mut (*slot).cookie, pick(&cookies, index));
                GnuString::construct_from(&raw mut (*slot).address, pick(&addrs, index));
            });
        }
        *exclusive = core_exclusive != 0;
        GnuString::assign(tag, tag_bytes.first().copied().unwrap_or(&[]));
    }
    // R0: the C core returns the item count, the C++ method returns 0.
    0
}

/// The C core signature of `rbd_watchers_list` / its cleanup.
type WatchersList = unsafe extern "C" fn(*mut c_void, *mut RbdImageWatcher, *mut usize) -> c_int;
type WatchersCleanup = unsafe extern "C" fn(*mut RbdImageWatcher, usize);

/// Body of `list_watchers` (L rep-ok): read the array through
/// [read_growing], then replace the caller's list on success; on every error
/// the list is untouched (spec section 13, S10).
fn list_watchers_body(
    ctx: *mut c_void,
    watchers: *mut GnuList<ImageWatcherRow>,
    get: WatchersList,
    cleanup: WatchersCleanup,
) -> c_int {
    let filled = match read_growing(
        "watcher list",
        0,
        RbdImageWatcher {
            addr: null_mut(),
            id: 0,
            cookie: 0,
        },
        |pointer, capacity| unsafe { get(ctx, pointer, capacity) },
    ) {
        Ok(filled) => filled,
        Err(rc) => return rc,
    };
    let count = filled.count.min(filled.entries.len());
    if count == 0 {
        unsafe { GnuList::clear(watchers) };
        return 0;
    }
    unsafe {
        GnuList::clear(watchers);
        for row in &filled.entries[..count] {
            GnuList::push_back_with(watchers, |slot| {
                (*slot).id = row.id;
                (*slot).cookie = row.cookie;
                GnuString::construct_from(&raw mut (*slot).addr, super::cstr_bytes(row.addr));
            });
        }
        cleanup(filled.entries.as_ptr().cast_mut(), count);
    }
    0
}

/// The C core signature of `rbd_lock_get_owners` / its cleanup.
type LockGetOwners =
    unsafe extern "C" fn(*mut c_void, *mut c_int, *mut *mut c_char, *mut usize) -> c_int;
type LockOwnersCleanup = unsafe extern "C" fn(*mut *mut c_char, usize);

/// Body of `lock_get_owners` (L rep-ok): read the owner array through
/// [read_growing], then replace the caller's list and write the lock mode on
/// success; both stay untouched on every error.
fn lock_get_owners_body(
    ctx: *mut c_void,
    lock_mode: *mut c_int,
    owners: *mut GnuList<GnuString>,
    get: LockGetOwners,
    cleanup: LockOwnersCleanup,
) -> c_int {
    let mut core_mode: c_int = 0;
    let filled = match read_growing(
        "lock owner list",
        0,
        null_mut::<c_char>(),
        |pointer, capacity| unsafe { get(ctx, &mut core_mode, pointer, capacity) },
    ) {
        Ok(filled) => filled,
        Err(rc) => return rc,
    };
    let count = filled.count.min(filled.entries.len());
    if count == 0 {
        unsafe { GnuList::clear(owners) };
        return 0;
    }
    unsafe {
        GnuList::clear(owners);
        for row in &filled.entries[..count] {
            GnuList::push_back_with(owners, |slot| {
                GnuString::construct_from(slot, super::cstr_bytes(*row));
            });
        }
        cleanup(filled.entries.as_ptr().cast_mut(), count);
        *lock_mode = core_mode;
    }
    0
}

/// `UpdateWatchCtx::handle_notify` (vtable slot 2) as a C callback (spec
/// section 10). The app object is the callback argument; we never call slot 0
/// or 1.
unsafe extern "C-unwind" fn update_notify_trampoline(context: *mut c_void) {
    let vtable = unsafe { *context.cast::<*const c_void>() };
    let slot = unsafe { *vtable.cast::<*const c_void>().add(2) };
    let notify = unsafe {
        core::mem::transmute::<*const c_void, unsafe extern "C-unwind" fn(*mut c_void)>(slot)
    };
    unsafe { notify(context) }
}

/// `QuiesceWatchCtx::handle_quiesce` / `handle_unquiesce` (vtable slots 2 and
/// 3) as C callbacks (spec section 10).
unsafe extern "C-unwind" fn quiesce_trampoline(context: *mut c_void) {
    let vtable = unsafe { *context.cast::<*const c_void>() };
    let slot = unsafe { *vtable.cast::<*const c_void>().add(2) };
    let handle = unsafe {
        core::mem::transmute::<*const c_void, unsafe extern "C-unwind" fn(*mut c_void)>(slot)
    };
    unsafe { handle(context) }
}

unsafe extern "C-unwind" fn unquiesce_trampoline(context: *mut c_void) {
    let vtable = unsafe { *context.cast::<*const c_void>() };
    let slot = unsafe { *vtable.cast::<*const c_void>().add(3) };
    let handle = unsafe {
        core::mem::transmute::<*const c_void, unsafe extern "C-unwind" fn(*mut c_void)>(slot)
    };
    unsafe { handle(context) }
}

/// The C callback of the `UpdateWatchCtx` trampoline.
fn update_callback() -> UpdateCallback {
    // SAFETY: `C-unwind` and `C` differ only in unwinding, which the trampoline
    // forwards to the app (spec section 11), exactly as the progress callback.
    unsafe {
        core::mem::transmute::<unsafe extern "C-unwind" fn(*mut c_void), UpdateCallback>(
            update_notify_trampoline,
        )
    }
}

/// The C callbacks of the `QuiesceWatchCtx` trampolines.
fn quiesce_callbacks() -> (
    unsafe extern "C" fn(*mut c_void),
    unsafe extern "C" fn(*mut c_void),
) {
    // SAFETY: as `update_callback`.
    unsafe {
        (
            core::mem::transmute::<
                unsafe extern "C-unwind" fn(*mut c_void),
                unsafe extern "C" fn(*mut c_void),
            >(quiesce_trampoline),
            core::mem::transmute::<
                unsafe extern "C-unwind" fn(*mut c_void),
                unsafe extern "C" fn(*mut c_void),
            >(unquiesce_trampoline),
        )
    }
}

/// The C core signature of `rbd_update_watch`.
type UpdateWatch =
    unsafe extern "C" fn(*mut c_void, *mut u64, UpdateCallback, *mut c_void) -> c_int;

/// Body of `update_watch` (U): the trampoline is the callback and the app
/// object is its argument; a null context or handle is -EINVAL (spec section
/// 12).
fn update_watch_body(
    ctx: *mut c_void,
    wctx: *mut UpdateWatchCtx,
    handle: *mut u64,
    register: UpdateWatch,
) -> c_int {
    if wctx.is_null() || handle.is_null() {
        return -libc::EINVAL;
    }
    unsafe { register(ctx, handle, update_callback(), wctx.cast::<c_void>()) }
}

/// The C core signature of `rbd_quiesce_watch`.
type QuiesceWatch = unsafe extern "C" fn(
    *mut c_void,
    Option<unsafe extern "C" fn(*mut c_void)>,
    Option<unsafe extern "C" fn(*mut c_void)>,
    *mut c_void,
    *mut u64,
) -> c_int;

/// Body of `quiesce_watch` (Q): both trampolines are the callbacks and the app
/// object is their argument; a null context or handle is -EINVAL (spec
/// section 12).
fn quiesce_watch_body(
    ctx: *mut c_void,
    qctx: *mut QuiesceWatchCtx,
    handle: *mut u64,
    register: QuiesceWatch,
) -> c_int {
    if qctx.is_null() || handle.is_null() {
        return -libc::EINVAL;
    }
    let (quiesce, unquiesce) = quiesce_callbacks();
    unsafe {
        register(
            ctx,
            Some(quiesce),
            Some(unquiesce),
            qctx.cast::<c_void>(),
            handle,
        )
    }
}

// ---- exports ----

/// `Image::break_lock(std::string const&, std::string const&)`: S-in.
///
/// # Safety
/// `this` is a live `Image`; non-null `client` and `cookie` are live strings.
#[unsafe(export_name = "_ZN6librbd5Image10break_lockERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEES8_")]
pub unsafe extern "C-unwind" fn image_break_lock(
    this: *mut Image,
    client: *const GnuString,
    cookie: *const GnuString,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || client.is_null() || cookie.is_null() {
        return -libc::EINVAL;
    }
    let client = unsafe { GnuString::as_bytes(client) }.to_vec();
    let cookie = unsafe { GnuString::as_bytes(cookie) }.to_vec();
    guarded(-libc::EIO, || {
        break_lock_body(ctx, &client, &cookie, rbd_break_lock)
    })
}

/// `Image::lock_break(rbd_lock_mode_t, std::string const&)`: S-in.
///
/// # Safety
/// `this` is a live `Image`; a non-null `owner` is a live string.
#[unsafe(export_name = "_ZN6librbd5Image10lock_breakE15rbd_lock_mode_tRKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE")]
pub unsafe extern "C-unwind" fn image_lock_break(
    this: *mut Image,
    mode: c_int,
    owner: *const GnuString,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || owner.is_null() {
        return -libc::EINVAL;
    }
    let owner = unsafe { GnuString::as_bytes(owner) }.to_vec();
    guarded(-libc::EIO, || {
        lock_break_body(ctx, mode, &owner, rbd_lock_break)
    })
}

/// `Image::lock_shared(std::string const&, std::string const&)`: S-in.
///
/// # Safety
/// `this` is a live `Image`; non-null `cookie` and `tag` are live strings.
#[unsafe(export_name = "_ZN6librbd5Image11lock_sharedERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEES8_")]
pub unsafe extern "C-unwind" fn image_lock_shared(
    this: *mut Image,
    cookie: *const GnuString,
    tag: *const GnuString,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || cookie.is_null() || tag.is_null() {
        return -libc::EINVAL;
    }
    let cookie = unsafe { GnuString::as_bytes(cookie) }.to_vec();
    let tag = unsafe { GnuString::as_bytes(tag) }.to_vec();
    guarded(-libc::EIO, || {
        lock_shared_body(ctx, &cookie, &tag, rbd_lock_shared)
    })
}

/// `Image::lock_exclusive(std::string const&)`: S-in.
///
/// # Safety
/// `this` is a live `Image`; a non-null `cookie` is a live string.
#[unsafe(export_name = "_ZN6librbd5Image14lock_exclusiveERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE")]
pub unsafe extern "C-unwind" fn image_lock_exclusive(
    this: *mut Image,
    cookie: *const GnuString,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || cookie.is_null() {
        return -libc::EINVAL;
    }
    let cookie = unsafe { GnuString::as_bytes(cookie) }.to_vec();
    guarded(-libc::EIO, || {
        lock_cookie_body(ctx, &cookie, rbd_lock_exclusive)
    })
}

/// `Image::unlock(std::string const&)`: S-in.
///
/// # Safety
/// `this` is a live `Image`; a non-null `cookie` is a live string.
#[unsafe(export_name = "_ZN6librbd5Image6unlockERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE")]
pub unsafe extern "C-unwind" fn image_unlock(this: *mut Image, cookie: *const GnuString) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || cookie.is_null() {
        return -libc::EINVAL;
    }
    let cookie = unsafe { GnuString::as_bytes(cookie) }.to_vec();
    guarded(-libc::EIO, || lock_cookie_body(ctx, &cookie, rbd_unlock))
}

/// `Image::lock_acquire(rbd_lock_mode_t)`: W.
///
/// # Safety
/// `this` is a live `Image`.
#[unsafe(export_name = "_ZN6librbd5Image12lock_acquireE15rbd_lock_mode_t")]
pub unsafe extern "C-unwind" fn image_lock_acquire(this: *mut Image, mode: c_int) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { rbd_lock_acquire(ctx, mode) })
}

/// `Image::lock_release()`: W.
///
/// # Safety
/// `this` is a live `Image`.
#[unsafe(export_name = "_ZN6librbd5Image12lock_releaseEv")]
pub unsafe extern "C-unwind" fn image_lock_release(this: *mut Image) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { rbd_lock_release(ctx) })
}

/// `Image::lock_get_owners(rbd_lock_mode_t*, std::list<std::string>*)`: L
/// rep-ok — the list and the mode are written only on success.
///
/// # Safety
/// `this` is a live `Image`; non-null `lock_mode` is writable and `owners` is
/// a live `std::list`.
#[unsafe(export_name = "_ZN6librbd5Image15lock_get_ownersEP15rbd_lock_mode_tPNSt7__cxx114listINS3_12basic_stringIcSt11char_traitsIcESaIcEEESaIS9_EEE")]
pub unsafe extern "C-unwind" fn image_lock_get_owners(
    this: *mut Image,
    lock_mode: *mut c_int,
    owners: *mut GnuList<GnuString>,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || lock_mode.is_null() || owners.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        lock_get_owners_body(
            ctx,
            lock_mode,
            owners,
            rbd_lock_get_owners,
            rbd_lock_get_owners_cleanup,
        )
    })
}

/// `Image::list_lockers(std::list<locker_t>*, bool*, std::string*)`: L R0
/// rep-ok — the list, the exclusive flag and the tag are written only on
/// success (spec section 13, S10).
///
/// # Safety
/// `this` is a live `Image`; non-null `lockers` is a live `std::list`, a
/// non-null `exclusive` is writable, and a non-null `tag` is a live string.
#[unsafe(export_name = "_ZN6librbd5Image12list_lockersEPNSt7__cxx114listINS_8locker_tESaIS3_EEEPbPNS1_12basic_stringIcSt11char_traitsIcESaIcEEE")]
pub unsafe extern "C-unwind" fn image_list_lockers(
    this: *mut Image,
    lockers: *mut GnuList<Locker>,
    exclusive: *mut bool,
    tag: *mut GnuString,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || lockers.is_null() || exclusive.is_null() || tag.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        list_lockers_body(ctx, lockers, exclusive, tag, rbd_list_lockers)
    })
}

/// `Image::list_watchers(std::list<image_watcher_t>&)`: L rep-ok — the list is
/// replaced only on success (spec section 13, S10).
///
/// # Safety
/// `this` is a live `Image`; a non-null `watchers` is a live `std::list`.
#[unsafe(export_name = "_ZN6librbd5Image13list_watchersERNSt7__cxx114listINS_15image_watcher_tESaIS3_EEE")]
pub unsafe extern "C-unwind" fn image_list_watchers(
    this: *mut Image,
    watchers: *mut GnuList<ImageWatcherRow>,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() || watchers.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        list_watchers_body(ctx, watchers, rbd_watchers_list, rbd_watchers_list_cleanup)
    })
}

/// `Image::update_watch(UpdateWatchCtx*, uint64_t*)`: U trampoline.
///
/// # Safety
/// `this` is a live `Image`; `wctx` is null or an app-owned watch context that
/// outlives the watch; a non-null `handle` is writable.
#[unsafe(export_name = "_ZN6librbd5Image12update_watchEPNS_14UpdateWatchCtxEPm")]
pub unsafe extern "C-unwind" fn image_update_watch(
    this: *mut Image,
    wctx: *mut UpdateWatchCtx,
    handle: *mut u64,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        update_watch_body(ctx, wctx, handle, rbd_update_watch)
    })
}

/// `Image::update_unwatch(uint64_t)`: W.
///
/// # Safety
/// `this` is a live `Image`; `handle` came from `update_watch`.
#[unsafe(export_name = "_ZN6librbd5Image14update_unwatchEm")]
pub unsafe extern "C-unwind" fn image_update_unwatch(this: *mut Image, handle: u64) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { rbd_update_unwatch(ctx, handle) })
}

/// `Image::quiesce_watch(QuiesceWatchCtx*, uint64_t*)`: Q trampolines.
///
/// # Safety
/// `this` is a live `Image`; `qctx` is null or an app-owned watch context that
/// outlives the watch; a non-null `handle` is writable.
#[unsafe(export_name = "_ZN6librbd5Image13quiesce_watchEPNS_15QuiesceWatchCtxEPm")]
pub unsafe extern "C-unwind" fn image_quiesce_watch(
    this: *mut Image,
    qctx: *mut QuiesceWatchCtx,
    handle: *mut u64,
) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || {
        quiesce_watch_body(ctx, qctx, handle, rbd_quiesce_watch)
    })
}

/// `Image::quiesce_unwatch(uint64_t)`: W.
///
/// # Safety
/// `this` is a live `Image`; `handle` came from `quiesce_watch`.
#[unsafe(export_name = "_ZN6librbd5Image15quiesce_unwatchEm")]
pub unsafe extern "C-unwind" fn image_quiesce_unwatch(this: *mut Image, handle: u64) -> c_int {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return -libc::EINVAL;
    }
    guarded(-libc::EIO, || unsafe { rbd_quiesce_unwatch(ctx, handle) })
}

/// `Image::quiesce_complete(uint64_t, int)`: void; a closed image is a no-op
/// (spec section 12).
///
/// # Safety
/// `this` is a live `Image`; `handle` came from `quiesce_watch`.
#[unsafe(export_name = "_ZN6librbd5Image16quiesce_completeEmi")]
pub unsafe extern "C-unwind" fn image_quiesce_complete(
    this: *mut Image,
    handle: u64,
    result: c_int,
) {
    let ctx = unsafe { image_ctx(this) };
    if ctx.is_null() {
        return;
    }
    guarded((), || unsafe { rbd_quiesce_complete(ctx, handle, result) });
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ffi::CStr;
    use core::ptr::null;
    use std::ffi::CString;
    use std::sync::atomic::{AtomicPtr, AtomicUsize, Ordering};

    /// The image handle the bodies hand to the core; every fake asserts it, so
    /// a body that drops the handle fails here, not only on a cluster.
    const FAKE_CTX: *mut c_void = 0x5eed_0000 as *mut c_void;

    fn image_storage() -> (Box<[u64; 3]>, *mut Image) {
        let mut storage = Box::new([0u64; 3]);
        storage[1] = 0x5a5a_5a5a_5a5a_5a5a;
        storage[2] = 0x5a5a_5a5a_5a5a_5a5a;
        let this = storage.as_mut_ptr().cast::<Image>();
        unsafe { (*this).ctx = null_mut() };
        (storage, this)
    }

    fn string_storage() -> (Box<[u64; 4]>, *mut GnuString) {
        let mut storage = Box::new([0u64; 4]);
        let string = storage.as_mut_ptr().cast::<GnuString>();
        unsafe {
            GnuString::construct(string);
            GnuString::assign(string, b"sentinel");
        }
        (storage, string)
    }

    fn locker_list() -> (Box<[u64; 3]>, *mut GnuList<Locker>) {
        let mut storage = Box::new([0u64; 3]);
        let list = storage.as_mut_ptr().cast::<GnuList<Locker>>();
        unsafe {
            GnuList::construct(list);
            GnuList::push_back_with(list, |slot| {
                GnuString::construct_from(&raw mut (*slot).client, b"sentinel");
                GnuString::construct_from(&raw mut (*slot).cookie, b"sentinel");
                GnuString::construct_from(&raw mut (*slot).address, b"sentinel");
            });
        }
        (storage, list)
    }

    fn watcher_list() -> (Box<[u64; 3]>, *mut GnuList<ImageWatcherRow>) {
        let mut storage = Box::new([0u64; 3]);
        let list = storage.as_mut_ptr().cast::<GnuList<ImageWatcherRow>>();
        unsafe {
            GnuList::construct(list);
            GnuList::push_back_with(list, |slot| {
                GnuString::construct_from(&raw mut (*slot).addr, b"sentinel");
                (*slot).id = 99;
                (*slot).cookie = 99;
            });
        }
        (storage, list)
    }

    /// Every watch/lock method on a closed image is refused before the core,
    /// and every out-parameter stays untouched (spec sections 9 and 12).
    #[test]
    fn s10_watch_closed_image_argument_checks() {
        let (storage, this) = image_storage();
        let (_client_storage, client) = string_storage();
        let (_cookie_storage, cookie) = string_storage();
        let (_tag_storage, tag) = string_storage();
        let (_lockers_storage, lockers) = locker_list();
        let (_watchers_storage, watchers) = watcher_list();
        let mut owners_storage = [0u64; 3];
        let owners = owners_storage.as_mut_ptr().cast::<GnuList<GnuString>>();
        unsafe { GnuList::construct(owners) };
        let mut exclusive = true;
        let mut mode = 7;
        let mut handle = 0xDEAD_BEEFu64;
        let vtable: [*const c_void; 4] = [null(), null(), null(), null()];
        let mut object = UpdateWatchCtx {
            vptr: vtable.as_ptr().cast::<c_void>(),
        };
        let mut quiesce_object = QuiesceWatchCtx {
            vptr: vtable.as_ptr().cast::<c_void>(),
        };
        unsafe {
            assert_eq!(image_break_lock(this, client, cookie), -libc::EINVAL);
            assert_eq!(image_lock_break(this, 0, client), -libc::EINVAL);
            assert_eq!(image_lock_shared(this, cookie, tag), -libc::EINVAL);
            assert_eq!(image_lock_exclusive(this, cookie), -libc::EINVAL);
            assert_eq!(image_unlock(this, cookie), -libc::EINVAL);
            assert_eq!(image_lock_acquire(this, 0), -libc::EINVAL);
            assert_eq!(image_lock_release(this), -libc::EINVAL);
            assert_eq!(
                image_lock_get_owners(this, &mut mode, owners),
                -libc::EINVAL
            );
            assert_eq!(
                image_list_lockers(this, lockers, &mut exclusive, tag),
                -libc::EINVAL
            );
            assert_eq!(image_list_watchers(this, watchers), -libc::EINVAL);
            assert_eq!(
                image_update_watch(this, &mut object, &mut handle),
                -libc::EINVAL
            );
            assert_eq!(image_update_unwatch(this, 1), -libc::EINVAL);
            assert_eq!(
                image_quiesce_watch(this, &mut quiesce_object, &mut handle),
                -libc::EINVAL
            );
            assert_eq!(image_quiesce_unwatch(this, 1), -libc::EINVAL);
            image_quiesce_complete(this, 1, 0);
            // The outs stayed untouched.
            assert_eq!(mode, 7);
            assert_eq!(handle, 0xDEAD_BEEF);
            assert!(exclusive);
            assert_eq!(GnuString::as_bytes(tag), b"sentinel");
            assert_eq!(GnuList::len(lockers), 1);
            assert_eq!(GnuList::len(watchers), 1);
            assert_eq!(GnuList::len(owners), 0);
            GnuList::destroy(lockers);
            GnuList::destroy(watchers);
            GnuList::destroy(owners);
            GnuString::destroy(tag);
            GnuString::destroy(cookie);
            GnuString::destroy(client);
        }
        assert_eq!(storage[1], 0x5a5a_5a5a_5a5a_5a5a);
        assert_eq!(storage[2], 0x5a5a_5a5a_5a5a_5a5a);
    }

    /// Null out-arguments and null contexts are refused before the core; the
    /// fake handle word is never dereferenced because every call is refused.
    #[test]
    fn s10_watch_null_arguments() {
        let mut storage = [0x1234_5678_9abc_def0_u64, 0, 0];
        let this = storage.as_mut_ptr().cast::<Image>();
        unsafe { (*this).ctx = storage.as_ptr() as *mut c_void };
        let (_client_storage, client) = string_storage();
        unsafe {
            assert_eq!(
                image_break_lock(this, client, core::ptr::null()),
                -libc::EINVAL
            );
            assert_eq!(image_lock_break(this, 0, core::ptr::null()), -libc::EINVAL);
            assert_eq!(
                image_lock_shared(this, client, core::ptr::null()),
                -libc::EINVAL
            );
            assert_eq!(image_lock_exclusive(this, core::ptr::null()), -libc::EINVAL);
            assert_eq!(image_unlock(this, core::ptr::null()), -libc::EINVAL);
            assert_eq!(
                image_lock_get_owners(this, core::ptr::null_mut(), core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_list_lockers(
                    this,
                    core::ptr::null_mut(),
                    core::ptr::null_mut(),
                    core::ptr::null_mut()
                ),
                -libc::EINVAL
            );
            assert_eq!(
                image_list_watchers(this, core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_update_watch(this, core::ptr::null_mut(), core::ptr::null_mut()),
                -libc::EINVAL
            );
            assert_eq!(
                image_quiesce_watch(this, core::ptr::null_mut(), core::ptr::null_mut()),
                -libc::EINVAL
            );
        }
    }

    // ---- bodies against fakes standing in for the C core ----

    fn put(out: *mut c_char, bytes: &[u8]) {
        unsafe {
            core::ptr::copy_nonoverlapping(bytes.as_ptr(), out.cast::<u8>(), bytes.len());
            out.add(bytes.len()).write(0);
        }
    }

    const LOCKER_TAG: &[u8] = b"s10-tag";
    const LOCKER_CLIENT: &[u8] = b"client.42";
    const LOCKER_COOKIE: &[u8] = b"s10-cookie";
    const LOCKER_ADDR: &[u8] = b"10.0.0.1:0/1";

    /// `rbd_list_lockers`: one locker; -ERANGE with the four lengths on the
    /// probe, the count on success.
    extern "C" fn fake_list_lockers(
        image: *mut c_void,
        exclusive: *mut c_int,
        tag: *mut c_char,
        tag_len: *mut usize,
        clients: *mut c_char,
        clients_len: *mut usize,
        cookies: *mut c_char,
        cookies_len: *mut usize,
        addrs: *mut c_char,
        addrs_len: *mut usize,
    ) -> isize {
        assert_eq!(image, FAKE_CTX);
        let needed_tag = LOCKER_TAG.len() + 1;
        let needed_clients = LOCKER_CLIENT.len() + 1;
        let needed_cookies = LOCKER_COOKIE.len() + 1;
        let needed_addrs = LOCKER_ADDR.len() + 1;
        let have_tag = unsafe { *tag_len };
        let have_clients = unsafe { *clients_len };
        let have_cookies = unsafe { *cookies_len };
        let have_addrs = unsafe { *addrs_len };
        unsafe {
            *exclusive = 1;
            *tag_len = needed_tag;
            *clients_len = needed_clients;
            *cookies_len = needed_cookies;
            *addrs_len = needed_addrs;
        }
        if have_tag < needed_tag
            || have_clients < needed_clients
            || have_cookies < needed_cookies
            || have_addrs < needed_addrs
        {
            return -(libc::ERANGE as isize);
        }
        put(tag, LOCKER_TAG);
        put(clients, LOCKER_CLIENT);
        put(cookies, LOCKER_COOKIE);
        put(addrs, LOCKER_ADDR);
        1
    }

    extern "C" fn fake_list_lockers_error(
        image: *mut c_void,
        _exclusive: *mut c_int,
        _tag: *mut c_char,
        _tag_len: *mut usize,
        _clients: *mut c_char,
        _clients_len: *mut usize,
        _cookies: *mut c_char,
        _cookies_len: *mut usize,
        _addrs: *mut c_char,
        _addrs_len: *mut usize,
    ) -> isize {
        assert_eq!(image, FAKE_CTX);
        -(libc::EIO as isize)
    }

    /// rep-ok: the prefilled list is replaced on success and the exclusive
    /// flag and tag are written; on error all three stay untouched (R0).
    #[test]
    fn list_lockers_replaces_on_success_and_leaves_on_error() {
        let (_storage, lockers) = locker_list();
        let (_tag_storage, tag) = string_storage();
        let mut exclusive = false;
        assert_eq!(
            list_lockers_body(FAKE_CTX, lockers, &mut exclusive, tag, fake_list_lockers),
            0
        );
        assert_eq!(unsafe { GnuList::len(lockers) }, 1);
        let entry = unsafe { GnuList::front(lockers) };
        unsafe {
            assert_eq!(
                GnuString::as_bytes(&raw const (*entry).client),
                LOCKER_CLIENT
            );
            assert_eq!(
                GnuString::as_bytes(&raw const (*entry).cookie),
                LOCKER_COOKIE
            );
            assert_eq!(
                GnuString::as_bytes(&raw const (*entry).address),
                LOCKER_ADDR
            );
            assert!(exclusive);
            assert_eq!(GnuString::as_bytes(tag), LOCKER_TAG);
        }

        // Error: everything stays as it was.
        let (_error_storage, error_list) = locker_list();
        let (_error_tag_storage, error_tag) = string_storage();
        let mut error_exclusive = true;
        assert_eq!(
            list_lockers_body(
                FAKE_CTX,
                error_list,
                &mut error_exclusive,
                error_tag,
                fake_list_lockers_error
            ),
            -libc::EIO
        );
        assert_eq!(unsafe { GnuList::len(error_list) }, 1);
        let entry = unsafe { GnuList::front(error_list) };
        assert_eq!(
            unsafe { GnuString::as_bytes(&raw const (*entry).client) },
            b"sentinel"
        );
        assert!(error_exclusive);
        assert_eq!(unsafe { GnuString::as_bytes(error_tag) }, b"sentinel");
        unsafe {
            GnuList::destroy(lockers);
            GnuList::destroy(error_list);
            GnuString::destroy(tag);
            GnuString::destroy(error_tag);
        }
    }

    /// `rbd_watchers_list`: two watchers; -ERANGE with the count on the probe.
    extern "C" fn fake_watchers(
        image: *mut c_void,
        rows: *mut RbdImageWatcher,
        count: *mut usize,
    ) -> c_int {
        assert_eq!(image, FAKE_CTX);
        let capacity = unsafe { *count };
        unsafe { *count = 2 };
        if capacity < 2 {
            return -libc::ERANGE;
        }
        for (index, (addr, id, cookie)) in
            [("10.0.0.1:0/1", 7i64, 11u64), ("10.0.0.2:0/2", 8i64, 12u64)]
                .into_iter()
                .enumerate()
        {
            let addr = CString::new(addr).unwrap().into_raw();
            unsafe {
                rows.add(index).write(RbdImageWatcher { addr, id, cookie });
            }
        }
        0
    }

    /// rep-ok: the prefilled list is replaced on success, the C addresses are
    /// freed with the C cleanup, and an error leaves the list untouched.
    #[test]
    fn list_watchers_replaces_on_success() {
        let (_storage, watchers) = watcher_list();
        assert_eq!(
            list_watchers_body(FAKE_CTX, watchers, fake_watchers, rbd_watchers_list_cleanup),
            0
        );
        assert_eq!(unsafe { GnuList::len(watchers) }, 2);
        unsafe {
            let first = GnuList::front(watchers);
            assert_eq!(
                GnuString::as_bytes(&raw const (*first).addr),
                b"10.0.0.1:0/1"
            );
            assert_eq!((*first).id, 7);
            assert_eq!((*first).cookie, 11);
            let second = GnuList::back(watchers);
            assert_eq!(
                GnuString::as_bytes(&raw const (*second).addr),
                b"10.0.0.2:0/2"
            );
            GnuList::destroy(watchers);
        }

        let (_error_storage, error_list) = watcher_list();
        extern "C" fn fake_watchers_error(
            image: *mut c_void,
            _rows: *mut RbdImageWatcher,
            _count: *mut usize,
        ) -> c_int {
            assert_eq!(image, FAKE_CTX);
            -libc::EIO
        }
        assert_eq!(
            list_watchers_body(
                FAKE_CTX,
                error_list,
                fake_watchers_error,
                rbd_watchers_list_cleanup
            ),
            -libc::EIO
        );
        assert_eq!(unsafe { GnuList::len(error_list) }, 1);
        let entry = unsafe { GnuList::front(error_list) };
        assert_eq!(
            unsafe { GnuString::as_bytes(&raw const (*entry).addr) },
            b"sentinel"
        );
        unsafe { GnuList::destroy(error_list) };
    }

    /// `rbd_lock_get_owners`: one owner; -ERANGE with the count on the probe.
    extern "C" fn fake_lock_get_owners(
        image: *mut c_void,
        lock_mode: *mut c_int,
        owners: *mut *mut c_char,
        max_owners: *mut usize,
    ) -> c_int {
        assert_eq!(image, FAKE_CTX);
        let capacity = unsafe { *max_owners };
        unsafe {
            *lock_mode = 1;
            *max_owners = 1;
        }
        if capacity < 1 {
            return -libc::ERANGE;
        }
        let owner = CString::new("10.0.0.1:0/1").unwrap().into_raw();
        unsafe { owners.write(owner) };
        0
    }

    /// rep-ok: the list and the mode are written on success, both stay
    /// untouched on error.
    #[test]
    fn lock_get_owners_replaces_on_success() {
        let mut owners_storage = [0u64; 3];
        let owners = owners_storage.as_mut_ptr().cast::<GnuList<GnuString>>();
        unsafe {
            GnuList::construct(owners);
            GnuList::push_back_with(owners, |slot| {
                GnuString::construct_from(slot, b"sentinel");
            });
        }
        let mut mode = 7;
        assert_eq!(
            lock_get_owners_body(
                FAKE_CTX,
                &mut mode,
                owners,
                fake_lock_get_owners,
                rbd_lock_get_owners_cleanup
            ),
            0
        );
        assert_eq!(mode, 1);
        assert_eq!(unsafe { GnuList::len(owners) }, 1);
        let owner = unsafe { GnuList::front(owners) };
        assert_eq!(unsafe { GnuString::as_bytes(owner) }, b"10.0.0.1:0/1");

        extern "C" fn fake_lock_get_owners_error(
            image: *mut c_void,
            _lock_mode: *mut c_int,
            _owners: *mut *mut c_char,
            _max_owners: *mut usize,
        ) -> c_int {
            assert_eq!(image, FAKE_CTX);
            -libc::EIO
        }
        let mut error_owners_storage = [0u64; 3];
        let error_owners = error_owners_storage
            .as_mut_ptr()
            .cast::<GnuList<GnuString>>();
        unsafe {
            GnuList::construct(error_owners);
            GnuList::push_back_with(error_owners, |slot| {
                GnuString::construct_from(slot, b"sentinel");
            });
        }
        let mut error_mode = 7;
        assert_eq!(
            lock_get_owners_body(
                FAKE_CTX,
                &mut error_mode,
                error_owners,
                fake_lock_get_owners_error,
                rbd_lock_get_owners_cleanup
            ),
            -libc::EIO
        );
        assert_eq!(error_mode, 7);
        assert_eq!(unsafe { GnuList::len(error_owners) }, 1);
        let entry = unsafe { GnuList::front(error_owners) };
        assert_eq!(unsafe { GnuString::as_bytes(entry) }, b"sentinel");
        unsafe {
            GnuList::destroy(owners);
            GnuList::destroy(error_owners);
        }
    }

    // ---- U/Q trampolines ----

    static NOTIFY_ARG: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static NOTIFY_CALLS: AtomicUsize = AtomicUsize::new(0);
    static QUIESCE_ARG: AtomicPtr<c_void> = AtomicPtr::new(null_mut());
    static QUIESCE_CALLS: AtomicUsize = AtomicUsize::new(0);
    static UNQUIESCE_CALLS: AtomicUsize = AtomicUsize::new(0);

    unsafe extern "C" fn fake_notify(context: *mut c_void) {
        assert_eq!(context, NOTIFY_ARG.load(Ordering::SeqCst));
        NOTIFY_CALLS.fetch_add(1, Ordering::SeqCst);
    }

    unsafe extern "C" fn fake_quiesce(context: *mut c_void) {
        assert_eq!(context, QUIESCE_ARG.load(Ordering::SeqCst));
        QUIESCE_CALLS.fetch_add(1, Ordering::SeqCst);
    }

    unsafe extern "C" fn fake_unquiesce(context: *mut c_void) {
        assert_eq!(context, QUIESCE_ARG.load(Ordering::SeqCst));
        UNQUIESCE_CALLS.fetch_add(1, Ordering::SeqCst);
    }

    /// `rbd_update_watch` gets the slot-2 trampoline and the app object; the
    /// body hands the real image handle to the core.
    #[test]
    fn update_watch_calls_slot_two_with_the_app_object() {
        extern "C" fn register(
            image: *mut c_void,
            handle: *mut u64,
            callback: UpdateCallback,
            arg: *mut c_void,
        ) -> c_int {
            assert_eq!(image, FAKE_CTX);
            unsafe {
                callback(arg);
                handle.write(7);
            }
            0
        }
        let vtable: [*const c_void; 4] = [null(), null(), fake_notify as *const c_void, null()];
        let mut object = UpdateWatchCtx {
            vptr: vtable.as_ptr().cast::<c_void>(),
        };
        NOTIFY_ARG.store((&raw mut object).cast::<c_void>(), Ordering::SeqCst);
        let mut handle = 0u64;
        assert_eq!(
            update_watch_body(FAKE_CTX, &mut object, &mut handle, register),
            0
        );
        assert_eq!(handle, 7);
        assert_eq!(NOTIFY_CALLS.load(Ordering::SeqCst), 1);
        // A null context or handle is refused.
        assert_eq!(
            update_watch_body(FAKE_CTX, null_mut(), &mut handle, register),
            -libc::EINVAL
        );
        assert_eq!(
            update_watch_body(FAKE_CTX, &mut object, null_mut(), register),
            -libc::EINVAL
        );
    }

    /// `rbd_quiesce_watch` gets the slot-2 and slot-3 trampolines and the app
    /// object; the body hands the real image handle to the core.
    #[test]
    fn quiesce_watch_calls_slots_two_and_three_with_the_app_object() {
        extern "C" fn register(
            image: *mut c_void,
            quiesce: Option<unsafe extern "C" fn(*mut c_void)>,
            unquiesce: Option<unsafe extern "C" fn(*mut c_void)>,
            arg: *mut c_void,
            handle: *mut u64,
        ) -> c_int {
            assert_eq!(image, FAKE_CTX);
            unsafe {
                quiesce.unwrap()(arg);
                unquiesce.unwrap()(arg);
                handle.write(9);
            }
            0
        }
        let vtable: [*const c_void; 4] = [
            null(),
            null(),
            fake_quiesce as *const c_void,
            fake_unquiesce as *const c_void,
        ];
        let mut object = QuiesceWatchCtx {
            vptr: vtable.as_ptr().cast::<c_void>(),
        };
        QUIESCE_ARG.store((&raw mut object).cast::<c_void>(), Ordering::SeqCst);
        let mut handle = 0u64;
        assert_eq!(
            quiesce_watch_body(FAKE_CTX, &mut object, &mut handle, register),
            0
        );
        assert_eq!(handle, 9);
        assert_eq!(QUIESCE_CALLS.load(Ordering::SeqCst), 1);
        assert_eq!(UNQUIESCE_CALLS.load(Ordering::SeqCst), 1);
    }

    // ---- S-in string handling ----

    extern "C" fn fake_cookie(image: *mut c_void, cookie: *const c_char) -> c_int {
        assert_eq!(image, FAKE_CTX);
        assert_eq!(unsafe { CStr::from_ptr(cookie) }, c"cookie");
        0
    }

    extern "C" fn fake_shared(
        image: *mut c_void,
        cookie: *const c_char,
        tag: *const c_char,
    ) -> c_int {
        assert_eq!(image, FAKE_CTX);
        assert_eq!(unsafe { CStr::from_ptr(cookie) }, c"cookie");
        assert_eq!(unsafe { CStr::from_ptr(tag) }, c"tag");
        0
    }

    extern "C" fn fake_break_lock(
        image: *mut c_void,
        client: *const c_char,
        cookie: *const c_char,
    ) -> c_int {
        assert_eq!(image, FAKE_CTX);
        assert_eq!(unsafe { CStr::from_ptr(client) }, c"client.42");
        assert_eq!(unsafe { CStr::from_ptr(cookie) }, c"cookie");
        0
    }

    extern "C" fn fake_lock_break(image: *mut c_void, mode: c_int, owner: *const c_char) -> c_int {
        assert_eq!(image, FAKE_CTX);
        assert_eq!(mode, 1);
        assert_eq!(unsafe { CStr::from_ptr(owner) }, c"10.0.0.1:0/1");
        0
    }

    /// The S-in bodies hand the real handle and the NUL-terminated strings to
    /// the core; an interior NUL is -EINVAL before the call (spec section 9).
    #[test]
    fn lock_bodies_pass_the_handle_and_reject_interior_nul() {
        assert_eq!(lock_cookie_body(FAKE_CTX, b"cookie", fake_cookie), 0);
        assert_eq!(
            lock_cookie_body(FAKE_CTX, b"co\0okie", fake_cookie),
            -libc::EINVAL
        );
        assert_eq!(
            lock_shared_body(FAKE_CTX, b"cookie", b"tag", fake_shared),
            0
        );
        assert_eq!(
            lock_shared_body(FAKE_CTX, b"cookie", b"ta\0g", fake_shared),
            -libc::EINVAL
        );
        assert_eq!(
            break_lock_body(FAKE_CTX, b"client.42", b"cookie", fake_break_lock),
            0
        );
        assert_eq!(
            break_lock_body(FAKE_CTX, b"client\0.42", b"cookie", fake_break_lock),
            -libc::EINVAL
        );
        assert_eq!(
            lock_break_body(FAKE_CTX, 1, b"10.0.0.1:0/1", fake_lock_break),
            0
        );
        assert_eq!(
            lock_break_body(FAKE_CTX, 1, b"10.0.0.1:0\0/1", fake_lock_break),
            -libc::EINVAL
        );
    }
}

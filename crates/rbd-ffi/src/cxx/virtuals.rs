// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! App-implemented virtual bases and their data symbols (spec section 10).
//!
//! `ProgressContext` exports its destructors and vtable; `UpdateWatchCtx` and
//! `QuiesceWatchCtx` have inline destructors, so their vtables live in the app
//! and only the typeinfo names and typeinfos are exported here. The classes
//! have no bases, so every typeinfo is a `__class_type_info`. We never call
//! slot 0 or 1 of an app object: the app owns its lifetime.
use super::layout::ProgressContext;
use gnucxx::{cxa_pure_virtual, data_symbols, export_pair, gnu_delete};

data_symbols! {
    (name PROGRESS_NAME "_ZTSN6librbd15ProgressContextE" "N6librbd15ProgressContextE")
    (name UPDATE_NAME "_ZTSN6librbd14UpdateWatchCtxE" "N6librbd14UpdateWatchCtxE")
    (name QUIESCE_NAME "_ZTSN6librbd15QuiesceWatchCtxE" "N6librbd15QuiesceWatchCtxE")
    (info PROGRESS_INFO "_ZTIN6librbd15ProgressContextE" PROGRESS_NAME)
    (info UPDATE_INFO "_ZTIN6librbd14UpdateWatchCtxE" UPDATE_NAME)
    (info QUIESCE_INFO "_ZTIN6librbd15QuiesceWatchCtxE" QUIESCE_NAME)
    (table PROGRESS_VTABLE "_ZTVN6librbd15ProgressContextE" PROGRESS_INFO
        [progress_context_dtor_1, progress_context_deleting_dtor, cxa_pure_virtual])
}

export_pair! {
    "_ZN6librbd15ProgressContextD1Ev" => progress_context_dtor_1,
    "_ZN6librbd15ProgressContextD2Ev" => progress_context_dtor_2;
    // D1 and D2: nothing to release.
    unsafe extern "C-unwind" fn progress_context_dtor(_this: *mut ProgressContext) {}
}

/// `ProgressContext::~ProgressContext()` D0 (deleting): D1, then the sized
/// global `operator delete(this, 8)`.
///
/// # Safety
/// `this` was allocated with the global `operator new` for a plain
/// `ProgressContext` (an 8-byte object).
#[unsafe(export_name = "_ZN6librbd15ProgressContextD0Ev")]
pub unsafe extern "C-unwind" fn progress_context_deleting_dtor(this: *mut ProgressContext) {
    unsafe {
        progress_context_dtor_1(this);
        gnu_delete(this.cast(), size_of::<ProgressContext>());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::ffi::{CStr, c_void};

    fn name(bytes: &'static [u8]) -> &'static str {
        CStr::from_bytes_with_nul(bytes).unwrap().to_str().unwrap()
    }

    #[test]
    fn typeinfo_names_are_the_mangled_class_names_with_their_nul() {
        assert_eq!(name(&PROGRESS_NAME), "N6librbd15ProgressContextE");
        assert_eq!(name(&UPDATE_NAME), "N6librbd14UpdateWatchCtxE");
        assert_eq!(name(&QUIESCE_NAME), "N6librbd15QuiesceWatchCtxE");
        assert_eq!(PROGRESS_NAME.len(), 27);
    }

    #[test]
    fn typeinfos_point_at_their_names() {
        let expect = [
            (&PROGRESS_INFO, PROGRESS_NAME.as_ptr()),
            (&UPDATE_INFO, UPDATE_NAME.as_ptr()),
            (&QUIESCE_INFO, QUIESCE_NAME.as_ptr()),
        ];
        for (info, name) in expect {
            assert_eq!(info.len(), 2);
            assert_eq!(info[1].0, name.cast());
        }
        assert_eq!(PROGRESS_INFO[0].0, UPDATE_INFO[0].0);
        assert_eq!(PROGRESS_INFO[0].0, QUIESCE_INFO[0].0);
        assert!(!PROGRESS_INFO[0].0.is_null());
    }

    #[test]
    fn vtable_holds_offset_typeinfo_d1_d0_and_pure_virtual() {
        assert_eq!(PROGRESS_VTABLE.len(), 5);
        assert!(PROGRESS_VTABLE[0].0.is_null());
        assert_eq!(PROGRESS_VTABLE[1].0, (&raw const PROGRESS_INFO).cast());
        assert_eq!(
            PROGRESS_VTABLE[2].0,
            progress_context_dtor_1 as *const c_void
        );
        assert_eq!(
            PROGRESS_VTABLE[3].0,
            progress_context_deleting_dtor as *const c_void
        );
        assert_eq!(PROGRESS_VTABLE[4].0, cxa_pure_virtual as *const c_void);
    }

    #[test]
    fn d1_d2_are_no_ops_and_d0_deletes() {
        let object = unsafe { gnucxx::gnu_new(size_of::<ProgressContext>()) };
        let this = object.cast::<ProgressContext>();
        unsafe {
            this.write(ProgressContext {
                vptr: PROGRESS_VTABLE[2..].as_ptr().cast(),
            });
            progress_context_dtor_1(this);
            progress_context_dtor_2(this);
            assert!(!(*this).vptr.is_null());
            progress_context_deleting_dtor(this);
        }
    }
}

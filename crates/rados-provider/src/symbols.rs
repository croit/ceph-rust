// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Resolution of the librados entry points of the consumer's library.
//!
//! rbd-ffi and striper-ffi both resolve every librados call through this
//! resolver (adr 0526): one mechanism, each crate's own symbol table.

use std::sync::OnceLock;

/// Sonames of an already loaded librados: the runtime name a consumer links and
/// the development link name.
const SONAMES: [&[u8]; 2] = [b"librados.so.2\0", b"librados.so\0"];

/// A required librados entry point that the process does not export.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MissingSymbol {
    /// The symbol name without its terminating NUL.
    pub name: String,
}

impl std::fmt::Display for MissingSymbol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "the process does not export the librados entry point {}",
            self.name
        )
    }
}

impl std::error::Error for MissingSymbol {}

/// The librados entry points of the consumer's library instance.
///
/// The consumer owns the librados instance that created its ioctx and keeps
/// it loaded while it uses the adapter. Its entry points belong to that
/// instance, never to a second copy: loading a library by path can add a
/// second librados to the process, and the C ABI cannot express the
/// difference, so an ioctx of one instance would reach the other.
///
/// A program that links librados itself has the entry points in the global
/// scope. A program that loads its driver as a module (QEMU's `block-rbd.so`,
/// a librbd consumer loading `libradosstriper.so.1`) has them in that module's
/// local scope: the module links both libraries, so the soname is already
/// loaded, but `RTLD_DEFAULT` does not see it. The fallback addresses that
/// loaded object by soname with `RTLD_NOLOAD`; it never loads a library and
/// never creates a second instance.
#[derive(Clone, Copy, Debug, Default)]
pub struct Symbols;

impl Symbols {
    /// Resolve one entry point by its NUL-terminated name.
    ///
    /// # Safety
    /// The named symbol must have the signature of `T`.
    pub unsafe fn get<T: Copy>(&self, name: &[u8]) -> Result<T, MissingSymbol> {
        let mut symbol = unsafe { libc::dlsym(libc::RTLD_DEFAULT, name.as_ptr().cast()) };
        if symbol.is_null() {
            let loaded = loaded_librados();
            if !loaded.is_null() {
                symbol = unsafe { libc::dlsym(loaded, name.as_ptr().cast()) };
            }
        }
        if symbol.is_null() {
            return Err(MissingSymbol {
                name: String::from_utf8_lossy(name.strip_suffix(&[0]).unwrap_or(name)).into_owned(),
            });
        }
        // SAFETY: the caller guarantees the signature of the symbol. The
        // address of an entry point holds the same bits as a function
        // pointer.
        Ok(unsafe { *std::ptr::addr_of!(symbol).cast::<T>() })
    }
}

/// Handle of the librados instance the consumer already loaded, or null.
///
/// `RTLD_NOLOAD` returns the loaded object instead of loading one; the handle
/// is cached because the process keeps the consumer's library loaded for the
/// life of its ioctxs (adr 0526).
fn loaded_librados() -> *mut libc::c_void {
    static HANDLE: OnceLock<usize> = OnceLock::new();
    *HANDLE.get_or_init(|| {
        for soname in SONAMES {
            // SAFETY: the pointer is a valid NUL-terminated soname; a failed
            // lookup returns null and loads nothing.
            let handle = unsafe {
                libc::dlopen(soname.as_ptr().cast(), libc::RTLD_LAZY | libc::RTLD_NOLOAD)
            };
            if !handle.is_null() {
                return handle as usize;
            }
        }
        0
    }) as *mut libc::c_void
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A name the process cannot export is reported with the name without its
    /// NUL terminator.
    #[test]
    fn missing_symbol_reports_the_name() {
        let error =
            unsafe { Symbols.get::<*mut libc::c_void>(b"__rados_provider_no_such_symbol\0") }
                .unwrap_err();
        assert_eq!(error.name, "__rados_provider_no_such_symbol");
        assert!(
            error
                .to_string()
                .contains("__rados_provider_no_such_symbol")
        );
    }
}

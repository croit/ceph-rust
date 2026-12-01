// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Test-only C++ provider shim for the rbd-ffi foreign boundary
//! (doc/adr/0745-rbd-provider-foreign-boundary.md).
//!
//! Compiles `tests/provider-foreign-exception.cc` with the system C++ compiler
//! (`$CXX`, default `g++`) into a shared object, resolves its entry points on
//! that handle (never through the process-wide scope, so no real librados or
//! libstdc++ symbol is interposed), and re-runs the current test binary for the
//! cases whose documented outcome is process termination.
#![cfg(all(
    feature = "experimental-open",
    target_os = "linux",
    target_env = "gnu",
    target_pointer_width = "64"
))]

use std::{
    ffi::{CStr, CString, c_int, c_void},
    path::PathBuf,
    process::{Command, Output, Stdio},
};

/// Environment variable carrying the shim mode into the child process.
pub(crate) const MODE_ENV: &str = "RBD_PROVIDER_SHIM_MODE";

/// One loaded provider shim.
pub(crate) struct Shim {
    handle: *mut c_void,
}

impl Shim {
    /// Compile the shim for `mode` and load it into the global symbol scope.
    pub(crate) fn load(mode: &str) -> Self {
        let source =
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/provider-foreign-exception.cc");
        let output = std::env::temp_dir().join(format!(
            "rbd-provider-shim-{}-{mode}.so",
            std::process::id()
        ));
        let cxx = std::env::var("CXX").unwrap_or_else(|_| "g++".into());
        let status = Command::new(&cxx)
            .args([
                "-std=c++17",
                "-O1",
                "-g",
                "-Wall",
                "-Wextra",
                "-fPIC",
                "-shared",
            ])
            .arg(&source)
            .arg("-o")
            .arg(&output)
            .status()
            .unwrap_or_else(|error| panic!("{cxx}: {error}"));
        assert!(status.success(), "{cxx} failed on {}", source.display());
        let path = CString::new(output.into_os_string().into_encoded_bytes()).unwrap();
        let handle = unsafe { libc::dlopen(path.as_ptr(), libc::RTLD_NOW | libc::RTLD_LOCAL) };
        assert!(!handle.is_null(), "dlopen: {:?}", unsafe {
            CStr::from_ptr(libc::dlerror())
        });
        Self { handle }
    }

    /// Resolve one shim entry point.
    pub(crate) fn sym<F: Copy>(&self, name: &str) -> F {
        let pointer = unsafe { libc::dlsym(self.handle, c_name(name).as_ptr()) };
        assert!(!pointer.is_null(), "missing shim symbol {name}");
        assert_eq!(size_of::<F>(), size_of::<*mut c_void>());
        unsafe { *std::ptr::addr_of!(pointer).cast::<F>() }
    }

    /// Resolve one entry point the way `RequestFns::resolve` asks for it: the
    /// name is NUL-terminated and the shim's own definition wins over the
    /// libstdc++ one, because only this handle's scope is searched.
    pub(crate) fn resolve(&self, name: &[u8]) -> Result<*mut c_void, i32> {
        let pointer = unsafe { libc::dlsym(self.handle, name.as_ptr().cast()) };
        if pointer.is_null() {
            Err(-libc::EOPNOTSUPP)
        } else {
            Ok(pointer)
        }
    }

    /// Observed callback flags (`kFlag*` in the `.cc`).
    pub(crate) fn flags(&self) -> c_int {
        let flags: unsafe extern "C-unwind" fn() -> c_int = self.sym("rbd_test_shim_flags");
        unsafe { flags() }
    }
}

/// Flag of [`Shim::flags`]: the Rust callback returned to the shim.
pub(crate) const FLAG_NOTIFY_RETURNED: c_int = 2;

fn c_name(name: &str) -> CString {
    CString::new(name).expect("symbol name without NUL")
}

/// Re-run this test binary with `filter` and `mode`, returning its output.
///
/// The child process is required for every case whose documented outcome is
/// termination: the abort cannot be observed in-process, and the shim must not
/// stay in the parent's global symbol scope.
pub(crate) fn run_child(filter: &str, mode: &str) -> Output {
    let exe = std::env::current_exe().expect("test binary path");
    Command::new(exe)
        .args(["--nocapture", "--test-threads=1", filter])
        .env(MODE_ENV, mode)
        .stdin(Stdio::null())
        .output()
        .expect("spawn the child test process")
}

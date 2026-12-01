// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! `rbd_directory` TMAP updates for format-1 image names.
//!
//! Format-1 names live in the data bytes of `rbd_directory`; every mutation
//! is one OSD TMAPUP op on that object. librbd sends it through the C++
//! `IoCtx::tmap_update` entry, because the C `rados_tmap_update` default
//! answers `-EOPNOTSUPP` in the pinned release. [`LegacyDirectoryIo`] is the
//! provider boundary: the real implementation drives that C++ entry, the test
//! fake applies the OSD semantics of [`rustyrbd::apply_tmap_commands`] to an
//! in-memory object.

use super::RadosContextPair;
use std::ffi::CStr;

/// The legacy directory object, in the image ioctx (pool and namespace).
pub const LEGACY_DIRECTORY_OBJECT: &CStr = c"rbd_directory";

/// One atomic TMAPUP command stream against `rbd_directory`.
pub trait LegacyDirectoryIo {
    /// Apply one command stream; an error leaves the object unchanged.
    fn tmap_update(&mut self, commands: &[u8]) -> i32;
}

#[cfg(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64"))]
impl LegacyDirectoryIo for RadosContextPair {
    fn tmap_update(&mut self, commands: &[u8]) -> i32 {
        // Resolved per call: the C++ entry is an optional provider capability
        // (a C-only librados such as ours does not export it), so it must not
        // be a required symbol at context creation. TMAP updates are rare
        // admin operations, not a hot path.
        let Ok(fns) = super::provider_cpp::TmapUpdateFns::resolve(super::provider_cpp::load) else {
            return -libc::EOPNOTSUPP;
        };
        fns.apply(self.metadata_handle(), LEGACY_DIRECTORY_OBJECT, commands)
    }
}

/// Without the GNU LP64 C++ ABI there is no `IoCtx::tmap_update` entry.
#[cfg(not(all(target_os = "linux", target_env = "gnu", target_pointer_width = "64")))]
impl LegacyDirectoryIo for RadosContextPair {
    fn tmap_update(&mut self, _commands: &[u8]) -> i32 {
        -libc::EOPNOTSUPP
    }
}

/// One TMAP `'r' name` unlink of a format-1 image name.
///
/// An absent key is the completed unlink: own treats `-ENOENT` as success at
/// this one call site (V1-2/D1), so a prepare re-run after a crash between Q2
/// and Q3 converges. Every other status, including the flashstore pool's
/// `-EOPNOTSUPP`, is returned unchanged.
pub(crate) fn remove_name(io: &mut impl LegacyDirectoryIo, name: &[u8]) -> Result<(), i32> {
    let commands = rustyrbd::encode_tmap_remove(name).map_err(|_| -libc::EINVAL)?;
    match io.tmap_update(&commands) {
        0 => Ok(()),
        status if status == -libc::ENOENT => Ok(()),
        status => Err(status),
    }
}

/// One TMAP `'s' name <empty>` restore of a format-1 image name.
///
/// SET inserts or replaces, so B10 of a format-1 migration source is
/// idempotent: a re-run after a crash between B10 and B12, and a name that is
/// already listed, are the same success (spec "Abort B0-B13"). Every status is
/// returned unchanged.
pub(crate) fn add_name(io: &mut impl LegacyDirectoryIo, name: &[u8]) -> Result<(), i32> {
    let commands = rustyrbd::encode_tmap_set(name).map_err(|_| -libc::EINVAL)?;
    match io.tmap_update(&commands) {
        0 => Ok(()),
        status => Err(status),
    }
}

#[cfg(test)]
pub(crate) mod fake {
    use super::LegacyDirectoryIo;
    use rustyrbd::{
        LegacyDirectoryEntry, LegacyDirectoryError, apply_tmap_commands, decode_legacy_directory,
    };
    use std::collections::BTreeMap;

    /// In-memory stand-in for the OSD's `rbd_directory` object: the data bytes
    /// one TMAPUP reads and rewrites, the v2 omap entries a TMAPUP never
    /// touches, and a one-shot failure for fault injection.
    #[derive(Default)]
    pub(crate) struct FakeDirectory {
        /// Current object data (an empty map for an absent object).
        pub(crate) data: Vec<u8>,
        /// v2 directory entries, stored in the omap, not the data.
        pub(crate) omap: BTreeMap<Vec<u8>, Vec<u8>>,
        /// Status the next update returns instead of touching the object.
        pub(crate) fail_next: Option<i32>,
        /// Number of updates attempted.
        pub(crate) updates: usize,
    }

    impl FakeDirectory {
        /// Format-1 names in stored (ascending) order.
        pub(crate) fn names(&self) -> Vec<Vec<u8>> {
            decode_legacy_directory(&self.data)
                .expect("fake directory holds a valid tmap")
                .into_iter()
                .map(|LegacyDirectoryEntry { name, .. }| name)
                .collect()
        }
    }

    impl LegacyDirectoryIo for FakeDirectory {
        fn tmap_update(&mut self, commands: &[u8]) -> i32 {
            self.updates += 1;
            if let Some(status) = self.fail_next.take() {
                return status;
            }
            match apply_tmap_commands(&self.data, commands) {
                Ok(data) => {
                    self.data = data;
                    0
                }
                Err(LegacyDirectoryError::NotFound) => -libc::ENOENT,
                Err(_) => -libc::EIO,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::FakeDirectory;
    use super::{LEGACY_DIRECTORY_OBJECT, LegacyDirectoryIo, add_name, remove_name};
    use rustyrbd::{encode_tmap_remove, encode_tmap_set, encode_tmap_set_and_remove};

    #[test]
    fn directory_object_is_the_legacy_rbd_directory() {
        assert_eq!(LEGACY_DIRECTORY_OBJECT.to_bytes(), b"rbd_directory");
    }

    #[test]
    fn set_creates_an_absent_object() {
        let mut directory = FakeDirectory::default();
        assert_eq!(
            directory.tmap_update(&encode_tmap_set(b"first").unwrap()),
            0
        );
        assert_eq!(directory.names(), vec![b"first".to_vec()]);
        assert_eq!(
            directory.data,
            [
                &[0u8; 4][..],
                &[1, 0, 0, 0],
                &[5, 0, 0, 0],
                b"first",
                &[0u8; 4]
            ]
            .concat()
        );
    }

    #[test]
    fn remove_of_an_absent_key_fails_and_leaves_the_object_unchanged() {
        let mut directory = FakeDirectory::default();
        assert_eq!(directory.tmap_update(&encode_tmap_set(b"kept").unwrap()), 0);
        let before = directory.data.clone();
        assert_eq!(
            directory.tmap_update(&encode_tmap_remove(b"absent").unwrap()),
            -libc::ENOENT
        );
        assert_eq!(directory.data, before);
        assert_eq!(directory.names(), vec![b"kept".to_vec()]);
    }

    #[test]
    fn set_and_remove_sort_identically_in_both_orders() {
        for (destination, source) in [("alpha", "zeta"), ("zeta", "alpha")] {
            let mut directory = FakeDirectory::default();
            assert_eq!(
                directory.tmap_update(&encode_tmap_set(source.as_bytes()).unwrap()),
                0
            );
            assert_eq!(
                directory.tmap_update(
                    &encode_tmap_set_and_remove(destination.as_bytes(), source.as_bytes()).unwrap()
                ),
                0
            );
            let mut expected = vec![destination.as_bytes().to_vec()];
            expected.sort();
            assert_eq!(directory.names(), expected, "{source} -> {destination}");
        }
    }

    #[test]
    fn tmap_updates_never_touch_the_v2_omap() {
        let mut directory = FakeDirectory::default();
        directory
            .omap
            .insert(b"v2-image".to_vec(), b"0123456789abcdef".to_vec());
        assert_eq!(
            directory.tmap_update(&encode_tmap_set(b"v1-image").unwrap()),
            0
        );
        assert_eq!(
            directory.omap,
            [(b"v2-image".to_vec(), b"0123456789abcdef".to_vec())].into()
        );
        assert_eq!(directory.names(), vec![b"v1-image".to_vec()]);
    }

    #[test]
    fn an_injected_failure_leaves_the_object_unchanged() {
        let mut directory = FakeDirectory::default();
        assert_eq!(directory.tmap_update(&encode_tmap_set(b"kept").unwrap()), 0);
        let before = directory.data.clone();
        directory.fail_next = Some(-libc::EIO);
        assert_eq!(
            directory.tmap_update(&encode_tmap_set(b"lost").unwrap()),
            -libc::EIO
        );
        assert_eq!(directory.data, before);
        // One-shot: the next update runs normally again.
        assert_eq!(directory.tmap_update(&encode_tmap_set(b"next").unwrap()), 0);
        assert_eq!(directory.names(), vec![b"kept".to_vec(), b"next".to_vec()]);
        assert_eq!(directory.updates, 3);
    }

    #[test]
    fn remove_name_is_idempotent_d1() {
        // Q2 of a format-1 migration source: one TMAP `'r' name`. A crash
        // between Q2 and Q3 leaves the key absent, and the re-run must
        // converge instead of failing the whole prepare with `-ENOENT`
        // (V1-2/D1).
        let mut directory = FakeDirectory::default();
        assert_eq!(
            directory.tmap_update(&encode_tmap_set(b"legacy").unwrap()),
            0
        );
        assert_eq!(remove_name(&mut directory, b"legacy"), Ok(()));
        assert!(directory.names().is_empty());
        assert_eq!(directory.updates, 2);
        assert_eq!(remove_name(&mut directory, b"legacy"), Ok(()));
        assert!(directory.names().is_empty());
        assert_eq!(directory.updates, 3);
    }

    #[test]
    fn remove_name_returns_a_tmap_failure_unchanged() {
        // The flashstore pool answers TMAPUP `-EOPNOTSUPP` (WP-5 OPEN-1); the
        // migration unlink must report it, not swallow it as a completed
        // unlink, and leave the directory untouched.
        let mut directory = FakeDirectory::default();
        assert_eq!(
            directory.tmap_update(&encode_tmap_set(b"legacy").unwrap()),
            0
        );
        let before = directory.data.clone();
        for status in [-libc::EOPNOTSUPP, -libc::EIO] {
            directory.fail_next = Some(status);
            assert_eq!(remove_name(&mut directory, b"legacy"), Err(status));
            assert_eq!(directory.data, before);
        }
        assert_eq!(directory.names(), vec![b"legacy".to_vec()]);
    }

    #[test]
    fn add_name_is_idempotent_b10() {
        // B10 of a format-1 source: one TMAP `'s' name <empty>`. SET inserts
        // or replaces, so a re-run after a crash between B10 and B12 and an
        // already listed name are the same success.
        let mut directory = FakeDirectory::default();
        assert_eq!(add_name(&mut directory, b"legacy"), Ok(()));
        assert_eq!(directory.names(), vec![b"legacy".to_vec()]);
        assert_eq!(add_name(&mut directory, b"legacy"), Ok(()));
        assert_eq!(directory.names(), vec![b"legacy".to_vec()]);
        // The stored value stays empty and a v2 omap entry is untouched.
        directory
            .omap
            .insert(b"v2-image".to_vec(), b"0123456789abcdef".to_vec());
        assert_eq!(add_name(&mut directory, b"legacy"), Ok(()));
        assert_eq!(
            directory.omap,
            [(b"v2-image".to_vec(), b"0123456789abcdef".to_vec())].into()
        );
        // A TMAP failure is reported, not treated as a restored name.
        directory.fail_next = Some(-libc::EOPNOTSUPP);
        assert_eq!(add_name(&mut directory, b"other"), Err(-libc::EOPNOTSUPP));
        assert_eq!(directory.names(), vec![b"legacy".to_vec()]);
    }
}

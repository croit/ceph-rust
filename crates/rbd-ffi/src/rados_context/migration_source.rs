// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The migration-source open context over a live librados ioctx.
//!
//! An `s3` import source resolves `config://` credential references through
//! the monitor config keys of the **destination** cluster (spec
//! `doc/spec/rustyrbd/migration-source-http-s3-nbd.md`, "`config://`
//! references"). [`MonCommand`] already owns that mon-command path, so the
//! seam is one delegation, not a second implementation.

use std::ffi::c_void;

use rustyrbd::migration_source::OpenContext;

use super::MonCommand;

/// The `config://` credential lookup of one import source: the monitor config
/// keys of the destination cluster behind the ioctx the destination record
/// was read from.
///
/// The [`MonCommand`] is built per lookup, so an import that needs no
/// credential (`file`, `http`, or literal `s3` keys) never touches the
/// cluster.
pub(crate) struct MigrationConfigKeys {
    ioctx: *mut c_void,
}

impl MigrationConfigKeys {
    /// The lookup of the destination ioctx.
    pub(crate) fn new(ioctx: *mut c_void) -> Self {
        Self { ioctx }
    }
}

impl OpenContext for MigrationConfigKeys {
    fn config_key_get(&self, key: &str) -> Result<Vec<u8>, i32> {
        let mon = unsafe { MonCommand::from_ioctx(self.ioctx) }?;
        mon.config_key_get(key)
    }
}

// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Conditional image-head refresh through the shared class-read C boundary.

use super::{ClassReadError, RadosContextPair};
use rustyrbd::{HeadObservation, HeadRefreshError, ImageHeader, Versioned};

/// Class-read translation or version-matched head observation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HeadObserveError {
    Read(ClassReadError),
    Refresh(HeadRefreshError),
}

impl From<ClassReadError> for HeadObserveError {
    fn from(error: ClassReadError) -> Self {
        Self::Read(error)
    }
}

impl From<HeadRefreshError> for HeadObserveError {
    fn from(error: HeadRefreshError) -> Self {
        Self::Refresh(error)
    }
}

impl std::fmt::Display for HeadObserveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Read(error) => std::fmt::Display::fmt(error, f),
            Self::Refresh(error) => std::fmt::Display::fmt(error, f),
        }
    }
}

impl std::error::Error for HeadObserveError {}

impl RadosContextPair {
    /// Refresh a head using provider-allocated outputs without an artificial
    /// per-field buffer limit. The total reply must fit the native u32 length.
    pub fn observe_head_allocated(
        &mut self,
        header: Versioned<ImageHeader>,
        image_id: &[u8],
    ) -> Result<HeadObservation, HeadObserveError> {
        let (request, receipt) = rustyrbd::head_refresh_query_allocated(
            header,
            self.owner.pool,
            self.owner.namespace.clone(),
            image_id,
        )
        .map_err(ClassReadError::from)?;
        let reply = self.execute_allocated_class_read(request)?;
        Ok(rustyrbd::decode_head_refresh_query(
            receipt,
            0,
            reply.user_version,
            reply.value,
        )?)
    }
}

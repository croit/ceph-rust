// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Per-snapshot header observation through the class-read C boundary.

use super::{ClassReadError, RadosContextPair};
use rustyrbd::{
    HeadObservation, SnapshotInfo, SnapshotObservation, SnapshotRefreshError, Versioned,
};

/// Class-read translation or version-matched snapshot observation failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapshotObserveError {
    Read(ClassReadError),
    Refresh(SnapshotRefreshError),
}

impl From<ClassReadError> for SnapshotObserveError {
    fn from(error: ClassReadError) -> Self {
        Self::Read(error)
    }
}

impl From<SnapshotRefreshError> for SnapshotObserveError {
    fn from(error: SnapshotRefreshError) -> Self {
        Self::Refresh(error)
    }
}

impl std::fmt::Display for SnapshotObserveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Read(error) => std::fmt::Display::fmt(error, f),
            Self::Refresh(error) => std::fmt::Display::fmt(error, f),
        }
    }
}

impl std::error::Error for SnapshotObserveError {}

impl RadosContextPair {
    /// Read one candidate's name and namespace without fetching its other
    /// snapshot fields. The caller must compare the returned header version.
    pub fn observe_snapshot_info_allocated(
        &mut self,
        image_id: &[u8],
        snapshot_id: u64,
    ) -> Result<Versioned<SnapshotInfo>, ClassReadError> {
        let request = rustyrbd::snapshot_query(
            self.owner.pool,
            self.owner.namespace.clone(),
            image_id,
            snapshot_id,
            u32::MAX,
        )?;
        let reply = self.execute_allocated_class_read(request)?;
        Ok(Versioned {
            value: rustyrbd::decode_snapshot_query(0, reply.value, snapshot_id)?,
            user_version: reply.user_version,
        })
    }

    /// Observe a snapshot using provider-allocated outputs and a total u32
    /// response bound, without a fixed SnapshotInfo buffer size.
    pub fn observe_snapshot_allocated(
        &mut self,
        head: &HeadObservation,
        image_id: &[u8],
        snapshot_id: u64,
    ) -> Result<SnapshotObservation, SnapshotObserveError> {
        let (request, receipt) = rustyrbd::snapshot_refresh_query_allocated(
            head,
            self.owner.pool,
            self.owner.namespace.clone(),
            image_id,
            snapshot_id,
        )
        .map_err(ClassReadError::from)?;
        let reply = self.execute_allocated_class_read(request)?;
        Ok(rustyrbd::decode_snapshot_refresh_query(
            head,
            receipt,
            0,
            reply.user_version,
            reply.value,
        )?)
    }
}

// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Ordered read-only metadata observation before an image handle exists.

use super::{ClassReadError, HeadObserveError, RadosContextPair};
use rustyrados::diag;
use rustyrbd::migration_terminal::ImageFormat;
#[cfg(feature = "experimental-open")]
use rustyrbd::migration_terminal::ImageRef;
#[cfg(feature = "experimental-open")]
use rustyrbd::{
    HeadInputs, ImageHeader, LegacyHeader, LegacyHeaderError, LegacySnapshot, SnapshotInfo,
    Versioned, decode_legacy_snap_list,
};
use rustyrbd::{HeadObservation, HeadObservationError, HeadRefreshError};
#[cfg(feature = "experimental-open")]
use std::ffi::c_int;

/// Header versions a coordinated observation may see advance before it
/// fails: the out-of-sync restart budget of the reference refresh
/// (`doc/spec/rustyrbd/head-refresh.md`).
pub(crate) const HEADER_RESTARTS: u32 = 10;

/// Run `attempt` until its reads describe one header version.
///
/// `advanced` accepts only errors proving that a newer header was committed
/// between two reads of one attempt (forward progress by another client);
/// those restart from a new header query. Every other error returns at once.
/// After [`HEADER_RESTARTS`] restarts the observation does not converge: it
/// logs a warning and returns the last error.
pub(crate) fn restart_on_header_change<T, E>(
    what: &str,
    mut attempt: impl FnMut() -> Result<T, E>,
    advanced: impl Fn(&E) -> bool,
) -> Result<T, E> {
    let mut restarts = 0;
    loop {
        match attempt() {
            Err(error) if advanced(&error) => {
                if restarts == HEADER_RESTARTS {
                    diag!(
                        "WARNING rbd {what}: image header advanced during {} consecutive observations, giving up",
                        restarts + 1
                    );
                    return Err(error);
                }
                restarts += 1;
            }
            result => return result,
        }
    }
}

/// A name or ID whose header fields were read at one object version.
/// This is not an opened image or a watch grant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ImageHeadObservation {
    pub image_id: Vec<u8>,
    pub head: HeadObservation,
}

impl ImageHeadObservation {
    /// The on-disk format of the observed image.
    ///
    /// A format-1 image has no ID, so an empty ID means format 1; this is the
    /// single place that rule is encoded. A format-1 *handle* keeps the image
    /// name in `image_id` as its watch target, so a handle asks its own
    /// `old_format`/head source, not this method.
    pub fn format(&self) -> ImageFormat {
        if self.image_id.is_empty() {
            ImageFormat::V1
        } else {
            ImageFormat::V2
        }
    }
}

/// The ID/header stage or same-version head refresh failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageHeadObserveError {
    Read(ClassReadError),
    Head(HeadObserveError),
    /// The format-1 observation of a name without an ID object failed.
    #[cfg(feature = "experimental-open")]
    Legacy(LegacyObserveError),
}

impl ImageHeadObserveError {
    /// The head refresh saw a newer header than the header query before it.
    fn header_advanced(&self) -> bool {
        matches!(
            self,
            Self::Head(HeadObserveError::Refresh(HeadRefreshError::Observation(
                HeadObservationError::VersionChanged { expected, observed, .. },
            ))) if observed > expected
        )
    }
}
impl From<ClassReadError> for ImageHeadObserveError {
    fn from(error: ClassReadError) -> Self {
        Self::Read(error)
    }
}

impl From<HeadObserveError> for ImageHeadObserveError {
    fn from(error: HeadObserveError) -> Self {
        Self::Head(error)
    }
}

impl std::fmt::Display for ImageHeadObserveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Read(error) => std::fmt::Display::fmt(error, f),
            Self::Head(error) => std::fmt::Display::fmt(error, f),
            #[cfg(feature = "experimental-open")]
            Self::Legacy(error) => std::fmt::Display::fmt(error, f),
        }
    }
}

impl std::error::Error for ImageHeadObserveError {}

impl RadosContextPair {
    /// Resolve a name and observe its head with provider-allocated outputs.
    ///
    /// A name without a `rbd_id.<name>` object but with a `<name>.rbd` header
    /// is a format-1 image and is observed through the legacy head source; its
    /// observation carries an empty ID, which is how a format-1 endpoint
    /// reports its format (it has none, spec "Identity and detection").
    pub fn observe_read_only_head_by_name_allocated(
        &mut self,
        image_name: &[u8],
    ) -> Result<ImageHeadObservation, ImageHeadObserveError> {
        let image_id = match self.observe_image_id(image_name) {
            Ok(observed) => observed.value,
            #[cfg(feature = "experimental-open")]
            Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => {
                return self.observe_legacy_head_by_name_allocated(image_name);
            }
            Err(error) => return Err(error.into()),
        };
        self.observe_read_only_head_by_id_allocated(image_id)
    }

    /// Observe an image ID with provider-allocated variable metadata outputs.
    pub fn observe_read_only_head_by_id_allocated(
        &mut self,
        image_id: Vec<u8>,
    ) -> Result<ImageHeadObservation, ImageHeadObserveError> {
        self.observe_head_by_id_allocated(image_id, true)
    }

    /// Lifecycle open requests the writable incompatible-feature mask before
    /// deriving NON_PRIMARY read-only state, matching ordinary writable open.
    #[cfg(feature = "experimental-write")]
    pub(crate) fn observe_writable_head_by_id_allocated(
        &mut self,
        image_id: Vec<u8>,
    ) -> Result<ImageHeadObservation, ImageHeadObserveError> {
        self.observe_head_by_id_allocated(image_id, false)
    }

    fn observe_head_by_id_allocated(
        &mut self,
        image_id: Vec<u8>,
        read_only: bool,
    ) -> Result<ImageHeadObservation, ImageHeadObserveError> {
        let head = restart_on_header_change(
            "head observation",
            || -> Result<_, ImageHeadObserveError> {
                let header = self.observe_header(&image_id, read_only)?;
                Ok(self.observe_head_allocated(header, &image_id)?)
            },
            ImageHeadObserveError::header_advanced,
        )?;
        Ok(ImageHeadObservation { image_id, head })
    }
}

/// Upper bound on a format-1 header object read; well beyond any realistic
/// snapshot count but far below the OSD object-name/read limits.
#[cfg(feature = "experimental-open")]
pub(crate) const LEGACY_HEADER_MAX_BYTES: u64 = 1 << 20;

/// The `<name>.rbd` header object of a format-1 image.
#[cfg(feature = "experimental-open")]
fn legacy_header_object(image_name: &[u8]) -> Result<std::ffi::CString, LegacyObserveError> {
    if image_name.contains(&0) {
        return Err(LegacyObserveError::InvalidName);
    }
    let image = rustyrbd::migration_terminal::ImageRef {
        format: rustyrbd::migration_terminal::ImageFormat::V1,
        name: image_name.to_vec(),
        ..Default::default()
    };
    std::ffi::CString::new(image.header_object_name()).map_err(|_| LegacyObserveError::InvalidName)
}

/// One coherent format-1 head observation: a featureless head plus the USER
/// snapshots reported by `snap_list`, in ascending ID order for the getters.
#[cfg(feature = "experimental-open")]
#[derive(Debug)]
pub struct LegacyHead {
    pub head: HeadObservation,
    pub snapshots: Vec<SnapshotInfo>,
    /// The header text slot carries the migration marker and its migration
    /// record was read: the image is a format-1 migration source or
    /// destination (spec "Migration marker").
    pub migrating: bool,
}

#[cfg(feature = "experimental-open")]
impl LegacyHead {
    /// The writable admission of a format-1 head.
    ///
    /// A marker header is a migration source or destination: only the abort
    /// revert writes it, every other writable entry is `-EROFS` (spec
    /// "Format-1 source", "Refresh"). Read-only opens are unaffected.
    pub fn writable_admission(&self) -> Result<(), c_int> {
        if self.migrating {
            Err(-libc::EROFS)
        } else {
            Ok(())
        }
    }
}

/// Why a format-1 head observation failed.
#[cfg(feature = "experimental-open")]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LegacyObserveError {
    /// The header object could not be read (errno).
    Read(i32),
    /// The header or snapshot list was malformed.
    Legacy(LegacyHeaderError),
    /// The header carries the migration marker but the `migration_get` class
    /// call failed: `-ENOENT` (a marker without a record, refused `-EIO` and
    /// never retried, V1-1/D2) or the call's own errno.
    MigrationRecord(i32),
    /// The image name cannot form a header object name.
    InvalidName,
}

#[cfg(feature = "experimental-open")]
impl std::fmt::Display for LegacyObserveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Read(errno) => write!(f, "format-1 header read failed: {errno}"),
            Self::Legacy(error) => std::fmt::Display::fmt(error, f),
            Self::MigrationRecord(errno) => {
                write!(f, "format-1 migration record read failed: {errno}")
            }
            Self::InvalidName => f.write_str("invalid format-1 image name"),
        }
    }
}

#[cfg(feature = "experimental-open")]
impl std::error::Error for LegacyObserveError {}

#[cfg(feature = "experimental-open")]
impl From<LegacyHeaderError> for LegacyObserveError {
    fn from(error: LegacyHeaderError) -> Self {
        Self::Legacy(error)
    }
}

#[cfg(feature = "experimental-open")]
impl RadosContextPair {
    /// Read the migration record of `image` from its header object
    /// (`rbd_header.<id>` for format 2, `<name>.rbd` for format 1).
    ///
    /// `Ok(None)` means "not migrating": the class method answered `-EINVAL`
    /// (an ordinary format-1 header, or a cleared format-2 MIGRATING feature).
    /// A format-1 header carries the migration marker and the record key in
    /// one atomic class op, so `-ENOENT` on a format-1 endpoint is not a stock
    /// state: it is refused `-EIO` with a WARNING naming the object and never
    /// retried (V1-1/D2). Every other errno is returned unchanged. This is the
    /// one implementation of the marker-without-record rule.
    pub(crate) fn read_migration_record(
        &mut self,
        image: &ImageRef,
    ) -> Result<Option<Vec<u8>>, c_int> {
        let object =
            std::ffi::CString::new(image.header_object_name()).map_err(|_| -libc::EINVAL)?;
        match self.read_class_object_in(&object, c"rbd", c"migration_get", &[]) {
            Ok(reply) => Ok(Some(reply)),
            Err(ClassReadError::Remote(status)) if status == -libc::EINVAL => Ok(None),
            Err(ClassReadError::Remote(status)) if status == -libc::ENOENT => {
                if image.is_v1() {
                    diag!(
                        "WARNING rbd migration_get on {} found the migration marker without a migration record (-EIO, not retried)",
                        object.to_string_lossy()
                    );
                    Err(-libc::EIO)
                } else {
                    Ok(None)
                }
            }
            Err(error) => Err(error.errno()),
        }
    }

    /// The format-1 fallback of the name-based head observation: a name whose
    /// `rbd_id.<name>` is absent and whose `<name>.rbd` exists (the one
    /// format-1 detection, WP-5 S8) is observed through the legacy head
    /// source. A name without either is the ordinary `-ENOENT`.
    fn observe_legacy_head_by_name_allocated(
        &mut self,
        image_name: &[u8],
    ) -> Result<ImageHeadObservation, ImageHeadObserveError> {
        match self.legacy_header_present(image_name) {
            Ok(true) => {}
            Ok(false) => return Err(ClassReadError::Remote(-libc::ENOENT).into()),
            Err(status) => return Err(ClassReadError::Remote(status).into()),
        }
        let legacy = self
            .observe_legacy_head(image_name)
            .map_err(ImageHeadObserveError::Legacy)?;
        Ok(ImageHeadObservation {
            // A format-1 image has no ID; see `ImageHeadObservation::format`.
            image_id: Vec::new(),
            head: legacy.head,
        })
    }

    /// Observe a format-1 image head by name: read and validate the
    /// `<name>.rbd` header object, then obtain the old snapshot list through
    /// `rbd.snap_list`. A header with the migration marker also reads its
    /// migration record through [`Self::read_migration_record`] (one
    /// `migration_get` on the same object, D2). This never issues a mutation
    /// and is not a watch grant.
    pub fn observe_legacy_head(
        &mut self,
        image_name: &[u8],
    ) -> Result<LegacyHead, LegacyObserveError> {
        let object = legacy_header_object(image_name)?;
        let bytes = self
            .read_metadata_object_to_end(&object, LEGACY_HEADER_MAX_BYTES)
            .map_err(LegacyObserveError::Read)?;
        let header = LegacyHeader::decode(&bytes)?;
        let migrating = header.migrating;
        if migrating {
            let image = ImageRef {
                format: ImageFormat::V1,
                name: image_name.to_vec(),
                ..ImageRef::default()
            };
            self.read_migration_record(&image)
                .map_err(LegacyObserveError::MigrationRecord)?;
        }
        let snap_list = self
            .read_class_object_versioned(&object, c"rbd", c"snap_list", &[])
            .map_err(|error| LegacyObserveError::Read(error.errno()))?;
        let (snap_context, snapshots) = decode_legacy_snap_list(&snap_list.value)?;
        let version = snap_list.user_version;
        let header = ImageHeader {
            order: header.order,
            size: header.image_size,
            features: 0,
            incompatible_features: 0,
            object_prefix: header.block_prefix,
            data_pool_id: -1,
        };
        let head = HeadObservation::assemble(HeadInputs {
            header: Versioned {
                value: header,
                user_version: version,
            },
            snap_context: Versioned {
                value: snap_context,
                user_version: version,
            },
            flags: Versioned {
                value: 0,
                user_version: version,
            },
            parent: Versioned {
                value: None,
                user_version: version,
            },
            parent_overlap: Versioned {
                value: None,
                user_version: version,
            },
            group: Versioned {
                value: None,
                user_version: version,
            },
            stripe: None,
            op_features: None,
        })
        .map_err(|_| LegacyObserveError::Legacy(LegacyHeaderError::InvalidSnapContext))?;
        let mut snapshots: Vec<SnapshotInfo> = snapshots
            .iter()
            .map(LegacySnapshot::as_snapshot_info)
            .collect();
        snapshots.sort_by_key(|snapshot| snapshot.id);
        Ok(LegacyHead {
            head,
            snapshots,
            migrating,
        })
    }
}

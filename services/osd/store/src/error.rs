// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
use nvme::IoError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreError {
    /// Device IO failed.
    Io(IoError),
    /// No valid superblock copy: the device holds no store (`read_root` reports an unreadable shard meta root as
    /// [`StoreError::Corrupt`], the store exists then).
    NotFormatted,
    /// On-disk structure inconsistent although checksums matched (engine bug or incompatible version).
    Corrupt(String),
    /// mkfs: device has a volatile write cache (PLP required, adr 0008) and no override was given.
    VolatileCache,
    /// The device's non-volatile cache state is not attested (kernel sysfs fallback: `queue/write_cache` "write
    /// through" is a kernel setting, not proof) while the store requires PLP (adr 0008): Identify access or the
    /// operator's explicit allow-volatile override (`mkfs --allow-vwc`) is needed.
    UnattestedCache,
    /// mkfs: device geometry/params unusable.
    BadGeometry(String),
    /// Transient: queue/pipeline full, retry after poll.
    Busy,
    /// WAL ring has no room; release (checkpoint) first.
    WalFull,
    /// Single txn does not fit in one WAL unit / device transfer.
    TxnTooLarge,
    /// Caller bug (bad extent, double free, unreserved block, ...).
    Invalid(&'static str),
    /// Shard hit a fatal IO error earlier; all further submits fail.
    Failed,
    /// No space (data blocks or tree pages), also after a forced checkpoint.
    NoSpace,
    /// A tree page is not cached; its read was queued. Retry after `Event::Wake`.
    Miss,
    /// Mount refused: the WAL is cut at `lsn` but a unit written after `lsn` was acked proves txns `lsn..=acked_lsn`
    /// were acked and are now unreadable (media corruption, not a torn tail). Replacing the OSD recovers from
    /// replicas; `--accept-wal-loss` mounts anyway and loses them (ADR 0021 am. 9).
    WalLost {
        shard: u32,
        lsn: u64,
        acked_lsn: u64,
    },
    /// Mount refused: the store needs an offline format upgrade step first, or one was interrupted (adr 0611). The
    /// message names the step; the operator runs `croit-flashstore-tool upgrade` (the OSD exits 78 with the exact command).
    UpgradeNeeded(String),
    /// Mount refused: the store carries a format version or incompatible feature bit this build does not know (written
    /// by a newer build; downgrade is not possible, adr 0611). Nothing was written.
    Newer(String),
    /// Mount refused: the store's at-rest encryption (adr 0763 point 9) cannot be served with what the caller gave: no
    /// key for an encrypted store, a key whose check value differs from the store's key id, a cipher id this build does
    /// not know, or a key given for a store that is not encrypted. The message names the cause; nothing was read from
    /// the store's data and nothing was written.
    Encryption(String),
}

impl std::fmt::Display for StoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StoreError::WalLost {
                shard,
                lsn,
                acked_lsn,
            } => write!(
                f,
                "WAL CORRUPT shard {shard}: acked txns lsn {lsn}..={acked_lsn} unreadable (media corruption); \
refusing to mount, recover this OSD from replicas or force with --accept-wal-loss (DATA LOSS)"
            ),
            StoreError::UpgradeNeeded(m) => write!(f, "store upgrade needed: {m}"),
            StoreError::Newer(m) => write!(f, "{m}"),
            StoreError::Encryption(m) => write!(f, "store encryption refused: {m}"),
            StoreError::UnattestedCache => write!(
                f,
                "refused: the device's non-volatile write cache state is not attested (Identify refused: sysfs \
`queue/write_cache` \"write through\" is a kernel setting, not proof that the drive has no volatile cache) and a store \
with PLP needs it (adr 0008): give this process NVMe Identify access (CAP_SYS_ADMIN), or take the operator's explicit \
allow-volatile override (mkfs --allow-vwc, DESTROYS the store)"
            ),
            _ => write!(f, "{self:?}"),
        }
    }
}

impl std::error::Error for StoreError {}

impl From<IoError> for StoreError {
    fn from(e: IoError) -> Self {
        StoreError::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, StoreError>;

// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Plain data types shared by the executor and the engine.

use denc::types::{EntityAddr, EntityName, Hobject, OsdReqId, SpgT, Time, UTime};
use opwire::OpInfo;
use peering::WriteEntry;
use replwire::{ObjectInfo, SnapContext, SnapSet};
use std::sync::Arc;

/// Per-request limits (client-ops.md s3.8). Defaults = the classic option defaults; the OSD sets them from its config
/// (`osd_max_*`, see [`Limits`] field docs) at start and on every config change.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// `osd_max_write_size` (option in MiB).
    pub max_write_size: usize,
    /// `osd_max_object_size`.
    pub max_object_size: u64,
    /// `osd_max_object_name_len`.
    pub max_oid_len: usize,
    /// `osd_max_object_namespace_len`.
    pub max_nspace_len: usize,
    /// `osd_max_attr_name_len`.
    pub max_attr_name_len: usize,
    /// `osd_max_attr_size` (0 = unlimited).
    pub max_attr_size: u64,
    /// `osd_max_pgls`.
    pub max_pgls: u64,
    /// `osd_max_omap_entries_per_request` (also the cls `cls_get_config` value).
    pub max_omap_entries: usize,
    /// `osd_max_omap_bytes_per_request`.
    pub max_omap_bytes: usize,
    /// `osd_max_write_op_reply_len`.
    pub max_write_op_reply_len: usize,
    /// `osd_default_notify_timeout` (seconds).
    pub default_notify_timeout: u32,
    /// `osd_client_watch_timeout` (seconds).
    pub client_watch_timeout: u32,
    /// `osd_backoff_on_degraded` (default false): an object whose head is unreadable / write-degraded gets an
    /// object-level BLOCK backoff instead of parking the client op (client-ops 16.6).
    pub backoff_on_degraded: bool,
    /// `osd_backoff_on_unfound` (default true): an unfound head (missing here, no location can supply it) gets an
    /// object-level BLOCK backoff instead of parking the client op (client-ops 16.6).
    pub backoff_on_unfound: bool,
}

impl Default for Limits {
    fn default() -> Self {
        Limits {
            max_write_size: 90 << 20,
            max_object_size: 128 << 20,
            max_oid_len: 2048,
            max_nspace_len: 256,
            max_attr_name_len: 100,
            max_attr_size: 0,
            max_pgls: 1024,
            max_omap_entries: 1024,
            max_omap_bytes: 1 << 30,
            max_write_op_reply_len: 64,
            default_notify_timeout: 30,
            client_watch_timeout: 30,
            backoff_on_degraded: false,
            backoff_on_unfound: true,
        }
    }
}

/// Who sent the message.
#[derive(Debug, Clone)]
pub struct Caller {
    pub name: EntityName,
    pub addr: EntityAddr,
    /// msgr feature mask of the connection (MOSDOp.features if non-zero).
    pub features: u64,
}

/// Watch key: (cookie, client entity).
pub type WatchKey = (u64, EntityName);

/// Working view of a head object.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ObjState {
    pub oi: Option<ObjectInfo>,
    pub ss: SnapSet,
    /// The store holds a `snapset` attribute equal to `ss` (read by `load_state` or written by the last write): a write
    /// that leaves the snapset as it is does not set the attribute again.
    pub ss_stored: bool,
    /// Dedup linking (doc/spec/dedup-linking.md 8): the head's link attr while its data lives in a master.
    pub link: Option<opwire::dedup_link::LinkAttr>,
}

impl ObjState {
    pub fn present(&self) -> bool {
        self.oi.as_ref().is_some_and(|o| !o.is_whiteout())
    }
}

/// The object state an execution starts from: owned, or — for a read on a hot object — the object-state cache's
/// immutable entry, shared with every other reader of the object (adr 0160 D5). A read only borrows it (`Exec::pre` is
/// a reference and the object info stays a `Cow::Borrowed`), a write materializes an owned state before it takes the
/// object info over. Nothing crosses cores: the cache and its owners live in the PG core's engine.
// A cached read shares `ObjState`; the owned form is what a store load, a write or an in-flight write's state gives. The
// enum is moved once per execution: a box would add an allocation on the paths that materialize it (per write), which is
// what this type exists to avoid.
#[expect(
    clippy::large_enum_variant,
    reason = "boxing the owned state adds an allocation per write, the paths this type optimizes"
)]
#[derive(Debug, Clone)]
pub enum PreState {
    Owned(ObjState),
    Shared(Arc<ObjState>),
}

impl Default for PreState {
    fn default() -> Self {
        PreState::Owned(ObjState::default())
    }
}

impl PreState {
    /// The owned state, converting a shared one where there is no other owner (the cache entry was taken out), else by
    /// copying it (a write).
    pub fn into_owned(self) -> ObjState {
        match self {
            PreState::Owned(s) => s,
            PreState::Shared(a) => Arc::try_unwrap(a).unwrap_or_else(|a| (*a).clone()),
        }
    }

    /// The owned state of this execution, for the one caller that may change it (the plain overwrite).
    pub fn materialize(&mut self) -> &mut ObjState {
        if matches!(self, PreState::Shared(_)) {
            let s = std::mem::take(self);
            *self = PreState::Owned(s.into_owned());
        }
        match self {
            PreState::Owned(s) => s,
            // the other arm was replaced above
            PreState::Shared(_) => unreachable!(),
        }
    }
}

impl std::ops::Deref for PreState {
    type Target = ObjState;
    fn deref(&self) -> &ObjState {
        match self {
            PreState::Owned(s) => s,
            PreState::Shared(a) => a,
        }
    }
}

/// Everything the executor needs to know about one message.
#[derive(Debug, Clone)]
pub struct Msg<'a> {
    pub spg: SpgT,
    /// This authenticated single plain READ was admitted for placement; ask
    /// the store for verified block CRCs. The transport still owns its grant.
    pub placement_read: bool,
    /// The source-pull READ (adr 0665) of this write failed: report this negative errno
    /// instead of writing.
    pub source_pull_error: Option<i32>,
    /// Head object (snap = NOSNAP).
    pub head: Hobject,
    pub flags: u32,
    pub snapid: u64,
    pub snapc: SnapContext,
    pub reqid: OsdReqId,
    /// Client mtime (0 = unset).
    pub mtime: Time,
    /// OSD wall clock.
    pub now: Time,
    pub caller: Caller,
    /// Version the next log entry would get.
    pub at_version: denc::types::Eversion,
    /// PG `last_user_version` before this message.
    pub last_user_version: u64,
    pub info: OpInfo,
    pub limits: Limits,
    /// Watchers of this object that are currently connected (for PING).
    pub connected: Vec<WatchKey>,
    /// Pool is full (writes that grow need FULL_TRY/FULL_FORCE, s5.7 step 5).
    pub pool_full: bool,
    pub pool_full_quota: bool,
    /// The local store has no room for this write beyond its reserves: a mutating message that is not a pure shrink
    /// is answered -ENOSPC (plain reply, no log entry; ADR 0021 amendment 6).
    pub no_room: bool,
    /// Snaps the osdmap says are removed (client snapc is filtered, s5.7 step 1; a ROLLBACK resolves through it).
    pub removed_snaps: crate::snap::RemovedSnaps<'a>,
    /// Erasure-coded pool (primary role): WRITEFULL replaces the object (truncate to 0, then write), the form append-only
    /// EC pools accept.
    pub ec_pool: bool,
    /// EC pool capabilities (meaningful only with [`Msg::ec_pool`]): client-ops 16.4 gates.
    pub ec_caps: EcCaps,
    /// The cluster's `require_osd_release` (osdmap): gates log entry types/encodings an older peer cannot replay
    /// (client-ops 16.5).
    pub require_osd_release: u8,
    /// Source object fetched for a copy-from / copy-from2 op of this message (engine, before execution).
    pub copy: Option<std::sync::Arc<CopySrc>>,
    /// A dedup linking call of the OSD (link.rs), not a client message: the epoch the PG's current interval started at.
    pub link_since: Option<u32>,
    /// A dedup linking call on an EC PG whose up and acting OSDs all advertise the EC link feature
    /// ([`crate::Env::ec_link_peers`]); `false` otherwise.
    pub link_ec: bool,
    /// A transaction or read of the engine's own DEDUP on its master (engine/dedup.rs), not a client message.
    pub dedup_internal: bool,
    /// Dedup linking (engine/linkserve.rs, doc/spec/dedup-linking.md 8): the master's bytes fetched for this message
    /// of a linked head. Data reads of the linked head are served from it; one it does not cover fails -EIO (a linked
    /// object's data is never read from the store, where it is zeros).
    pub link: Option<std::sync::Arc<LinkData>>,
    /// The message replaces the linked head's content (WRITEFULL first, no reader, no clone): its own txn drops the
    /// link attr.
    pub unlink: bool,
    /// The engine's promote of a linked head (`LINK_PROMOTE`), not a client message: failures get a plain answer.
    pub promote: bool,
    /// Osdmap values object classes read for this message's pool (default for a message without a CALL op).
    pub cls_map: ClsMap,
}

/// EC pool capabilities the op layer gates on (client-ops 16.4). Only meaningful together with [`Msg::ec_pool`]; the
/// default (optimizations allowed, overwrites allowed) does not restrict anything.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EcCaps {
    /// Pool flag EC_OPTIMIZATIONS: SYNC_READ (and EC direct reads) are served, else -EOPNOTSUPP.
    pub allows_optimizations: bool,
    /// EC pool without EC_OVERWRITES: only the legacy append-only write forms are accepted (WRITE offset rules,
    /// no ZERO, no TRUNCATE/TRIMTRUNC).
    pub requires_aligned_append: bool,
    /// `required_alignment` of an append-only EC pool: the pool's stripe width (0 = no offset alignment rule).
    pub required_alignment: u64,
    /// Data and coding chunks of the pool's code (0 = not known).
    pub k: u32,
    pub m: u32,
}

/// Osdmap values object classes read (spec cls_journal.md, append): `journal.append` pads to the allocation unit only
/// when the map's `require_min_compat_client` >= octopus, rounded up to the pool `stripe_width` when that is non-zero.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ClsMap {
    /// `require_min_compat_client` >= octopus.
    pub journal_pad: bool,
    /// Pool `stripe_width` (0 for replicated pools).
    pub pool_stripe_width: u64,
}

/// Bytes of a linked object fetched from its master for one message (engine/linkserve.rs): the link they belong to
/// and windows of the object's data, each the concatenation of its pieces (shared buffers of the master's reply).
#[derive(Debug, Default)]
pub struct LinkData {
    pub link: opwire::dedup_link::LinkAttr,
    pub windows: Vec<LinkWindow>,
}

/// `len` bytes from object offset `off`: the pieces in order, each with its crc32c (seed `!0`) when known.
#[derive(Debug, Default)]
pub struct LinkWindow {
    pub off: u64,
    pub len: u64,
    pub pieces: Vec<(bytes::Bytes, Option<u32>)>,
}

impl LinkData {
    /// Bytes `[off, off + len)` by reference (slices of the pieces; a crc stays with a piece taken whole); `None` when
    /// no window covers the range.
    pub fn read(&self, off: u64, len: u64) -> Option<Vec<(bytes::Bytes, Option<u32>)>> {
        if len == 0 {
            return Some(Vec::new());
        }
        let end = off.checked_add(len)?;
        let w = self
            .windows
            .iter()
            .find(|w| w.off <= off && end <= w.off + w.len)?;
        let mut skip = (off - w.off) as usize;
        let mut left = len as usize;
        let mut out = Vec::new();
        for (b, c) in &w.pieces {
            if left == 0 {
                break;
            }
            if skip >= b.len() {
                skip -= b.len();
                continue;
            }
            let n = (b.len() - skip).min(left);
            out.push(if skip == 0 && n == b.len() {
                (b.clone(), *c)
            } else {
                (b.slice(skip..skip + n), None)
            });
            left -= n;
            skip = 0;
        }
        (left == 0).then_some(out)
    }
}

/// A fully fetched copy source (copy.md): what `copy-from` writes into the destination.
#[derive(Debug, Clone, Default)]
pub struct CopySrc {
    pub size: u64,
    pub mtime: UTime,
    /// User xattrs (names without the store `_` prefix).
    pub attrs: std::collections::BTreeMap<Vec<u8>, Vec<u8>>,
    /// The source's data (single-chunk copy): shared with the source reply, moved into the write without a copy.
    pub data: bytes::Bytes,
    pub omap_header: Vec<u8>,
    pub omap: Vec<(Vec<u8>, Vec<u8>)>,
    /// truncate_seq / truncate_size to store: the client's (copy-from2 TRUNCATE_SEQ) else the source's.
    pub truncate_seq: u64,
    pub truncate_size: u64,
    /// Source `user_version` (classic: the destination takes it unless other ops of the message bump it).
    pub user_version: u64,
    /// Multi-chunk source: data, xattrs, omap already sit in this temp object of the PG (written chunk by chunk, adr 0057
    /// am. 1); `data`/`attrs`/`omap` stay empty and the final transaction renames it into place.
    pub staged: Option<Hobject>,
    /// The source had an omap header or keys (staged copies: they are in the temp object).
    pub has_omap: bool,
}

/// Side effects run when the reply is sent (after commit for mutations): watch/notify (client-ops s10).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// `watch` op registered/rebound; `will_ping` for WATCH(3)/RECONNECT.
    WatchConnect {
        key: WatchKey,
        timeout: u32,
        will_ping: bool,
        addr: EntityAddr,
    },
    WatchPing {
        key: WatchKey,
    },
    WatchRemove {
        key: WatchKey,
    },
    /// Object deleted: disconnect and drop all watchers.
    WatchRemoveAll,
    Notify {
        op_index: usize,
        cookie: u64,
        timeout: u32,
        payload: Vec<u8>,
    },
    NotifyAck {
        notify_id: u64,
        cookie: u64,
        reply: Vec<u8>,
        /// legacy short form: ack all watches of the caller
        legacy: bool,
    },
    /// Dedup linking (link.rs): delete the dedup record `key` (`Env::dedup_record_del`) when the message completes.
    /// `answer` = index of the op whose outdata answer becomes -EAGAIN when the deletion is not possible right now (a
    /// fence must not be reported before it holds); `None` = a best-effort cleanup (a stale record is harmless).
    DedupRecordDel {
        key: Vec<u8>,
        incarnation: u64,
        answer: Option<usize>,
    },
}

/// What happens to the message after execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Disposition {
    /// Reply right away (reads, plain errors without a log entry).
    Reply,
    /// Mutating message that failed or changed nothing: ERROR log entry carrying its result (dup detection), reply
    /// after commit in order with the object's in-flight writes (s5.7 step 4).
    LogOnly,
    /// Mutation: transaction + log entries, reply after commit.
    Write,
    /// No reply at all (counted drop, the client learns the map and resends): a growing write of a plain client to a full pool.
    Drop,
}

/// A mutation to replicate.
#[derive(Debug, Clone, Default)]
pub struct WritePlan {
    pub entries: Vec<WriteEntry>,
    /// Encoded replwire transaction (v9), or the local skeleton when `txn_refs` is non-empty (see `WriteReq`).
    pub txn: bytes::Bytes,
    /// Out-of-line write payloads of the local skeleton `txn` (empty: `txn` is plain v9).
    pub txn_refs: Vec<bytes::Bytes>,
    /// Known crcs of payloads in `txn_refs` (the client message's verified receive crc; any order, owner-bound).
    pub txn_ref_crcs: Vec<crc::CrcHint>,
    /// Store room the transaction needs ([`replwire::Transaction::room_cost`]: payload bytes, tree entries set or
    /// removed); set only for growing writes whose cost the request does not show (cls calls), (0, 0) otherwise.
    pub room: (u64, u64),
    /// Candidate for a deferred dedup record of a whole-object write (doc/spec/dedup-collection.md 13), queued by the
    /// primary once the write is durable.
    pub cand: Option<peering::DedupCand>,
    /// Signed change of the PG's `num_bytes` (the head's size plus the clones' unique bytes) and `num_object_clones`
    /// this write causes, after minus before (spec replication.md 5.4 "Stats of clones"). Applied once per accepted
    /// write.
    pub stat: replwire::snap::StatDelta,
}

/// Executor result.
#[derive(Debug)]
pub struct Outcome {
    pub result: i32,
    pub disp: Disposition,
    pub plan: WritePlan,
    pub effects: Vec<Effect>,
    /// Working state after the message (valid if Write).
    pub new_state: ObjState,
    /// user_version to report: for Write the new one, for reads the target's.
    pub user_version: u64,
    /// Head log entry version (replay_version of the reply) = last entry of the plan.
    pub replay_version: denc::types::Eversion,
    /// Set for mutations with RETURNVEC: the outcome keeps outdata.
    pub keep_outdata: bool,
    /// An object other than the target whose object_info does not decode was hit (rollback to a damaged clone): the
    /// repair (adr 0065) is for it, not for the target.
    pub damaged: Option<denc::types::Hobject>,
    /// Client io of the message (spec pg-io-stats.md 1); zero when it failed. Applied to the PG's stats by the engine
    /// when the write is submitted / the read is answered.
    pub io: pgwire::IoCount,
}

/// Every op of the vector only frees or shrinks (delete, truncate, zero, xattr/omap removal): such a message must
/// stay admissible on a full store, it is how space comes back.
pub fn pure_shrink(ops: &[opwire::OsdOp]) -> bool {
    use opwire::consts::op as c;
    !ops.is_empty()
        && ops.iter().all(|o| {
            matches!(
                o.op,
                c::DELETE
                    | c::TRUNCATE
                    | c::ZERO
                    | c::RMXATTR
                    | c::OMAP_RM_KEYS
                    | c::OMAP_RM_KEY_RANGE
                    | c::OMAP_CLEAR
            )
        })
}

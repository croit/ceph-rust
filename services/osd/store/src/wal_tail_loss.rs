// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Shard metadata for terminal cuts caused by device-reported read errors (ADR 0828).

use std::collections::{BTreeMap, BTreeSet};

use denc::types::{CollT, SpgT};

use crate::dev::{BlockDev, Clock};
use crate::error::{Result, StoreError};
use crate::obj::keys::{self, coll_key, decode_coll_key};
use crate::obj::onode::CollInfo;
use crate::sio::Sio;
use crate::state::{Op, Record, State, fill_blocking};
use crate::tree::{ScanCursor, ScanStatus};
use crate::wal::TailDropped;

/// Every row is small enough to fit inline in a store tree leaf.
pub const PREFIX: &[u8] = b"m/wal-tail-loss/";
const FENCE: &[u8] = b"m/wal-tail-loss/cut";
const ENTRY: &[u8] = b"m/wal-tail-loss/pg/";
const ORIGIN: &[u8] = b"m/wal-tail-loss/origin/";
const SCOPE: &[u8] = b"m/wal-tail-loss/scope/";

/// Immutable incident description, kept on the shard that detected the cut.
#[derive(Clone, Debug)]
pub struct Origin {
    pub store_id: u32,
    pub generation: u32,
    pub shard: u32,
    pub first_lsn: u64,
    pub reason: String,
    pub scope: Option<BTreeSet<SpgT>>,
}

fn incident_id(store_id: u32, generation: u32, shard: u32, first_lsn: u64) -> String {
    format!("{store_id:08x}-{generation}-{shard}-{first_lsn}")
}

fn parse_id(id: &[u8]) -> Option<(u32, u32, u32, u64)> {
    let mut parts = std::str::from_utf8(id).ok()?.split('-');
    let fields = (
        u32::from_str_radix(parts.next()?, 16).ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
        parts.next()?.parse().ok()?,
    );
    parts.next().is_none().then_some(fields)
}

impl Origin {
    pub fn id(&self) -> String {
        incident_id(self.store_id, self.generation, self.shard, self.first_lsn)
    }
}

/// The original cut and one PG still awaiting repair or acknowledgement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    /// Physical device shard currently storing this entry.
    pub local_shard: u32,
    pub incident: String,
    pub pending_pg: SpgT,
}

impl Entry {
    /// Raw metadata key shared by replay, runtime updates and local PG migration.
    pub fn key(&self) -> Vec<u8> {
        let mut key = ENTRY.to_vec();
        key.extend(coll_key(&CollT::Pg(self.pending_pg)));
        key.extend(self.incident.bytes());
        key
    }

    /// Read one pending row at the given physical shard.
    pub fn decode(local_shard: u32, key: &[u8]) -> Option<Self> {
        let key = key.strip_prefix(ENTRY)?;
        let CollT::Pg(pending_pg) = decode_coll_key(key.get(..15)?)? else {
            return None;
        };
        let id = key.get(15..)?;
        parse_id(id)?;
        Some(Self {
            local_shard,
            incident: std::str::from_utf8(id).ok()?.to_owned(),
            pending_pg,
        })
    }
}

/// A local change to the incident entries, staged in the same transaction as the corresponding PG state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Change {
    Put(Entry),
    Delete(Entry),
    /// Remember that the monitor acknowledged the cluster log.
    Reported(String),
}

pub(crate) fn reported_key(id: &str) -> Vec<u8> {
    let mut key = b"m/wal-tail-loss/reported/".to_vec();
    key.extend(id.bytes());
    key
}

/// Mounted snapshot used by the owner. Mutations are reflected after durable completion.
#[derive(Debug, Default)]
pub struct Snapshot {
    pub entries: Vec<Entry>,
    pub origins: Vec<Origin>,
    pub reported: BTreeSet<String>,
}

fn scan<D: BlockDev, C: Clock>(
    io: &mut Sio<D, C>,
    state: &mut State,
    lo: &[u8],
    hi: &[u8],
    mut f: impl FnMut(&[u8], &[u8]),
) -> Result<()> {
    let mut cur = ScanCursor::new(lo, hi);
    loop {
        match state.tree.scan(&mut cur, usize::MAX, usize::MAX, &mut f) {
            Ok(ScanStatus::Done) => return Ok(()),
            Ok(ScanStatus::More) => {}
            Err(StoreError::Miss) => fill_blocking(&mut state.tree, io)?,
            Err(e) => return Err(e),
        }
    }
}

pub(crate) fn snapshot<D: BlockDev, C: Clock>(
    io: &mut Sio<D, C>,
    state: &mut State,
    shard: u32,
) -> Result<Snapshot> {
    let mut snapshot = Snapshot::default();
    let mut malformed = false;
    let mut scope_rows = BTreeMap::<Vec<u8>, BTreeSet<SpgT>>::new();
    scan(io, state, PREFIX, b"m/wal-tail-loss0", |k, v| {
        if k.starts_with(ENTRY) {
            if let Some(entry) = Entry::decode(shard, k) {
                snapshot.entries.push(entry);
            } else {
                malformed = true;
            }
        } else if let Some(id) = k.strip_prefix(ORIGIN) {
            match (parse_id(id), v.split_first()) {
                (Some((store_id, generation, shard, first_lsn)), Some((&all, cause))) => {
                    if let Ok(reason) = std::str::from_utf8(cause) {
                        snapshot.origins.push(Origin {
                            store_id,
                            generation,
                            shard,
                            first_lsn,
                            reason: reason.to_owned(),
                            scope: (all == 0).then(BTreeSet::new),
                        });
                    } else {
                        malformed = true;
                    }
                }
                _ => malformed = true,
            }
        } else if let Some(key) = k.strip_prefix(SCOPE) {
            if let Some((id, coll)) = key.split_at_checked(key.len().saturating_sub(15))
                && let Some(CollT::Pg(pg)) = decode_coll_key(coll)
            {
                scope_rows.entry(id.to_vec()).or_default().insert(pg);
            } else {
                malformed = true;
            }
        } else if let Some(id) = k.strip_prefix(b"m/wal-tail-loss/reported/") {
            if let Ok(id) = std::str::from_utf8(id) {
                snapshot.reported.insert(id.to_owned());
            } else {
                malformed = true;
            }
        }
    })?;
    if malformed {
        return Err(StoreError::Corrupt("invalid WAL tail loss metadata".into()));
    }
    for origin in &mut snapshot.origins {
        let id = origin.id();
        if let Some(scope) = &mut origin.scope {
            *scope = scope_rows.remove(id.as_bytes()).unwrap_or_default();
        }
    }
    Ok(snapshot)
}

fn collections<D: BlockDev, C: Clock>(
    io: &mut Sio<D, C>,
    state: &mut State,
) -> Result<BTreeMap<u64, CollT>> {
    let mut names = BTreeMap::new();
    scan(io, state, b"C", b"D", |k, v| {
        if let (Some(coll), Some(info)) = (decode_coll_key(k), CollInfo::decode(v)) {
            names.insert(info.id, coll);
        }
    })?;
    Ok(names)
}

/// Resolve collection and name keys, including IDs of existing objects named only by onode/extent/omap ops.
pub(crate) fn scope<'a, D: BlockDev, C: Clock>(
    io: &mut Sio<D, C>,
    state: &mut State,
    records: impl Iterator<Item = &'a Record>,
) -> Result<Option<BTreeSet<SpgT>>> {
    let records: Vec<_> = records.collect();
    let mut colls = collections(io, state)?;
    let mut objects = BTreeMap::<u64, BTreeSet<u64>>::new();
    let name = |k: &[u8]| {
        matches!(k.first(), Some(&keys::T_NAME) | Some(&keys::T_LNAME))
            .then(|| k.get(1..9)?.try_into().ok().map(u64::from_be_bytes))
            .flatten()
    };
    let object = |v: &[u8]| v.get(..8)?.try_into().ok().map(u64::from_le_bytes);
    let onode = |key: &[u8]| match key.first() {
        Some(b'n' | b'a' | b'h' | b'e' | b'o' | b'p' | b'd' | b'c') => keys::onode_id_of(key),
        _ => None,
    };
    let mentioned: BTreeSet<u64> = records
        .iter()
        .flat_map(|r| &r.ops)
        .filter_map(|op| match op {
            Op::Put(k, _) | Op::Del(k) | Op::DelRange(k, _) => onode(k),
            Op::RunPut(run) => Some(run.id().onode),
            Op::RunMerge { id, .. } => Some(id.onode),
            Op::Omap(op) => Some(op.id().onode),
            // pile tier (adr 0815): a filing names its object; a spill names no PG here (see below)
            Op::PileFile(run) => Some(run.id().onode),
            Op::PileFileRef(f) => Some(f.obj.onode),
            Op::PileSpill { .. } => None,
        })
        .collect();
    if !mentioned.is_empty() {
        for tag in *b"NL" {
            scan(io, state, &[tag], &[tag + 1], |k, v| {
                if let (Some(cid), Some(oid)) = (name(k), object(v))
                    && mentioned.contains(&oid)
                {
                    objects.entry(oid).or_default().insert(cid);
                }
            })?;
        }
    }
    for op in records.iter().flat_map(|r| &r.ops) {
        if let Op::Put(k, v) = op {
            if let (Some(coll), Some(info)) = (decode_coll_key(k), CollInfo::decode(v)) {
                colls.insert(info.id, coll);
            }
            if let (Some(cid), Some(oid)) = (name(k), object(v)) {
                objects.entry(oid).or_default().insert(cid);
            }
        }
    }
    let mut pgs = BTreeSet::new();
    for rec in records {
        let mut resolved = false;
        for op in &rec.ops {
            let key = match op {
                Op::Put(k, _) | Op::Del(k) | Op::DelRange(k, _) => Some(k.as_slice()),
                _ => None,
            };
            if let Some(k) = key {
                if k.starts_with(PREFIX) || matches!(k.first(), Some(b'r' | b'f')) {
                    continue;
                }
                if let Some(coll) =
                    decode_coll_key(k).or_else(|| name(k).and_then(|id| colls.get(&id).copied()))
                {
                    record_pg(coll, &mut pgs);
                    resolved = true;
                    continue;
                }
            }
            let oid = match op {
                Op::Put(k, _) | Op::Del(k) | Op::DelRange(k, _) => onode(k),
                Op::RunPut(run) => Some(run.id().onode),
                Op::RunMerge { id, .. } => Some(id.onode),
                Op::Omap(op) => Some(op.id().onode),
                // pile tier (adr 0815): a filing names its object. A spill and the pile manifest keys name no PG here:
                // the scope falls back to all local PGs, the conservative answer (a lost spill record by itself loses no
                // entry: the run records it would have released stay before it)
                Op::PileFile(run) => Some(run.id().onode),
                Op::PileFileRef(f) => Some(f.obj.onode),
                Op::PileSpill { .. } => None,
            };
            let Some(ids) = oid.and_then(|id| objects.get(&id)) else {
                return Ok(None);
            };
            for id in ids {
                let Some(&coll) = colls.get(id) else {
                    return Ok(None);
                };
                record_pg(coll, &mut pgs);
                resolved = true;
            }
        }
        if !resolved {
            return Ok(None);
        }
    }
    Ok((!pgs.is_empty()).then_some(pgs))
}

fn record_pg(coll: CollT, pgs: &mut BTreeSet<SpgT>) {
    if let CollT::Pg(pg) | CollT::PgTemp(pg) = coll {
        pgs.insert(pg);
    }
}

/// Record the cut in the checkpoint image.
pub(crate) fn record<D: BlockDev, C: Clock>(
    io: &mut Sio<D, C>,
    state: &mut State,
    store_id: u32,
    cut: &TailDropped,
) -> Result<Fence> {
    let pgs = match &cut.scope {
        Some(pgs) => pgs.clone(),
        None => collections(io, state)?
            .values()
            .filter_map(|c| match c {
                CollT::Pg(pg) => Some(*pg),
                _ => None,
            })
            .collect(),
    };
    let id = incident_id(store_id, cut.generation, cut.shard, cut.first_lsn);
    let mut origin = vec![u8::from(cut.scope.is_none())];
    origin.extend(cut.reason.bytes());
    let fence = Fence {
        pos: cut.pos,
        lsn: cut.first_lsn,
        prev_crc: cut.prev_crc,
        generation: cut.generation,
        zeroed: false,
    };
    let mut ops = vec![
        Op::Put(FENCE.to_vec(), fence.encode()),
        Op::Put([ORIGIN, id.as_bytes()].concat(), origin),
    ];
    for pg in pgs {
        let entry = Entry {
            local_shard: cut.shard,
            incident: id.clone(),
            pending_pg: pg,
        };
        ops.push(Op::Put(entry.key(), Vec::new()));
        if cut.scope.is_some() {
            ops.push(Op::Put(
                [SCOPE, id.as_bytes(), &coll_key(&CollT::Pg(pg))].concat(),
                Vec::new(),
            ));
        }
    }
    // Apply one small operation at a time so the scope is not bounded by a transaction's admission size.
    for op in ops {
        state.apply_blocking(
            io,
            &Record {
                lsn: state.lsn,
                ops: vec![op],
                ..Record::default()
            },
        )?;
    }
    Ok(fence)
}

/// Store a cut boundary in the checkpoint image.
pub(crate) fn record_fence<D: BlockDev, C: Clock>(
    io: &mut Sio<D, C>,
    state: &mut State,
    fence: &Fence,
) -> Result<()> {
    state.apply_blocking(
        io,
        &Record {
            lsn: state.lsn,
            ops: vec![Op::Put(FENCE.to_vec(), fence.encode())],
            ..Record::default()
        },
    )
}

/// Prevent the already published cut from being rediscovered after a mount or re-accepted after a transient read.
#[derive(Debug)]
pub(crate) struct Fence {
    pub pos: u64,
    pub lsn: u64,
    pub prev_crc: u32,
    pub generation: u32,
    /// The checkpoint was published after the cut block was durably zeroed.
    pub zeroed: bool,
}

impl Fence {
    pub(crate) fn matches(&self, pos: u64, lsn: u64, prev_crc: u32, epoch: u32) -> bool {
        (pos, lsn, prev_crc) == (self.pos, self.lsn, self.prev_crc) && self.generation < epoch
    }

    fn encode(&self) -> Vec<u8> {
        let mut v = Vec::new();
        v.extend(self.pos.to_le_bytes());
        v.extend(self.lsn.to_le_bytes());
        v.extend(self.prev_crc.to_le_bytes());
        v.extend(self.generation.to_le_bytes());
        v.push(u8::from(self.zeroed));
        v
    }

    pub(crate) fn load<D: BlockDev, C: Clock>(
        io: &mut Sio<D, C>,
        state: &mut State,
    ) -> Result<Option<Self>> {
        let mut v = Vec::new();
        loop {
            match state.get(FENCE, &mut v) {
                Ok(false) => return Ok(None),
                Ok(true) => {
                    let zeroed = match v.get(24..) {
                        Some([0]) => false,
                        Some([1]) => true,
                        // Keep the published semantics of older fences, including the fingerprint format.
                        Some([] | [_, _, _, _]) => true,
                        _ => return Err(StoreError::Corrupt("invalid WAL tail loss fence".into())),
                    };
                    return Ok(Some(Self {
                        pos: u64::from_le_bytes(v[..8].try_into().unwrap()),
                        lsn: u64::from_le_bytes(v[8..16].try_into().unwrap()),
                        prev_crc: u32::from_le_bytes(v[16..20].try_into().unwrap()),
                        generation: u32::from_le_bytes(v[20..24].try_into().unwrap()),
                        zeroed,
                    }));
                }
                Err(StoreError::Miss) => fill_blocking(&mut state.tree, io)?,
                Err(e) => return Err(e),
            }
        }
    }
}

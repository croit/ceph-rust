// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! TEST ONLY (adr 0787-lab-object-blocks, adr 0024): the `object_blocks` tell command, the device extents of one object's
//! local copy on this OSD, so lab scripts can inject NVMe media errors (Write Uncorrectable) on exactly the blocks the
//! object occupies. Read only: no state changes and no device IO of its own; a cold metadata page defers the part
//! ([`crate::tell::PENDING`]) and it runs again on the driver after store progress, like the dedup scans
//! (adr 0756 step 10), so no event-loop core ever waits for the device.
use crate::backend::Backend;
use crate::osd::Osd;
use crate::tell::{EINVAL, EIO, ENOENT, Out, Res};
use crate::tellx::{EAGAIN, EOPNOTSUPP};
use denc::types::{Hobject, ShardId, SnapId, SpgT};
use peering::PgStoreOps as _;
use peering::store::{ObjectBlocks, StoreProgress, StoreReadError};
use serde_json::{Value, json};

/// One `object_blocks` part waiting for its object's metadata pages: its core delivers the part later
/// ([`crate::tell::PENDING`]).
pub(crate) struct ObjectBlocksWait {
    pub(crate) spg: SpgT,
    pub(crate) soid: Hobject,
    /// The part's command: `(requesting core, scatter id)`.
    pub(crate) q: (usize, u64),
    /// The store progress the part last waited at (`None` = the next driver pass).
    pub(crate) waits: Option<StoreProgress>,
}

/// The answer document of one object's local copy: `pgid`, `core`, `object` (`name`, `snap`, `namespace`), `size`,
/// `inline`, `device`, `lba_size` and one entry per data extent: `offset` / `length` (logical bytes of the object in
/// the extent), `device`,
/// `lba_size`, `lba` / `lbas` (device LBAs of the physical run), `blocks` (engine blocks of 4 KiB), `compressed`,
/// `shared` and `crc` (crc32c of the extent's first block, uppercase hex). An inline object (data in the tree, no
/// device blocks) carries `"inline": true` and no extent.
fn block_doc(core: usize, spg: &SpgT, soid: &Hobject, b: &ObjectBlocks) -> Value {
    let lpb = store::BLK as u64 / u64::from(b.lba_size.max(1));
    let extents: Vec<Value> = b
        .extents
        .iter()
        .map(|e| {
            json!({
                "offset": e.offset,
                "length": e.length,
                "device": b.device,
                "lba_size": b.lba_size,
                "lba": e.pba * lpb,
                "lbas": u64::from(e.blocks) * lpb,
                "blocks": e.blocks,
                "compressed": e.compressed,
                "shared": e.shared,
                "crc": format!("{:08X}", e.crc),
            })
        })
        .collect();
    json!({
        "pgid": spg.pgid.to_string(),
        "core": core,
        "object": {
            "name": String::from_utf8_lossy(&soid.oid),
            "snap": soid.snap.0,
            "namespace": String::from_utf8_lossy(&soid.nspace),
        },
        "size": b.size,
        "inline": b.inline,
        "device": b.device,
        "lba_size": b.lba_size,
        "extents": extents,
    })
}

/// `plain` form of [`block_doc`]: one header line, then one line per extent (`inline` for tree-resident data).
fn block_plain(doc: &Value) -> String {
    let mut s = format!(
        "pgid {} core {} size {} object {} snap {} namespace \"{}\" device {} lba_size {}\n",
        doc["pgid"].as_str().unwrap_or_default(),
        doc["core"].as_u64().unwrap_or_default(),
        doc["size"].as_u64().unwrap_or_default(),
        doc["object"]["name"].as_str().unwrap_or_default(),
        doc["object"]["snap"].as_u64().unwrap_or_default(),
        doc["object"]["namespace"].as_str().unwrap_or_default(),
        doc["device"].as_str().unwrap_or_default(),
        doc["lba_size"].as_u64().unwrap_or_default(),
    );
    let extents = doc["extents"].as_array().map(Vec::as_slice).unwrap_or(&[]);
    if doc["inline"].as_bool() == Some(true) {
        s.push_str("inline (data in the tree, no device blocks)\n");
    } else if extents.is_empty() {
        s.push_str("no data extents\n");
    }
    for e in extents {
        s.push_str(&format!(
            "extent offset {} length {} lba {} lbas {} blocks {} crc {} compressed {} shared {}\n",
            e["offset"].as_u64().unwrap_or_default(),
            e["length"].as_u64().unwrap_or_default(),
            e["lba"].as_u64().unwrap_or_default(),
            e["lbas"].as_u64().unwrap_or_default(),
            e["blocks"].as_u64().unwrap_or_default(),
            e["crc"].as_str().unwrap_or_default(),
            e["compressed"].as_bool().unwrap_or_default(),
            e["shared"].as_bool().unwrap_or_default(),
        ));
    }
    s
}

impl<B: Backend> Osd<B> {
    /// The scatter part of `object_blocks` on this core: this core's part of the answer, or [`crate::tell::PENDING`]
    /// when the object's metadata pages are cold (the part then runs again in [`Self::poll_object_blocks`]).
    pub(crate) fn object_blocks_local(&mut self, v: &Value) -> (i32, Value) {
        let Some(pool) = v.get("pool").and_then(Value::as_i64) else {
            return (EINVAL, json!("object_blocks needs a pool id"));
        };
        let Some(name) = v.get("object").and_then(Value::as_str) else {
            return (EINVAL, json!("object_blocks needs an object name"));
        };
        let nspace = v.get("namespace").and_then(Value::as_str).unwrap_or("");
        let snap = match v.get("snap") {
            None | Some(Value::Null) => SnapId::NOSNAP,
            Some(x) => match x.as_u64() {
                Some(n) => SnapId(n),
                None => {
                    return (
                        EINVAL,
                        json!("object_blocks: snap must be a non-negative snap id"),
                    );
                }
            },
        };
        let Some(map) = self.osdmap() else {
            return (EAGAIN, json!("object_blocks: no osdmap yet"));
        };
        let Some(p) = map.pool(pool) else {
            return (ENOENT, json!(format!("object_blocks: no such pool {pool}")));
        };
        if p.is_erasure() {
            return (
                EOPNOTSUPP,
                json!(format!(
                    "object_blocks: pool {pool} is erasure coded; an EC object's local data is one shard's chunk, not \
                     the object"
                )),
            );
        }
        // the placement hash is part of the object's identity in the store: take the raw pg (its seed is the hash)
        let Ok(raw) = map.object_to_raw_pg(pool, name.as_bytes(), b"", nspace.as_bytes(), -1)
        else {
            return (ENOENT, json!(format!("object_blocks: no such pool {pool}")));
        };
        let hash = raw.seed;
        let spg = SpgT {
            pgid: p.raw_pg_to_pg(raw),
            shard: ShardId::NO_SHARD,
        };
        // not this core's PG: the owner answers, like every scattered PG command (no message, so the merge takes the
        // owner's answer and not this one)
        if self.pg.set.pg(spg).is_none() {
            return (ENOENT, Value::Null);
        }
        let soid = Hobject {
            oid: name.as_bytes().to_vec(),
            hash,
            snap,
            pool,
            nspace: nspace.as_bytes().to_vec(),
            ..Default::default()
        };
        match self.pg.store.object_blocks(spg, &soid) {
            Ok(Some(b)) => (0, block_doc(self.core_id(), &spg, &soid, &b)),
            Ok(None) => (ENOENT, no_copy(&spg, name)),
            Err(StoreReadError::Later) => {
                let Some(q) = self.cmds.cur_query else {
                    return (
                        EINVAL,
                        json!("object_blocks: no command to answer (a cold page has no owner)"),
                    );
                };
                self.cmds.obj_block_waits.push(ObjectBlocksWait {
                    spg,
                    soid,
                    q,
                    waits: None,
                });
                (crate::tell::PENDING, Value::Null)
            }
            Err(e) => (
                EIO,
                json!(format!(
                    "object_blocks: cannot read {name}'s metadata: {e:?}"
                )),
            ),
        }
    }

    /// Driver hook: the `object_blocks` parts of this core still waiting for their object's metadata pages. A part runs
    /// again after the store progressed (its page load completed), so no core waits for the device. True while
    /// something ran.
    pub(crate) fn poll_object_blocks(&mut self) -> bool {
        let progress = self.pg.store.progress();
        let mut did = false;
        let mut i = 0;
        while i < self.cmds.obj_block_waits.len() {
            if self.cmds.obj_block_waits[i].waits == Some(progress) {
                i += 1;
                continue;
            }
            let mut w = self.cmds.obj_block_waits.remove(i);
            match self.pg.store.object_blocks(w.spg, &w.soid) {
                Ok(Some(b)) => {
                    did = true;
                    let doc = block_doc(self.core_id(), &w.spg, &w.soid, &b);
                    self.object_blocks_part(&w.q, 0, doc);
                }
                Ok(None) => {
                    did = true;
                    let name = String::from_utf8_lossy(&w.soid.oid).into_owned();
                    let out = no_copy(&w.spg, &name);
                    self.object_blocks_part(&w.q, ENOENT, out);
                }
                Err(StoreReadError::Later) => {
                    w.waits = Some(progress);
                    self.cmds.obj_block_waits.insert(i, w);
                    i += 1;
                }
                Err(_) => {
                    did = true;
                    self.object_blocks_part(
                        &w.q,
                        EIO,
                        json!("object_blocks: the object's metadata is unreadable"),
                    );
                }
            }
        }
        did
    }

    /// Deliver one core's part of `object_blocks` that answered [`crate::tell::PENDING`].
    fn object_blocks_part(&mut self, q: &(usize, u64), r: i32, out: Value) {
        if q.0 == self.core_id() {
            self.on_query_reply(q.0, q.1, r, out);
        } else {
            self.xsend(
                q.0,
                crate::xcore::XMsg::QueryReply {
                    id: q.1,
                    r,
                    out: Box::new(out),
                },
            );
        }
    }

    /// Control core: the answer from the parts of all cores, in the requested format (`plain`, and the JSON form the
    /// reply renderer picks for `json` / `json-pretty` / none). Exactly one core holds the object's PG; its answer wins.
    pub(crate) fn object_blocks_reply(&self, v: &Value, parts: &[(i32, Value)]) -> Res {
        let found = parts.iter().find(|(r, _)| *r == 0).map(|(_, p)| p.clone());
        if let Some(doc) = found {
            return match v.get("format").and_then(Value::as_str) {
                Some("plain") => (0, String::new(), block_plain(&doc).into_bytes().into()),
                _ => Self::ok(doc),
            };
        }
        // the owner's own message (no local copy, EC pool, ...), never the bare ENOENT of the other cores
        if let Some((r, m)) = parts
            .iter()
            .find(|(r, p)| *r != 0 && p.is_string())
            .map(|(r, p)| (*r, p.as_str().unwrap_or_default().to_owned()))
        {
            return (r, m, Out::default());
        }
        (
            ENOENT,
            format!(
                "object_blocks: {} is not on this OSD (no PG of pool {} holds it)",
                v.get("object").and_then(Value::as_str).unwrap_or(""),
                v.get("pool").and_then(Value::as_i64).unwrap_or(-1)
            ),
            Out::default(),
        )
    }
}

/// Message of an object that this OSD's copy does not hold (`-ENOENT`, the classic "not here" answer).
fn no_copy(spg: &SpgT, name: &str) -> Value {
    json!(format!(
        "object_blocks: no local copy of {name} in {spg} on this OSD (the object is not stored here)"
    ))
}

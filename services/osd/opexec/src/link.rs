// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Dedup linking, source side (doc/spec/dedup-linking.md 6): the engine-internal ops the OSD runs on its own PG engine
//! for the calls MOSDDedupProbe / Convert / Resolve of a master primary. They go through the engine like client ops
//! (gate, per-object order, non-blocking runs, the PG write path), from a pseudo connection marked [`LINK_CALL`]; a
//! client that sends one gets -EOPNOTSUPP. A link call decides on committed state only: it waits for the writes in
//! flight on its object (`Engine::process`).
//!
//! - `LINK_RECORD` (PG op): the object a dedup record was taken of (outdata = its encoded `Hobject`), -ENOENT.
//! - `LINK_FIND` (PG op): does an object of the PG with the given hash hold the given link: 0, else -ESTALE. It runs only
//!   when no write is in flight on an object of that hash (`Engine::process` queues it behind such a write).
//! - `LINK_PROBE`: the PROBE checks ([`Exec::link_source_ok`]); outdata = the object's data when asked for, the op's
//!   extent length = the object size.
//! - `LINK_CONVERT`: the PROBE checks, the interval rule and the size, then `setattr(dedup_link)` + `zero(0, size)`
//!   (one replicated PG write, user version and size unchanged); the record is deleted once that write committed. The
//!   same link again = 0 without a write. EC (doc/spec/dedup-linking.md 13): -EOPNOTSUPP unless every up / acting OSD
//!   has the EC link feature; the write sets the attr only (the PG punches the data later).
//! - `LINK_RESOLVE` (object of an existing record): outdata = i32 LE answer, 0 = the object holds the link, else
//!   -ESTALE after the record was deleted (fence: a delayed CONVERT finds no record), -EAGAIN when the deletion was not
//!   possible right now.
//!
//! `LINK_HELD` is the one wire op here (doc/spec/dedup-linking.md 1, 8): the UNREF drain of an OSD sends it to the
//! user object's primary before it releases a link. 0 = the object holds the link (the unlink that queued the record
//! never committed), -ESTALE = it does not, -ENOENT = no object. Like every read it waits for the writes in flight on
//! its object, so it answers from committed state; only `osd.N` requesters may send it (-EPERM).

use crate::exec::{Exec, MOp, enc};
use crate::types::Effect;
use crate::view::ObjView;
use denc::types::{Ghobject, Hobject, SnapId, SpgT};
use denc::{BufMut, Decode, Decoder, Encode, Encoder};
use opwire::dedup_link::{LINK_ATTR, LinkAttr, LinkHeldReq};
use opwire::{Extent, OsdOp, errno};

/// Marks the pseudo connection of a dedup linking call (the OSD's id of the call in the bits below). Never set in a link
/// id (`core << 48 | counter`), an OSD client op (`1 << 61`) or a mon session (`1 << 62`).
pub const LINK_CALL: u64 = 1 << 60;

/// Is `conn` the pseudo connection of a dedup linking call?
#[inline]
pub fn is_link_call(conn: u64) -> bool {
    conn & (LINK_CALL | 3 << 61) == LINK_CALL
}

/// Input of every `LINK_*` op (engine-internal, never on the wire): the record key (adr 0593 layout), the raw object
/// hash (`LINK_FIND`), the sender's map epoch (`LINK_CONVERT`), whether `LINK_PROBE` returns the data, and the link
/// (`LINK_CONVERT`: the attr to store, `size` = the master's size; `LINK_RESOLVE` / `LINK_FIND`: tier pool,
/// incarnation and link id to look for).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LinkIn {
    pub key: Vec<u8>,
    pub record_incarnation: u64,
    pub hash: u32,
    pub epoch: u32,
    pub want_data: bool,
    pub link: LinkAttr,
}

impl Encode for LinkIn {
    fn encode<B: BufMut>(&self, e: &mut Encoder<B>) -> denc::Result<()> {
        e.versioned(1, 1, |e| {
            e.bytes(&self.key)?;
            e.u64(self.record_incarnation)?;
            e.u32(self.hash)?;
            e.u32(self.epoch)?;
            e.bool(self.want_data)?;
            self.link.encode(e)
        })
    }
}

impl<'a> Decode<'a> for LinkIn {
    fn decode(d: &mut Decoder<'a>) -> denc::Result<Self> {
        d.versioned(1, |d, _| {
            Ok(LinkIn {
                key: d.bytes()?.to_vec(),
                record_incarnation: d.u64()?,
                hash: d.u32()?,
                epoch: d.u32()?,
                want_data: d.bool()?,
                link: LinkAttr::decode(d)?,
            })
        })
    }
}

/// `LINK_RESOLVE` answers in its outdata (an error result would drop the fence effect with it).
pub fn resolve_answer(r: i32) -> bytes::Bytes {
    bytes::Bytes::copy_from_slice(&r.to_le_bytes())
}

/// The `LINK_RESOLVE` answer of a reply op's outdata (-EIO when it carries none).
pub fn resolve_result(out: &[u8]) -> i32 {
    out.get(..4)
        .map_or(-errno::EIO, |b| i32::from_le_bytes(b.try_into().unwrap()))
}

/// Objects listed per call while `LINK_FIND` walks the objects of one hash.
const FIND_BATCH: usize = 16;

/// The PG ops `LINK_RECORD` / `LINK_FIND` (refused store reads are reported by the caller through `ov_take_blocked`).
pub(crate) fn pg_op<V: ObjView + ?Sized>(v: &V, spg: SpgT, op: &mut OsdOp) -> i32 {
    let Ok(inp) = op.indata_as::<LinkIn>() else {
        return -errno::EINVAL;
    };
    if op.op == opwire::op::LINK_RECORD {
        return match v.ov_dedup_record(spg, &inp.key) {
            // an EC record names the primary's shard object (the shard of this PG)
            Ok(Some(r))
                if r.incarnation == inp.record_incarnation
                    && r.oid.generation == Ghobject::NO_GEN
                    && r.oid.shard == spg.shard =>
            {
                op.outdata = enc(&r.oid.hobj).into();
                0
            }
            Ok(_) => -errno::ENOENT,
            Err(e) => -e,
        };
    }
    // LINK_FIND: every head of the hash, in hobject order from the first possible one
    let mut cur = Hobject::new(b"", SnapId(0), inp.hash, spg.pgid.pool as i64, b"");
    loop {
        let (objs, next) = match v.ov_list(spg, &cur, FIND_BATCH) {
            Ok(x) => x,
            Err(e) => return -e,
        };
        for o in objs
            .iter()
            .filter(|o| o.hash == inp.hash && o.snap == SnapId::NOSNAP)
        {
            match v.ov_getattr(spg, o, LINK_ATTR) {
                Ok(Some(a))
                    if denc::from_slice::<LinkAttr>(&a).is_ok_and(|a| {
                        a.names(
                            inp.link.tier_pool,
                            inp.link.alg,
                            &inp.link.digest,
                            inp.link.incarnation,
                            inp.link.link_id,
                        )
                    }) =>
                {
                    return 0;
                }
                Ok(_) | Err(errno::ENOENT) => {}
                Err(e) => return -e,
            }
        }
        // the listing went past the hash (or ended): no object of the hash holds the link
        if objs.last().is_none_or(|o| o.hash != inp.hash) || next.max || next.hash != inp.hash {
            return -errno::ESTALE;
        }
        cur = next;
    }
}

impl<V: ObjView> Exec<'_, V> {
    fn link_in(op: &OsdOp) -> Result<LinkIn, i32> {
        op.indata_as::<LinkIn>().map_err(|_| -errno::EINVAL)
    }

    /// PROBE validity (doc/spec/dedup-linking.md 6, 13): the record `key` exists and was taken of this object in its
    /// current object info version and data state (data version tracked), the object is not linked and has no clones.
    /// EC: the pool is optimized, the object not empty (64 MiB: PROBE -EFBIG, CONVERT the master's size) and the data
    /// state is not compared (the primary's shard holds one column; the record eversion is the proof). `Err(-ESTALE)` when not; store read errors as they are.
    fn link_source_ok(&self, key: &[u8], incarnation: u64) -> Result<(), i32> {
        if !self.present() || !self.pre.ss.clones.is_empty() {
            return Err(-errno::ESTALE);
        }
        let ec = self.m.ec_pool;
        if ec && (!self.m.ec_caps.allows_optimizations || self.oi.size == 0) {
            return Err(-errno::ESTALE);
        }
        // a record that cannot be read is a stale hint (refused reads are caught by the engine before the result counts)
        let Ok(Some(rec)) = self.v.ov_dedup_record(self.m.spg, key) else {
            return Err(-errno::ESTALE);
        };
        if rec.version == denc::types::Eversion::default()
            || rec.version != self.oi.version
            || rec.incarnation != incarnation
            || rec.oid != Ghobject::new(self.m.head.clone(), Ghobject::NO_GEN, self.m.spg.shard)
        {
            return Err(-errno::ESTALE);
        }
        if !ec
            && self
                .v
                .ov_data_state(self.m.spg, &self.m.head)
                .map_err(|e| -e)?
                != Some(rec.state)
        {
            return Err(-errno::ESTALE);
        }
        // the link attr as of message start (the loaded object state; link calls run on committed state)
        if self.pre.link.is_some() {
            return Err(-errno::ESTALE);
        }
        Ok(())
    }

    pub(crate) fn op_link_probe(&mut self, op: &mut OsdOp) -> i32 {
        let inp = match Self::link_in(op) {
            Ok(i) => i,
            Err(e) => return e,
        };
        if let Err(e) = self.link_source_ok(&inp.key, inp.record_incarnation) {
            return e;
        }
        let size = self.oi.size;
        if size > opwire::dedup_link::DEDUP_MAX_OBJECT {
            return -errno::EFBIG;
        }
        if inp.want_data && size > 0 {
            match self.v.ov_read_shared(self.m.spg, &self.tgt, 0, size) {
                Ok(mut parts) => {
                    crate::exec::clip_parts(&mut parts, size as usize);
                    op.set_outdata_parts(parts);
                }
                Err(e) => return -e,
            }
        }
        op.set_extent(Extent {
            offset: 0,
            length: size,
            truncate_size: 0,
            truncate_seq: 0,
        });
        0
    }

    pub(crate) fn op_link_convert(&mut self, op: &mut OsdOp) -> i32 {
        let inp = match Self::link_in(op) {
            Ok(i) => i,
            Err(e) => return e,
        };
        if !self.present() {
            return -errno::ESTALE;
        }
        // the same link again (a resend): done, no write
        if let Some(a) = &self.pre.link {
            return if a.names(
                inp.link.tier_pool,
                inp.link.alg,
                &inp.link.digest,
                inp.link.incarnation,
                inp.link.link_id,
            ) {
                0
            } else {
                -errno::ESTALE
            };
        }
        // The first-send epoch fences interval changes in transit; the record/incarnation/eversion
        // checks below fence source changes since the decision, even when the master map lagged.
        if self.m.link_since.is_none_or(|since| inp.epoch < since) {
            return -errno::ESTALE;
        }
        // EC: every up / acting OSD must hold and serve links of EC objects (gating, doc/spec/dedup-linking.md 13)
        if self.m.ec_pool && !self.m.link_ec {
            return -errno::EOPNOTSUPP;
        }
        if let Err(e) = self.link_source_ok(&inp.key, inp.record_incarnation) {
            return e;
        }
        let size = self.oi.size;
        // a write that would clone the object first (pool snap newer than its snapset) does not link: clones never
        // carry links and linked objects have none
        if size != inp.link.size
            || self
                .m
                .snapc
                .snaps
                .first()
                .is_some_and(|s| *s > self.pre.ss.seq)
        {
            return -errno::ESTALE;
        }
        // system attr name (no `_`); the data goes, the logical size stays; not a user modify (user version unchanged).
        // EC: the data stays until the PG punches it once the CONVERT can no longer roll back (adr
        // 0777-ec-dedup-source-linking, rule P)
        self.push(MOp::SetAttr {
            name: LINK_ATTR.to_vec(),
            value: enc(&inp.link),
        });
        self.link = Some(inp.link.clone());
        if size > 0 && !self.m.ec_pool {
            self.push(MOp::Zero { off: 0, len: size });
        }
        self.modify = true;
        // the stored bytes are zeros now: no data digest a scrub would compare them with
        self.dirty_data();
        self.effects.push(Effect::DedupRecordDel {
            key: inp.key,
            incarnation: inp.record_incarnation,
            answer: None,
        });
        0
    }

    /// `LINK_PROMOTE` (engine/linkserve.rs, doc/spec/dedup-linking.md 8): the linked head gets the master's data back
    /// and drops its link attr in one txn; size and user version stay (not a user modify). The data comes with the
    /// fetched link data (`Msg::link`, the link the engine fetched for, else -ESTALE): its pieces (the master reply's
    /// buffers, written by reference with their crcs).
    pub(crate) fn op_link_promote(&mut self) -> i32 {
        let (Some(want), Some(have)) = (self.m.link.clone(), self.link.as_ref()) else {
            return -errno::ESTALE;
        };
        if want.link != *have || !self.present() {
            return -errno::ESTALE;
        }
        let size = self.oi.size;
        let mut at = 0;
        for w in &want.windows {
            if w.off != at {
                return -errno::EIO;
            }
            at += w.len;
        }
        if at != size {
            return -errno::EIO;
        }
        self.push(MOp::RmAttr {
            name: LINK_ATTR.to_vec(),
        });
        let mut off = 0;
        for (b, c) in want.windows.iter().flat_map(|w| &w.pieces) {
            let n = b.len() as u64;
            self.push(MOp::Write {
                off,
                src: crate::exec::Src::Buf(b.clone(), *c),
            });
            off += n;
        }
        self.link = None;
        self.modify = true;
        self.dirty_data();
        0
    }

    pub(crate) fn op_link_held(&mut self, op: &mut OsdOp) -> i32 {
        let Ok(inp) = op.indata_as::<LinkHeldReq>() else {
            return -errno::EINVAL;
        };
        if !self.present() {
            return -errno::ENOENT;
        }
        match &self.pre.link {
            Some(a)
                if a.names(
                    inp.tier_pool,
                    inp.alg,
                    &inp.digest,
                    inp.incarnation,
                    inp.link_id,
                ) =>
            {
                0
            }
            _ => -errno::ESTALE,
        }
    }

    pub(crate) fn op_link_resolve(&mut self, op: &mut OsdOp) -> i32 {
        let inp = match Self::link_in(op) {
            Ok(i) => i,
            Err(e) => return e,
        };
        let linked = self.pre.link.as_ref().is_some_and(|a| {
            a.names(
                inp.link.tier_pool,
                inp.link.alg,
                &inp.link.digest,
                inp.link.incarnation,
                inp.link.link_id,
            )
        });
        if linked {
            op.outdata = resolve_answer(0);
        } else {
            op.outdata = resolve_answer(-errno::ESTALE);
            self.effects.push(Effect::DedupRecordDel {
                key: inp.key,
                incarnation: inp.record_incarnation,
                answer: Some(self.cur),
            });
        }
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn link_call_conns() {
        assert!(is_link_call(LINK_CALL | 7));
        assert!(!is_link_call(7));
        assert!(!is_link_call(1 << 61 | 7));
        assert!(!is_link_call(1 << 62 | LINK_CALL));
        assert!(!is_link_call(u64::MAX) && !is_link_call(u64::MAX - 1));
        // link ids: core << 48 | counter
        assert!(!is_link_call(255 << 48 | 0xffff_ffff));
    }

    #[test]
    fn input_round_trip_and_resolve_answers() {
        let i = LinkIn {
            record_incarnation: 0,
            key: b"Dkey".to_vec(),
            hash: 0x1234,
            epoch: 9,
            want_data: true,
            link: LinkAttr {
                tier_pool: 4,
                alg: 1,
                digest: vec![1; 32],
                incarnation: 2,
                link_id: 3,
                size: 4096,
            },
        };
        let b = denc::to_vec(&i).unwrap();
        assert_eq!(denc::from_slice::<LinkIn>(&b).unwrap(), i);
        assert_eq!(
            resolve_result(&resolve_answer(-errno::ESTALE)),
            -errno::ESTALE
        );
        assert_eq!(resolve_result(&resolve_answer(0)), 0);
        assert_eq!(resolve_result(b""), -errno::EIO);
    }
}

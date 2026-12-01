// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Dedup linking, source side (adr 0774-dedup-linking, doc/spec/dedup-linking.md 2, 6): the calls MOSDDedupProbe /
//! Convert / Resolve of a master primary, served only with `flashstore_dedup_link` and only on links whose peer is an
//! `osd.N` entity (else -EOPNOTSUPP / -EPERM, logged once per link).
//!
//! The receiving core finds the object's PG from the record's pool and raw hash (the map's placement, as clients
//! compute it) and hands the call to the core owning that PG ([`XMsg::DedupCall`], not via the control core). There the
//! call runs as engine-internal ops of the PG engine (opexec link.rs) from a pseudo connection [`LINK_CALL`] | id, so
//! it takes the engine's gate, per-object order, non-blocking store reads and replicated write path:
//! 1. `LINK_RECORD` (PG op): the object the record was taken of. No record: PROBE is stale; CONVERT and RESOLVE ask
//!    `LINK_FIND` (an object of the hash holding the link: linked, else stale / fenced; nothing to delete).
//! 2. `LINK_PROBE` / `LINK_CONVERT` / `LINK_RESOLVE` on that object, ordered behind its queued ops and writes.
//!
//! Answers: PROBE 0, -ESTALE or -EFBIG (above the linkable cap); CONVERT 0 or -ESTALE (also when this OSD is not the acting primary); RESOLVE 0, -ESTALE (fenced) or
//! -EAGAIN (not the acting primary, a store error, or the fence cannot be made right now: the master asks again). A
//! CONVERT gets an answer only when its outcome is known: one whose object op was dropped by the engine (interval
//! change, PG torn down; its write may still commit) or that failed with a store error gets none, the master resolves
//! the link later.
//!
//! A call of this OSD's own master primary (clientop.rs, target = this OSD) takes the same path without a link: its
//! pseudo link [`LOCAL`] routes the answer back to the call (`Osd::call_answer`).

use crate::backend::Backend;
use crate::osd::Osd;
use crate::xcore::XMsg;
use denc::types::{EntityName, Hobject, OsdReqId, SpgT};
use messages::{
    AnyMessage, MOSDDedupConvert, MOSDDedupConvertReply, MOSDDedupProbe, MOSDDedupProbeReply,
    MOSDDedupResolve, MOSDDedupResolveReply, Message, RecordRef,
};
use opexec::ClientReq;
use opexec::engine::{SrcCall, SrcKind, SrcReply};
use opexec::link::{LINK_CALL, LinkIn};
use opwire::dedup_link::LinkAttr;
use opwire::{MOSDOp, MOSDOpReply, OsdOp, errno, flag as mflag, op as code};
use peering::PgStoreOps;
use std::collections::BTreeMap;
use store::obj::dedup::{self, DigestAlg};

const ESTALE: i32 = -errno::ESTALE;
const EAGAIN: i32 = -errno::EAGAIN;
/// Pseudo link of a call from this OSD's own master primary (never a link id: those are `core << 48 | counter`).
const LOCAL: u64 = crate::clientop::CALL_BIT;

/// One source call of a master primary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkCall {
    Probe(MOSDDedupProbe),
    Convert(MOSDDedupConvert),
    Resolve(MOSDDedupResolve),
}

impl LinkCall {
    /// The message of a master primary's source call (the deciding map epoch stays fixed).
    pub(crate) fn of(c: &SrcCall) -> LinkCall {
        let epoch = c.epoch;
        let rec = c.src.rec.clone();
        match c.kind {
            SrcKind::Probe { want_data } => LinkCall::Probe(MOSDDedupProbe {
                epoch,
                rec,
                want_data,
            }),
            SrcKind::Convert {
                tier_pool,
                incarnation,
                link_id,
                master_size,
            } => LinkCall::Convert(MOSDDedupConvert {
                epoch,
                rec,
                tier_pool,
                incarnation,
                link_id,
                master_size,
            }),
            SrcKind::Resolve {
                tier_pool,
                incarnation,
                link_id,
            } => LinkCall::Resolve(MOSDDedupResolve {
                epoch,
                rec,
                tier_pool,
                incarnation,
                link_id,
            }),
        }
    }

    pub(crate) fn into_message(self) -> AnyMessage {
        match self {
            LinkCall::Probe(m) => m.into(),
            LinkCall::Convert(m) => m.into(),
            LinkCall::Resolve(m) => m.into(),
        }
    }

    fn rec(&self) -> &RecordRef {
        match self {
            LinkCall::Probe(m) => &m.rec,
            LinkCall::Convert(m) => &m.rec,
            LinkCall::Resolve(m) => &m.rec,
        }
    }

    /// The answer when the call cannot run here (not the acting primary, no such PG / pool, bad record key): PROBE and
    /// CONVERT are stale, RESOLVE asks the master to find the current primary again.
    fn not_here(&self) -> i32 {
        match self {
            LinkCall::Resolve(_) => EAGAIN,
            _ => ESTALE,
        }
    }

    /// The object op of step 2.
    fn object_op(&self) -> u16 {
        match self {
            LinkCall::Probe(_) => code::LINK_PROBE,
            LinkCall::Convert(_) => code::LINK_CONVERT,
            LinkCall::Resolve(_) => code::LINK_RESOLVE,
        }
    }

    /// The engine input (record key `key`).
    fn input(&self, key: Vec<u8>) -> LinkIn {
        let rec = self.rec();
        let link = |tier_pool, incarnation, link_id, size| LinkAttr {
            tier_pool,
            alg: rec.alg,
            digest: rec.digest.clone(),
            incarnation,
            link_id,
            size,
        };
        match self {
            LinkCall::Probe(m) => LinkIn {
                key,
                record_incarnation: rec.incarnation,
                hash: rec.hash,
                epoch: m.epoch,
                want_data: m.want_data,
                link: LinkAttr::default(),
            },
            LinkCall::Convert(m) => LinkIn {
                key,
                record_incarnation: rec.incarnation,
                hash: rec.hash,
                epoch: m.epoch,
                want_data: false,
                link: link(m.tier_pool, m.incarnation, m.link_id, m.master_size),
            },
            LinkCall::Resolve(m) => LinkIn {
                key,
                record_incarnation: rec.incarnation,
                hash: rec.hash,
                epoch: m.epoch,
                want_data: false,
                link: link(m.tier_pool, m.incarnation, m.link_id, 0),
            },
        }
    }
}

/// Where a call is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// `LINK_RECORD`
    Record,
    /// `LINK_FIND` (RESOLVE without a record)
    Find,
    /// The object op.
    Object,
}

/// A call running on this PG core.
struct Pend {
    link: u64,
    tid: u64,
    spg: SpgT,
    call: LinkCall,
    step: Step,
    key: Vec<u8>,
}

/// The dedup linking calls of this PG core, by id (the pseudo connection is [`LINK_CALL`] | id).
#[derive(Default)]
pub(crate) struct Calls {
    next: u64,
    pend: BTreeMap<u64, Pend>,
    /// RESOLVE fences whose local delete has not completed yet.
    fences: Vec<Pend>,
}

impl Calls {
    #[cfg(test)]
    pub(crate) fn is_empty(&self) -> bool {
        self.pend.is_empty() && self.fences.is_empty()
    }
}

/// An answer to a source call that arrived as raw segments on a client link (0x4e01 / 0x4e03 / 0x4e05); the PROBE data
/// stays a reference to the received data segment.
pub(crate) fn src_reply(ty: u16, version: u16, segs: &messages::Segments) -> Option<SrcReply> {
    let front = segs.front_bytes().ok()?;
    match ty {
        MOSDDedupProbeReply::MSG_TYPE => {
            let m = MOSDDedupProbeReply::decode_shared(version, &front, &segs.data).ok()?;
            Some(probe_reply(m))
        }
        MOSDDedupConvertReply::MSG_TYPE => {
            let m = MOSDDedupConvertReply::decode(version, &front, &[], &[]).ok()?;
            Some(SrcReply {
                r: m.r,
                ..Default::default()
            })
        }
        MOSDDedupResolveReply::MSG_TYPE => {
            let m = MOSDDedupResolveReply::decode(version, &front, &[], &[]).ok()?;
            Some(SrcReply {
                r: m.r,
                ..Default::default()
            })
        }
        _ => None,
    }
}

/// The answer of a PROBE (its data segment by reference).
pub(crate) fn probe_reply(m: MOSDDedupProbeReply) -> SrcReply {
    SrcReply {
        r: m.r,
        size: m.size,
        data: if m.data.is_empty() {
            Vec::new()
        } else {
            vec![m.data]
        },
    }
}

/// The record key of `rec` (adr 0593 layout: the record keeps the hash in its bitwise-key form), `None` for an
/// algorithm this OSD does not know or that is not link-safe, or a digest of the wrong length.
pub(crate) fn record_key(rec: &RecordRef) -> Option<Vec<u8>> {
    let alg = DigestAlg::from_u8(rec.alg)
        .filter(|a| a.info().link_safe && a.digest_len() == rec.digest.len())?;
    Some(dedup::key(
        rec.pool,
        alg,
        &rec.digest,
        rec.hash.reverse_bits(),
        rec.onode_id,
    ))
}

impl<B: Backend> Osd<B> {
    /// A source call of this OSD's own master primary (`tid` = its call, clientop.rs); the answer goes back to it.
    pub(crate) fn dedup_call_local(&mut self, tid: u64, call: LinkCall) {
        if !self.pg.dedup.link {
            return self.dedup_answer(LOCAL, tid, &call, -errno::EOPNOTSUPP, None);
        }
        self.dedup_call_route(LOCAL, tid, call);
    }

    /// A dedup linking call on `link` (the link's core).
    pub(crate) fn on_dedup_call(&mut self, link: u64, tid: u64, call: LinkCall) {
        if let Err(r) = self.dedup_call_check(link) {
            if let Some(l) = self.links.get_mut(&link)
                && !std::mem::replace(&mut l.dedup_refused, true)
            {
                let who = l.peer.as_ref().map(|p| p.name);
                self.log(format!(
                    "link {link}: dedup linking call from {who:?} refused ({r}); further ones on this link are not logged"
                ));
            }
            return self.dedup_answer(link, tid, &call, r, None);
        }
        self.dedup_call_route(link, tid, call);
    }

    /// Hand the call to the core owning its object's PG.
    fn dedup_call_route(&mut self, link: u64, tid: u64, call: LinkCall) {
        let pgid = match self.dedup_call_pg(&call) {
            Ok(pgid) => pgid,
            Err(r) => return self.dedup_answer(link, tid, &call, r, None),
        };
        if self.pg.set.core_of(pgid.pgid) == self.cl.spec.id && !self.mig_busy(pgid.pgid) {
            self.dedup_call_start(link, tid, call);
        } else {
            self.pg_item(
                None,
                XMsg::DedupCall {
                    pgid: pgid.pgid,
                    link,
                    tid,
                    call: Box::new(call),
                },
            );
        }
    }

    /// Only OSD peers, only while linking is on.
    fn dedup_call_check(&self, link: u64) -> Result<(), i32> {
        let osd = self
            .links
            .get(&link)
            .and_then(|l| l.peer.as_ref())
            .is_some_and(|p| p.name.ty == EntityName::OSD);
        if !osd {
            return Err(-errno::EPERM);
        }
        if !self.conf.bool("flashstore_dedup_link", false) {
            return Err(-errno::EOPNOTSUPP);
        }
        Ok(())
    }

    /// The PG of the call's object in the current map (EC: the acting primary's shard). No such pool, or an EC pool
    /// that is not an optimized one while `flashstore_dedup_ec_link` is on: -ESTALE; no map yet: the call cannot run here.
    fn dedup_call_pg(&self, call: &LinkCall) -> Result<SpgT, i32> {
        let rec = call.rec();
        let map = self.map.as_deref().ok_or_else(|| call.not_here())?;
        let pool = map.pool(rec.pool).ok_or(ESTALE)?;
        if pool.is_erasure()
            && !(self.pg.dedup.ec_link && crate::dedupmaster::ec_src(map, rec.pool).is_some())
        {
            return Err(ESTALE);
        }
        crate::pgs::primary_spg(&self.pg.set, map, rec.pool, rec.hash).ok_or(ESTALE)
    }

    /// PG core: run the call on the PG engine (step 1, `LINK_RECORD`).
    pub(crate) fn dedup_call_start(&mut self, link: u64, tid: u64, call: LinkCall) {
        let spg = match self.dedup_call_pg(&call) {
            Ok(spg) => spg,
            Err(r) => return self.dedup_answer(link, tid, &call, r, None),
        };
        // no record of an unknown algorithm or a digest of the wrong length can exist here
        let Some(key) = record_key(call.rec()) else {
            return self.dedup_answer(link, tid, &call, ESTALE, None);
        };
        let ready = !self.pg.dead
            && self
                .pg
                .set
                .pg(spg)
                .is_some_and(|p| p.is_primary() && p.refusal().is_none());
        if !ready {
            let r = call.not_here();
            return self.dedup_answer(link, tid, &call, r, None);
        }
        self.pg.dcalls.next += 1;
        let id = self.pg.dcalls.next;
        self.pg.dcalls.pend.insert(
            id,
            Pend {
                link,
                tid,
                spg,
                call,
                step: Step::Record,
                key,
            },
        );
        self.dedup_call_run(id, None);
    }

    /// Run the op of call `id`'s current step: a PG op, or the object op on `obj`.
    fn dedup_call_run(&mut self, id: u64, obj: Option<Hobject>) {
        let Some(p) = self.pg.dcalls.pend.get(&id) else {
            return;
        };
        let opc = match p.step {
            Step::Record => code::LINK_RECORD,
            Step::Find => code::LINK_FIND,
            Step::Object => p.call.object_op(),
        };
        let mut o = OsdOp::new(opc);
        o.indata = denc::to_vec(&p.call.input(p.key.clone()))
            .unwrap_or_default()
            .into();
        let conn = LINK_CALL | id;
        let me = EntityName::osd(i64::from(self.id.whoami));
        let mut op = MOSDOp {
            pgid: p.spg,
            hash: p.call.rec().hash,
            osdmap_epoch: self.pg.set.epoch(),
            flags: mflag::ONDISK
                | if opc == code::LINK_CONVERT {
                    mflag::WRITE
                } else {
                    mflag::READ
                },
            ops: vec![o],
            snapid: opwire::NOSNAP,
            // a name no client op carries (dup detection never runs for link calls; the log entry keeps it)
            reqid: OsdReqId::osd(i64::from(self.id.whoami), conn, 0),
            ..Default::default()
        };
        op.oloc.pool = p.spg.pgid.pool as i64;
        op.oloc.hash = -1;
        if let Some(h) = obj {
            op.hash = h.hash;
            op.oid = h.oid.clone();
            op.oloc.key = h.key.clone();
            op.oloc.nspace = h.nspace.clone();
        }
        let spg = p.spg;
        let req = ClientReq {
            features: denc::features::ALL,
            ..ClientReq::internal(conn, id, me, op)
        };
        self.pg_run(spg, move |e, env| e.on_op(env, req));
        self.pg_post();
    }

    /// The engine answered call `conn`'s current step.
    pub(crate) fn dedup_call_reply(&mut self, conn: u64, mut reply: MOSDOpReply) {
        let id = conn & !LINK_CALL;
        let Some(mut p) = self.pg.dcalls.pend.remove(&id) else {
            return;
        };
        let r = reply.first_result();
        let op = reply.ops.first();
        let convert = matches!(p.call, LinkCall::Convert(_));
        // `None`: the outcome of a CONVERT is not known (a store error): no answer, the master resolves the link
        let answer = match (p.step, &p.call) {
            (Step::Record, _) if r == 0 => {
                match op.and_then(|o| denc::from_slice::<Hobject>(&o.outdata).ok()) {
                    Some(h) => {
                        p.step = Step::Object;
                        self.pg.dcalls.pend.insert(id, p);
                        return self.dedup_call_run(id, Some(h));
                    }
                    None => (!convert).then(|| p.call.not_here()),
                }
            }
            // no record: CONVERT / RESOLVE look for an object of the hash holding the link (a CONVERT sent again
            // after it committed deleted the record)
            (Step::Record, LinkCall::Convert(_) | LinkCall::Resolve(_)) if r == -errno::ENOENT => {
                p.step = Step::Find;
                self.pg.dcalls.pend.insert(id, p);
                return self.dedup_call_run(id, None);
            }
            (Step::Record, _) if r == -errno::ENOENT => Some(ESTALE),
            (Step::Record | Step::Find, _) if r == 0 || (r == ESTALE && p.step == Step::Find) => {
                Some(r)
            }
            (Step::Record | Step::Find, _) => (!convert).then(|| p.call.not_here()),
            (Step::Object, LinkCall::Resolve(_)) => Some(match op {
                Some(o) if r == 0 => opexec::link::resolve_result(&o.outdata),
                // the object is gone: no CONVERT of this record can commit any more
                _ if r == -errno::ENOENT => ESTALE,
                _ => EAGAIN,
            }),
            (Step::Object, LinkCall::Probe(_)) => {
                Some(if r == 0 || r == -errno::EFBIG || r == -errno::EBUSY {
                    r
                } else {
                    ESTALE
                })
            }
            // -EOPNOTSUPP: an EC PG without the EC link feature on every OSD, refused before any txn
            (Step::Object, LinkCall::Convert(_)) => {
                (r == 0 || r == ESTALE || r == -errno::EOPNOTSUPP).then_some(r)
            }
        };
        match answer {
            Some(a) => {
                if a == ESTALE && matches!(p.call, LinkCall::Resolve(_))
                    && self.pg.store.dedup_record_pending(p.spg, &p.key) {
                    self.pg.dcalls.fences.push(p);
                    return;
                }
                let op = reply.ops.first_mut().filter(|_| a == 0);
                self.dedup_answer(p.link, p.tid, &p.call, a, op)
            }
            None => self.log(format!(
                "pg {}: dedup CONVERT (tid {}) failed with {r}: not answered, the master resolves the link",
                p.spg, p.tid
            )),
        }
    }

    /// Complete source fences only after the store reported their delete transactions durable.
    pub(crate) fn dedup_fence_replies(&mut self) -> bool {
        let mut progressed = false;
        let pending = std::mem::take(&mut self.pg.dcalls.fences);
        for p in pending {
            if self.pg.store.dedup_record_pending(p.spg, &p.key) {
                self.pg.dcalls.fences.push(p);
            } else {
                progressed = true;
                self.dedup_answer(p.link, p.tid, &p.call, ESTALE, None);
            }
        }
        progressed
    }

    /// The engine dropped call `conn`'s op without an answer (`executed`: it may have run, e.g. a write torn down with
    /// its PG) or blocked it (PG down: not run).
    pub(crate) fn dedup_call_dropped(&mut self, conn: u64, executed: bool) {
        let Some(p) = self.pg.dcalls.pend.remove(&(conn & !LINK_CALL)) else {
            return;
        };
        if executed && p.step == Step::Object && matches!(p.call, LinkCall::Convert(_)) {
            self.log(format!(
                "pg {}: dedup CONVERT (tid {}) dropped with its PG op: not answered, the master resolves the link",
                p.spg, p.tid
            ));
            return;
        }
        let r = p.call.not_here();
        self.dedup_answer(p.link, p.tid, &p.call, r, None);
    }

    /// Send the answer `r` of `call` on `link`; `op` = the PROBE's engine reply op (size, data by reference).
    fn dedup_answer(
        &mut self,
        link: u64,
        tid: u64,
        call: &LinkCall,
        r: i32,
        op: Option<&mut OsdOp>,
    ) {
        let epoch = self.pg.set.epoch();
        if link == LOCAL {
            let mut rep = SrcReply {
                r,
                ..Default::default()
            };
            if let Some(o) = op {
                rep.size = o.extent().length;
                let (d, _, more, _) = o.take_outdata();
                rep.data = std::iter::once(d)
                    .chain(more.into_iter().map(|(b, _)| b))
                    .filter(|b| !b.is_empty())
                    .collect();
            }
            return self.call_answer(tid, Ok(crate::clientop::CallRep::Src(rep)));
        }
        match call {
            LinkCall::Probe(_) => {
                let (size, data, crc, more) = match op {
                    Some(o) => {
                        let size = o.extent().length;
                        let (d, c, m, _) = o.take_outdata();
                        (size, d, c, m)
                    }
                    None => Default::default(),
                };
                let m = MOSDDedupProbeReply {
                    epoch,
                    r,
                    size,
                    data,
                };
                let feats = self.link_features(link);
                match m.encode(feats) {
                    Ok(segs) => {
                        let hdr = (
                            MOSDDedupProbeReply::MSG_TYPE,
                            MOSDDedupProbeReply::HEAD_VERSION,
                            MOSDDedupProbeReply::COMPAT_VERSION,
                        );
                        self.send_raw_crc(
                            link,
                            tid,
                            0,
                            hdr,
                            segs,
                            crate::xcore::DataX {
                                crc,
                                more,
                                ..Default::default()
                            },
                        );
                    }
                    Err(e) => self.log(format!("encode MOSDDedupProbeReply: {e}")),
                }
            }
            LinkCall::Convert(_) => {
                self.send_link_tid(
                    link,
                    tid,
                    AnyMessage::MOSDDedupConvertReply(MOSDDedupConvertReply { epoch, r }),
                );
            }
            LinkCall::Resolve(_) => {
                self.send_link_tid(
                    link,
                    tid,
                    AnyMessage::MOSDDedupResolveReply(MOSDDedupResolveReply { epoch, r }),
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_keys_take_the_bitwise_hash_and_known_algorithms() {
        let rec = RecordRef {
            onode_id: 99,
            pool: 3,
            alg: 1,
            digest: vec![7; 32],
            incarnation: 99,
            hash: 0x1234_5678,
        };
        let k = record_key(&rec).unwrap();
        let p = dedup::parse_key(&k).unwrap();
        assert_eq!(
            (p.pool, p.alg, p.digest, p.id, p.hash_key),
            (3, DigestAlg::Sha256, &[7u8; 32][..], 99, 0x1E6A_2C48)
        );
        // unknown algorithm, wrong digest length: no key
        assert!(
            record_key(&RecordRef {
                alg: 3,
                ..rec.clone()
            })
            .is_none()
        );
        assert!(
            record_key(&RecordRef {
                digest: vec![7; 16],
                ..rec
            })
            .is_none()
        );
    }
}

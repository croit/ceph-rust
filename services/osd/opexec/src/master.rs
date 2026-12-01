// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Dedup linking, master side (doc/spec/dedup-linking.md 7): the executor ops on a master object of a tier pool.
//!
//! - `DEDUP_READ` (engine-internal): the master state ([`MasterView`]: attrs and the pending keys with their sources).
//! - `DEDUP_PENDING` (engine-internal): metadata-only view for pending resolution, including quarantined masters.
//! - `DEDUP_QUARANTINE` (engine-internal): incarnation-fenced durable `dedup_broken` attr transaction; repeated marks
//!   do not write again. Only reference removal and pending decisions may modify a quarantined master.
//! - `DEDUP_VERIFY` (engine-internal): the attrs and one page of link keys, for the master check of a deep scrub on an
//!   EC tier PG (`VerifyOut`).
//! - `DEDUP_APPLY` (engine-internal): one master transaction of a DEDUP ([`ApplyIn`]): create (or replace) the master
//!   (an `ecsha256` one with its `dedup_ecp`),
//!   add link keys, activate or remove pending keys, `count` / `next` / pending list in the same txn, remove the master
//!   when no key is left. Outdata = the master's incarnation (u64 LE). A final transaction keeps the DEDUP result with
//!   its log entry (a resent DEDUP gets it from the PG log).
//! - `UNREF` (`osd.N` only, other requesters -EPERM): drop link (incarnation, link id) on the addressed master.
//!   A missing master, incarnation or key returns 0; storage and validation errors propagate.
//! - Master protection: every other modifying message on an object that carries [`ATTR_INC`] is refused -EPERM
//!   ([`Exec::master_guard`]); reads pass.
//!
//! The incarnation of a master is the PG log version of the transaction that creates it: committed log versions of a
//! PG lineage never repeat, and a creation that never committed had no CONVERT (keys are written before CONVERT).

use crate::exec::{Exec, MOp, enc};
use crate::view::ObjView;
use denc::{BufMut, Decode, Decoder, Encode, Encoder};
use opwire::dedup_link::{
    ATTR_BROKEN, ATTR_COUNT, ATTR_ECP, ATTR_INC, ATTR_NEXT, ATTR_PEND, KeyVal, PendingSource,
    UnrefReq, VERIFY_PAGE, VerifyIn, VerifyOut, decode_ids, encode_ids, is_master_name,
};
use opwire::{KvRun, OsdOp, errno, op as code};
use std::collections::BTreeSet;

/// Master state of an object (`DEDUP_READ` outdata). `inc == 0`: the object is no master.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MasterView {
    /// The object exists.
    pub exists: bool,
    pub size: u64,
    pub inc: u64,
    pub next: u64,
    pub count: u64,
    /// Pending keys with their sources, ascending link id.
    pub pend: Vec<(u64, PendingSource)>,
    /// `dedup_ecp`: `(k, stripe_unit)` of an `ecsha256` master (v2).
    pub ecp: Option<(u32, u32)>,
}

/// `DEDUP_APPLY` input: changes relative to the master state `expect_inc` names.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ApplyIn {
    /// Incarnation of the master now (0 = the object is no master).
    pub expect_inc: u64,
    /// Create the master (an existing one is removed first); its data comes from the message's WRITEFULL op.
    pub create: bool,
    /// New keys (`count` grows by their number).
    pub add: Vec<(u64, KeyVal)>,
    /// Pending keys that become active.
    pub activate: Vec<u64>,
    /// Pending keys removed (`count` shrinks).
    pub rm: Vec<u64>,
    /// `next` after this txn, at least (the apply keeps the master's current `next` when it is higher).
    pub next: u64,
    /// Encoded DEDUP result kept with the log entry (the final txn of a DEDUP), else empty.
    pub result: Vec<u8>,
    /// With `create`: the `dedup_ecp` of an `ecsha256` master (v2).
    pub ecp: Option<(u32, u32)>,
}

fn enc_ecp(e: &mut Encoder<impl BufMut>, ecp: Option<(u32, u32)>) -> denc::Result<()> {
    e.bytes(&ecp.map_or_else(Vec::new, |(k, c)| denc::dedup::encode_ecp(k, c)))
}

/// A v2 trailing `ecp` (empty: none).
fn dec_ecp(d: &mut Decoder<'_>, v: u8) -> denc::Result<Option<(u32, u32)>> {
    if v < 2 {
        return Ok(None);
    }
    let b = d.bytes()?;
    if b.is_empty() {
        return Ok(None);
    }
    denc::dedup::decode_ecp(b)
        .map(Some)
        .ok_or(denc::Error::BadValue("dedup_ecp"))
}

fn enc_pend(e: &mut Encoder<impl BufMut>, s: &PendingSource) -> denc::Result<()> {
    e.bytes(&KeyVal::Pending(s.clone()).encode())
}

fn dec_pend(d: &mut Decoder<'_>) -> denc::Result<PendingSource> {
    match KeyVal::decode(d.bytes()?)? {
        KeyVal::Pending(s) => Ok(s),
        KeyVal::Active => Err(denc::Error::BadValue("active key in a pending list")),
    }
}

impl Encode for MasterView {
    fn encode<B: BufMut>(&self, e: &mut Encoder<B>) -> denc::Result<()> {
        e.versioned(2, 1, |e| {
            e.bool(self.exists)?;
            e.u64(self.size)?;
            e.u64(self.inc)?;
            e.u64(self.next)?;
            e.u64(self.count)?;
            e.u32(self.pend.len() as u32)?;
            for (id, s) in &self.pend {
                e.u64(*id)?;
                enc_pend(e, s)?;
            }
            enc_ecp(e, self.ecp)
        })
    }
}

impl<'a> Decode<'a> for MasterView {
    fn decode(d: &mut Decoder<'a>) -> denc::Result<Self> {
        d.versioned(1, |d, ver| {
            let mut v = MasterView {
                exists: d.bool()?,
                size: d.u64()?,
                inc: d.u64()?,
                next: d.u64()?,
                count: d.u64()?,
                pend: Vec::new(),
                ecp: None,
            };
            for _ in 0..d.u32()? {
                v.pend.push((d.u64()?, dec_pend(d)?));
            }
            v.ecp = dec_ecp(d, ver)?;
            Ok(v)
        })
    }
}

impl Encode for ApplyIn {
    fn encode<B: BufMut>(&self, e: &mut Encoder<B>) -> denc::Result<()> {
        e.versioned(2, 1, |e| {
            e.u64(self.expect_inc)?;
            e.bool(self.create)?;
            e.u32(self.add.len() as u32)?;
            for (id, v) in &self.add {
                e.u64(*id)?;
                e.bytes(&v.encode())?;
            }
            e.u32(self.activate.len() as u32)?;
            for id in &self.activate {
                e.u64(*id)?;
            }
            e.u32(self.rm.len() as u32)?;
            for id in &self.rm {
                e.u64(*id)?;
            }
            e.u64(self.next)?;
            e.bytes(&self.result)?;
            enc_ecp(e, self.ecp)
        })
    }
}

impl<'a> Decode<'a> for ApplyIn {
    fn decode(d: &mut Decoder<'a>) -> denc::Result<Self> {
        d.versioned(1, |d, ver| {
            let expect_inc = d.u64()?;
            let create = d.bool()?;
            let mut add = Vec::new();
            for _ in 0..d.u32()? {
                add.push((d.u64()?, KeyVal::decode(d.bytes()?)?));
            }
            let mut activate = Vec::new();
            for _ in 0..d.u32()? {
                activate.push(d.u64()?);
            }
            let mut rm = Vec::new();
            for _ in 0..d.u32()? {
                rm.push(d.u64()?);
            }
            Ok(ApplyIn {
                expect_inc,
                create,
                add,
                activate,
                rm,
                next: d.u64()?,
                result: d.bytes()?.to_vec(),
                ecp: dec_ecp(d, ver)?,
            })
        })
    }
}

/// Omap key of link `id`.
pub fn link_key(id: u64) -> [u8; 8] {
    id.to_be_bytes()
}

fn u64_attr(v: Option<Vec<u8>>) -> Result<u64, i32> {
    match v {
        None => Ok(0),
        Some(b) => b
            .get(..8)
            .map(|x| u64::from_le_bytes(x.try_into().unwrap()))
            .ok_or(-errno::EIO),
    }
}

/// Master attrs as stored: `(inc, next, count, pending ids)`; `pend_attr` = the pending list attr exists.
#[derive(Default)]
struct Attrs {
    inc: u64,
    next: u64,
    count: u64,
    pend: Vec<u64>,
    pend_attr: bool,
}

/// `dedup_ecp` of a master: `None` when absent, -EIO when malformed.
fn ecp_attr(v: Option<Vec<u8>>) -> Result<Option<(u32, u32)>, i32> {
    v.map(|b| denc::dedup::decode_ecp(&b).ok_or(-errno::EIO))
        .transpose()
}

impl<V: ObjView> Exec<'_, V> {
    fn sys_attr(&self, name: &[u8]) -> Result<Option<Vec<u8>>, i32> {
        if !self.present() {
            return Ok(None);
        }
        match self.v.ov_getattr(self.m.spg, &self.m.head, name) {
            Ok(v) => Ok(v),
            Err(e) if e == errno::ENOENT => Ok(None),
            Err(e) => Err(-e),
        }
    }

    /// The master attrs; `next` only when `with_next` (UNREF never needs it), else 0.
    fn master_attrs(&self, with_next: bool) -> Result<Attrs, i32> {
        let inc = u64_attr(self.sys_attr(ATTR_INC)?)?;
        if inc == 0 {
            return Ok(Attrs::default());
        }
        let pend = self.sys_attr(ATTR_PEND)?;
        Ok(Attrs {
            inc,
            next: if with_next {
                u64_attr(self.sys_attr(ATTR_NEXT)?)?
            } else {
                0
            },
            count: u64_attr(self.sys_attr(ATTR_COUNT)?)?,
            pend_attr: pend.is_some(),
            pend: match pend {
                Some(b) => decode_ids(&b).map_err(|_| -errno::EIO)?,
                None => Vec::new(),
            },
        })
    }

    fn set_u64(&mut self, name: &[u8], v: u64) {
        self.push(MOp::SetAttr {
            name: name.to_vec(),
            value: v.to_le_bytes().to_vec(),
        });
    }

    /// Store `count` / pending list (the master stays); `had_pend` = the pending list attr exists now (an empty list
    /// removes it, a missing one is left alone).
    fn put_counts(&mut self, count: u64, pend: &[u64], had_pend: bool) {
        self.set_u64(ATTR_COUNT, count);
        if pend.is_empty() {
            if had_pend {
                self.push(MOp::RmAttr {
                    name: ATTR_PEND.to_vec(),
                });
            }
        } else {
            self.push(MOp::SetAttr {
                name: ATTR_PEND.to_vec(),
                value: encode_ids(pend),
            });
        }
        self.modify = true;
    }

    /// A client message that modifies a master (any write but UNREF; DEDUP never reaches the executor) is refused
    /// -EPERM: masters change only through internal master transactions and UNREF. Only objects with a master name are looked at.
    pub(crate) fn master_guard(&self, ops: &[OsdOp]) -> Result<(), i32> {
        if !self.m.info.may_write
            || self.m.dedup_internal
            || self.m.link_since.is_some()
            || !self.m.head.nspace.is_empty()
            || !is_master_name(&self.m.head.oid)
            || ops.iter().all(|o| o.op == code::UNREF)
        {
            return Ok(());
        }
        match self.sys_attr(ATTR_INC)? {
            Some(_) => Err(-errno::EPERM),
            None => Ok(()),
        }
    }

    /// Refuse data use and new references without preventing UNREF or pending resolution.
    pub(crate) fn master_broken(&self) -> Result<bool, i32> {
        Ok(self.sys_attr(ATTR_BROKEN)?.is_some())
    }

    pub(crate) fn op_dedup_quarantine(&mut self, op: &mut OsdOp) -> i32 {
        let Ok(want) = op.indata_as::<u64>() else {
            return -errno::EINVAL;
        };
        let inc = match self.sys_attr(ATTR_INC).and_then(u64_attr) {
            Ok(i) => i,
            Err(e) => return e,
        };
        if inc == 0 || inc != want {
            return -errno::ESTALE;
        }
        match self.master_broken() {
            Ok(true) => {
                op.outdata = vec![0].into();
                return 0;
            }
            Ok(false) => {}
            Err(e) => return e,
        }
        self.set_u64(ATTR_BROKEN, u64::from(self.m.at_version.epoch));
        self.modify = true;
        op.outdata = vec![1].into();
        0
    }

    pub(crate) fn op_dedup_read(&mut self, op: &mut OsdOp) -> i32 {
        match self.master_broken() {
            Ok(true) => {
                eprintln!(
                    "ERROR dedup quarantined master {:?}: DEDUP_READ refused",
                    self.m.head
                );
                return -errno::EIO;
            }
            Ok(false) => {}
            Err(e) => return e,
        }
        self.op_dedup_pending(op)
    }

    /// Metadata only: pending resolution must release ambiguous references even when data is quarantined.
    pub(crate) fn op_dedup_pending(&mut self, op: &mut OsdOp) -> i32 {
        let a = match self.master_attrs(true) {
            Ok(a) => a,
            Err(e) => return e,
        };
        let ecp = if a.inc == 0 {
            None
        } else {
            match self.sys_attr(ATTR_ECP).and_then(ecp_attr) {
                Ok(e) => e,
                Err(e) => return e,
            }
        };
        let mut v = MasterView {
            exists: self.present(),
            size: if self.present() { self.oi.size } else { 0 },
            inc: a.inc,
            next: a.next,
            count: a.count,
            pend: Vec::with_capacity(a.pend.len()),
            ecp,
        };
        if !a.pend.is_empty() {
            let keys: Vec<[u8; 8]> = a.pend.iter().map(|i| link_key(*i)).collect();
            let refs: Vec<&[u8]> = keys.iter().map(|k| &k[..]).collect();
            let got = match self.v.ov_omap_get(self.m.spg, &self.m.head, &refs) {
                Ok(g) => g,
                Err(e) => return -e,
            };
            for (id, k) in a.pend.iter().zip(&keys) {
                // a listed pending key that is missing or not pending: the master is inconsistent
                match got.get(&k[..]).map(|b| KeyVal::decode(b)) {
                    Some(Ok(KeyVal::Pending(s))) => v.pend.push((*id, s)),
                    _ => return -errno::EIO,
                }
            }
        }
        op.outdata = enc(&v).into();
        0
    }

    /// One page of the master check of a deep scrub (doc/spec/dedup-linking.md 12.4): the attrs and the keys after
    /// `VerifyIn::after`, judged page by page by the caller (it adds the pages up). Not a master: `inc` 0.
    pub(crate) fn op_dedup_verify(&mut self, op: &mut OsdOp) -> i32 {
        let Ok(inp) = op.indata_as::<VerifyIn>() else {
            return -errno::EINVAL;
        };
        let a = match self.master_attrs(true) {
            Ok(a) => a,
            Err(e) => return e,
        };
        let mut out = VerifyOut {
            broken: match self.master_broken() {
                Ok(b) => b,
                Err(e) => return e,
            },
            ..Default::default()
        };
        if a.inc != 0 {
            out.inc = a.inc;
            out.size = self.oi.size;
            out.next = a.next;
            out.count = a.count;
            out.pend_attr = a.pend;
            out.ecp = match self.sys_attr(ATTR_ECP) {
                Ok(e) => e.unwrap_or_default(),
                Err(e) => return e,
            };
            let after = (!inp.after.is_empty()).then_some(&inp.after[..]);
            let (kv, more) = match self.v.ov_omap_range(
                self.m.spg,
                &self.m.head,
                after,
                &[],
                VERIFY_PAGE,
                usize::MAX,
            ) {
                Ok(r) => r,
                Err(e) => return -e,
            };
            out.more = more;
            for (k, v) in &kv {
                out.keys += 1;
                let Some(id) = <[u8; 8]>::try_from(&k[..]).ok().map(u64::from_be_bytes) else {
                    out.bad_keys += 1;
                    continue;
                };
                if id >= a.next {
                    out.above_next += 1;
                }
                match KeyVal::decode(v) {
                    Ok(KeyVal::Pending(_)) => out.pending.push(id),
                    Ok(KeyVal::Active) => {}
                    Err(_) => out.bad_keys += 1,
                }
            }
            out.last = kv.last().map(|(k, _)| k.clone()).unwrap_or_default();
        }
        op.outdata = enc(&out).into();
        0
    }

    pub(crate) fn op_dedup_apply(&mut self, op: &mut OsdOp) -> i32 {
        let Ok(inp) = op.indata_as::<ApplyIn>() else {
            return -errno::EINVAL;
        };
        let cur = match self.master_attrs(true) {
            Ok(a) => a,
            Err(e) => return e,
        };
        if cur.inc != inp.expect_inc || (cur.inc == 0 && self.present() && inp.create) {
            return -errno::ESTALE;
        }
        if inp.create || !inp.add.is_empty() {
            match self.master_broken() {
                Ok(true) => {
                    eprintln!(
                        "ERROR dedup quarantined master {:?}: new links refused",
                        self.m.head
                    );
                    return -errno::EIO;
                }
                Ok(false) => {}
                Err(e) => return e,
            }
        }
        let (mut inc, mut count, mut pend) = (cur.inc, cur.count, cur.pend);
        // a created master starts without the attr (the old object, if any, is deleted)
        let had_pend = cur.pend_attr && !inp.create;
        if inp.create {
            if self.present() {
                self.op_delete();
            }
            self.op_create(false, &[]);
            inc = self.m.at_version.version;
            count = 0;
            pend.clear();
            self.set_u64(ATTR_INC, inc);
            if let Some((k, c)) = inp.ecp {
                self.push(MOp::SetAttr {
                    name: ATTR_ECP.to_vec(),
                    value: denc::dedup::encode_ecp(k, c),
                });
            }
        } else if inc == 0 {
            return -errno::ESTALE;
        }
        // Everything below derives from the master's CURRENT state (`cur`), not from the run's earlier view: the pending
        // resolver holds no master, so a run's view can predate another run's txn. `next` never moves backwards (a
        // stale view would hand out link ids again), and a new key must lie above the current `next` (an id at or below
        // it may be held already). A created master starts its own id space.
        let next = if inp.create {
            inp.next
        } else {
            if inp.add.iter().any(|(id, _)| *id < cur.next) {
                return -errno::ESTALE;
            }
            inp.next.max(cur.next)
        };
        // only keys still pending are activated or removed: another run may have decided some meanwhile (the pending
        // resolver holds no master; RESOLVE outcomes are final, so a second decision is the same one)
        let pending: BTreeSet<u64> = pend.iter().copied().collect();
        let activate: Vec<u64> = inp
            .activate
            .iter()
            .copied()
            .filter(|id| pending.contains(id))
            .collect();
        let rm: Vec<u64> = inp
            .rm
            .iter()
            .copied()
            .filter(|id| pending.contains(id))
            .collect();
        let decided: BTreeSet<u64> = activate.iter().chain(&rm).copied().collect();
        pend.retain(|id| !decided.contains(id));
        for (id, v) in &inp.add {
            if matches!(v, KeyVal::Pending(_)) {
                pend.push(*id);
            }
        }
        pend.sort_unstable();
        let Some(n) = (count + inp.add.len() as u64).checked_sub(rm.len() as u64) else {
            return -errno::EIO;
        };
        count = n;
        if count == 0 {
            // every key is gone: the master goes (a creation rolled back); `create` always adds keys
            let r = self.op_delete();
            if r < 0 {
                return r;
            }
        } else {
            let keys: Vec<([u8; 8], Vec<u8>)> = inp
                .add
                .iter()
                .map(|(id, v)| (link_key(*id), v.encode()))
                .chain(
                    activate
                        .iter()
                        .map(|id| (link_key(*id), KeyVal::Active.encode())),
                )
                .collect();
            if !keys.is_empty() {
                let r = self.do_omap_set(KvRun::from_pairs(
                    keys.iter().map(|(k, v)| (&k[..], v.as_slice())),
                ));
                if r < 0 {
                    return r;
                }
            }
            if !rm.is_empty() {
                let r = self.do_omap_rm_keys(rm.iter().map(|i| link_key(*i).to_vec()).collect());
                if r < 0 {
                    return r;
                }
            }
            self.set_u64(ATTR_NEXT, next);
            self.put_counts(count, &pend, had_pend);
        }
        // a final txn is logged even when it changes nothing else (its result answers a resent DEDUP)
        self.modify = true;
        if !inp.result.is_empty() {
            self.log_returns = Some(inp.result);
        }
        op.outdata = inc.to_le_bytes().to_vec().into();
        0
    }

    pub(crate) fn op_unref(&mut self, op: &mut OsdOp) -> i32 {
        let Ok(inp) = op.indata_as::<UnrefReq>() else {
            return -errno::EINVAL;
        };
        let a = match self.master_attrs(false) {
            Ok(a) => a,
            Err(e) => return e,
        };
        // another master incarnation or no master: done (a resent or stale UNREF)
        if a.inc == 0 || a.inc != inp.incarnation {
            return 0;
        }
        let k = link_key(inp.link_id);
        match self.v.ov_omap_get(self.m.spg, &self.m.head, &[&k[..]]) {
            Ok(g) if g.contains_key(&k[..]) => {}
            Ok(_) => return 0,
            Err(e) => return -e,
        }
        if a.count == 0 {
            return -errno::EIO;
        }
        let count = a.count - 1;
        if count == 0 {
            return self.op_delete();
        }
        let r = self.do_omap_rm_keys(vec![k.to_vec()]);
        if r < 0 {
            return r;
        }
        let mut pend = a.pend;
        pend.retain(|i| *i != inp.link_id);
        self.put_counts(count, &pend, a.pend_attr);
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn view_and_apply_round_trip() {
        let src = PendingSource {
            user_pool: 3,
            osd: 1,
            rec: opwire::dedup_link::RecordRef {
                onode_id: 0,
                pool: 3,
                alg: 1,
                digest: vec![9; 32],
                incarnation: 5,
                hash: 7,
            },
        };
        let v = MasterView {
            exists: true,
            size: 100,
            inc: 12,
            next: 4,
            count: 3,
            pend: vec![(2, src.clone())],
            ecp: Some((4, 16384)),
        };
        assert_eq!(denc::from_slice::<MasterView>(&enc(&v)).unwrap(), v);
        let a = ApplyIn {
            expect_inc: 12,
            create: false,
            add: vec![(4, KeyVal::Pending(src)), (5, KeyVal::Active)],
            activate: vec![2],
            rm: vec![3],
            next: 6,
            result: vec![1, 2],
            ecp: Some((2, 4096)),
        };
        assert_eq!(denc::from_slice::<ApplyIn>(&enc(&a)).unwrap(), a);
        assert_eq!(link_key(0x0102), [0, 0, 0, 0, 0, 0, 1, 2]);
    }
}

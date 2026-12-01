// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Master verification of a deep scrub on an EC tier PG (adr 0776-ec-dedup, doc/spec/dedup-linking.md 12.4), the OSD
//! side. The PG's scrub (peering `scrubp.rs` `vfy`) hands out one master at a time ([`peering::Action::DedupVerify`]);
//! this reads it through the PG's own engine like a client would (decode, per-object order, the omap overlay) and
//! answers with the verdict ([`peering::scrubp::vfy::VerifyOutcome`]):
//! 1. `DEDUP_VERIFY` pages (engine-internal, 1024 link keys each): every key a link id below `dedup_next`, `dedup_count`
//!    equals the number of keys, `dedup_pend` lists exactly the pending keys. No master any more: dropped.
//! 2. `READ` in 4 MiB pieces, each with `GETXATTR dedup_inc` in the same message (as a link fetch does): a changed
//!    incarnation or a vanished master drops the verification (the data of an incarnation never changes); the content
//!    hash over the pieces (SHA-256; `ecsha256`: the EC fingerprint with the master's `dedup_ecp`) must equal the
//!    digest in the master's name.
//! 3. Data mismatch: `DEDUP_QUARANTINE` sets `dedup_broken` in a normal durable master transaction, fenced by the
//!    verified incarnation. Replicated scrub already proves every copy mismatches and enters directly at this phase.
//!    Existing marks report an error without reading data; key mismatches never enter quarantine.
//!
//! Calls go through the OSD client op facility (clientop.rs, origin `Verify`): routing, resend, -EAGAIN pacing and the
//! loud WARNING TIMEOUT at its age limit, which fails the verification (an unverified master is never reported clean).

use crate::backend::Backend;
use crate::clientop::{CallMsg, CallRep, Origin};
use crate::osd::Osd;
use denc::types::{Hobject, ObjectLocator, SpgT};
use opwire::dedup_link::{ATTR_INC, VerifyIn, VerifyOut};
use opwire::{MOSDOp, OsdOp, errno, flag as mflag, op as code};
use peering::ecfp::MasterHash;
use peering::scrubp::vfy::VerifyOutcome;
use std::collections::BTreeMap;

/// Bytes one READ asks for.
const PIECE: u64 = 4 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Keys,
    Data,
    Quarantine,
}

/// The keys seen so far: totals of the pages of one master.
#[derive(Default)]
struct Keys {
    inc: u64,
    next: u64,
    count: u64,
    pend_attr: Vec<u64>,
    seen: u64,
    pending: Vec<u64>,
    bad: u64,
    above: u64,
}

struct Run {
    spg: SpgT,
    soid: Hobject,
    phase: Phase,
    /// Last key of the previous page (empty: first page).
    after: Vec<u8>,
    keys: Keys,
    size: u64,
    off: u64,
    /// The content hash of the name's algorithm (set with the first key page: size and geometry).
    hash: Option<MasterHash>,
    mismatch: String,
}

/// The verifications this core runs (one per PG at most: the scrub hands out one master at a time).
#[derive(Default)]
pub(crate) struct Verifier {
    next: u64,
    runs: BTreeMap<u64, Run>,
}

impl Verifier {
    /// Ids of the runs in progress.
    #[cfg(test)]
    pub(crate) fn ids(&self) -> Vec<u64> {
        self.runs.keys().copied().collect()
    }
}

impl<B: Backend> Osd<B> {
    /// Verify master `soid` of PG `spg` (`peering::Action::DedupVerify`).
    pub(crate) fn verify_start(&mut self, spg: SpgT, soid: Hobject, quarantine_inc: Option<u64>) {
        let v = &mut self.pg.verify;
        v.next += 1;
        let id = v.next;
        v.runs.insert(
            id,
            Run {
                spg,
                soid,
                phase: if quarantine_inc.is_some() {
                    Phase::Quarantine
                } else {
                    Phase::Keys
                },
                after: Vec::new(),
                keys: Keys {
                    inc: quarantine_inc.unwrap_or(0),
                    ..Keys::default()
                },
                size: 0,
                off: 0,
                hash: None,
                mismatch: "every replicated copy fails the name check".into(),
            },
        );
        self.verify_send(id);
    }

    /// The scrub session of `spg` ended: forget its verification, its call included.
    pub(crate) fn verify_cancel(&mut self, spg: SpgT) {
        self.pg.verify.runs.retain(|_, r| r.spg != spg);
        self.call_cancel(Origin::Verify(spg), None);
    }

    /// Send the call of run `id`'s phase.
    fn verify_send(&mut self, id: u64) {
        let Some(map) = self.map.clone() else {
            return self.verify_end(id, VerifyOutcome::Failed(errno::EAGAIN));
        };
        let Some(r) = self.pg.verify.runs.get(&id) else {
            return;
        };
        let ops = match r.phase {
            Phase::Keys => OsdOp::with_input(
                code::DEDUP_VERIFY,
                &VerifyIn {
                    after: r.after.clone(),
                },
            )
            .map(|o| vec![o]),
            Phase::Quarantine => {
                OsdOp::with_input(code::DEDUP_QUARANTINE, &r.keys.inc).map(|o| vec![o])
            }
            Phase::Data => Ok(vec![
                OsdOp::getxattr(ATTR_INC),
                OsdOp::read(r.off, PIECE.min(r.size - r.off)),
            ]),
        };
        let Ok(ops) = ops else {
            return self.verify_end(id, VerifyOutcome::Failed(errno::EINVAL));
        };
        let h = &r.soid;
        let oloc = ObjectLocator {
            pool: h.pool,
            ..Default::default()
        };
        let op = MOSDOp::single(
            r.spg,
            h.hash,
            map.epoch,
            (if r.phase == Phase::Quarantine {
                mflag::WRITE | mflag::RETURNVEC
            } else {
                mflag::READ
            }) | mflag::ONDISK,
            h.oid.clone(),
            oloc,
            ops,
        );
        let origin = Origin::Verify(r.spg);
        self.call_start(origin, id, CallMsg::Op(Box::new(op)));
    }

    /// Answer of run `id`'s call (clientop.rs `call_finish`).
    pub(crate) fn verify_answer(&mut self, id: u64, r: Result<CallRep, i32>) {
        let rep = match r {
            Ok(CallRep::Op(rep)) => *rep,
            Ok(CallRep::Src(_)) => return self.verify_end(id, VerifyOutcome::Failed(errno::EIO)),
            Err(crate::clientop::POOL_GONE) => return self.verify_end(id, VerifyOutcome::Dropped),
            Err(e) => return self.verify_end(id, VerifyOutcome::Failed(e)),
        };
        let res = rep
            .ops
            .iter()
            .map(|o| o.rval)
            .find(|r| *r < 0)
            .unwrap_or(rep.result.min(0));
        // the master is gone (removed meanwhile): nothing to verify
        if res == -errno::ENOENT || res == -errno::ENODATA || res == -errno::ESTALE {
            return self.verify_end(id, VerifyOutcome::Dropped);
        }
        if res < 0 {
            return self.verify_end(id, VerifyOutcome::Failed(-res));
        }
        let Some(phase) = self.pg.verify.runs.get(&id).map(|r| r.phase) else {
            return;
        };
        match phase {
            Phase::Keys => match rep.ops.first() {
                Some(o) => self.verify_keys_page(id, &o.outdata),
                None => self.verify_end(id, VerifyOutcome::Failed(errno::EIO)),
            },
            Phase::Data => self.verify_data_piece(id, &rep.ops),
            Phase::Quarantine => {
                let Some(r) = self.pg.verify.runs.get(&id) else {
                    return;
                };
                let why = r.mismatch.clone();
                let Some(result) = rep.ops.first().map(|o| &o.outdata[..]) else {
                    return self.verify_end(id, VerifyOutcome::Failed(errno::EIO));
                };
                if !matches!(result, [0] | [1]) {
                    return self.verify_end(id, VerifyOutcome::Failed(errno::EIO));
                }
                if result == [1] {
                    self.perf.op.dedup_master_quarantined += 1;
                    eprintln!(
                        "ERROR dedup master quarantined {:?} PG {:?}: {why}; linked data lost",
                        r.soid, r.spg
                    );
                }
                self.verify_end(id, VerifyOutcome::Mismatch(format!("quarantined: {why}")));
            }
        }
    }

    fn verify_keys_page(&mut self, id: u64, out: &[u8]) {
        let Ok(p) = denc::from_slice::<VerifyOut>(out) else {
            return self.verify_end(id, VerifyOutcome::Failed(errno::EIO));
        };
        if p.broken {
            return self.verify_end(id, VerifyOutcome::Mismatch("master is quarantined".into()));
        }
        let Some(r) = self.pg.verify.runs.get_mut(&id) else {
            return;
        };
        if p.inc == 0 || (r.keys.inc != 0 && r.keys.inc != p.inc) {
            // not a master any more, or a new incarnation: its own scrub verifies it
            return self.verify_end(id, VerifyOutcome::Dropped);
        }
        let k = &mut r.keys;
        if k.inc == 0 {
            (k.inc, k.next, k.count, k.pend_attr) = (p.inc, p.next, p.count, p.pend_attr);
            r.size = p.size;
            let alg = denc::dedup::parse_master_name(&r.soid.oid).map(|(a, _)| a);
            let ecp = denc::dedup::decode_ecp(&p.ecp);
            r.hash = alg.and_then(|a| MasterHash::new(a, ecp, p.size));
            if r.hash.is_none() {
                let why = "invalid master name or dedup_ecp missing / malformed".into();
                return self.verify_end(id, VerifyOutcome::Mismatch(why));
            }
        }
        k.seen += u64::from(p.keys);
        k.bad += u64::from(p.bad_keys);
        k.above += u64::from(p.above_next);
        k.pending.extend(p.pending);
        if p.more {
            r.after = p.last;
            return self.verify_send(id);
        }
        if let Some(why) = keys_verdict(k) {
            return self.verify_end(id, VerifyOutcome::Mismatch(why));
        }
        r.phase = Phase::Data;
        if r.size == 0 {
            return self.verify_digest(id);
        }
        self.verify_send(id);
    }

    fn verify_data_piece(&mut self, id: u64, ops: &[OsdOp]) {
        let Some(r) = self.pg.verify.runs.get_mut(&id) else {
            return;
        };
        let [inc, data] = ops else {
            return self.verify_end(id, VerifyOutcome::Failed(errno::EIO));
        };
        match <[u8; 8]>::try_from(&inc.outdata[..]).map(u64::from_le_bytes) {
            Ok(i) if i == r.keys.inc => {}
            // another incarnation (or a malformed attr): dropped like a removed master
            _ => return self.verify_end(id, VerifyOutcome::Dropped),
        }
        if data.outdata.is_empty() {
            let why = format!("data ends at {} of {} bytes", r.off, r.size);
            return self.verify_end(id, VerifyOutcome::Mismatch(why));
        }
        if let Some(h) = &mut r.hash {
            h.update(&data.outdata[..]);
        }
        r.off += data.outdata.len() as u64;
        self.perf.op.dedup_master_verify_bytes += data.outdata.len() as u64;
        if r.off >= r.size {
            return self.verify_digest(id);
        }
        self.verify_send(id);
    }

    /// Every byte read: compare with the digest of the name.
    fn verify_digest(&mut self, id: u64) {
        let Some(r) = self.pg.verify.runs.get_mut(&id) else {
            return;
        };
        let (Some(h), Some((_, want))) =
            (r.hash.take(), denc::dedup::parse_master_name(&r.soid.oid))
        else {
            return self.verify_end(id, VerifyOutcome::Mismatch("invalid master name".into()));
        };
        let got = h.finish();
        if want == got[..] {
            self.verify_end(id, VerifyOutcome::Clean);
        } else {
            r.mismatch = format!(
                "data hash {} does not match the name",
                denc::dedup::hex(&got)
            );
            r.phase = Phase::Quarantine;
            self.verify_send(id);
        }
    }

    /// Run `id` is through: count it and tell the PG.
    fn verify_end(&mut self, id: u64, out: VerifyOutcome) {
        let Some(r) = self.pg.verify.runs.remove(&id) else {
            return;
        };
        match &out {
            VerifyOutcome::Clean => self.perf.op.dedup_master_verified += 1,
            VerifyOutcome::Mismatch(_) | VerifyOutcome::Failed(_) => {
                self.perf.op.dedup_master_verify_errors += 1
            }
            VerifyOutcome::Dropped => {}
        }
        let now = self.pg_mono();
        let acts = self
            .pg
            .set
            .with_pg(now, r.spg, &self.pg.store, |pg| {
                pg.scrub_verify_done(&r.soid, out)
            })
            .map(|(_, a)| a)
            .unwrap_or_default();
        self.pg_exec(acts);
    }
}

/// The verdict of the link keys of a master against its attrs: `None` = consistent.
fn keys_verdict(k: &Keys) -> Option<String> {
    let mut bad = Vec::new();
    if k.bad > 0 {
        bad.push(format!("{} link key(s) malformed", k.bad));
    }
    if k.above > 0 {
        bad.push(format!(
            "{} link key(s) at or above dedup_next {}",
            k.above, k.next
        ));
    }
    if k.count != k.seen {
        bad.push(format!("dedup_count {} but {} link keys", k.count, k.seen));
    }
    if k.pend_attr != k.pending {
        bad.push("dedup_pend does not list the pending keys".into());
    }
    (!bad.is_empty()).then(|| bad.join("; "))
}

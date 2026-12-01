// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Serving dedup links on the primary (doc/spec/dedup-linking.md 8): a linked head (`ObjState::link`) keeps its size,
//! attrs and omap, its data lives in the master `<alg>.<hex digest>` of the tier pool. Before a message on it runs,
//! [`plan`] decides what it needs:
//!
//! - data reads (READ / SYNC_READ / SPARSE_READ / CHECKSUM / CMPEXT / COPY_GET: their exact ranges; CALL / TMAPGET: the
//!   whole object) are fetched from the master with plain MOSDOps (`GETXATTR dedup_inc`, `STAT`, one `READ` per range part;
//!   at most [`COPY_CHUNK`] bytes per MOSDOp, one after the other, each checked) through the client op facility
//!   ([`client::CallKind::Link`]). The message then runs with the fetched bytes
//!   ([`Msg::link`]): reads are served by reference from the master reply's buffers (zero copy to the client reply).
//!   The master must exist, carry the link's incarnation and the link's size, every read must be whole: else the
//!   message fails -EIO with a loud log line (never zeros). A fetch without an answer (the facility's ETIMEDOUT: the
//!   tier PG peers, its OSDs restart) is no such answer: the message starts over and fetches again.
//! - a message that changes data, or would clone the head (snap context newer than its snapset), promotes the head
//!   first: the whole master data, then the engine's own logged txn `LINK_PROMOTE` (write the data back, drop the link
//!   attr; user version and size unchanged, no clone, it queues the UNREF through the log-driven mark). The message runs
//!   when that txn committed, on the unlinked head (its clone-on-write clones the promoted data). All fetched pieces
//!   go in that txn by reference with their crcs; the fixed 64 MiB linkable cap bounds the txn.
//! - a message whose first data op is WRITEFULL / TMAPPUT, or empties the object (TRUNCATE / TRIMTRUNC to 0 that truncates, ZERO
//!   of `[0, >= size)`), with no reader, no CALL, no FAILOK op and no clone, drops the link attr in its own txn
//!   ([`Msg::unlink`]): no master read (its result does not depend on the master's data).
//! - delete and copy-from into the head remove it (the removal queues the UNREF); xattr / omap / hint ops change
//!   nothing of the link.
//!
//! The head is held while a fetch or promote runs (copy-from's `copying` pattern: later ops of the object queue);
//! the promote's own message bypasses the hold. Fetches reserve their bytes in the OSD-wide [`CopyBudget`].

use super::copy::{BUDGET_RETRY, COPY_CHUNK, Hold};
use super::*;
use crate::types::{LinkData, LinkWindow};
use opwire::dedup_link::{ATTR_INC, LinkAttr};
use std::sync::Arc;

/// Pseudo connection of the engine's promote txns (`LINK_PROMOTE`); their replies never leave the engine.
pub const LINK_CONN: u64 = u64::MAX - 3;

/// What a message on a linked head needs before it runs.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Plan {
    /// Nothing: no data op reads or changes the linked data.
    Run,
    /// Its own txn drops the link attr (WRITEFULL replaces the content first).
    Fold,
    /// These ranges of the master, then run.
    Fetch(Vec<(u64, u64)>),
    /// Promote first, then run on the unlinked head.
    Promote,
}

/// Budget a run of `bytes` fetched master bytes reserves: an EC promote also holds the parity and sub-write buffers of
/// its write until the write completed, `bytes * (k + m) / k` (doc/spec/dedup-linking.md 13).
fn promote_budget<E: Env>(env: &E, bytes: u64, promote: bool) -> u64 {
    let c = env.ec_caps();
    if !promote || !env.ec_pool() || c.k == 0 {
        return bytes;
    }
    (bytes * u64::from(c.k + c.m)).div_ceil(u64::from(c.k))
}

/// The full checks of a message `req` (a write, source `who`) that needs a promote: the promote writes the whole object,
/// so the message counts as growth for pool FULL / FULL_QUOTA (client-ops 5.7 step 5: MDS and FULL_FORCE pass) and is
/// never a pure shrink for the local failsafe (rule 12: FULL_TRY passes). `None` = it may promote, `Some(None)` = drop
/// it without a reply, `Some(Some(e))` = answer `e`.
pub(super) fn promote_full<E: Env>(env: &E, req: &ClientReq, who: u8) -> Option<Option<i32>> {
    let f = req.op.flags;
    if f & mflag::FULL_TRY == 0 && env.failsafe_full() && req.session().is_some() {
        return Some(None);
    }
    let (full, quota) = env.pool_full();
    if !full || who == denc::types::EntityName::MDS || f & mflag::FULL_FORCE != 0 {
        return None;
    }
    if f & mflag::FULL_TRY == 0 {
        return Some(None);
    }
    Some(Some(-(if quota { errno::EDQUOT } else { errno::ENOSPC })))
}

/// Ops that change the data in place (the head must hold its real data first). TMAPPUT replaces the whole content;
/// TMAPUP with an empty command stream is a no-op (no read, no write), any other stream is a read-modify-write.
fn changes_data(o: &OsdOp) -> bool {
    match o.op {
        code::TMAPUP => !o.indata.is_empty(),
        c => matches!(
            c,
            code::WRITE
                | code::WRITEFULL
                | code::APPEND
                | code::WRITESAME
                | code::ZERO
                | code::TRUNCATE
                | code::TRIMTRUNC
                | code::ROLLBACK
                | code::TMAPPUT
        ),
    }
}

/// Data op `o` leaves the object of info `oi` empty (normalized extents, `normalize_extents`): a TRUNCATE / TRIMTRUNC to 0
/// that truncates (no truncate seq, or a newer one than the object's: an older one is a no-op that must not unlink the
/// zeroed data), or a ZERO of `[0, >= size)` (the store truncates it to 0). Its result does not depend on the data.
fn empties(o: &OsdOp, oi: &ObjectInfo) -> bool {
    let e = o.extent();
    match o.op {
        code::TRUNCATE | code::TRIMTRUNC => {
            e.offset == 0 && (e.truncate_seq == 0 || u64::from(e.truncate_seq) > oi.truncate_seq)
        }
        code::ZERO => e.offset == 0 && e.length >= 1 && e.length >= oi.size,
        _ => false,
    }
}

/// The range data op `o` reads (`Some(None)`: nothing this time), `None` = it is no data reader.
fn read_of(o: &OsdOp, oi: &ObjectInfo) -> Option<Option<(u64, u64)>> {
    let r = match o.op {
        code::READ | code::SYNC_READ => crate::exec::read_range(oi, &o.extent()),
        code::SPARSE_READ => Some(crate::exec::sparse_range(oi, &o.extent())),
        code::CMPEXT => {
            let e = o.extent();
            Some((e.offset, crate::exec::cmpext_len(oi, &e)))
        }
        code::CHECKSUM => crate::exec::checksum_range(&o.checksum(), oi.size)
            .ok()
            .flatten()
            .map(|(off, len, _)| (off, len)),
        code::COPY_GET => o.copy_get_in().ok().and_then(|g| {
            let c = g.cursor;
            (!c.data_complete && g.max as i64 > 0 && c.data_offset < oi.size)
                .then(|| (c.data_offset, (oi.size - c.data_offset).min(g.max)))
        }),
        // a cls method reads anything
        code::CALL => Some((0, oi.size)),
        // TMAPGET answers the whole object; TMAPUP (a non-empty stream) reads it all to rewrite it
        code::TMAPGET => Some((0, oi.size)),
        code::TMAPUP if !o.indata.is_empty() => Some((0, oi.size)),
        _ => return None,
    };
    Some(r.filter(|(_, len)| *len > 0))
}

/// What message `ops` (`may_write`: a write message) needs on a linked head of object info `oi`; `need_clone`: a
/// mutation would clone the head first.
pub(super) fn plan(
    ops: &[OsdOp],
    may_write: bool,
    oi: &ObjectInfo,
    need_clone: bool,
    ec_pool: bool,
) -> Plan {
    // Exec refuses EC TMAP ops, continuing only when FAILOK is set. Plan just the executable ops.
    let refused =
        |o: &OsdOp| ec_pool && matches!(o.op, code::TMAPUP | code::TMAPPUT | code::TMAPGET);
    let ops = ops
        .iter()
        .take_while(|o| !refused(o) || o.failok())
        .filter(|o| !refused(o));
    // A refused write cannot cause clone-on-write. CALL's write classification comes from its method.
    let may_write = may_write
        && ops
            .clone()
            .any(|o| opwire::classify::modifies(o.op) || o.op == code::CALL);
    if may_write {
        if need_clone {
            return Plan::Promote;
        }
        let reader = ops.clone().any(|o| read_of(o, oi).is_some());
        let first = ops
            .clone()
            .find(|o| changes_data(o) || read_of(o, oi).is_some());
        // WRITEFULL and TMAPPUT replace the whole content: the master's data is never needed
        if !reader
            && first
                .is_some_and(|o| matches!(o.op, code::WRITEFULL | code::TMAPPUT) || empties(o, oi))
            && !ops.clone().any(OsdOp::failok)
        {
            return Plan::Fold;
        }
        // a cls method of a write message may change data
        if ops.clone().any(|o| changes_data(o) || o.op == code::CALL) {
            return Plan::Promote;
        }
    }
    let ranges: Vec<(u64, u64)> = ops
        .clone()
        .filter_map(|o| read_of(o, oi).flatten())
        .collect();
    if ranges.is_empty() {
        Plan::Run
    } else {
        Plan::Fetch(ranges)
    }
}

/// One fetch (and promote) for a message on a linked head.
pub(super) struct LinkRun {
    req: ClientReq,
    head: Hobject,
    link: LinkAttr,
    /// The ranges to fetch cut into parts of at most [`COPY_CHUNK`] bytes: `(range index, offset, length)`, in order.
    parts: Vec<(usize, u64, u64)>,
    /// Parts fetched so far (`parts[..done]`), and the end of the parts the read in flight asks for.
    done: usize,
    sent: usize,
    /// One window per range, filled part by part.
    windows: Vec<LinkWindow>,
    promote: bool,
    started: Mono,
    /// Total requested bytes, already computed when reserving the fetch budget.
    bytes: u64,
    /// The master read in flight (0 = none: waiting for budget, or the promote txn runs).
    step: u64,
    /// The promote txn in flight: its tid on [`LINK_CONN`] (0 = none).
    ptid: u64,
    hold: Option<Hold>,
}

/// The pieces of one fetched part (shared buffers of the master's reply, crc when known).
type Pieces = Vec<(bytes::Bytes, Option<u32>)>;

/// `ranges` cut into parts of at most [`COPY_CHUNK`] bytes (`(range index, offset, length)`).
fn cut(ranges: &[(u64, u64)]) -> Vec<(usize, u64, u64)> {
    let mut v = Vec::with_capacity(ranges.len());
    for (i, &(off, len)) in ranges.iter().enumerate() {
        let mut at = 0;
        while at < len {
            let n = (len - at).min(COPY_CHUNK);
            v.push((i, off + at, n));
            at += n;
        }
    }
    v
}

/// End of the parts one master read asks for from `parts[from..]`: as many as fit [`COPY_CHUNK`] bytes, at least one.
fn batch_end(parts: &[(usize, u64, u64)], from: usize) -> usize {
    let mut bytes = 0;
    let mut end = from;
    while end < parts.len() && (end == from || bytes + parts[end].2 <= COPY_CHUNK) {
        bytes += parts[end].2;
        end += 1;
    }
    end
}

/// The `n`-th op's output as pieces (shared buffers, crc when known).
fn pieces(o: &mut OsdOp) -> Pieces {
    let (b, h, more, _) = o.take_outdata();
    let mut v = Vec::with_capacity(1 + more.len());
    let c = h.of(&b);
    v.push((b, c));
    for (b, h) in more {
        let c = h.of(&b);
        v.push((b, c));
    }
    v.retain(|(b, _)| !b.is_empty());
    v
}

impl Engine {
    /// Hold `head` and fetch `ranges` of the master of `link` for `req` (`promote`: the whole data, then promote).
    pub(super) fn link_start<E: Env>(
        &mut self,
        env: &mut E,
        req: ClientReq,
        head: Hobject,
        link: LinkAttr,
        ranges: Vec<(u64, u64)>,
        promote: bool,
    ) {
        if promote && link.size > opwire::dedup_link::DEDUP_MAX_OBJECT {
            self.c.errors += 1;
            env.link_warn(format!(
                "dedup link: object {} of pg {}: linked size {} exceeds 64 MiB cap; op answered -EIO",
                obj_name(&head), self.spg, link.size
            ));
            self.reply_plain(env, &req, -errno::EIO);
            return;
        }
        // no room for the promote txn: refused before any master read (checked again before the txn: room can go while
        // the data is fetched)
        if promote && link.size > 0 && !env.write_room(link.size as usize, 1) {
            self.c.errors += 1;
            env.link_warn(format!(
                "dedup link: promote of {} failed ({}); op answered {}",
                obj_name(&head),
                -errno::ENOSPC,
                -errno::ENOSPC
            ));
            self.reply_plain(env, &req, -errno::ENOSPC);
            return;
        }
        self.link_seq += 1;
        let id = self.link_seq;
        self.objs.entry(head.clone()).or_default().linking = true;
        self.busy_queued_probes(env, &head);
        let parts = cut(&ranges);
        let windows = ranges
            .iter()
            .map(|&(off, _)| LinkWindow {
                off,
                ..Default::default()
            })
            .collect();
        self.links.insert(
            id,
            LinkRun {
                req,
                head,
                link,
                parts,
                done: 0,
                sent: 0,
                windows,
                promote,
                started: env.mono(),
                bytes: 0,
                step: 0,
                ptid: 0,
                hold: None,
            },
        );
        self.link_fetch(env, id);
    }

    /// Reserve the run's bytes and ask the master (a run without budget waits; `tick` and finished runs retry).
    fn link_fetch<E: Env>(&mut self, env: &mut E, id: u64) {
        let Some(r) = self.links.get(&id) else {
            return;
        };
        let bytes: u64 = r.parts.iter().map(|p| p.2).sum();
        let Some(hold) = Hold::sized(&self.copy_budget, promote_budget(env, bytes, r.promote))
        else {
            self.link_wake = env.mono() + BUDGET_RETRY;
            return;
        };
        let r = self.links.get_mut(&id).unwrap();
        r.bytes = bytes;
        r.hold = Some(hold);
        self.link_read(env, id);
    }

    /// Ask the master for the run's next parts (at most [`COPY_CHUNK`] bytes per read, one read in flight). Every read
    /// checks the master's incarnation and size again: a master's data never changes within an incarnation (only
    /// DEDUP / UNREF write it, neither touches data), so equal checks on every chunk make the chunks one consistent
    /// copy.
    fn link_read<E: Env>(&mut self, env: &mut E, id: u64) {
        let Some(r) = self.links.get(&id) else {
            return;
        };
        let Some(name) = opwire::dedup_link::master_name(r.link.alg, &r.link.digest) else {
            return self.link_fail(env, id, "the link attr names no master".into());
        };
        let oloc = ObjectLocator {
            pool: r.link.tier_pool,
            ..Default::default()
        };
        let Some((spg, hash)) = env.locate(&name, &oloc) else {
            return self.link_fail(env, id, "tier pool not in the map".into());
        };
        let end = batch_end(&r.parts, r.done);
        let mut ops = Vec::with_capacity(2 + end - r.done);
        ops.push(OsdOp::getxattr(ATTR_INC));
        ops.push(OsdOp::stat());
        ops.extend(
            r.parts[r.done..end]
                .iter()
                .map(|&(_, off, len)| OsdOp::read(off, len)),
        );
        let op = MOSDOp::single(
            spg,
            hash,
            env.epoch(),
            mflag::READ | mflag::KNOWN_REDIR | mflag::SUPPORTSPOOLEIO | mflag::ONDISK,
            name,
            oloc,
            ops,
        );
        let step = self.call_step(client::CallKind::Link);
        self.link_steps.insert(step, id);
        let r = self.links.get_mut(&id).unwrap();
        r.step = step;
        r.sent = end;
        self.out.push(Out::ClientOp {
            origin: self.spg,
            step,
            spg,
            op: Box::new(op),
        });
    }

    /// Answer of master read `step` ([`Engine::on_client_reply`] for [`client::CallKind::Link`]).
    pub(super) fn link_step_done<E: Env>(
        &mut self,
        env: &mut E,
        step: u64,
        rep: Result<MOSDOpReply, i32>,
    ) {
        let Some(id) = self.link_steps.remove(&step) else {
            return; // cancelled (new interval) or already failed
        };
        let Some(r) = self.links.get_mut(&id).filter(|r| r.step == step) else {
            return;
        };
        r.step = 0;
        self.link_got(env, id, rep);
    }

    /// Take master answer `rep` for the read in flight of run `id`.
    fn link_got<E: Env>(&mut self, env: &mut E, id: u64, rep: Result<MOSDOpReply, i32>) {
        // no answer within the facility's age limit (the tier PG peers, its OSDs restart): the master is not known
        // bad, the message waits like a plain read would and fetches again (the facility logged the WARNING TIMEOUT)
        if rep.as_ref().is_err_and(|e| *e == errno::ETIMEDOUT) {
            return self.link_retry(env, id);
        }
        let Some(r) = self.links.get_mut(&id) else {
            return;
        };
        let got = match Self::link_check(&r.link, &r.parts[r.done..r.sent], rep) {
            Ok(g) => g,
            Err(why) => return self.link_fail(env, id, why),
        };
        for (&(i, _, len), p) in r.parts[r.done..r.sent].iter().zip(got) {
            let w = &mut r.windows[i];
            w.len += len;
            w.pieces.extend(p);
        }
        r.done = r.sent;
        if r.done < r.parts.len() {
            return self.link_read(env, id);
        }
        let windows = std::mem::take(&mut r.windows);
        if r.promote {
            return self.link_promote(env, id, windows);
        }
        let Some(r) = self.links.remove(&id) else {
            return;
        };
        self.c.dedup_master_reads += 1;
        self.c.dedup_master_read_bytes += r.bytes;
        let data = Arc::new(LinkData {
            link: r.link,
            windows,
        });
        self.link_done
            .insert((r.req.conn, r.req.tid), (data, r.hold));
        self.link_unblock(&r.head);
        self.execute_req(env, r.req, r.head.clone(), None);
        self.drain_obj(env, &r.head, false);
        self.link_next(env);
    }

    /// The master's answer to the read of `parts` for `link`: the pieces of every part, or why it cannot serve the
    /// link.
    fn link_check(
        link: &LinkAttr,
        parts: &[(usize, u64, u64)],
        rep: Result<MOSDOpReply, i32>,
    ) -> Result<Vec<Pieces>, String> {
        let mut rep = rep.map_err(|e| format!("no answer from the master (errno {e})"))?;
        if rep.result == -errno::ENOENT {
            return Err("master missing".into());
        }
        if rep.result < 0 {
            return Err(format!("master read failed ({})", rep.result));
        }
        if rep.ops.len() != 2 + parts.len() {
            return Err(format!("master reply has {} ops", rep.ops.len()));
        }
        let inc = rep.ops[0]
            .outdata
            .get(..8)
            .filter(|_| rep.ops[0].outdata.len() == 8)
            .map(|b| u64::from_le_bytes(b.try_into().unwrap()));
        if inc != Some(link.incarnation) {
            return Err(format!(
                "master incarnation {inc:?} differs from the link's {}",
                link.incarnation
            ));
        }
        let size = denc::from_slice::<opwire::StatOut>(&rep.ops[1].outdata).map(|s| s.size);
        if size != Ok(link.size) {
            return Err(format!(
                "master size {:?} differs from the link's {}",
                size.ok(),
                link.size
            ));
        }
        let mut w = Vec::with_capacity(parts.len());
        for (i, &(_, off, len)) in parts.iter().enumerate() {
            let p = pieces(&mut rep.ops[2 + i]);
            let got: u64 = p.iter().map(|(b, _)| b.len() as u64).sum();
            if got != len {
                return Err(format!(
                    "master read of {len} bytes at {off} returned {got}"
                ));
            }
            w.push(p);
        }
        Ok(w)
    }

    /// Run `LINK_PROMOTE` with all fetched pieces by reference in one bounded txn.
    fn link_promote<E: Env>(&mut self, env: &mut E, id: u64, windows: Vec<LinkWindow>) {
        let bytes: u64 = windows.iter().map(|w| w.len).sum();
        if bytes > 0 && !env.write_room(bytes as usize, 1) {
            return self.link_promoted(env, id, -errno::ENOSPC);
        }
        // the full checks again (the pool may have filled while the data was fetched)
        if let Some(r) = self.links.get(&id) {
            let who = r.req.op.effective_reqid(r.req.who, r.req.tid).name.ty;
            match promote_full(&*env, &r.req, who) {
                None => {}
                Some(None) => return self.link_full_drop(env, id),
                Some(Some(e)) => return self.link_promoted(env, id, e),
            }
        }
        let tid = self.call_step(client::CallKind::Link);
        let Some(r) = self.links.get_mut(&id) else {
            return;
        };
        r.ptid = tid;
        self.link_steps.insert(tid, id);
        let op = MOSDOp {
            pgid: r.req.op.pgid,
            hash: r.req.op.hash,
            osdmap_epoch: env.epoch(),
            // no snap context: the promote never clones (the client's message clones the promoted head); the client's
            // FULL_TRY carries over (a message that passes the failsafe fence must not lose its promote to it)
            flags: mflag::WRITE
                | mflag::ONDISK
                | mflag::ENFORCE_SNAPC
                | (r.req.op.flags & mflag::FULL_TRY),
            oloc: r.req.op.oloc.clone(),
            oid: r.req.op.oid.clone(),
            ops: vec![OsdOp::new(code::LINK_PROMOTE)],
            snapid: opwire::NOSNAP,
            reqid: OsdReqId::osd(env.whoami(), LINK_CONN ^ tid, 0),
            ..Default::default()
        };
        let link = Arc::new(LinkData {
            link: r.link.clone(),
            windows,
        });
        let head = r.head.clone();
        self.link_done.insert((LINK_CONN, tid), (link, None));
        let req = ClientReq::internal(LINK_CONN, tid, EntityName::osd(env.whoami()), op);
        self.process(env, req, head);
    }

    /// Take run `id` out: its step index entries and the head's hold go.
    fn link_take(&mut self, id: u64) -> Option<LinkRun> {
        let r = self.links.remove(&id)?;
        self.link_steps.remove(&r.step);
        self.link_steps.remove(&r.ptid);
        if r.ptid != 0 {
            self.link_done_drop(&(LINK_CONN, r.ptid));
        }
        self.link_unblock(&r.head);
        Some(r)
    }

    /// After run of `head` ended: its budget goes, the head's queued ops run, waiting runs try again.
    fn link_after<E: Env>(&mut self, env: &mut E, head: &Hobject, hold: Option<Hold>) {
        drop(hold);
        self.drain_obj(env, head, false);
        self.link_next(env);
    }

    /// The promote of run `id` ended with `result`: its message runs on the unlinked head, or fails.
    fn link_promoted<E: Env>(&mut self, env: &mut E, id: u64, result: i32) {
        let Some(r) = self.link_take(id) else {
            return;
        };
        let head = r.head.clone();
        if result == 0 {
            self.c.dedup_promotes += 1;
            self.c.dedup_promote_bytes += r.link.size;
            self.c.dedup_promote_ns += env.mono().saturating_sub(r.started);
            self.execute_req(env, r.req, head.clone(), None);
        } else if result == -errno::EAGAIN {
            // aborted by an interval change / not active: the message starts over at the gate
            self.regate(r.req);
        } else {
            self.c.errors += 1;
            env.link_warn(format!(
                "dedup link: promote of {} failed ({result}); op answered {result}",
                obj_name(&head)
            ));
            self.reply_plain(env, &r.req, result);
        }
        self.link_after(env, &head, r.hold);
    }

    /// Run `id`'s promote txn was dropped by the engine (PG split before a reset): the run ends and its message is
    /// dropped without a reply like any op of the old interval (the client resends after the map change); the head
    /// keeps its link (the txn never ran).
    fn link_dropped<E: Env>(&mut self, env: &mut E, id: u64) {
        let Some(r) = self.link_take(id) else {
            return;
        };
        self.c.stale += 1;
        self.note_dropped_reason(&r.req, DropReason::Stale);
        self.link_after(env, &r.head, r.hold);
    }

    /// Run `id`'s message is refused by a full check before its promote txn: the run ends, the message is dropped
    /// without a reply (the client resends after it learns the map), the head keeps its link.
    fn link_full_drop<E: Env>(&mut self, env: &mut E, id: u64) {
        let Some(r) = self.link_take(id) else {
            return;
        };
        self.c.full_drops += 1;
        self.note_dropped_reason(&r.req, DropReason::Full);
        self.link_after(env, &r.head, r.hold);
    }

    /// The master of run `id` did not answer within the facility's age limit: the run ends (its budget and the head's
    /// hold go, the pieces fetched so far are dropped) and the message starts over (a new plan and a
    /// fresh fetch call). The paced retry is the call itself (150 s per age limit); the message stays in the op tracker
    /// (SLOW_OPS) and every round logs a line. Only definitive answers fail -EIO ([`Self::link_fail`]).
    fn link_retry<E: Env>(&mut self, env: &mut E, id: u64) {
        let Some(r) = self.link_take(id) else {
            return;
        };
        let master = opwire::dedup_link::master_name(r.link.alg, &r.link.digest)
            .map_or_else(|| "?".into(), |n| String::from_utf8_lossy(&n).into_owned());
        env.link_warn(format!(
            "dedup link: object {} of pg {}: master {master} in tier pool {}: no answer within the age limit; \
             op held and fetched again",
            obj_name(&r.head),
            self.spg,
            r.link.tier_pool
        ));
        let head = r.head.clone();
        // the budget goes before the new run reserves its own; the message keeps its place at the FRONT of the
        // object's queue (ops that arrived during the run wait behind it: per-object order), the drain restarts its
        // run (new plan and fetch) and the new run holds the head again for the followers
        drop(r.hold);
        self.objs
            .entry(head.clone())
            .or_default()
            .waiters
            .push_front(r.req);
        self.link_after(env, &head, None);
    }

    /// Run `id` cannot serve its link: the message fails -EIO (never zeros), loudly.
    fn link_fail<E: Env>(&mut self, env: &mut E, id: u64, why: String) {
        let Some(r) = self.links.remove(&id) else {
            return;
        };
        self.link_steps.remove(&r.step);
        self.link_steps.remove(&r.ptid);
        self.c.errors += 1;
        let master = opwire::dedup_link::master_name(r.link.alg, &r.link.digest)
            .map_or_else(|| "?".into(), |n| String::from_utf8_lossy(&n).into_owned());
        env.link_warn(format!(
            "dedup link: object {} of pg {}: master {master} in tier pool {}: {why}; op answered -EIO",
            obj_name(&r.head),
            self.spg,
            r.link.tier_pool
        ));
        self.reply_plain(env, &r.req, -errno::EIO);
        self.link_unblock(&r.head);
        drop(r.hold);
        self.drain_obj(env, &r.head, false);
        self.link_next(env);
    }

    fn link_unblock(&mut self, head: &Hobject) {
        let others = self.links.values().any(|r| r.head == *head);
        if let Some(e) = self.objs.get_mut(head) {
            e.linking = others;
        }
    }

    /// Runs that wait for budget try again (oldest first).
    fn link_next<E: Env>(&mut self, env: &mut E) {
        let waiting: Vec<u64> = self
            .links
            .iter()
            .filter(|(_, r)| r.step == 0 && r.ptid == 0 && r.hold.is_none())
            .map(|(id, _)| *id)
            .collect();
        for id in waiting {
            self.link_fetch(env, id);
            if self.links.get(&id).is_some_and(|r| r.hold.is_none()) {
                break;
            }
        }
    }

    /// `tick`: runs waiting for budget try again.
    pub(super) fn link_retry_wait<E: Env>(&mut self, env: &mut E, now: Mono) {
        if self.link_wake != 0 && now >= self.link_wake {
            self.link_wake = 0;
            self.link_next(env);
        }
    }

    /// Continue the runs whose promote txns answered or were dropped (every entry point ends in `copy_poll`, which
    /// calls this). The replies were diverted when pushed (`Engine::push_reply`): nothing to take costs one check.
    /// `true` = a run moved on.
    pub(super) fn link_poll<E: Env>(&mut self, env: &mut E) -> bool {
        if self.in_link_poll || self.link_in.is_empty() {
            return false;
        }
        self.in_link_poll = true;
        let mut moved = false;
        loop {
            let RunInbox { got, dropped } = std::mem::take(&mut self.link_in);
            if got.is_empty() && dropped.is_empty() {
                break;
            }
            moved = true;
            // a promote txn dropped by the engine: only the run that owns it ends
            for tid in dropped {
                if let Some(id) = self.link_steps.remove(&tid) {
                    self.link_dropped(env, id);
                }
            }
            for (tid, rep) in got {
                if let Some(id) = self.link_steps.remove(&tid) {
                    self.link_promoted(env, id, rep.result);
                }
            }
        }
        self.in_link_poll = false;
        moved
    }

    /// Requests held by link runs (for reset / teardown); fetched data is dropped.
    pub(super) fn link_reqs(&mut self) -> Vec<ClientReq> {
        self.link_in = RunInbox::default();
        self.link_steps.clear();
        self.link_done.clear();
        self.link_wake = 0;
        std::mem::take(&mut self.links)
            .into_values()
            .map(|r| r.req)
            .collect()
    }

    /// Drop the fetched data kept for message `key`; `true` = there was an entry.
    pub(super) fn link_done_drop(&mut self, key: &(u64, u64)) -> bool {
        self.link_done.remove(key).is_some()
    }

    pub(super) fn link_held(&self) -> impl Iterator<Item = &ClientReq> {
        self.links.values().map(|r| &r.req)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A replicated pool's plan.
    fn plan(ops: &[OsdOp], may_write: bool, oi: &ObjectInfo, need_clone: bool) -> Plan {
        super::plan(ops, may_write, oi, need_clone, false)
    }

    fn oi(size: u64) -> ObjectInfo {
        let mut o = ObjectInfo::new(Hobject::MIN());
        o.size = size;
        o
    }

    #[test]
    fn plans() {
        let o = oi(10_000);
        let rd = |off, len| OsdOp::read(off, len);
        assert_eq!(
            plan(&[rd(0, 100), OsdOp::stat()], false, &o, false),
            Plan::Fetch(vec![(0, 100)])
        );
        // beyond the size: nothing to read, nothing to fetch
        assert_eq!(plan(&[rd(20_000, 100)], false, &o, false), Plan::Run);
        assert_eq!(
            plan(&[rd(9_000, 0)], false, &o, false),
            Plan::Fetch(vec![(9_000, 1_000)])
        );
        assert_eq!(plan(&[OsdOp::stat()], false, &o, false), Plan::Run);
        let call = OsdOp::new(code::CALL);
        assert_eq!(
            plan(std::slice::from_ref(&call), false, &o, false),
            Plan::Fetch(vec![(0, 10_000)])
        );
        // writes
        let wf = OsdOp::writefull(vec![1; 10]);
        assert_eq!(plan(std::slice::from_ref(&wf), true, &o, false), Plan::Fold);
        assert_eq!(
            plan(std::slice::from_ref(&wf), true, &o, true),
            Plan::Promote
        );
        assert_eq!(
            plan(&[rd(0, 10), wf.clone()], true, &o, false),
            Plan::Promote
        );
        let mut fo = wf.clone();
        fo.flags |= opwire::opflag::FAILOK;
        assert_eq!(plan(&[fo], true, &o, false), Plan::Promote);
        assert_eq!(
            plan(&[OsdOp::write(0, vec![1; 10])], true, &o, false),
            Plan::Promote
        );
        assert_eq!(plan(&[call], true, &o, false), Plan::Promote);
        assert_eq!(
            plan(&[OsdOp::setxattr(b"a", b"b")], true, &o, false),
            Plan::Run
        );
        assert_eq!(
            plan(&[OsdOp::setxattr(b"a", b"b")], true, &o, true),
            Plan::Promote
        );
        // shrinks that leave the object empty fold; ones that leave data promote
        assert_eq!(plan(&[OsdOp::truncate(0)], true, &o, false), Plan::Fold);
        assert_eq!(plan(&[OsdOp::zero(0, 10_000)], true, &o, false), Plan::Fold);
        assert_eq!(plan(&[OsdOp::zero(0, 20_000)], true, &o, false), Plan::Fold);
        assert_eq!(
            plan(
                &[OsdOp::truncate(0), OsdOp::write(0, vec![1])],
                true,
                &o,
                false
            ),
            Plan::Fold
        );
        assert_eq!(plan(&[OsdOp::truncate(1)], true, &o, false), Plan::Promote);
        assert_eq!(
            plan(&[OsdOp::zero(0, 9_999)], true, &o, false),
            Plan::Promote
        );
        assert_eq!(
            plan(&[OsdOp::zero(1, 10_000)], true, &o, false),
            Plan::Promote
        );
        assert_eq!(plan(&[OsdOp::truncate(0)], true, &o, true), Plan::Promote);
        assert_eq!(
            plan(
                &[OsdOp::write(0, vec![1]), OsdOp::truncate(0)],
                true,
                &o,
                false
            ),
            Plan::Promote
        );
        assert_eq!(
            plan(&[rd(0, 10), OsdOp::truncate(0)], true, &o, false),
            Plan::Promote
        );
        // a truncate seq not newer than the object's: a no-op, the data stays: promote
        let mut stale = OsdOp::truncate(0);
        let mut e = stale.extent();
        e.truncate_seq = 3;
        stale.set_extent(e);
        let mut o3 = oi(10_000);
        o3.truncate_seq = 3;
        assert_eq!(
            plan(std::slice::from_ref(&stale), true, &o3, false),
            Plan::Promote
        );
        o3.truncate_seq = 2;
        assert_eq!(plan(&[stale], true, &o3, false), Plan::Fold);
        assert_eq!(plan(&[OsdOp::delete()], true, &o, false), Plan::Run);
        assert_eq!(plan(&[OsdOp::delete()], true, &o, true), Plan::Promote);
    }
}

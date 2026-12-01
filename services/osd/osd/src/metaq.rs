// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Meta store work of the control core's event loop (adr 0756 step 5). The core never waits for the meta store: other
//! cores depend on it (cross-core traffic, elastic pool grants).
//!
//! Writes (map commits, superblock, identity, map trim, bench) are queued behind each other ([`MetaQueue`]); a write's
//! continuation runs once it is durable, after the continuations of the writes before it, exactly once. A superblock
//! change rides along as an [`SbEdit`]: the stored snapshot is the live superblock with every queued edit applied, the
//! live one ([`Osd::sb`], what the OSD reports) changes at the ack. A map is persisted, then acted on: map events that
//! arrive meanwhile wait in order.
//!
//! Map rebuilds for the boot resolve and for old-map requests are form R loads: the stored blobs are read without
//! waiting under a residency lease, a refused read submits its load and the rebuild runs again once the store moved.

use crate::backend::Backend;
use crate::meta::{Later, MapKind, MetaQueue as _, MetaQueued, MetaStore as _, MetaWrite};
use crate::osd::Osd;
use messages::{MOSDMap, OsdSuperblock};
use osdmap::{Incremental, OsdMap};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// A superblock change of a queued write: applied to the snapshot the write stores and, at its ack, to the live one
/// (the same sequence of edits on both, so they agree).
pub(crate) type SbEdit = Rc<dyn Fn(&mut OsdSuperblock)>;
type Then<B> = Box<dyn FnOnce(&mut Osd<B>)>;
type LoadThen<B> = Box<dyn FnOnce(&mut Osd<B>, Vec<OsdMap>)>;

/// A queued write: `job` = its token (`None` = durable when queued).
struct Op<B: Backend> {
    job: Option<u64>,
    edit: Option<SbEdit>,
    /// A map commit: map events wait until its continuation acted on it.
    map: bool,
    then: Then<B>,
}

/// A form R map rebuild of `[from, to]`.
pub(crate) struct MapLoad {
    from: u32,
    to: u32,
    lease: u64,
    /// Blobs read so far (`None` = not stored or unreadable).
    got: BTreeMap<(u32, bool), Option<Vec<u8>>>,
    /// A read was refused at this store progress.
    waits: Option<store::obj::Progress>,
    /// A boot load holds the map events (the boot resolves on the maps up to the epoch it started at).
    boot: bool,
    since: Instant,
    warned: Option<Instant>,
}

/// A map event that waits behind a map commit or a boot load.
struct HeldMap {
    map: Arc<OsdMap>,
    msg: MOSDMap,
    /// Bytes it retains while it waits ([`map_event_bytes`]).
    bytes: usize,
}

/// Bytes a waiting map event retains: the wire blobs of its message plus the decoded map it carries. An estimate for
/// the intake budget, not an accounting value.
fn map_event_bytes(map: &OsdMap, msg: &MOSDMap) -> usize {
    let wire: usize = msg
        .incremental_maps
        .values()
        .chain(msg.maps.values())
        .map(Vec::len)
        .sum();
    map.mem_bytes() + wire
}

/// The control core's queued meta work.
pub(crate) struct MetaQ<B: Backend> {
    ops: VecDeque<Op<B>>,
    /// Durable tokens whose write is not at the front yet.
    done: BTreeSet<u64>,
    draining: bool,
    /// Map events that arrived while a map commit or a boot load was pending, in order.
    held: VecDeque<HeldMap>,
    /// Bytes the held map events retain (their decoded maps and wire messages).
    held_bytes: usize,
    loads: Vec<(MapLoad, LoadThen<B>)>,
}

impl<B: Backend> Default for MetaQ<B> {
    fn default() -> Self {
        MetaQ {
            ops: VecDeque::new(),
            done: BTreeSet::new(),
            draining: false,
            held: VecDeque::new(),
            held_bytes: 0,
            loads: Vec::new(),
        }
    }
}

/// Rebuild the stored maps of `epochs` from the newest full map at or before `from` on (the first full map after it when
/// there is none), oldest first. `get` reads a blob; `notes` collects the log lines (emitted once the rebuild is done).
fn rebuild(
    epochs: &[u32],
    from: u32,
    get: &mut dyn FnMut(u32, MapKind) -> Result<Option<Vec<u8>>, Later>,
    notes: &mut Vec<String>,
) -> Result<Vec<OsdMap>, Later> {
    let mut base = None;
    for &e in epochs.iter().rev().filter(|e| **e <= from) {
        if get(e, MapKind::Full)?.is_some() {
            base = Some(e);
            break;
        }
    }
    if base.is_none() {
        // nothing at or below: first full above
        for &e in epochs.iter().filter(|e| **e >= from) {
            if get(e, MapKind::Full)?.is_some() {
                base = Some(e);
                break;
            }
        }
    }
    let Some(base) = base else {
        return Ok(Vec::new());
    };
    let mut out: Vec<OsdMap> = Vec::new();
    let mut remaining = epochs.iter().copied().filter(|e| *e >= base).peekable();
    while let Some(e) = remaining.next() {
        let full = get(e, MapKind::Full)?.and_then(|b| OsdMap::decode_from(&b).ok());
        let m = match full {
            Some(m) => Some(m),
            None => match out.last() {
                Some(p) => get(e, MapKind::Inc)?.and_then(|b| {
                    Incremental::decode_from(&b)
                        .and_then(|i| p.apply_incremental_checked(&i))
                        .ok()
                }),
                None => None,
            },
        };
        match m {
            Some(m) => out.push(m),
            None => {
                // A hole in the stored history (epochs we never received, e.g. the mon jumped us over them at a
                // boot): continue at the next stored FULL map instead of stopping. Stopping left the PG set on a
                // map older than the PGs, and PGs of pools created since looked "deleted" and were removed (data loss).
                while let Some(&x) = remaining.peek() {
                    if get(x, MapKind::Full)?.is_some() {
                        break;
                    }
                    remaining.next();
                }
                let next = remaining.peek().copied();
                notes.push(format!(
                    "pg: stored map {e} unusable{}",
                    next.map_or(String::new(), |n| format!(", continuing at full map {n}"))
                ));
                if next.is_none() {
                    break;
                }
            }
        }
    }
    Ok(out)
}

/// The rebuilt maps from the newest one at or before `from` on (the start map of a PG created at `from` and everything
/// after it). Empty = trimmed.
pub(crate) fn old_map_chain(from: u32, maps: Vec<OsdMap>) -> Vec<Arc<OsdMap>> {
    let start = maps.iter().rposition(|m| m.epoch <= from).unwrap_or(0);
    maps.into_iter().skip(start).map(Arc::new).collect()
}

impl<B: Backend> Osd<B> {
    /// The superblock as the queued writes leave it: the base of the next snapshot a write stores.
    pub(crate) fn sb_next(&self) -> OsdSuperblock {
        let mut sb = self.sb.clone();
        for e in self.mq.ops.iter().filter_map(|o| o.edit.as_ref()) {
            e(&mut sb);
        }
        sb
    }

    /// [`Self::sb_next`] with `edit` applied: the snapshot a write carrying `edit` stores.
    pub(crate) fn sb_with(&self, edit: &SbEdit) -> OsdSuperblock {
        let mut sb = self.sb_next();
        edit(&mut sb);
        sb
    }

    /// Queue `w` behind the earlier meta writes; once it is durable `edit` changes the live superblock and `then` runs
    /// (after the continuations of the earlier writes, exactly once). A refused write stops the OSD (`what` names it).
    pub(crate) fn meta_write(
        &mut self,
        what: &str,
        w: MetaWrite,
        edit: Option<SbEdit>,
        then: impl FnOnce(&mut Self) + 'static,
    ) {
        self.meta_push(what, w, edit, false, Box::new(then));
    }

    fn meta_push(
        &mut self,
        what: &str,
        w: MetaWrite,
        edit: Option<SbEdit>,
        map: bool,
        then: Then<B>,
    ) {
        let job = match self.store.as_mut().map(|s| s.queue(w)) {
            None | Some(Ok(MetaQueued::Durable)) => None,
            Some(Ok(MetaQueued::Pending(t))) => Some(t),
            Some(Err(e)) => return self.fatal(&format!("{what}: {e}")),
        };
        self.mq.ops.push_back(Op {
            job,
            edit,
            map,
            then,
        });
        self.meta_drain();
    }

    /// Run the continuations of the durable writes at the front, in order. Not re-entered: a continuation that queues
    /// a write durable at once has it run by the loop that runs the continuation. A durable map commit is acted on only
    /// after a pending boot load (that rebuilds the maps up to the epoch it started at).
    fn meta_drain(&mut self) {
        if self.mq.draining {
            return;
        }
        self.mq.draining = true;
        while let Some(op) = self.mq.ops.front() {
            if op.job.is_some_and(|j| !self.mq.done.contains(&j))
                || (op.map && self.mq.loads.iter().any(|(l, _)| l.boot))
            {
                break;
            }
            if let Some(j) = op.job {
                self.mq.done.remove(&j);
            }
            let op = self.mq.ops.pop_front().expect("front checked");
            if let Some(e) = &op.edit {
                e(&mut self.sb);
            }
            (op.then)(self);
        }
        self.mq.draining = false;
    }

    /// Driver hook (control core, every store poll): take the durable meta writes, run their continuations, run the
    /// map loads the store moved for. `true` = something happened.
    pub(crate) fn meta_poll(&mut self) -> bool {
        let mut done = Vec::new();
        let Some(r) = self.store.as_mut().map(|s| s.poll_meta(&mut done)) else {
            return false;
        };
        if let Err(e) = r {
            self.fatal(&format!("meta write: {e}"));
            return true;
        }
        let acked = !done.is_empty();
        self.mq.done.extend(done);
        self.meta_drain();
        self.map_loads_run() | acked
    }

    /// Something of the queued meta work can move now: the core polls instead of sleeping (no lost wake).
    pub(crate) fn meta_runnable(&self) -> bool {
        let Some(s) = self.store.as_ref() else {
            return false;
        };
        s.meta_runnable()
            || (!self.mq.loads.is_empty() && {
                let p = s.progress();
                self.mq.loads.iter().any(|(l, _)| l.waits != p)
            })
    }

    /// Map events wait: a map commit or boot load is pending, or this core is at the boot barrier (adr 0780).
    pub(crate) fn maps_held(&self) -> bool {
        self.cl.boot_wait
            || self.mq.ops.iter().any(|o| o.map)
            || self.mq.loads.iter().any(|(l, _)| l.boot)
    }

    /// Hold a map event behind the pending commit or boot load; `Some` = none pending, handle it now.
    pub(crate) fn map_hold(
        &mut self,
        new: Arc<OsdMap>,
        msg: MOSDMap,
    ) -> Option<(Arc<OsdMap>, MOSDMap)> {
        if !self.maps_held() {
            return Some((new, msg));
        }
        let bytes = map_event_bytes(&new, &msg);
        self.mq.held_bytes += bytes;
        self.mq.held.push_back(HeldMap {
            map: new,
            msg,
            bytes,
        });
        None
    }

    /// Map messages may not be read in further: the events waiting behind a commit or boot load reached the byte
    /// budget (`flashstore_map_pending_bytes`). The transport then stops reading the mon socket, so the events the
    /// mon still has stay in its send queue instead of growing this one. The event that crossed the budget is already
    /// decoded and must be applied in order, so the queue can exceed the budget by at most one map message.
    pub(crate) fn map_intake_paused(&self) -> bool {
        self.mq.held_bytes >= self.map_pending_budget()
    }

    /// Bytes of waiting map events allowed in memory (`flashstore_map_pending_bytes`).
    fn map_pending_budget(&self) -> usize {
        self.conf
            .u64("flashstore_map_pending_bytes", 64 << 20)
            .min(usize::MAX as u64) as usize
    }

    /// [`Self::map_intake_paused`] cleared: ask the mon for the epochs again that its paused connection left unread
    /// (a mon whose send queue overflows drops the connection; the session then re-arms from the newest decoded map,
    /// and this ask covers the maps it already holds).
    fn map_intake_resume(&mut self) {
        let next = self
            .mc
            .osdmap()
            .map_or_else(|| u64::from(self.epoch()) + 1, |m| u64::from(m.epoch) + 1);
        self.mon_sub("osdmap", next, 0);
    }

    /// Bytes the held map events retain (their decoded maps and wire messages).
    #[cfg(test)]
    pub(crate) fn held_map_bytes(&self) -> usize {
        self.mq.held_bytes
    }

    /// The held map events, in order, until one is pending again.
    pub(crate) fn release_held_maps(&mut self) {
        let paused = self.map_intake_paused();
        while !self.maps_held()
            && let Some(h) = self.mq.held.pop_front()
        {
            self.mq.held_bytes = self.mq.held_bytes.saturating_sub(h.bytes);
            self.on_osdmap_event(h.map, h.msg);
        }
        if paused && !self.map_intake_paused() {
            self.map_intake_resume();
        }
    }

    /// Queue a map commit: `then` acts on the map once it is durable; map events wait until then.
    pub(crate) fn meta_write_map(
        &mut self,
        w: MetaWrite,
        edit: SbEdit,
        then: impl FnOnce(&mut Self) + 'static,
    ) {
        self.meta_push(
            "persist maps",
            w,
            Some(edit),
            true,
            Box::new(move |o: &mut Self| {
                then(o);
                o.release_held_maps();
            }),
        );
    }

    /// Rebuild the stored maps `[from, to]` (form R): `then` gets them, at once when every blob is resident, else once
    /// the loads are in (the core serves everything else meanwhile). `boot` = map events wait for it.
    pub(crate) fn map_load(
        &mut self,
        from: u32,
        to: u32,
        boot: bool,
        then: impl FnOnce(&mut Self, Vec<OsdMap>) + 'static,
    ) {
        match self.map_load_try(from, to, boot) {
            Ok(maps) => then(self, maps),
            Err(l) => self.map_load_park(l, then),
        }
    }

    /// A load of [`Self::map_load_try`] waits for its reads: `then` gets the maps once they are in.
    pub(crate) fn map_load_park(
        &mut self,
        l: MapLoad,
        then: impl FnOnce(&mut Self, Vec<OsdMap>) + 'static,
    ) {
        self.mq.loads.push((l, Box::new(then)));
    }

    /// The first run of a map load: the maps, or the load waiting for its reads.
    pub(crate) fn map_load_try(
        &mut self,
        from: u32,
        to: u32,
        boot: bool,
    ) -> Result<Vec<OsdMap>, MapLoad> {
        let mut l = MapLoad {
            from,
            to,
            lease: self.store.as_mut().map_or(0, |s| s.map_lease()),
            got: BTreeMap::new(),
            waits: None,
            boot,
            since: Instant::now(),
            warned: None,
        };
        match self.map_load_run(&mut l) {
            Some(maps) => Ok(maps),
            None => Err(l),
        }
    }

    /// Run the waiting map loads the store moved for; `true` = one finished.
    fn map_loads_run(&mut self) -> bool {
        if self.mq.loads.is_empty() {
            return false;
        }
        let progress = |o: &Self| o.store.as_ref().and_then(|s| s.progress());
        let mut p = progress(self);
        let mut finished = false;
        let mut i = 0;
        while i < self.mq.loads.len() {
            if self.mq.loads[i].0.waits == p {
                self.map_load_stall(i);
                i += 1;
                continue;
            }
            let (mut l, then) = self.mq.loads.swap_remove(i);
            match self.map_load_run(&mut l) {
                Some(maps) => {
                    finished = true;
                    then(self, maps);
                    // `then` may have queued work or loads: start over at the progress it left (the ones that wait
                    // for more are skipped)
                    p = progress(self);
                    i = 0;
                }
                None => {
                    self.mq.loads.push((l, then));
                    let last = self.mq.loads.len() - 1;
                    self.mq.loads.swap(i, last);
                    i += 1;
                }
            }
        }
        if finished {
            self.meta_drain();
            self.release_held_maps();
        }
        finished
    }

    /// The loud line of a map load that waits longer than the store's stall period (adr 0756 decision 6).
    fn map_load_stall(&mut self, i: usize) {
        let period = Duration::from_nanos(store::obj::STALL_NS);
        let now = Instant::now();
        let l = &mut self.mq.loads[i].0;
        if now.saturating_duration_since(l.since) < period
            || l.warned
                .is_some_and(|w| now.saturating_duration_since(w) < period)
        {
            return;
        }
        l.warned = Some(now);
        let line = format!(
            "WARNING TIMEOUT stored map load exceeded {}s (epochs {}..={}, {} blobs read, {}, still waiting)",
            period.as_secs(),
            l.from,
            l.to,
            l.got.len(),
            if l.boot { "boot" } else { "old maps" }
        );
        self.logl(0, line);
    }

    /// One run of a form R map load: fetch every blob the rebuild reads (all refused reads submit their loads at once),
    /// then rebuild. `None` = a read was refused: run again once the store moved. Done = the lease is released.
    fn map_load_run(&mut self, l: &mut MapLoad) -> Option<Vec<OsdMap>> {
        let Some(store) = self.store.as_ref() else {
            return Some(Vec::new());
        };
        let epochs = match store.map_epochs(l.to) {
            Ok(e) => e,
            Err(e) => {
                self.fatal(&format!("enumerate stored maps: {e}"));
                return Some(Vec::new());
            }
        };
        let (lease, got) = (l.lease, &mut l.got);
        let mut get = |e: u32, k: MapKind| -> Result<Option<Vec<u8>>, Later> {
            let key = (e, k == MapKind::Full);
            if let Some(b) = got.get(&key) {
                return Ok(b.clone());
            }
            let b = store.get_map_later(e, k, lease)?;
            got.insert(key, b.clone());
            Ok(b)
        };
        // fetch: the base full map, then each later epoch's full map, else its incremental
        let mut refused = false;
        let below = epochs.iter().rev().filter(|e| **e <= l.from);
        let above = epochs.iter().filter(|e| **e >= l.from);
        let mut base = None;
        for &e in below.chain(above) {
            match get(e, MapKind::Full) {
                Ok(Some(_)) => {}
                Ok(None) => continue,
                Err(Later) => refused = true,
            }
            base = Some(e);
            break;
        }
        for &e in epochs.iter().filter(|e| base.is_some_and(|b| **e > b)) {
            match get(e, MapKind::Full) {
                Ok(Some(_)) => {}
                Ok(None) => refused |= get(e, MapKind::Inc).is_err(),
                Err(Later) => refused = true,
            }
        }
        let mut notes = Vec::new();
        let maps = if refused {
            None
        } else {
            rebuild(&epochs, l.from, &mut get, &mut notes).ok()
        };
        let Some(maps) = maps else {
            l.waits = store.progress();
            return None;
        };
        if let Some(s) = self.store.as_mut() {
            s.map_lease_release(l.lease);
        }
        for n in notes {
            self.log(n);
        }
        Some(maps)
    }

    /// Rebuild the stored maps `[from, to]` (at or after the newest full map <= `from`), oldest first, waiting for
    /// every read: the single-core boot load before the event loop runs (no other core exists), tools and tests.
    pub(crate) fn pg_load_maps(&mut self, from: u32, to: u32) -> Vec<OsdMap> {
        let Some(store) = self.store.as_ref() else {
            return Vec::new();
        };
        let epochs = match store.map_epochs(to) {
            Ok(e) => e,
            Err(e) => {
                self.fatal(&format!("enumerate stored maps: {e}"));
                return Vec::new();
            }
        };
        let mut notes = Vec::new();
        let maps = rebuild(
            &epochs,
            from,
            &mut |e, k| Ok(store.get_map(e, k).ok().flatten()),
            &mut notes,
        )
        .unwrap_or_default();
        for n in notes {
            self.log(n);
        }
        maps
    }
}

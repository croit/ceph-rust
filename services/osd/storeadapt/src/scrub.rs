// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Replica scrub map builder over the NVMe object store (spec scrub.md 3). One call builds one slice of
//! the chunk; the PG machinery re-enters until the range is done. Store errors never abort: they become
//! object flags (`stat_error`, `read_error`), never the adapter's sticky failure state.
//!
//! Dedup linking (doc/spec/dedup-linking.md 9): a linked object (link attr, `F_LINK`) has no data here (its blocks are
//! freed, its data is the master's): its deep scrub reads no data and reports no data digest; attrs (the link attr
//! included, [`attr_visible`]) and omap are scrubbed as usual; collection and reformat engines skip it. A master (an
//! object with `dedup_inc` in a dedup tier pool) is checked on every member during its deep read: the content hash of
//! the data (SHA-256; `ecsha256`: the EC fingerprint with the master's `dedup_ecp`) equals the digest in its name, `dedup_count` equals its number of omap keys, `dedup_pend` lists exactly the ids of
//! its pending keys and every key's id is below `dedup_next`; a mismatch flags the copy `read_error`
//! (not a candidate for the authoritative copy, repaired from a good one) with a cluster log error line.

use crate::dedup::CollectDigest;
use crate::{StoreAdapter, gh, key_after, pg_coll};
use denc::types::{Hobject, SpgT};
use opwire::dedup_link::{
    ATTR_COUNT, ATTR_ECP, ATTR_INC, ATTR_NEXT, ATTR_PEND, KEY_PENDING, LINK_ATTR, decode_ids,
    parse_master_name,
};
use peering::ScrubPart;
use peering::ecfp::MasterHash;
use peering::store::StoreReadError;
use replwire::scrubmsgs::{DIGEST_SEED, OmapDigest, ScrubObject, attr_visible, data_digest_update};
use store::dev::{BlockDev, Clock};
use store::obj::ObjError;

/// Data read stride of the digest until `osd_deep_scrub_stride` is applied (classic default).
pub(crate) const DEFAULT_STRIDE: u64 = 4 << 20;
/// Omap keys per read until `osd_deep_scrub_keys` is applied (classic default).
pub(crate) const DEFAULT_KEYS: usize = 1024;

/// Is a scrub store op of `age_ns` slow? (`bluestore_log_scrub_op_age`, 0 = off; spec bluestore-omap-readpath.md
/// slow-op path.)
pub(crate) fn is_slow_scrub_op(op_age_ns: u64, age_ns: u64) -> bool {
    op_age_ns > 0 && age_ns >= op_age_ns
}

impl<D: BlockDev, C: Clock> StoreAdapter<D, C> {
    pub(crate) fn reset_scrub_state(&self, spg: SpgT) {
        if let Some(p) = self.scrub_park.borrow_mut().remove(&spg) {
            let _ = self
                .st
                .borrow_mut()
                .cancel_media_read(&pg_coll(spg), p.session);
        }
    }

    /// Slice of the scrub map for `[start, end)`: at most `max_objects` objects, and (deep) stop once about
    /// `max_bytes` of data were digested (at least one object per slice). `next` = first unprocessed object. A form R
    /// read (adr 0756 step 9): a store load the slice needs refuses it ([`StoreReadError::Later`]) instead of becoming an
    /// object's `stat_error` / `read_error` or the slice's `error`.
    pub fn scrub_slice(
        &self,
        spg: SpgT,
        start: &Hobject,
        end: &Hobject,
        deep: bool,
        max_objects: usize,
        max_bytes: u64,
    ) -> Result<ScrubPart, StoreReadError> {
        self.scrub_slice_inner(spg, start, end, deep, max_objects, max_bytes, None)
    }

    /// EC shard slice (ec.md 7.7): `ec = (mode, chunk_size)`.
    #[expect(clippy::too_many_arguments)]
    pub fn scrub_slice_ec(
        &self,
        spg: SpgT,
        start: &Hobject,
        end: &Hobject,
        deep: bool,
        max_objects: usize,
        max_bytes: u64,
        mode: replwire::ecscrub::EcScrubMode,
        chunk: u32,
    ) -> Result<ScrubPart, StoreReadError> {
        let ec = Some((mode, chunk));
        self.scrub_slice_inner(spg, start, end, deep, max_objects, max_bytes, ec)
    }

    /// One scrub store op: the slice is timed against `bluestore_log_scrub_op_age` when the OSD configured an age
    /// (two clock reads per slice, no allocation, no lock; the client path does not pass through here).
    #[expect(clippy::too_many_arguments)]
    fn scrub_slice_inner(
        &self,
        spg: SpgT,
        start: &Hobject,
        end: &Hobject,
        deep: bool,
        max_objects: usize,
        max_bytes: u64,
        ec: Option<(replwire::ecscrub::EcScrubMode, u32)>,
    ) -> Result<ScrubPart, StoreReadError> {
        if self.scrub_op_age_ns.get() == 0 {
            return self.scrub_slice_body(spg, start, end, deep, max_objects, max_bytes, ec);
        }
        let t0 = self.st.borrow_mut().clk.now();
        let r = self.scrub_slice_body(spg, start, end, deep, max_objects, max_bytes, ec);
        let age = self.st.borrow_mut().clk.now().saturating_sub(t0);
        self.note_scrub_op(age);
        r
    }

    #[expect(clippy::too_many_arguments)]
    fn scrub_slice_body(
        &self,
        spg: SpgT,
        start: &Hobject,
        end: &Hobject,
        deep: bool,
        max_objects: usize,
        max_bytes: u64,
        ec: Option<(replwire::ecscrub::EcScrubMode, u32)>,
    ) -> Result<ScrubPart, StoreReadError> {
        let c = pg_coll(spg);
        let mut part = ScrubPart::default();
        let end_g = (!end.max).then(|| gh(spg, end));
        // candidate names: up to max_objects + 1 (the extra one is the continuation point)
        let mut names: Vec<Hobject> = Vec::new();
        let mut cur = gh(spg, start);
        {
            let mut st = self.st.borrow_mut();
            match st.coll_exists(&c) {
                Ok(true) => {}
                Ok(false) => {
                    part.error = Some("scrub collection missing".into());
                    return Ok(part);
                }
                Err(ObjError::WouldBlock) => return Err(StoreReadError::Later),
                Err(e) => {
                    part.error = Some(format!("scrub collection: {e}"));
                    return Ok(part);
                }
            }
            'list: loop {
                let (objs, next) = match st.list(&c, &cur, end_g.as_ref(), 64) {
                    Ok(v) => v,
                    Err(ObjError::WouldBlock) => return Err(StoreReadError::Later),
                    Err(e) => {
                        part.error = Some(format!("scrub list: {e}"));
                        return Ok(part);
                    }
                };
                for o in objs {
                    if !crate::is_user_object(&o) {
                        continue;
                    }
                    names.push(o.hobj);
                    if names.len() > max_objects {
                        break 'list;
                    }
                }
                match next {
                    Some(n) => cur = n,
                    None => break,
                }
            }
        }
        let mut spent = 0u64;
        for (i, h) in names.iter().enumerate() {
            if i >= max_objects || (i > 0 && spent >= max_bytes) {
                part.next = Some(h.clone());
                return Ok(part);
            }
            match self.scrub_object(
                spg,
                h,
                deep,
                &mut spent,
                max_bytes,
                ec,
                &mut part.notes,
                &mut part.dedup_mismatches,
            )? {
                Step::Obj(o) => {
                    part.objects.insert(h.clone(), o);
                }
                Step::Gone => {}
                // omap digest parked mid-object (budget spent): this object continues the next slice
                Step::Parked => {
                    part.next = Some(h.clone());
                    return Ok(part);
                }
            }
        }
        Ok(part)
    }

    #[expect(clippy::too_many_arguments)]
    fn scrub_object(
        &self,
        spg: SpgT,
        h: &Hobject,
        deep: bool,
        spent: &mut u64,
        max_bytes: u64,
        ec: Option<(replwire::ecscrub::EcScrubMode, u32)>,
        notes: &mut Vec<String>,
        mismatches: &mut Vec<Hobject>,
    ) -> Result<Step, StoreReadError> {
        let (c, g) = (pg_coll(spg), gh(spg, h));
        let (stride, keys) = (self.scrub_stride.get(), self.scrub_keys.get());
        let mut st = self.st.borrow_mut();
        let mut o = ScrubObject::default();
        match st.stat(&c, &g) {
            Ok(Some(s)) => o.size = s.size,
            Ok(None) | Err(ObjError::NoEnt) => return Ok(Step::Gone),
            Err(ObjError::WouldBlock) => return Err(StoreReadError::Later),
            Err(_) => {
                o.stat_error = true;
                return Ok(Step::Obj(o));
            }
        }
        match st.getattrs(&c, &g) {
            Ok(a) => {
                // EC shards report every xattr (incl. the backend's `hinfo_key`)
                o.attrs = a
                    .into_iter()
                    .filter(|(k, _)| ec.is_some() || attr_visible(k))
                    .collect();
            }
            Err(ObjError::NoEnt) => return Ok(Step::Gone),
            Err(ObjError::WouldBlock) => return Err(StoreReadError::Later),
            Err(_) => {
                o.stat_error = true;
                o.size = u64::MAX;
                return Ok(Step::Obj(o));
            }
        }
        if !deep {
            return Ok(Step::Obj(o));
        }
        // One continuation per PG, including EC shard data. A changed identity/version
        // invalidates both the running digest and its pinned physical read snapshot.
        let parked = self.scrub_park.borrow_mut().remove(&spg);
        let parked = parked.and_then(|p| {
            if p.oid == *h && p.o.attrs == o.attrs && p.o.size == o.size && p.ec == ec {
                Some(p)
            } else {
                let _ = st.cancel_media_read(&c, p.session);
                None
            }
        });
        let mut p = match parked {
            Some(p) => p,
            None => {
                let session = self.take_tok();
                // a dedup link holds no data here: nothing to read, digest, collect or reformat (replicated object or
                // EC shard, adr 0777-ec-dedup-source-linking 7)
                let linked = o.attrs.contains_key(LINK_ATTR);
                // the data state before the first byte is read: the reformat engines rewrite only unchanged objects
                let rf = if linked {
                    None
                } else {
                    self.reformat_begin(&mut st, &c, &g)
                };
                let dg = self.collect_begin(
                    &mut st,
                    &c,
                    &g,
                    o.size,
                    ec.is_some(),
                    rf.as_ref(),
                    &o.attrs,
                );
                let fp = if ec.is_some() && !linked {
                    self.ecfp_begin(spg, h, &o.attrs, rf)
                } else {
                    None
                };
                let master = if linked || ec.is_some() {
                    None
                } else {
                    self.master_begin(spg, h, &o.attrs, o.size)
                };
                OmapPark {
                    linked,
                    data_done: false,
                    master,
                    oid: h.clone(),
                    o,
                    d: OmapDigest::default(),
                    from: Vec::new(),
                    pos: 0,
                    crc: DIGEST_SEED,
                    session,
                    ec,
                    rf,
                    dg,
                    fp,
                }
            }
        };
        if !p.data_done {
            while !p.linked && p.pos < p.o.size {
                let left = p.o.size - p.pos;
                // The budget is soft at one block, like the existing omap batch budget.
                let mut want = stride.min(left).min(max_bytes.max(store::BLK as u64));
                if want < left {
                    // end the read on a block boundary: an unaligned `pos` shifts every later read (a media read
                    // spanning two blocks) and the reformat engines skip it, so they never reach the rest of the object;
                    // a read that ends at the object size (an object smaller than one block) needs no rounding
                    let blk = store::BLK as u64;
                    want = ((want.max(blk) / blk) * blk).min(left);
                }
                match st.read_media_async_crc(&c, &g, p.pos, want, p.session) {
                    Ok((b, rc)) => {
                        let prev = p.crc;
                        p.crc = match rc {
                            // joined from the verified block crcs (adr 0061 am. 4): crc32c(prev, b) without a pass
                            Some(r) => {
                                let n = b.len() as u64;
                                crc::crc32c_combine(prev, r ^ crc::crc32c_shift(!0, n), n)
                            }
                            None => data_digest_update(prev, &b),
                        };
                        debug_assert_eq!(p.crc, data_digest_update(prev, &b));
                        if let Some(d) = &mut p.dg {
                            d.update(&b);
                        }
                        if let Some(hs) = p.fp.as_mut().and_then(|f| f.hasher.as_mut()) {
                            hs.update(&b);
                        }
                        if let Some(m) = &mut p.master {
                            m.update(&b);
                        }
                        if let Some(v) = p.rf {
                            self.reformat_read(&mut st, &c, &g, p.pos, &b, v);
                        }
                        p.pos += b.len() as u64;
                        *spent += b.len() as u64;
                        if (b.len() as u64) < want {
                            break;
                        }
                    }
                    Err(ObjError::WouldBlock) => {
                        self.scrub_park.borrow_mut().insert(spg, p);
                        return Ok(Step::Parked);
                    }
                    Err(ObjError::NoEnt) => return Ok(Step::Gone),
                    Err(_) => {
                        p.o.set_read_error();
                        return Ok(Step::Obj(p.o));
                    }
                }
                if *spent >= max_bytes && p.pos < p.o.size {
                    self.scrub_park.borrow_mut().insert(spg, p);
                    return Ok(Step::Parked);
                }
            }
            if let (Some(d), Some(v)) = (p.dg.take(), p.rf)
                && p.pos == p.o.size
            {
                self.collect_finish(&mut st, &c, &g, d, v);
            }
            if let Some(f) = p.fp.take()
                && p.pos == p.o.size
            {
                self.ecfp_finish(spg, h, f);
            }
            if let Some((mode, chunk)) = ec {
                replwire::ecscrub::ec_deep_finish(
                    &mut p.o,
                    spg.shard.0.max(0) as usize,
                    mode,
                    chunk,
                    p.crc,
                    p.pos,
                );
                if mode != replwire::ecscrub::EcScrubMode::Optimized
                    || p.o.read_error
                    || p.o.ec_hash_mismatch
                    || p.o.ec_size_mismatch
                {
                    return Ok(Step::Obj(p.o));
                }
            } else if !p.linked {
                p.o.digest = p.crc;
                p.o.digest_present = true;
            }
            if let Some(m) = &mut p.master
                && m.finish_data()
                && p.pos == p.o.size
            {
                mismatches.push(h.clone());
            }
            p.data_done = true;
            match st.omap_header(&c, &g) {
                Ok(hd) => p.d.header(&hd),
                Err(ObjError::NoEnt) => return Ok(Step::Gone),
                Err(ObjError::WouldBlock) => return Err(StoreReadError::Later),
                Err(_) => {
                    p.o.set_read_error();
                    return Ok(Step::Obj(p.o));
                }
            }
        }
        let mut o = p.o;
        let mut d = p.d;
        let mut from = p.from;
        let mut master = p.master;
        // Streamed in pages of `osd_deep_scrub_keys`, never all keys in memory. Each page comes from the listing encoder in the digest
        // encoding itself (len-prefixed key and value), so it is hashed in one crc pass without per-entry copies. A huge
        // omap does not hold the core: once the slice budget is spent (after at least one page, so every call
        // progresses) the digest state parks and the next slice continues at `from`.
        let mut park = false;
        loop {
            match st.omap_list_enc(&c, &g, &from, b"", keys, usize::MAX, true, 0) {
                Ok((buf, n, more)) => {
                    let Some(last) = d.entries_enc(&buf, n) else {
                        o.set_read_error();
                        return Ok(Step::Obj(o));
                    };
                    if let Some(m) = &mut master {
                        m.keys_enc(&buf, n);
                    }
                    // key and value bytes (the encoding adds two le32 lengths per entry)
                    *spent += (buf.len() - 8 * n) as u64;
                    match (more, last) {
                        (true, Some(k)) => from = key_after(k.to_vec()),
                        _ => break,
                    }
                    if *spent >= max_bytes {
                        park = true;
                        break;
                    }
                }
                Err(ObjError::WouldBlock) => {
                    park = true;
                    break;
                }
                Err(ObjError::NoEnt) => return Ok(Step::Gone),
                Err(_) => {
                    o.set_read_error();
                    return Ok(Step::Obj(o));
                }
            }
        }
        if park {
            self.scrub_park.borrow_mut().insert(
                spg,
                OmapPark {
                    oid: h.clone(),
                    o,
                    d,
                    from,
                    pos: p.pos,
                    crc: p.crc,
                    session: p.session,
                    ec,
                    rf: p.rf,
                    dg: None,
                    fp: None,
                    linked: p.linked,
                    data_done: true,
                    master: master.take(),
                },
            );
            return Ok(Step::Parked);
        }
        if ec.is_some() {
            // Optimized EC keeps the classic shard OMAP digest (-1), but its logical payload
            // counters come from the same complete, bounded scan as replicated objects.
            o.set_omap_stats(&d);
        } else {
            o.set_omap(&d);
        }
        if let Some(m) = master {
            let bad = m.finish(d.keys);
            if !bad.is_empty() {
                notes.push(format!(
                    "deep-scrub dedup master {} pool {}: {}",
                    String::from_utf8_lossy(&h.oid),
                    spg.pgid.pool,
                    bad.join("; ")
                ));
                o.set_read_error();
            }
        }
        Ok(Step::Obj(o))
    }

    /// The master check of `h` whose deep read starts, or `None` when `h` is no master: its pool is a dedup tier pool
    /// and it holds `dedup_inc` (a system attr only DEDUP writes).
    fn master_begin(
        &self,
        spg: SpgT,
        h: &Hobject,
        attrs: &std::collections::BTreeMap<Vec<u8>, Vec<u8>>,
        size: u64,
    ) -> Option<MasterCheck> {
        if !attrs.contains_key(ATTR_INC) || !self.dedup_tiers.borrow().contains(&spg.pgid.pool) {
            return None;
        }
        let mut m = MasterCheck {
            want: None,
            h: None,
            count: None,
            next: None,
            pend: Vec::new(),
            seen_pend: 0,
            bad: Vec::new(),
        };
        if attrs.contains_key(denc::dedup::ATTR_BROKEN) {
            m.bad.push("master is quarantined".into());
        }
        match parse_master_name(&h.oid).filter(|_| h.nspace.is_empty() && h.key.is_empty()) {
            Some((alg, d)) => {
                // `ecsha256`: the EC fingerprint with the master's own geometry (`dedup_ecp`)
                let ecp = attrs.get(ATTR_ECP).and_then(|v| denc::dedup::decode_ecp(v));
                match MasterHash::new(alg, ecp, size) {
                    Some(x) => {
                        m.want = Some(d);
                        m.h = Some(x);
                    }
                    None => m.bad.push("dedup_ecp missing or malformed".into()),
                }
            }
            None => m
                .bad
                .push("name is not a master name <alg>.<hex digest>".into()),
        }
        match attrs
            .get(ATTR_COUNT)
            .map(|v| <[u8; 8]>::try_from(v.as_slice()))
        {
            Some(Ok(v)) => m.count = Some(u64::from_le_bytes(v)),
            _ => m.bad.push("dedup_count missing or malformed".into()),
        }
        match attrs
            .get(ATTR_NEXT)
            .map(|v| <[u8; 8]>::try_from(v.as_slice()))
        {
            Some(Ok(v)) => m.next = Some(u64::from_le_bytes(v)),
            _ => m.bad.push("dedup_next missing or malformed".into()),
        }
        match attrs.get(ATTR_PEND).map(|v| decode_ids(v)) {
            None => {}
            Some(Ok(ids)) if ids.windows(2).all(|w| w[0] < w[1]) => m.pend = ids,
            Some(_) => m.bad.push("dedup_pend malformed".into()),
        }
        Some(m)
    }
}

/// Deep-scrub check of one dedup master (doc/spec/dedup-linking.md 9).
#[derive(Debug)]
pub(crate) struct MasterCheck {
    /// Digest named by the object name; `None` = not a master name (or no geometry for `ecsha256`).
    want: Option<Vec<u8>>,
    /// The content hash of the name's algorithm.
    h: Option<MasterHash>,
    /// `dedup_count`.
    count: Option<u64>,
    /// `dedup_next`: every link id is below it.
    next: Option<u64>,
    /// `dedup_pend` (ascending; absent = none): exactly the ids of the pending keys.
    pend: Vec<u64>,
    /// Pending keys met so far in the omap listing (ascending key order = ascending ids).
    seen_pend: usize,
    /// Mismatches found so far (cluster log text).
    bad: Vec<String>,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl MasterCheck {
    fn update(&mut self, b: &[u8]) {
        if let Some(h) = &mut self.h {
            h.update(b);
        }
    }
    /// The data read is complete: compare its digest with the name's.
    fn finish_data(&mut self) -> bool {
        if let (Some(want), Some(h)) = (&self.want, self.h.take()) {
            let got = h.finish();
            if got.as_slice() != want.as_slice() {
                self.bad.push(format!(
                    "data hash {} != name digest {}",
                    hex(&got),
                    hex(want)
                ));
                return true;
            }
        }
        false
    }
    /// One omap page in the digest encoding (`n` entries of le32 length + key, le32 length + value, validated by the
    /// digest): every key is a link id (u64 BE) below `dedup_next`, the pending ones (state byte 0) are the next ids of
    /// `dedup_pend` in order. Only the first mismatch of each kind is reported.
    fn keys_enc(&mut self, b: &[u8], n: usize) {
        let le = |p: usize| u32::from_le_bytes(b[p..p + 4].try_into().unwrap()) as usize;
        let mut p = 0;
        for _ in 0..n {
            let kl = le(p);
            let k = &b[p + 4..p + 4 + kl];
            p += 4 + kl;
            let vl = le(p);
            let v = &b[p + 4..p + 4 + vl];
            p += 4 + vl;
            let Ok(k8) = <[u8; 8]>::try_from(k) else {
                self.note(format!("omap key of {kl} bytes is no link id"));
                continue;
            };
            let id = u64::from_be_bytes(k8);
            if let Some(next) = self.next
                && id >= next
            {
                self.note(format!("link id {id} >= dedup_next {next}"));
            }
            if v.first() == Some(&KEY_PENDING) {
                if self.pend.get(self.seen_pend) != Some(&id) {
                    self.note(format!("pending key {id} not in dedup_pend"));
                }
                self.seen_pend += 1;
            }
        }
    }
    fn note(&mut self, s: String) {
        let kind = s.split(' ').take(2).collect::<Vec<_>>().join(" ");
        if !self.bad.iter().any(|b| b.starts_with(&kind)) {
            self.bad.push(s);
        }
    }
    /// The omap is complete (`keys` link keys): the mismatches found.
    fn finish(mut self, keys: u64) -> Vec<String> {
        if let Some(c) = self.count
            && c != keys
        {
            self.bad
                .push(format!("dedup_count {c} != {keys} omap link keys"));
        }
        if self.seen_pend != self.pend.len() {
            self.bad.push(format!(
                "dedup_pend lists {} ids, {} pending keys",
                self.pend.len(),
                self.seen_pend
            ));
        }
        self.bad
    }
}

/// Outcome of one object in a slice.
enum Step {
    Obj(ScrubObject),
    /// The object vanished.
    Gone,
    /// Data IO/digest or omap digest parked; continue in the next slice.
    Parked,
}

/// Parked deep-scrub data and omap state (one slot per PG).
#[derive(Debug)]
pub(crate) struct OmapPark {
    oid: Hobject,
    o: ScrubObject,
    d: OmapDigest,
    from: Vec<u8>,
    pos: u64,
    crc: u32,
    session: u64,
    ec: Option<(replwire::ecscrub::EcScrubMode, u32)>,
    /// Data state of the object before its deep read started (reformat engines of its pool), `None` = no engine runs.
    rf: Option<store::obj::DataVersion>,
    /// Content digest in progress or reused from the current record (`collect_csum`, primary only).
    dg: Option<CollectDigest>,
    /// EC source fingerprint of the shard data read so far (doc/spec/dedup-collection.md 12.3).
    fp: Option<crate::dedup::EcFpRead>,
    /// A dedup link: no data read, no data digest.
    linked: bool,
    /// The data phase (read, digest, omap header) is done; the omap listing continues at `from`.
    data_done: bool,
    /// Master check of a dedup master (tier pool, `dedup_inc`).
    master: Option<MasterCheck>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `bluestore_log_scrub_op_age` decides which scrub store ops count as slow: at or above the age, 0 = off.
    #[test]
    fn scrub_op_age_threshold_decides_slowness() {
        assert!(!is_slow_scrub_op(0, u64::MAX), "0 = off");
        assert!(!is_slow_scrub_op(5_000_000_000, 4_999_999_999));
        assert!(is_slow_scrub_op(5_000_000_000, 5_000_000_000), "at the age");
        assert!(is_slow_scrub_op(5_000_000_000, 60_000_000_000));
    }
}

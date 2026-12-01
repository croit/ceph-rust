// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Wake tokens (adr 0043 am. 9): small fixed-size sets of u64 tokens naming what a blocked probe waits for (a tree page
//! miss, an in-flight prefetch run) and what a store wake resolved. No allocation; overflow is flagged and means
//! "unknown" (the consumer falls back to waking everything).

/// Bounded token set; `push` past `N` entries only sets the overflow flag.
#[derive(Clone, Copy, Debug)]
pub struct Toks<const N: usize> {
    n: u8,
    ovf: bool,
    t: [u64; N],
}

impl<const N: usize> Default for Toks<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Toks<N> {
    pub const fn new() -> Self {
        Toks {
            n: 0,
            ovf: false,
            t: [0; N],
        }
    }
    pub fn push(&mut self, t: u64) {
        let n = self.n as usize;
        if self.t[..n].contains(&t) {
            return;
        }
        if n < N {
            self.t[n] = t;
            self.n += 1;
        } else {
            self.ovf = true;
        }
    }
    /// Mark the set incomplete (the consumer must treat it as unknown).
    pub fn set_overflow(&mut self) {
        self.ovf = true;
    }
    pub fn as_slice(&self) -> &[u64] {
        &self.t[..self.n as usize]
    }
    /// More tokens were pushed than fit: the set is incomplete.
    pub fn overflowed(&self) -> bool {
        self.ovf
    }
    pub fn is_empty(&self) -> bool {
        self.n == 0 && !self.ovf
    }
    pub fn clear(&mut self) {
        self.n = 0;
        self.ovf = false;
    }
    pub fn merge<const M: usize>(&mut self, o: &Toks<M>) {
        for &t in o.as_slice() {
            self.push(t);
        }
        self.ovf |= o.ovf;
    }
}

const KIND_PAGE: u64 = 1 << 62;
const KIND_PF: u64 = 2 << 62;
const KIND_SLICE: u64 = 3 << 62;
const ID_MASK: u64 = (1 << 48) - 1;

/// Token of tree page `addr` of shard `si`.
pub fn tok_page(si: usize, addr: u64) -> u64 {
    KIND_PAGE | ((si as u64 & 0xff) << 48) | (addr & ID_MASK)
}

/// Token of the prefetch run starting at block `pba` of shard `si`.
pub fn tok_pf(si: usize, pba: u64) -> u64 {
    KIND_PF | ((si as u64 & 0xff) << 48) | (pba & ID_MASK)
}

/// Token of listing slice `seq` of shard `si` (adr 0021 S8): the sliced request waits for it, the next poll delivers it.
pub fn tok_slice(si: usize, seq: u64) -> u64 {
    KIND_SLICE | ((si as u64 & 0xff) << 48) | (seq & ID_MASK)
}

/// Kind 0 (no store kind bits) with bit 60 set and bit 61 clear (bit 61 marks the op layer's EC tokens, `peering::wake`).
const KIND_LEASE: u64 = 1 << 60;

/// Token of room under the client lease budget of shard `si` (adr 0756 step 6): a client op whose leased run found the
/// budget used up waits for it; the release of a client lease of the shard delivers it.
pub fn tok_lease(si: usize) -> u64 {
    KIND_LEASE | (si as u64 & 0xff)
}

/// Kind 0 with only bit 58 of bits 57-61 set (bit 59 is the op layer's order token, `peering::wake::ORDER_TOK`).
const KIND_PARK: u64 = 1 << 58;
/// Kind 0 with only bit 57 of bits 57-61 set.
const KIND_FIFO: u64 = 1 << 57;

/// Token of the visibility fence of shard `si`'s FIFO on collection `cid` (adr 0082 am. 6): a probe refused because a
/// parked txn names the collection or one of its objects waits for it; the FIFO step after which no parked txn holds
/// the collection as a whole any more delivers it (`Store::park_free`). Equal tokens of two collections (a 48-bit hash
/// collision) only probe the other collection's ops once more.
pub fn tok_park(si: usize, cid: &denc::types::CollT) -> u64 {
    use denc::types::CollT;
    let (tag, s) = match cid {
        CollT::Meta => (0u8, None),
        CollT::Pg(s) => (1, Some(s)),
        CollT::PgTemp(s) => (2, Some(s)),
    };
    // FNV-1a over the collection's kind, pool, seed and shard
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    let mut eat = |b: &[u8]| {
        for &x in b {
            h = (h ^ u64::from(x)).wrapping_mul(0x0100_0000_01b3);
        }
    };
    eat(&[tag]);
    if let Some(s) = s {
        eat(&s.pgid.pool.to_le_bytes());
        eat(&s.pgid.seed.to_le_bytes());
        eat(&s.shard.0.to_le_bytes());
    }
    KIND_PARK | ((si as u64 & 0xff) << 48) | (h & ID_MASK)
}

/// Token of a step of shard `si`'s FIFO (a parked txn submitted, failed, acked as a no-op, failed as stuck or dropped on
/// a shard error; a head's preparation that yielded): no probe names it, so it wakes only the gated ops without a named
/// cause (a parked head's own progress) instead of every gated op (adr 0082 am. 6).
pub fn tok_fifo(si: usize) -> u64 {
    KIND_FIFO | (si as u64 & 0xff)
}

/// Kind 0 with only bit 56 of bits 56-61 set: prefetch admission, separate from data and lease-budget wakes.
const KIND_ADMIT: u64 = 1 << 56;

/// Token of admission room for residency lease `lease` of shard `si`. Lease 0 bootstraps an unleased first probe:
/// opening its lease delivers that token, and its leased probe joins the FIFO if it still cannot fit.
pub fn tok_admit(si: usize, lease: u64) -> u64 {
    KIND_ADMIT | ((si as u64 & 0xff) << 48) | (lease & ID_MASK)
}

/// Kind 0 with only bit 55 of bits 55-61 set: pile point-read pages (adr 0815 am. 3).
const KIND_PILE: u64 = 1 << 55;

/// Token of the pile point-read cache of shard `si` (adr 0815 am. 3): an op that missed a pile page (point read or overlay
/// scan chunk) waits for it; any landed pile point-read page of the shard delivers it (one per poll), instead of a wake of
/// every parked op.
pub fn tok_pile(si: usize) -> u64 {
    KIND_PILE | (si as u64 & 0xff)
}

/// Kind 0 with only bit 54 of bits 54-61 set: one pile point-read cache request (adr 0815 am. 19).
const KIND_PILE_REQ: u64 = 1 << 54;

/// Token of the pile point-read cache request at block `blk` of shard `si` (adr 0815 am. 19): an overlay scan that missed
/// chunks waits for the request of its last missing chunk; that request's landing delivers it, not every landed page of
/// the shard. Shard and block share the low bits (a collision only runs another waiter once more).
pub fn tok_pile_req(si: usize, blk: u64) -> u64 {
    KIND_PILE_REQ | ((si as u64 & 0x3f) << 48) | (blk & ID_MASK)
}

// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Store wake tokens as the op layer sees them (adr 0043 am. 9): what a gated op waits for ([`Cause`]) and what one wake
//! batch resolved ([`WakeSet`]). Plain data, no allocation.

/// Kind bits of the EC tokens: store tokens use kinds 1-3 in bits 62-63 (`store::toks`); kind 0 with bit 61 is EC, bit
/// 60 tells a client read ([`ec_rd_tok`]) from an object ([`ec_tok`]). Kind 0 with bit 61 clear and bit 60 set is the
/// store's client lease token (`store::toks::tok_lease`); kind 0 with only bit 59 set is [`ORDER_TOK`]; kind 0 with only
/// bit 58 set is a shard FIFO's visibility fence on a collection (`store::toks::tok_park`), kind 0 with only bit 57 set a
/// step of that FIFO (`store::toks::tok_fifo`); bit 56 names prefetch admission by (shard, residency lease).
const EC_KIND: u64 = 1 << 61;
const EC_RD: u64 = 1 << 60;
const EC_MASK: u64 = EC_RD - 1;

/// The op engine's own cause of a gated op that waits only for an earlier gated op of its object (adr 0043 am. 27). No
/// store, EC or lease token equals it and no wake set carries it: the engine drops it from the op when the last op of
/// the object that ordered ahead of it leaves the gate, so a wake that names none of the gated ops probes none of them.
pub const ORDER_TOK: u64 = 1 << 59;

/// Wake token of the EC primary state of object `soid` (any snap of it): a write on it finished. A read gated behind
/// that write names it; the PG's EC wake carries it. Equal tokens of different objects (hash collision) only probe an op
/// once more, never miss a wake.
pub fn ec_tok(soid: &denc::types::Hobject) -> u64 {
    // FNV-1a over name, namespace and locator key, seeded with the placement hash
    let mut h: u64 = 0xcbf2_9ce4_8422_2325 ^ u64::from(soid.hash);
    for b in soid.oid.iter().chain(&soid.nspace).chain(&soid.key) {
        h = (h ^ u64::from(*b)).wrapping_mul(0x0100_0000_01b3);
    }
    EC_KIND | (h & EC_MASK)
}

/// Wake token of the EC client read `id` (unique per PG instance): it finished (data cached, failed or stale). Only the
/// ops that wait for that read name it, so the completion of one read of a hot object probes its own ops, not every op
/// queued on the object.
pub fn ec_rd_tok(id: u64) -> u64 {
    EC_KIND | EC_RD | (id & EC_MASK)
}

/// Wake token of the EC `LINK_PROBE` warm slot (opexec `Engine::probe_slot`): its holder left the gate. Kind EC client
/// read with the top read id (read ids count up per PG instance from 0, they never reach it).
pub const EC_SLOT_TOK: u64 = EC_KIND | EC_RD | EC_MASK;

/// Tokens one gated op can wait on (more = unknown).
pub const CAUSE_MAX: usize = 8;
/// Tokens one wake batch carries before it degrades to "everything" (`all`).
pub const WAKE_MAX: usize = 32;

/// What a probe that found the store not ready waits for. `n == 0` = unknown (no tracked cause, or too many): the op is
/// probed on every wake.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Cause {
    pub n: u8,
    pub t: [u64; CAUSE_MAX],
    /// The store collected more tokens than fit (`n == 0`): unknown by overflow, not for want of a tracked cause.
    pub overflow: bool,
}

impl Cause {
    pub fn from_tokens(toks: &[u64], overflowed: bool) -> Cause {
        let mut c = Cause::default();
        if overflowed || toks.len() > CAUSE_MAX {
            c.overflow = true;
            return c;
        }
        if toks.is_empty() {
            return c;
        }
        c.t[..toks.len()].copy_from_slice(toks);
        c.n = toks.len() as u8;
        c
    }
    pub fn tokens(&self) -> &[u64] {
        &self.t[..self.n as usize]
    }
    /// The cause of an op that waits for one token ([`ec_tok`] / [`ec_rd_tok`]).
    pub fn one(tok: u64) -> Cause {
        let mut c = Cause::default();
        c.t[0] = tok;
        c.n = 1;
        c
    }
    /// A prefetch admission refusal (`store::toks::tok_admit`), which needs a data probe before execution.
    pub fn admission(&self) -> bool {
        self.tokens()
            .iter()
            .any(|t| t & 0xff00_0000_0000_0000 == 1 << 56)
    }
    /// Admission refused the first, unleased probe: it must open a lease and re-probe before joining the FIFO.
    pub fn unleased_admission(&self) -> bool {
        self.tokens()
            .iter()
            .any(|t| t & 0xff00_ffff_ffff_ffff == 1 << 56)
    }
    pub fn is_unknown(&self) -> bool {
        self.n == 0
    }
}

/// What the store resolved since the last wake pass.
#[derive(Clone, Copy, Debug, Default)]
pub struct WakeSet {
    /// Something not named by a token changed (or the set overflowed, or the caller doubts): wake every gated op.
    pub all: bool,
    n: u8,
    t: [u64; WAKE_MAX],
}

impl WakeSet {
    /// Nothing woke / everything woke (`const`: borrowed without building a set).
    pub const NONE: WakeSet = WakeSet {
        all: false,
        n: 0,
        t: [0; WAKE_MAX],
    };
    pub const ALL: WakeSet = WakeSet {
        all: true,
        n: 0,
        t: [0; WAKE_MAX],
    };
    pub fn push(&mut self, tok: u64) {
        let n = self.n as usize;
        if self.t[..n].contains(&tok) {
            return;
        }
        if n < WAKE_MAX {
            self.t[n] = tok;
            self.n += 1;
        } else {
            self.all = true;
        }
    }
    pub fn tokens(&self) -> &[u64] {
        &self.t[..self.n as usize]
    }
    /// Add everything `o` woke.
    pub fn merge(&mut self, o: &WakeSet) {
        self.all |= o.all;
        for &t in o.tokens() {
            self.push(t);
        }
    }
    /// Anything woke at all.
    pub fn any(&self) -> bool {
        self.all || self.n > 0
    }
    pub fn clear(&mut self) {
        self.all = false;
        self.n = 0;
    }
    /// Must an op with `c` run again? Unknown causes always do.
    pub fn hits(&self, c: &Cause) -> bool {
        self.all
            || c.is_unknown()
            || c.tokens()
                .iter()
                .any(|t| self.t[..self.n as usize].contains(t))
    }
}

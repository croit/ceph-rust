// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! clay: coupled-layer MSR code over a scalar MDS code (spec ec-clay.md).
//!
//! N = q*t nodes (k data, nu virtual all-zero, m parity), S = q^t planes (sub-chunks) per chunk. Coupled values C are
//! stored; uncoupled values U = pairwise transform (2x2 "pft" code) of companion pairs; every plane of U is an
//! mds codeword. For a GF(2^8) scalar every byte lane of a sub-chunk is an independent codeword; for the jerasure
//! bit-matrix scalars (cauchy_orig / cauchy_good / liber8tion) the codeword unit is a symbol of 8 packet bits instead
//! (spec ec-parity.md 10.2), so the sub-codes are [`Sub::Bit`] region codes and a coefficient is an 8x8 GF(2) packet map.
//! Encode = decode of the m parity nodes (spec 4, 5.2). The mds sub-code is the scalar's (k+nu, m) code: an MDS matrix
//! for jerasure / isa / the bit-matrix techniques, the shingled shec code for shec m >= 3, which is not MDS — then a
//! plane decodes only when the nodes outside the erased set are an information set, and patterns without such a padding
//! are unrecoverable (spec ec-parity.md 9.2). [`ClayCodec::repair`] = single-chunk repair from d helpers' repair planes
//! (spec 6.4); internal use only, MDS scalars only (main primaries never issue sub-chunk reads).

use crate::bitmat::{BitCodec, BitTech};
use crate::gf::{Codec, DecodeError, Kind, mul_acc};
use crate::shec::ShecCodec;
use std::collections::BTreeMap;

/// packetsize of the bit-matrix sub-codes: clay builds them from scratch, so only the default is copied (spec ec-clay.md
/// 1.2), and their chunk layout has w = 8 packets per superblock.
const BITMAT_PS: usize = 2048;

/// Parsed and validated clay profile (spec 1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClayProfile {
    pub k: usize,
    pub m: usize,
    pub d: usize,
    /// `jerasure` | `isa` | `shec`.
    pub scalar: String,
    pub technique: String,
    pub q: usize,
    pub t: usize,
    pub nu: usize,
    /// Sub-chunk count S = q^t (spec ec-clay.md 1.1 step 9, 2).
    ///
    /// There is no fixed cap. Classic computes q^t in an int and overflows for absurd t, so the only bounds are the
    /// arithmetic a chunk can still satisfy (spec ec-parity.md 8): `q^t` and the derived chunk alignment `S * a1`
    /// must be representable in a `usize`, checked in [`ClayProfile::parse`]; a geometry whose own alignment
    /// overflows describes no chunk and stays passive, like classic's unusable pools. Run-time memory is
    /// proportional to the stripe a call processes, never to S: the work area is `2 * nodes * chunk` bytes plus one
    /// sub-chunk scratch and `S` plane-order entries, and `S <= chunk / a1` (a1 >= 32).
    pub s: usize,
    /// pft get_chunk_size(1) (spec 2): 32, or 65536 for the jerasure bit-matrix scalars.
    pub a1: usize,
}

/// missing or empty => default; else the classic integer grammar ([`crate::profile::parse_int`]), non-negative.
fn cnum(map: &BTreeMap<String, String>, key: &str, def: usize) -> Result<usize, String> {
    match crate::profile::int_key(map, key)? {
        None => Ok(def),
        Some(n) => {
            usize::try_from(n).map_err(|_| format!("clay: profile key {key}={n} out of range"))
        }
    }
}

impl ClayProfile {
    pub fn parse(map: &BTreeMap<String, String>) -> Result<ClayProfile, String> {
        let k = cnum(map, "k", 4)?;
        let m = cnum(map, "m", 2)?;
        if k < 2 || m < 1 || k + m > 127 {
            return Err(format!("clay: k={k} m={m} out of range"));
        }
        let d = cnum(map, "d", k + m - 1)?;
        let scalar = match map.get("scalar_mds").map(|s| s.as_str()) {
            None | Some("") => "jerasure",
            Some(s @ ("jerasure" | "isa" | "shec")) => s,
            Some(s) => return Err(format!("clay: scalar_mds {s:?} not supported")),
        };
        let technique = match map.get("technique").map(|s| s.as_str()) {
            None | Some("") if scalar == "shec" => "single",
            None | Some("") => "reed_sol_van",
            Some(t) => t,
        };
        let ok = match scalar {
            "jerasure" => matches!(
                technique,
                "reed_sol_van" | "reed_sol_r6_op" | "cauchy_orig" | "cauchy_good" | "liber8tion"
            ),
            "isa" => matches!(technique, "reed_sol_van" | "cauchy"),
            _ => matches!(technique, "single" | "multiple"),
        };
        if !ok {
            return Err(format!(
                "clay: technique {technique:?} not valid for {scalar}"
            ));
        }
        if d < k + 1 || d > k + m - 1 {
            return Err(format!("clay: d={d} not within [{},{}]", k + 1, k + m - 1));
        }
        let q = d - k + 1;
        let nu = if (k + m) % q == 0 { 0 } else { q - (k + m) % q };
        if k + m + nu > 254 {
            return Err("clay: k+m+nu > 254".into());
        }
        let t = (k + m + nu) / q;
        // S = q^t with no fixed cap: classic computes it in an int and overflows for absurd t, so only an
        // unrepresentable S is refused (overflow -> passive, spec ec-parity.md 8).
        let s = q
            .checked_pow(t as u32)
            .ok_or_else(|| format!("clay: sub-chunk count {q}^{t} overflows"))?;
        // sub-plugin limits on (k+nu, m) and (2, 2) (spec 1.2)
        let kk = k + nu;
        let sub_ok = match (scalar, technique) {
            ("jerasure", "reed_sol_r6_op") => m == 2,
            ("jerasure", "liber8tion") => m == 2 && kk <= 8,
            // isa: Vandermonde bounds k <= 32, cauchy only m (spec ec-parity.md 4)
            ("isa", "reed_sol_van") => kk <= 32 && m <= 32 && kk + m <= 127,
            ("isa", _) => m <= 32 && kk + m <= 127,
            ("shec", _) => kk >= m && kk <= 12 && kk + m <= 20 && m >= 2,
            _ => true,
        };
        if !sub_ok {
            return Err(format!(
                "clay: scalar {scalar} {technique} rejects (k+nu={kk}, m={m})"
            ));
        }
        let a1 = match technique {
            "cauchy_orig" | "cauchy_good" | "liber8tion" => 65536,
            _ => 32,
        };
        // derived bound: a chunk has to be a multiple of the alignment S * a1 (spec ec-parity.md 8), so the
        // alignment itself has to be representable; no other geometry can exist in the pool's chunk space.
        if s.checked_mul(a1).is_none() {
            return Err(format!(
                "clay: chunk alignment {s}*{a1} overflows (S={q}^{t})"
            ));
        }
        Ok(ClayProfile {
            k,
            m,
            d,
            scalar: scalar.to_string(),
            technique: technique.to_string(),
            q,
            t,
            nu,
            s,
            a1,
        })
    }

    /// Chunk sizes must be a multiple of this (S * pft chunk alignment). Fits by [`ClayProfile::parse`]'s check.
    pub fn chunk_align(&self) -> usize {
        self.s * self.a1
    }

    /// Classic `get_chunk_size(width)`: roundup(width, S*k*A1) / k; `None` when the rounded size does not fit a
    /// `usize` (the alignment S*k*A1 of a very tall geometry multiplied by the rounding step).
    pub fn chunk_size(&self, width: usize) -> Option<usize> {
        let stripe_align = self.chunk_align().checked_mul(self.k)?;
        width.div_ceil(stripe_align).checked_mul(self.chunk_align())
    }

    /// GF(2^8) matrix kind of the 2x2 pft sub-code (spec ec-clay.md 1.4); `None` = no codec here (the jerasure
    /// bit-matrix scalars).
    pub fn pft_kind(&self) -> Option<Kind> {
        match (self.scalar.as_str(), self.technique.as_str()) {
            ("jerasure", "reed_sol_van") => Some(Kind::JerVan),
            // shec's pft sub-code is (2, 2) with c = 2, where every shingle row is a full row = jerasure reed_sol_van,
            // independent of m (spec ec-clay.md 1.4)
            ("shec", _) => Some(Kind::JerVan),
            // r6_op m==2 = isa reed_sol_van rows (ec.md 4.3.2)
            ("jerasure", "reed_sol_r6_op") | ("isa", "reed_sol_van") => Some(Kind::IsaVan),
            ("isa", "cauchy") => Some(Kind::IsaCauchy),
            _ => None,
        }
    }

    /// The (k, m) sub-code of the scalar technique (spec ec-clay.md 1.2). No other profile key is copied, so the
    /// bit-matrix techniques get w = 8 and packetsize = [`BITMAT_PS`].
    fn sub(&self, k: usize, m: usize) -> Option<Sub> {
        match (self.scalar.as_str(), self.technique.as_str()) {
            ("jerasure", "reed_sol_van") => {
                Some(Sub::Rs(Kind::JerVan, Codec::try_new(Kind::JerVan, k, m)?))
            }
            ("jerasure", "reed_sol_r6_op") | ("isa", "reed_sol_van") => {
                Some(Sub::Rs(Kind::IsaVan, Codec::try_new(Kind::IsaVan, k, m)?))
            }
            ("isa", "cauchy") => Some(Sub::Rs(
                Kind::IsaCauchy,
                Codec::try_new(Kind::IsaCauchy, k, m)?,
            )),
            // sub-code c = 2 (spec 1.2): m == 2 is the MDS case above, m >= 3 is shingled and not MDS
            ("shec", _) => {
                let single = self.technique == "single";
                Some(Sub::Shec(single, ShecCodec::try_new(k, m, 2, single, 8)?))
            }
            ("jerasure", t @ ("cauchy_orig" | "cauchy_good" | "liber8tion")) => Some(Sub::Bit(
                BitCodec::try_new(BitTech::parse(t)?, k, m, 8, BITMAT_PS)?,
            )),
            _ => None,
        }
    }

    /// The mds sub-code over (k+nu, m) (spec ec-clay.md 1.2): every plane of U is a codeword of it. `None` = no codec
    /// here (shard role only).
    fn mds(&self) -> Option<Sub> {
        self.sub(self.k + self.nu, self.m)
    }

    /// The (2, 2) pft sub-code (spec ec-clay.md 1.2).
    fn pft_code(&self) -> Option<Sub> {
        self.sub(2, 2)
    }

    /// Primary role allowed (spec 0.6): a sub-code we build, and a chunk that splits into whole sub-chunks of the
    /// scalar's alignment (spec 8: chunk % (S * scalar unit) == 0, so every plane region is a whole sub-code chunk).
    pub fn primary_capable(&self, chunk: usize) -> bool {
        self.mds().is_some() && chunk.is_multiple_of(self.chunk_align())
    }
}

/// The linear sub-code of one clay layer (spec ec-clay.md 1.2): the mds code over (k+nu, m) of the plane constraint and
/// the (2, 2) pft code, both built from the profile's scalar technique.
#[derive(Clone, Debug)]
enum Sub {
    /// GF(2^8) byte-lane MDS matrix code (jerasure reed_sol_van / reed_sol_r6_op, isa): every k nodes decode.
    Rs(Kind, Codec),
    /// shingled shec (k+nu, m, c = 2), `single` = technique: not MDS, so a node set may have no decodable
    /// complement (spec ec-parity.md 9.2).
    Shec(bool, ShecCodec),
    /// jerasure bit-matrix region code (cauchy_orig / cauchy_good / liber8tion): the codeword unit is a symbol of 8
    /// packet bits, so a coefficient is an 8x8 GF(2) packet map (spec ec-parity.md 10.2).
    Bit(BitCodec),
}

/// One sub-code coefficient: how a source region contributes to a target region.
#[derive(Clone, Copy, Debug)]
enum Coef {
    /// GF(2^8) byte-lane scalar: `dst ^= c * src` per byte lane.
    Byte(u8),
    /// Bit-matrix packet map: `dst` packet `l` ^= the source packets `x` with bit `x` of `mask[l]` set (spec
    /// ec-parity.md 10.2, superblocks of 8 packets).
    Pkt([u8; 8]),
}

/// Identity of the mds sub-code for the work-area coefficient cache: equal only for one construction and geometry.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum MdsId {
    Rs(Kind, usize, usize),
    Shec(bool, usize, usize),
    Bit(BitTech, usize, usize),
}

impl Sub {
    fn id(&self) -> MdsId {
        match self {
            Sub::Rs(k, c) => MdsId::Rs(*k, c.k(), c.m()),
            Sub::Shec(single, c) => MdsId::Shec(*single, c.k(), c.m()),
            Sub::Bit(c) => MdsId::Bit(c.tech(), c.k(), c.m()),
        }
    }

    /// Coefficients of the nodes `want` over the nodes `have` (a size-k information set); `None` when `have` is
    /// singular (only a non-MDS sub-code has such sets).
    fn coefficients(&self, have: &[usize], want: &[usize]) -> Option<Vec<Coef>> {
        match self {
            Sub::Rs(_, c) => c.decode_matrix(have, want).map(byte_coefs),
            Sub::Shec(_, c) => c.decode_matrix(have, want).map(byte_coefs),
            Sub::Bit(c) => c
                .coef_masks(have, want)
                .map(|v| v.into_iter().map(Coef::Pkt).collect()),
        }
    }

    /// The m x (k+nu) GF(2^8) matrix of the byte-lane sub-codes (constraint checks in tests).
    #[cfg(test)]
    fn matrix(&self) -> Option<&[u8]> {
        match self {
            Sub::Rs(_, c) => Some(c.matrix()),
            Sub::Shec(_, c) => Some(c.matrix()),
            Sub::Bit(_) => None,
        }
    }

    /// Every k nodes decode: the sub-chunk repair math (spec 6.4) relies on it.
    fn is_mds(&self) -> bool {
        match self {
            Sub::Rs(..) => true,
            Sub::Shec(..) => false,
            Sub::Bit(c) => c.is_mds(),
        }
    }
}

fn byte_coefs(v: Vec<u8>) -> Vec<Coef> {
    v.into_iter().map(Coef::Byte).collect()
}

/// `dst ^= coef * src` for one term of a sub-code combination (equal-length regions; `ps` = the packet size of the
/// bit-matrix layout, 0 for the byte-lane sub-codes).
fn acc(dst: &mut [u8], src: &[u8], c: Coef, ps: usize) {
    match c {
        Coef::Byte(c) => mul_acc(dst, src, c),
        // One symbol is bit b of the 8 packets of a superblock; a coefficient maps the source packets onto the target
        // packets (spec ec-parity.md 10.2), so the region op is a packet XOR schedule.
        Coef::Pkt(mask) => {
            let sb = 8 * ps;
            debug_assert!(ps > 0 && dst.len().is_multiple_of(sb), "packet layout");
            let mut off = 0;
            while off < dst.len() {
                for (l, &bits) in mask.iter().enumerate() {
                    if bits == 0 {
                        continue;
                    }
                    let d = &mut dst[off + l * ps..off + (l + 1) * ps];
                    for x in 0..8 {
                        if bits >> x & 1 == 1 {
                            let s = &src[off + x * ps..off + (x + 1) * ps];
                            d.iter_mut().zip(s).for_each(|(a, b)| *a ^= *b);
                        }
                    }
                }
                off += sb;
            }
        }
    }
}

/// The four pft slots of a companion pair: coupled H, coupled L, uncoupled H, uncoupled L (H = larger row x).
const CH: usize = 0;
const CL: usize = 1;
const UH: usize = 2;
const UL: usize = 3;

/// pft coefficients: [known a][known b][wanted] -> (coef of a, coef of b).
type PftTab = [[[(Coef, Coef); 4]; 4]; 4];

#[derive(Clone, Debug)]
pub struct ClayCodec {
    p: ClayProfile,
    /// The mds sub-code of the plane constraint (the scalar's (k+nu, m) code).
    mds: Sub,
    /// pft[a][b][w] = coefficients of slot w over known slots (a, b) (spec ec-clay.md 3.5: any two determine the rest).
    pft: Box<PftTab>,
    /// q^(t-1-y) per column y.
    pw: Vec<usize>,
    /// packetsize of the sub-codes' packet layout, 0 for the byte-lane sub-codes (spec ec-parity.md 10.2).
    ps: usize,
    /// Stripe chunk size when known (pool geometry): regions are processed per chunk.
    chunk: Option<usize>,
}

#[derive(Clone, Copy)]
enum B {
    C,
    U,
}

/// Per-stripe work area: coupled + uncoupled values of every node, one scratch sub-chunk, and the layered-decode
/// scratch (erased flags, sources, coefficients, plane order). One per thread, reused across calls: `encode` runs
/// once per stripe, so a fresh area per call would allocate `2*nodes*chunk` bytes per stripe.
struct Work {
    c: Vec<u8>,
    u: Vec<u8>,
    tmp: Vec<u8>,
    cs: usize,
    sc: usize,
    /// packetsize of the sub-codes' packet layout (0 = byte-lane coefficients).
    ps: usize,
    /// Nodes with erased C values (layered) / raw chunks already stored (decode `known`, sized k+m there).
    in_e: Vec<bool>,
    /// Source nodes of the mds step, ascending.
    have: Vec<usize>,
    /// Raw nodes the mds step rebuilds (the `e` argument, kept for reuse).
    e: Vec<usize>,
    /// Erased nodes of the current pattern (input of the padding search), its parity-node candidates and its
    /// combination cursor.
    lost: Vec<usize>,
    cand: Vec<usize>,
    idx: Vec<usize>,
    /// mds coefficients: `have.len()` per rebuilt node, row major.
    coef: Vec<Coef>,
    /// Codec/geometry of `coef` and the sources/targets it was built from.
    coef_id: Option<MdsId>,
    coef_have: Vec<usize>,
    coef_e: Vec<usize>,
    /// Per-plane count of rebuilt companion pairs, and the node columns the rebuild spans.
    ord: Vec<usize>,
    cols: Vec<usize>,
    /// Terms of one mds/pft step (sources may alias the destination).
    terms: Vec<(B, usize, usize, Coef)>,
}

impl Work {
    fn new() -> Work {
        Work {
            c: Vec::new(),
            u: Vec::new(),
            tmp: Vec::new(),
            cs: 0,
            sc: 0,
            ps: 0,
            in_e: Vec::new(),
            have: Vec::new(),
            e: Vec::new(),
            lost: Vec::new(),
            cand: Vec::new(),
            idx: Vec::new(),
            coef: Vec::new(),
            coef_id: None,
            coef_have: Vec::new(),
            coef_e: Vec::new(),
            ord: Vec::new(),
            cols: Vec::new(),
            terms: Vec::new(),
        }
    }

    /// Size for a codeword of `nodes` chunks of `cs` bytes (`sc` = bytes per sub-chunk, `ps` = packetsize of the
    /// sub-code's packet layout); zeroed, like a fresh area.
    fn fit(&mut self, nodes: usize, cs: usize, sc: usize, ps: usize) {
        if (self.cs, self.sc) != (cs, sc) || self.c.len() != nodes * cs {
            self.c = vec![0; nodes * cs];
            self.u = vec![0; nodes * cs];
            self.tmp = vec![0; sc];
            self.cs = cs;
            self.sc = sc;
            self.coef_id = None;
        }
        self.ps = ps;
        self.c.fill(0);
        self.u.fill(0);
    }

    fn at(&self, b: B, n: usize, z: usize) -> &[u8] {
        let o = n * self.cs + z * self.sc;
        match b {
            B::C => &self.c[o..o + self.sc],
            B::U => &self.u[o..o + self.sc],
        }
    }
    /// dst = sum coef * src (through the scratch: sources may alias the destination's buffer).
    fn set(&mut self, dst: (B, usize, usize), terms: &[(B, usize, usize, Coef)]) {
        let mut tmp = std::mem::take(&mut self.tmp);
        let ps = self.ps;
        tmp.fill(0);
        for &(b, n, z, c) in terms {
            acc(&mut tmp, self.at(b, n, z), c, ps);
        }
        let o = dst.1 * self.cs + dst.2 * self.sc;
        match dst.0 {
            B::C => self.c[o..o + self.sc].copy_from_slice(&tmp),
            B::U => self.u[o..o + self.sc].copy_from_slice(&tmp),
        }
        self.tmp = tmp;
    }

    /// mds coefficients of [`Work::e`] over [`Work::have`], computed once per codec and node set. `None` inside the
    /// error when the source set is not an information set (a non-MDS sub-code, spec ec-parity.md 9.2).
    fn prepare(&mut self, mds: &Sub, id: MdsId) -> Result<(), DecodeError> {
        if self.coef_id != Some(id) || self.coef_e != self.e || self.coef_have != self.have {
            let coef = mds
                .coefficients(&self.have, &self.e)
                .ok_or(DecodeError::Unrecoverable)?;
            self.coef = coef;
            self.coef_have.clear();
            self.coef_have.extend_from_slice(&self.have);
            self.coef_e.clear();
            self.coef_e.extend_from_slice(&self.e);
            self.coef_id = Some(id);
        }
        Ok(())
    }
}

thread_local! {
    static WORK: std::cell::RefCell<Work> = std::cell::RefCell::new(Work::new());
}

/// Run `f` with this thread's work area (one per thread: no lock, no sharing).
fn with_work<T>(f: impl FnOnce(&mut Work) -> T) -> T {
    WORK.with_borrow_mut(f)
}

impl ClayCodec {
    /// `None` for a sub-code we do not build (a bit-matrix technique whose (k+nu, m) or (2, 2) geometry the sub-plugin
    /// rejects there; the profile's own range checks let those pools fall back to the shard role).
    pub fn new(p: &ClayProfile) -> Option<ClayCodec> {
        let mds = p.mds()?;
        let pft_code = p.pft_code()?;
        let mut pft = Box::new([[[(Coef::Byte(0), Coef::Byte(0)); 4]; 4]; 4]);
        for a in 0..4 {
            for b in 0..4 {
                if a == b {
                    continue;
                }
                for w in 0..4 {
                    // value_w = g[w] . basis over the sub-code's coefficients (spec ec-clay.md 3.5: any two of the four
                    // slots determine the other two)
                    let c = pft_code.coefficients(&[a, b], &[w])?;
                    pft[a][b][w] = (c[0], c[1]);
                }
            }
        }
        let pw = (0..p.t).map(|y| p.q.pow((p.t - 1 - y) as u32)).collect();
        let ps = if matches!(&mds, Sub::Bit(_)) {
            BITMAT_PS
        } else {
            0
        };
        Some(ClayCodec {
            p: p.clone(),
            mds,
            pft,
            pw,
            ps,
            chunk: None,
        })
    }

    /// Identity of the mds sub-code for the work-area coefficient cache.
    fn mds_id(&self) -> MdsId {
        self.mds.id()
    }

    pub fn profile(&self) -> &ClayProfile {
        &self.p
    }
    pub fn k(&self) -> usize {
        self.p.k
    }
    pub fn m(&self) -> usize {
        self.p.m
    }
    pub fn sub_chunk_count(&self) -> usize {
        self.p.s
    }
    /// Lengths must be multiples of this ([`ClayProfile::chunk_align`]).
    pub fn unit(&self) -> usize {
        self.p.chunk_align()
    }
    /// Fix the stripe chunk size: encode/decode then work per chunk on multi-stripe regions.
    pub fn set_chunk(&mut self, chunk: usize) {
        self.chunk = Some(chunk);
    }

    fn nodes(&self) -> usize {
        self.p.q * self.p.t
    }
    fn node_of(&self, raw: usize) -> usize {
        if raw < self.p.k { raw } else { raw + self.p.nu }
    }
    fn raw_of(&self, n: usize) -> Option<usize> {
        if n < self.p.k {
            Some(n)
        } else if n < self.p.k + self.p.nu {
            None
        } else {
            Some(n - self.p.nu)
        }
    }
    fn digit(&self, z: usize, y: usize) -> usize {
        (z / self.pw[y]) % self.p.q
    }
    /// Companion of non-dot node n at plane z: (partner node, partner plane).
    fn partner(&self, n: usize, z: usize) -> (usize, usize) {
        let (x, y) = (n % self.p.q, n / self.p.q);
        let zy = self.digit(z, y);
        (y * self.p.q + zy, z + x * self.pw[y] - zy * self.pw[y])
    }

    /// Solve pair slots: `known` = two (slot, buffer) of the pair (n,zn)~(p,zp), set slot `want`.
    fn pft(
        &self,
        w: &mut Work,
        a: (usize, usize),
        b: (usize, usize),
        known: [usize; 2],
        want: usize,
    ) {
        let q = self.p.q;
        let (h, l) = if a.0 % q > b.0 % q { (a, b) } else { (b, a) };
        let loc = |s: usize| match s {
            CH => (B::C, h.0, h.1),
            CL => (B::C, l.0, l.1),
            UH => (B::U, h.0, h.1),
            _ => (B::U, l.0, l.1),
        };
        let (ca, cb) = self.pft[known[0]][known[1]][want];
        let (ka, kb) = (loc(known[0]), loc(known[1]));
        w.set(loc(want), &[(ka.0, ka.1, ka.2, ca), (kb.0, kb.1, kb.2, cb)]);
    }

    /// Slot names of node n / its partner p.
    fn slots(&self, n: usize, p: usize) -> (usize, usize, usize, usize) {
        let q = self.p.q;
        if n % q > p % q {
            (CH, CL, UH, UL)
        } else {
            (CL, CH, UL, UH)
        }
    }

    /// mds step of plane z: U of `e` from U of `have` (coefficients `coef`, |e| x |have|).
    fn mds_plane(&self, w: &mut Work, z: usize, have: &[usize], e: &[usize], coef: &[Coef]) {
        let kk = have.len();
        let mut terms = std::mem::take(&mut w.terms);
        for (i, &en) in e.iter().enumerate() {
            terms.clear();
            terms.extend(
                have.iter()
                    .enumerate()
                    .map(|(j, &h)| (B::U, h, z, coef[i * kk + j])),
            );
            w.set((B::U, en, z), &terms);
        }
        w.terms = terms;
    }

    /// decode_layered (spec 5.2): recover C of the nodes in [`Work::e`] (sorted, |e| == m, no virtual node). The mds
    /// step decodes each plane from the nodes outside `e` (the information set of the sub-code).
    fn layered(&self, w: &mut Work) -> Result<(), DecodeError> {
        let (q, t, s, n) = (self.p.q, self.p.t, self.p.s, self.nodes());
        let kk = self.p.k + self.p.nu;
        w.in_e.clear();
        w.in_e.resize(n, false);
        for i in 0..w.e.len() {
            w.in_e[w.e[i]] = true;
        }
        w.have.clear();
        for x in 0..n {
            if !w.in_e[x] {
                w.have.push(x);
                if w.have.len() == kk {
                    break;
                }
            }
        }
        w.prepare(&self.mds, self.mds_id())?;
        // take the reusable vectors out: the algorithm needs the work area mutably and these by reference
        let e = std::mem::take(&mut w.e);
        let in_e = std::mem::take(&mut w.in_e);
        let have = std::mem::take(&mut w.have);
        let coef = std::mem::take(&mut w.coef);
        let mut ord = std::mem::take(&mut w.ord);
        let mut cols = std::mem::take(&mut w.cols);
        ord.clear();
        ord.extend((0..s).map(|z| e.iter().filter(|&&x| self.digit(z, x / q) == x % q).count()));
        cols.clear();
        cols.extend(e.iter().map(|x| x / q));
        cols.dedup();
        let maxs = cols.len();
        for o in 0..=maxs {
            for z in (0..s).filter(|z| ord[*z] == o) {
                for x in 0..q {
                    for y in 0..t {
                        let nd = y * q + x;
                        if in_e[nd] {
                            continue;
                        }
                        let zy = self.digit(z, y);
                        if zy == x {
                            w.set((B::U, nd, z), &[(B::C, nd, z, Coef::Byte(1))]);
                            continue;
                        }
                        let (p, zp) = self.partner(nd, z);
                        if zy < x || in_e[p] {
                            let (sc, sp, su, sup) = self.slots(nd, p);
                            self.pft(w, (nd, z), (p, zp), [sc, sp], su);
                            self.pft(w, (nd, z), (p, zp), [sc, sp], sup);
                        }
                    }
                }
                self.mds_plane(w, z, &have, &e, &coef);
            }
            for z in (0..s).filter(|z| ord[*z] == o) {
                for &nd in &e {
                    let (x, y) = (nd % q, nd / q);
                    let zy = self.digit(z, y);
                    if zy == x {
                        w.set((B::C, nd, z), &[(B::U, nd, z, Coef::Byte(1))]);
                        continue;
                    }
                    let (p, zp) = self.partner(nd, z);
                    let (sc, sp, su, sup) = self.slots(nd, p);
                    if !in_e[p] {
                        self.pft(w, (nd, z), (p, zp), [sp, su], sc);
                    } else if zy < x {
                        self.pft(w, (nd, z), (p, zp), [su, sup], sc);
                        self.pft(w, (nd, z), (p, zp), [su, sup], sp);
                    }
                }
            }
        }
        w.e = e;
        w.in_e = in_e;
        w.have = have;
        w.coef = coef;
        w.ord = ord;
        w.cols = cols;
        Ok(())
    }

    /// A stripe region: whole sub-chunks and, for the bit-matrix sub-codes, sub-chunks that are whole superblocks (8
    /// packets of the sub-code's packetsize, spec ec-parity.md 10.2). The byte-lane sub-codes take any sub-chunk length.
    fn region_ok(&self, cs: usize) -> bool {
        cs != 0
            && cs.is_multiple_of(self.p.s)
            && (self.ps == 0 || (cs / self.p.s).is_multiple_of(8 * self.ps))
    }

    /// Codeword length: the set chunk (len must be a multiple, else 0 = invalid), or the whole region.
    fn stripe_len(&self, len: usize) -> usize {
        match self.chunk {
            Some(c) if c > 0 && len.is_multiple_of(c) => c,
            Some(_) => 0,
            None => len,
        }
    }

    /// parity[r] of the k data chunks; equal lengths of whole sub-chunks ([`region_ok`](Self::region_ok)), per chunk
    /// when [`set_chunk`](Self::set_chunk) is set.
    pub fn encode(&self, data: &[&[u8]], parity: &mut [&mut [u8]]) {
        let (k, m) = (self.p.k, self.p.m);
        assert_eq!(data.len(), k);
        assert_eq!(parity.len(), m);
        let len = data.first().map_or(0, |d| d.len());
        let cs = self.stripe_len(len);
        if len == 0 {
            return;
        }
        assert!(
            self.region_ok(cs),
            "clay region not a multiple of the chunk / sub-chunk / superblock"
        );
        with_work(|w| {
            w.fit(self.nodes(), cs, cs / self.p.s, self.ps);
            w.e.clear();
            w.e.extend(k + self.p.nu..self.nodes());
            for off in (0..len).step_by(cs) {
                for (i, d) in data.iter().enumerate() {
                    w.c[i * cs..(i + 1) * cs].copy_from_slice(&d[off..off + cs]);
                }
                self.layered(w).expect("clay encode matrix");
                for (j, p) in parity.iter_mut().enumerate() {
                    let nd = k + self.p.nu + j;
                    p[off..off + cs].copy_from_slice(&w.c[nd * cs..(nd + 1) * cs]);
                }
            }
        })
    }

    /// Rebuild raw chunks `want` from surviving `have` (any >= k distinct; at most m missing); regions as
    /// [`encode`](Self::encode).
    pub fn decode_into(
        &self,
        have: &[(usize, &[u8])],
        want: &[usize],
        out: &mut [&mut [u8]],
    ) -> Result<(), DecodeError> {
        let (k, m, n) = (self.p.k, self.p.m, self.nodes());
        if out.len() != want.len() || have.is_empty() {
            return Err(DecodeError::Unrecoverable);
        }
        let len = have[0].1.len();
        if have.iter().any(|h| h.1.len() != len) || out.iter().any(|o| o.len() != len) {
            return Err(DecodeError::BadLen);
        }
        for (r, _) in have {
            if *r >= k + m {
                return Err(DecodeError::Unrecoverable);
            }
        }
        if want.iter().any(|r| *r >= k + m) {
            return Err(DecodeError::Unrecoverable);
        }
        let cs = self.stripe_len(len);
        if len == 0 {
            return Ok(());
        }
        if !self.region_ok(cs) {
            return Err(DecodeError::BadLen);
        }
        with_work(|w| {
            w.fit(n, cs, cs / self.p.s, self.ps);
            // unread raw chunks -> nodes, padded to m with parity nodes (spec 5.2 step 1). A non-MDS mds sub-code
            // needs a padding whose nodes outside `e` are an information set (spec ec-parity.md 9.2).
            w.lost.clear();
            for r in 0..k + m {
                if !have.iter().any(|(h, _)| *h == r) {
                    w.lost.push(self.node_of(r));
                }
            }
            if w.lost.len() > m {
                return Err(DecodeError::Unrecoverable);
            }
            self.padded(w).ok_or(DecodeError::Unrecoverable)?;
            for off in (0..len).step_by(cs) {
                for (r, b) in have {
                    let nd = self.node_of(*r);
                    w.c[nd * cs..(nd + 1) * cs].copy_from_slice(&b[off..off + cs]);
                }
                self.layered(w)?;
                for (i, r) in want.iter().enumerate() {
                    let nd = self.node_of(*r);
                    out[i][off..off + cs].copy_from_slice(&w.c[nd * cs..(nd + 1) * cs]);
                }
            }
            Ok(())
        })
    }

    /// Erased nodes [`Work::lost`] padded to m with parity nodes that keep every plane decodable, into [`Work::e`]
    /// (spec 5.2 step 1, ec-parity.md 9.2). Ascending parity-node combinations, so an MDS sub-code keeps classic's
    /// ascending padding (no plane check: every k nodes decode); a non-MDS one gets the first padding whose complement
    /// is an information set. `None` when no padding decodes: the lane has no solution (`EIO`, never garbage).
    fn padded(&self, w: &mut Work) -> Option<()> {
        let (m, kk, n) = (self.p.m, self.p.k + self.p.nu, self.nodes());
        let need = m.checked_sub(w.lost.len())?;
        let mds = self.mds.is_mds();
        w.e.clear();
        w.e.extend_from_slice(&w.lost);
        w.cand.clear();
        w.cand.extend((kk..n).filter(|x| !w.e.contains(x)));
        if w.cand.len() < need {
            return None;
        }
        w.idx.clear();
        w.idx.extend(0..need);
        loop {
            w.e.clear();
            w.e.extend_from_slice(&w.lost);
            w.e.extend(w.idx.iter().map(|&i| w.cand[i]));
            w.e.sort_unstable();
            debug_assert!(w.e.len() == m && w.lost.iter().all(|n| w.e.contains(n)));
            if mds || self.planes_decode(w) {
                return Some(());
            }
            // next combination in ascending order
            let next = (0..need)
                .rev()
                .find(|&i| w.idx[i] < w.cand.len() - need + i);
            let i = next?;
            w.idx[i] += 1;
            for j in i + 1..need {
                w.idx[j] = w.idx[j - 1] + 1;
            }
        }
    }

    /// The nodes outside [`Work::e`] are an information set of the mds sub-code: every plane of the lane decodes
    /// (spec 5.2). Pattern dependent for a non-MDS sub-code (spec ec-parity.md 9.2). Leaves the coefficient cache set
    /// for the decode itself.
    fn planes_decode(&self, w: &mut Work) -> bool {
        w.have.clear();
        for x in 0..self.nodes() {
            if !w.e.contains(&x) {
                w.have.push(x);
            }
        }
        w.prepare(&self.mds, self.mds_id()).is_ok()
    }

    /// Read plan (minimum_to_decode, spec 6.2): `want` if all available, else the first k available ascending. A
    /// non-MDS mds sub-code can leave that set undecodable while other survivors still solve the lane, so the plan then
    /// grows to every available chunk and the padding search of [`padded`](Self::padded) decides (spec ec-parity.md
    /// 9.2); no decodable set at all -> `None` (`EIO`).
    pub fn read_set(&self, want: &[usize], avail: &[usize]) -> Option<Vec<usize>> {
        if want.iter().all(|r| avail.contains(r)) {
            return Some(want.to_vec());
        }
        let mut a: Vec<usize> = avail
            .iter()
            .copied()
            .filter(|r| *r < self.p.k + self.p.m)
            .collect();
        a.sort_unstable();
        a.dedup();
        if a.len() < self.p.k {
            return None;
        }
        let mut first = a.clone();
        first.truncate(self.p.k);
        if with_work(|w| self.plan_decodes(w, &first)) {
            return Some(first);
        }
        (a.len() > self.p.k && with_work(|w| self.plan_decodes(w, &a))).then_some(a)
    }

    /// Can the raw chunks `read` rebuild every unread chunk (the decode of that plan solves)?
    fn plan_decodes(&self, w: &mut Work, read: &[usize]) -> bool {
        w.lost.clear();
        for r in 0..self.p.k + self.p.m {
            if !read.contains(&r) {
                w.lost.push(self.node_of(r));
            }
        }
        w.lost.len() <= self.p.m && self.padded(w).is_some()
    }

    // ---- repair path (spec 6; internal, default-off) ----------------------------------------------------------

    /// Squid `is_repair` (spec 6.1, incl. the virtual-node-to-data-id quirk of step 3).
    pub fn is_repair(&self, want: &[usize], avail: &[usize]) -> bool {
        if want.iter().all(|r| avail.contains(r)) || want.len() != 1 {
            return false;
        }
        let (q, k, nu) = (self.p.q, self.p.k, self.p.nu);
        let i = want[0];
        let l = self.node_of(i);
        for x in 0..q {
            let c = (l / q) * q + x;
            let id = if c < k { c } else { c - nu };
            if id != i && !avail.contains(&id) {
                return false;
            }
        }
        avail.len() >= self.p.d
    }

    /// Sub-chunks a helper reads to repair `want` (spec 6.1, ids divided by q literally).
    pub fn repair_sub_chunk_count(&self, want: &[usize]) -> usize {
        let q = self.p.q;
        let prod: usize = (0..self.p.t)
            .map(|y| q - want.iter().filter(|r| *r / q == y).count().min(q))
            .product();
        self.p.s - prod
    }

    /// Repair planes of lost raw chunk `lost` as (first, count) ranges, ascending (spec 6.1).
    pub fn repair_subchunks(&self, lost: usize) -> Vec<(usize, usize)> {
        let l = self.node_of(lost);
        let (xl, yl) = (l % self.p.q, l / self.p.q);
        let seq = self.pw[yl];
        let num = self.p.q.pow(yl as u32);
        (0..num)
            .map(|j| (xl * seq + j * self.p.q * seq, seq))
            .collect()
    }

    /// minimum_to_repair (spec 6.2): d helper raw ids (column-mates first, then ascending `avail`); `None` when
    /// `is_repair` is false or the mds sub-code is not MDS: the 6.4 math decodes every plane from any k of its nodes,
    /// which a shingled shec sub-code does not guarantee (the caller then reads and decodes whole chunks).
    pub fn minimum_to_repair(&self, lost: usize, avail: &[usize]) -> Option<Vec<usize>> {
        if !self.mds.is_mds() || !self.is_repair(&[lost], avail) {
            return None;
        }
        let (q, l) = (self.p.q, self.node_of(lost));
        let mut out: Vec<usize> = (0..q)
            .filter(|x| *x != l % q)
            .filter_map(|x| self.raw_of((l / q) * q + x))
            .collect();
        let mut a = avail.to_vec();
        a.sort_unstable();
        for r in a {
            if out.len() >= self.p.d {
                break;
            }
            if !out.contains(&r) && r != lost {
                out.push(r);
            }
        }
        (out.len() == self.p.d).then_some(out)
    }

    /// Repair raw chunk `lost` into `out` from helpers `(raw, bytes)`: each helper's values on the repair planes in
    /// ascending plane order (len = out.len() / q, per stripe when the chunk is set). Every real column-mate of the
    /// lost chunk must be a helper; real nodes neither lost nor helpers are aloof (spec 6.4).
    pub fn repair(
        &self,
        lost: usize,
        helpers: &[(usize, &[u8])],
        out: &mut [u8],
    ) -> Result<(), DecodeError> {
        with_work(|w| self.repair_work(w, lost, helpers, out))
    }

    fn repair_work(
        &self,
        w: &mut Work,
        lost: usize,
        helpers: &[(usize, &[u8])],
        out: &mut [u8],
    ) -> Result<(), DecodeError> {
        let (k, m, q, t, s, n) = (
            self.p.k,
            self.p.m,
            self.p.q,
            self.p.t,
            self.p.s,
            self.nodes(),
        );
        if lost >= k + m {
            return Err(DecodeError::Unrecoverable);
        }
        let len = out.len();
        let cs = self.stripe_len(len);
        if len == 0 {
            return Ok(());
        }
        if !self.region_ok(cs) {
            return Err(DecodeError::BadLen);
        }
        let sc = cs / s;
        let hl = cs / q;
        if helpers.iter().any(|h| h.1.len() != len / q) {
            return Err(DecodeError::BadLen);
        }
        let l = self.node_of(lost);
        let (xl, yl) = (l % q, l / q);
        let mut is_helper = vec![false; n];
        for (r, _) in helpers {
            if *r >= k + m || *r == lost {
                return Err(DecodeError::Unrecoverable);
            }
            is_helper[self.node_of(*r)] = true;
        }
        let real = |x: usize| self.raw_of(x).is_some();
        // column-mates must be helpers
        if (0..q).any(|x| {
            let c = yl * q + x;
            c != l && real(c) && !is_helper[c]
        }) {
            return Err(DecodeError::Unrecoverable);
        }
        let aloof: Vec<usize> = (0..n)
            .filter(|&x| real(x) && x != l && !is_helper[x] && x / q != yl)
            .collect();
        let mut in_e = vec![false; n];
        let mut in_a = vec![false; n];
        (0..q).for_each(|x| in_e[yl * q + x] = true);
        aloof.iter().for_each(|&x| {
            in_e[x] = true;
            in_a[x] = true
        });
        let mut e = std::mem::take(&mut w.e);
        e.clear();
        e.extend((0..n).filter(|x| in_e[*x]));
        if e.len() > m {
            w.e = e;
            return Err(DecodeError::Unrecoverable);
        }
        let mut have = std::mem::take(&mut w.have);
        have.clear();
        have.extend((0..n).filter(|x| !in_e[*x]).take(k + self.p.nu));
        w.e = e;
        w.have = have;
        w.fit(n, cs, sc, self.ps);
        w.prepare(&self.mds, self.mds_id())?;
        let coef = std::mem::take(&mut w.coef);
        let e = std::mem::take(&mut w.e);
        let have = std::mem::take(&mut w.have);
        let rp: Vec<usize> = (0..s).filter(|z| self.digit(*z, yl) == xl).collect();
        let ord: Vec<usize> = (0..s)
            .map(|z| {
                (0..n)
                    .filter(|&x| (x == l || in_a[x]) && self.digit(z, x / q) == x % q)
                    .count()
            })
            .collect();
        let maxo = rp.iter().map(|z| ord[*z]).max().unwrap_or(0);
        for (st, off) in (0..len).step_by(cs).enumerate() {
            w.c.fill(0);
            for (r, b) in helpers {
                let nd = self.node_of(*r);
                let src = &b[st * hl..(st + 1) * hl];
                for (i, z) in rp.iter().enumerate() {
                    let o = nd * cs + z * sc;
                    w.c[o..o + sc].copy_from_slice(&src[i * sc..(i + 1) * sc]);
                }
            }
            // every order present (classic stops at the first empty order, U-CL4: not copied)
            for o in 1..=maxo {
                for &z in rp.iter().filter(|z| ord[**z] == o) {
                    for y in 0..t {
                        for x in 0..q {
                            let nd = y * q + x;
                            if in_e[nd] {
                                continue;
                            }
                            let zy = self.digit(z, y);
                            if zy == x {
                                w.set((B::U, nd, z), &[(B::C, nd, z, Coef::Byte(1))]);
                                continue;
                            }
                            let (p, zp) = self.partner(nd, z);
                            let (sc_, sp, su, sup) = self.slots(nd, p);
                            if in_a[p] {
                                self.pft(w, (nd, z), (p, zp), [sc_, sup], su);
                            } else {
                                self.pft(w, (nd, z), (p, zp), [sc_, sp], su);
                            }
                        }
                    }
                    self.mds_plane(w, z, &have, &e, &coef);
                    for &nd in e.iter().filter(|x| !in_a[**x]) {
                        if nd == l {
                            w.set((B::C, l, z), &[(B::U, l, z, Coef::Byte(1))]);
                            continue;
                        }
                        // column-mate: its partner at z is L at plane z' (non-repair plane of L)
                        let (p, zp) = self.partner(nd, z);
                        debug_assert_eq!(p, l);
                        let (sc_, sp, su, _) = self.slots(nd, p);
                        self.pft(w, (nd, z), (p, zp), [sc_, su], sp);
                    }
                }
            }
            out[off..off + cs].copy_from_slice(&w.c[l * cs..(l + 1) * cs]);
        }
        w.e = e;
        w.have = have;
        w.coef = coef;
        Ok(())
    }
}

#[cfg(test)]
mod tests;

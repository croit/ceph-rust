// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Dedup linking op payloads (doc/spec/dedup-linking.md 1, 5): indata of DEDUP and UNREF, the outdata of DEDUP and the
//! value of a link's system attr `dedup_link`. All structs are versioned v1 / compat 1; decoders skip unknown trailing
//! fields.

use denc::{BufMut, Decode, Decoder, Encode, Encoder, Result};
pub use messages::RecordRef;

/// Fixed maximum linkable object size (64 MiB), shared by collection and linking.
/// Ingress is `max(osd_memory_target / 16, 256 MiB)`, split into two pools of at least 128 MiB.
/// Master creation uses the whole PROBE data in one WRITEFULL txn / repop and bypasses the 90 MiB
/// client write check: a 128 MiB maximum object could exceed a pool once encoded.
/// 64 MiB <= 90 MiB < 128 MiB leaves message overhead for every single-txn master creation and promote.
/// This is a format policy, not a configuration option.
pub const DEDUP_MAX_OBJECT: u64 = 64 << 20;

/// One source object of a DEDUP request: the recording OSD and the record's incarnation, onode id and raw object hash.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DedupSource {
    pub osd: i32,
    pub incarnation: u64,
    pub onode_id: u64,
    pub hash: u32,
}

/// DEDUP indata: the user pool, the digest (with its algorithm) of the master object and the sources to link to it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DedupReq {
    pub user_pool: i64,
    pub alg: u8,
    pub digest: Vec<u8>,
    pub sources: Vec<DedupSource>,
}

impl Encode for DedupReq {
    fn encode<B: BufMut>(&self, e: &mut Encoder<B>) -> Result<()> {
        e.versioned(1, 1, |e| {
            e.i64(self.user_pool)?;
            e.u8(self.alg)?;
            e.bytes(&self.digest)?;
            e.u32(self.sources.len() as u32)?;
            for s in &self.sources {
                e.i32(s.osd)?;
                e.u64(s.incarnation)?;
                e.u64(s.onode_id)?;
                e.u32(s.hash)?;
            }
            Ok(())
        })
    }
}

impl<'a> Decode<'a> for DedupReq {
    fn decode(d: &mut Decoder<'a>) -> Result<Self> {
        d.versioned(1, |d, _| {
            let user_pool = d.i64()?;
            let alg = d.u8()?;
            let digest = d.bytes()?.to_vec();
            let n = d.u32()? as usize;
            let mut sources = Vec::with_capacity(n.min(1 << 16));
            for _ in 0..n {
                sources.push(DedupSource {
                    osd: d.i32()?,
                    incarnation: d.u64()?,
                    onode_id: d.u64()?,
                    hash: d.u32()?,
                });
            }
            Ok(DedupReq {
                user_pool,
                alg,
                digest,
                sources,
            })
        })
    }
}

/// `SourceResult::result`: the source is linked to the master.
pub const DEDUP_LINKED: u8 = 0;
/// The record is gone or its data state changed.
pub const DEDUP_STALE: u8 = 1;
/// The only source of its digest: nothing to link.
pub const DEDUP_SINGLE: u8 = 2;
/// The master cannot take more links.
pub const DEDUP_FULL: u8 = 3;
/// The entry was refused; `reason` is a negative errno.
pub const DEDUP_REFUSED: u8 = 4;
/// The link is recorded on the master but not yet confirmed by the source.
pub const DEDUP_PENDING: u8 = 5;

/// Name of a per-source result code (`DEDUP_*`); unknown codes as `result<code>`.
pub fn result_name(code: u8) -> String {
    match code {
        DEDUP_LINKED => "linked".into(),
        DEDUP_STALE => "stale".into(),
        DEDUP_SINGLE => "single".into(),
        DEDUP_FULL => "full".into(),
        DEDUP_REFUSED => "refused".into(),
        DEDUP_PENDING => "pending".into(),
        c => format!("result{c}"),
    }
}

/// Outcome of one source of a DEDUP request (`result` = `DEDUP_*`, `reason` = negative errno for `DEDUP_REFUSED`, else 0).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SourceResult {
    pub result: u8,
    pub reason: i32,
}

/// DEDUP outdata: one result per source, in source order.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DedupResult {
    pub results: Vec<SourceResult>,
}

impl Encode for DedupResult {
    fn encode<B: BufMut>(&self, e: &mut Encoder<B>) -> Result<()> {
        e.versioned(1, 1, |e| {
            e.u32(self.results.len() as u32)?;
            for r in &self.results {
                e.u8(r.result)?;
                e.i32(r.reason)?;
            }
            Ok(())
        })
    }
}

impl<'a> Decode<'a> for DedupResult {
    fn decode(d: &mut Decoder<'a>) -> Result<Self> {
        d.versioned(1, |d, _| {
            let n = d.u32()? as usize;
            let mut results = Vec::with_capacity(n.min(1 << 16));
            for _ in 0..n {
                results.push(SourceResult {
                    result: d.u8()?,
                    reason: d.i32()?,
                });
            }
            Ok(DedupResult { results })
        })
    }
}

/// `LINK_HELD` indata: link `link_id` of incarnation `incarnation` of a master in `tier_pool`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LinkHeldReq {
    pub tier_pool: i64,
    pub alg: u8,
    pub digest: Vec<u8>,
    pub incarnation: u64,
    pub link_id: u64,
}

impl Encode for LinkHeldReq {
    fn encode<B: BufMut>(&self, e: &mut Encoder<B>) -> Result<()> {
        e.versioned(1, 1, |e| {
            e.i64(self.tier_pool)?;
            e.u8(self.alg)?;
            e.bytes(&self.digest)?;
            e.u64(self.incarnation)?;
            e.u64(self.link_id)
        })
    }
}

impl<'a> Decode<'a> for LinkHeldReq {
    fn decode(d: &mut Decoder<'a>) -> Result<Self> {
        d.versioned(1, |d, _| {
            Ok(LinkHeldReq {
                tier_pool: d.i64()?,
                alg: d.u8()?,
                digest: d.bytes()?.to_vec(),
                incarnation: d.u64()?,
                link_id: d.u64()?,
            })
        })
    }
}

/// UNREF indata: drops link `link_id` of master incarnation `incarnation`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct UnrefReq {
    pub incarnation: u64,
    pub link_id: u64,
}

impl Encode for UnrefReq {
    fn encode<B: BufMut>(&self, e: &mut Encoder<B>) -> Result<()> {
        e.versioned(1, 1, |e| {
            e.u64(self.incarnation)?;
            e.u64(self.link_id)
        })
    }
}

impl<'a> Decode<'a> for UnrefReq {
    fn decode(d: &mut Decoder<'a>) -> Result<Self> {
        d.versioned(1, |d, _| {
            Ok(UnrefReq {
                incarnation: d.u64()?,
                link_id: d.u64()?,
            })
        })
    }
}

/// `DEDUP_VERIFY` indata: the page of link keys after `after` (empty = from the first key).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VerifyIn {
    pub after: Vec<u8>,
}

impl Encode for VerifyIn {
    fn encode<B: BufMut>(&self, e: &mut Encoder<B>) -> Result<()> {
        e.versioned(1, 1, |e| e.bytes(&self.after))
    }
}

impl<'a> Decode<'a> for VerifyIn {
    fn decode(d: &mut Decoder<'a>) -> Result<Self> {
        d.versioned(1, |d, _| {
            Ok(VerifyIn {
                after: d.bytes()?.to_vec(),
            })
        })
    }
}

/// Link keys one `DEDUP_VERIFY` page reads at most.
pub const VERIFY_PAGE: usize = 1024;

/// `DEDUP_VERIFY` outdata: the master's attrs and one page of its link keys (doc/spec/dedup-linking.md 12.4).
/// `inc == 0`: the object is no master (nothing else is set).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct VerifyOut {
    pub broken: bool,
    pub inc: u64,
    pub size: u64,
    /// The attrs `dedup_next` / `dedup_count` and the ids of `dedup_pend` (empty without the attr).
    pub next: u64,
    pub count: u64,
    pub pend_attr: Vec<u64>,
    /// Keys of this page, the ids of those in state pending, and the keys that are no link id (not 8 bytes) or whose
    /// value does not decode.
    pub keys: u32,
    pub pending: Vec<u64>,
    pub bad_keys: u32,
    /// The ids of this page's keys at or above `next` (never handed out).
    pub above_next: u32,
    /// The last key of the page; `more` = the page is full and keys may follow.
    pub last: Vec<u8>,
    pub more: bool,
    /// The master's `dedup_ecp` attr as stored (empty: none; v3).
    pub ecp: Vec<u8>,
}

impl Encode for VerifyOut {
    fn encode<B: BufMut>(&self, e: &mut Encoder<B>) -> Result<()> {
        e.versioned(3, 1, |e| {
            e.u64(self.inc)?;
            e.u64(self.size)?;
            e.u64(self.next)?;
            e.u64(self.count)?;
            self.pend_attr.encode(e)?;
            e.u32(self.keys)?;
            self.pending.encode(e)?;
            e.u32(self.bad_keys)?;
            e.u32(self.above_next)?;
            e.bytes(&self.last)?;
            e.bool(self.more)?;
            e.bool(self.broken)?;
            e.bytes(&self.ecp)
        })
    }
}

impl<'a> Decode<'a> for VerifyOut {
    fn decode(d: &mut Decoder<'a>) -> Result<Self> {
        d.versioned(1, |d, v| {
            Ok(VerifyOut {
                inc: d.u64()?,
                size: d.u64()?,
                next: d.u64()?,
                count: d.u64()?,
                pend_attr: Vec::decode(d)?,
                keys: d.u32()?,
                pending: Vec::decode(d)?,
                bad_keys: d.u32()?,
                above_next: d.u32()?,
                last: d.bytes()?.to_vec(),
                more: d.bool()?,
                broken: v >= 2 && d.bool()?,
                ecp: if v >= 3 {
                    d.bytes()?.to_vec()
                } else {
                    Vec::new()
                },
            })
        })
    }
}

/// Name of the link attr and the master attrs (system attrs: no `_` prefix, so client xattr ops neither see nor change
/// them); defined once in denc for every crate that names them.
pub use denc::dedup::{
    ATTR_BROKEN, ATTR_COUNT, ATTR_ECP, ATTR_INC, ATTR_NEXT, ATTR_PEND, LINK_ATTR,
};

/// Value of the link attr [`LINK_ATTR`] (doc/spec/dedup-linking.md 5): the master's tier pool, digest algorithm and
/// digest (its name), the master incarnation and link id that identify the link, and the object size it was linked
/// at.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LinkAttr {
    pub tier_pool: i64,
    pub alg: u8,
    pub digest: Vec<u8>,
    pub incarnation: u64,
    pub link_id: u64,
    pub size: u64,
}

impl LinkAttr {
    /// Does this attr name the complete master identity and its incarnation/link id?
    pub fn names(
        &self,
        tier_pool: i64,
        alg: u8,
        digest: &[u8],
        incarnation: u64,
        link_id: u64,
    ) -> bool {
        (
            self.tier_pool,
            self.alg,
            self.digest.as_slice(),
            self.incarnation,
            self.link_id,
        ) == (tier_pool, alg, digest, incarnation, link_id)
    }
}

impl Encode for LinkAttr {
    fn encode<B: BufMut>(&self, e: &mut Encoder<B>) -> Result<()> {
        e.versioned(1, 1, |e| {
            e.i64(self.tier_pool)?;
            e.u8(self.alg)?;
            e.bytes(&self.digest)?;
            e.u64(self.incarnation)?;
            e.u64(self.link_id)?;
            e.u64(self.size)
        })
    }
}

impl<'a> Decode<'a> for LinkAttr {
    fn decode(d: &mut Decoder<'a>) -> Result<Self> {
        d.versioned(1, |d, _| {
            Ok(LinkAttr {
                tier_pool: d.i64()?,
                alg: d.u8()?,
                digest: d.bytes()?.to_vec(),
                incarnation: d.u64()?,
                link_id: d.u64()?,
                size: d.u64()?,
            })
        })
    }
}

/// Pool option key of a user pool's tier pool (upstream `dedup_tier`, an int; croit-flashstore-osd stores only a pool id in it,
/// doc/spec/dedup-linking.md 7).
pub const POOL_OPT_DEDUP_TIER: i32 = 20;

/// Sources one DEDUP request may name (the master primary refuses more: -EINVAL).
pub const MAX_SOURCES: usize = 1024;

/// The tier pool of a user pool from its [`POOL_OPT_DEDUP_TIER`] option (`opt`: the int value; `None` = unset) and the
/// mapping used when the option is unset (`fallback`: the OSD's `flashstore_dedup_tier`, a tool's `--tier-pool`): a value
/// `>= 0` is the tier pool id (0 is valid), a negative one is no mapping.
pub fn tier_of(opt: Option<i64>, fallback: Option<i64>) -> Option<i64> {
    match opt {
        Some(v) if v >= 0 => Some(v),
        Some(_) => None,
        None => fallback,
    }
}

/// Digest algorithm code of SHA-256 (adr 0593 record codes).
pub const ALG_SHA256: u8 = denc::dedup::SHA256.code;

/// Master object name `<alg name>.<lowercase hex digest>` of a link-safe algorithm (collision resistant: a source
/// joins a master by digest equality alone; [`denc::dedup::Alg`]) with a digest of its length.
pub fn master_name(alg: u8, digest: &[u8]) -> Option<Vec<u8>> {
    denc::dedup::alg(alg).filter(|a| a.link_safe)?;
    denc::dedup::master_name(alg, digest).map(String::into_bytes)
}

/// Could `oid` be a master (`<link-safe alg name>.<hex digest of its length>`)? A cheap name test: writes to objects
/// of such names check the master attr ([`ATTR_INC`]) before they run.
pub fn is_master_name(oid: &[u8]) -> bool {
    denc::dedup::master_name_alg(oid).is_some()
}

/// Algorithm and digest named by a master object name `<link-safe alg name>.<lowercase hex digest of its length>`
/// (the inverse of [`master_name`]); `None` for any other name.
pub use denc::dedup::parse_master_name;

/// Link key state.
pub const KEY_PENDING: u8 = 0;
pub const KEY_ACTIVE: u8 = 1;

/// Source of a pending link key: the user pool, the recording OSD and the record.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PendingSource {
    pub user_pool: i64,
    pub osd: i32,
    pub rec: RecordRef,
}

/// Value of a master's link key (key = link id, u64 BE): `u8 state`, then for a pending key its source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyVal {
    Active,
    Pending(PendingSource),
}

impl KeyVal {
    pub fn encode(&self) -> Vec<u8> {
        match self {
            KeyVal::Active => vec![KEY_ACTIVE],
            KeyVal::Pending(s) => {
                let mut e = Encoder::new();
                let r: Result<()> = (|| {
                    e.u8(KEY_PENDING)?;
                    e.i64(s.user_pool)?;
                    e.i32(s.osd)?;
                    s.rec.encode(&mut e)
                })();
                debug_assert!(r.is_ok());
                e.into_inner()
            }
        }
    }

    pub fn decode(b: &[u8]) -> Result<KeyVal> {
        let mut d = Decoder::new(b);
        match d.u8()? {
            KEY_ACTIVE => Ok(KeyVal::Active),
            KEY_PENDING => Ok(KeyVal::Pending(PendingSource {
                user_pool: d.i64()?,
                osd: d.i32()?,
                rec: RecordRef::decode(&mut d)?,
            })),
            x => Err(denc::Error::BadMarker(x)),
        }
    }
}

/// Encoded list of link ids ([`ATTR_PEND`]).
pub fn encode_ids(ids: &[u64]) -> Vec<u8> {
    let mut b = Vec::with_capacity(4 + 8 * ids.len());
    b.extend_from_slice(&(ids.len() as u32).to_le_bytes());
    for i in ids {
        b.extend_from_slice(&i.to_le_bytes());
    }
    b
}

pub fn decode_ids(b: &[u8]) -> Result<Vec<u64>> {
    let mut d = Decoder::new(b);
    let n = d.u32()? as usize;
    let mut v = Vec::with_capacity(n.min(1 << 16));
    for _ in 0..n {
        v.push(d.u64()?);
    }
    Ok(v)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classify::modifies;
    use crate::consts::op;

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    /// Bump struct_v to 2, append 3 bytes to the body.
    fn newer(mut b: Vec<u8>) -> Vec<u8> {
        b[0] = 2;
        let len = u32::from_le_bytes(b[2..6].try_into().unwrap());
        b[2..6].copy_from_slice(&(len + 3).to_le_bytes());
        b.extend_from_slice(&[7, 7, 7]);
        b
    }

    fn compat2(mut b: Vec<u8>) -> Vec<u8> {
        b[1] = 2;
        b
    }

    #[test]
    fn op_codes() {
        assert_eq!(op::DEDUP, 0x22f0);
        assert_eq!(op::UNREF, 0x22f1);
        assert_eq!(op::name(op::DEDUP), Some("dedup"));
        assert_eq!(op::name(op::UNREF), Some("unref"));
        assert!(modifies(op::DEDUP) && modifies(op::UNREF));
        assert_eq!(op::DEDUP & op::TYPE_MASK, op::TYPE_DATA);
        assert_eq!(op::LINK_HELD, 0x12f9);
        assert_eq!(op::name(op::LINK_HELD), Some("link-held"));
        assert!(crate::classify::reads(op::LINK_HELD) && !modifies(op::LINK_HELD));
        assert!(!crate::classify::is_pg_op(op::LINK_HELD) && !op::is_link_internal(op::LINK_HELD));
    }

    #[test]
    fn link_held_req() {
        let m = LinkHeldReq {
            tier_pool: -2,
            alg: 1,
            digest: vec![7; 32],
            incarnation: 3,
            link_id: 4,
        };
        let b = denc::to_vec(&m).unwrap();
        let mut expected = hex("01 01 3d000000 feffffffffffffff 01 20000000");
        expected.extend_from_slice(&[7; 32]);
        expected.extend_from_slice(&hex("0300000000000000 0400000000000000"));
        assert_eq!(b, expected);
        assert_eq!(denc::from_slice::<LinkHeldReq>(&b).unwrap(), m);
        assert_eq!(denc::from_slice::<LinkHeldReq>(&newer(b)).unwrap(), m);
    }

    #[test]
    fn dedup_req() {
        let m = DedupReq {
            user_pool: 3,
            alg: 1,
            digest: vec![0xaa, 0xbb],
            sources: vec![DedupSource {
                onode_id: 0,
                osd: 2,
                incarnation: 10,
                hash: 0x1122_3344,
            }],
        };
        let b = denc::to_vec(&m).unwrap();
        assert_eq!(
            b,
            hex(
                "01 01 2b000000 0300000000000000 01 02000000 aabb 01000000 02000000 0a00000000000000 0000000000000000 44332211"
            )
        );
        assert_eq!(denc::from_slice::<DedupReq>(&b).unwrap(), m);
        assert_eq!(denc::from_slice::<DedupReq>(&newer(b.clone())).unwrap(), m);
        assert!(denc::from_slice::<DedupReq>(&compat2(b)).is_err());
    }

    #[test]
    fn dedup_result() {
        let m = DedupResult {
            results: vec![
                SourceResult {
                    result: DEDUP_LINKED,
                    reason: 0,
                },
                SourceResult {
                    result: DEDUP_REFUSED,
                    reason: -61,
                },
            ],
        };
        let b = denc::to_vec(&m).unwrap();
        assert_eq!(b, hex("01 01 0e000000 02000000 00 00000000 04 c3ffffff"));
        assert_eq!(denc::from_slice::<DedupResult>(&b).unwrap(), m);
        assert_eq!(
            denc::from_slice::<DedupResult>(&newer(b.clone())).unwrap(),
            m
        );
        assert!(denc::from_slice::<DedupResult>(&compat2(b)).is_err());
        assert_eq!(
            [
                DEDUP_LINKED,
                DEDUP_STALE,
                DEDUP_SINGLE,
                DEDUP_FULL,
                DEDUP_REFUSED,
                DEDUP_PENDING
            ],
            [0, 1, 2, 3, 4, 5]
        );
    }

    #[test]
    fn link_attr() {
        let m = LinkAttr {
            tier_pool: -2,
            alg: 1,
            digest: vec![0xaa, 0xbb],
            incarnation: 0x0102,
            link_id: 7,
            size: 0x2000,
        };
        let b = denc::to_vec(&m).unwrap();
        // v1, compat 1, len 39 = 8 + 1 + (4 + 2) + 8 + 8 + 8
        assert_eq!(
            b,
            hex(
                "01 01 27000000 feffffffffffffff 01 02000000 aabb 0201000000000000 0700000000000000 0020000000000000"
            )
        );
        assert_eq!(denc::from_slice::<LinkAttr>(&b).unwrap(), m);
        assert_eq!(denc::from_slice::<LinkAttr>(&newer(b.clone())).unwrap(), m);
        assert!(denc::from_slice::<LinkAttr>(&compat2(b)).is_err());
        assert!(m.names(-2, m.alg, &m.digest, 0x0102, 7));
        assert!(
            !m.names(-2, m.alg, &m.digest, 0x0102, 8)
                && !m.names(3, m.alg, &m.digest, 0x0102, 7)
                && !m.names(-2, m.alg, &m.digest, 1, 7)
        );
        assert!(!m.names(-2, 2, &m.digest, 0x0102, 7));
        assert!(!m.names(-2, m.alg, &[0xcc, 0xdd], 0x0102, 7));
        assert_eq!(LINK_ATTR, b"dedup_link");
    }

    #[test]
    fn verify_types_round_trip() {
        let i = VerifyIn {
            after: vec![0, 0, 0, 0, 0, 0, 0, 9],
        };
        assert_eq!(
            denc::from_slice::<VerifyIn>(&denc::to_vec(&i).unwrap()).unwrap(),
            i
        );
        let o = VerifyOut {
            inc: 7,
            size: 4096,
            next: 12,
            count: 3,
            pend_attr: vec![2, 5],
            keys: 3,
            pending: vec![2, 5],
            bad_keys: 1,
            above_next: 1,
            last: vec![1; 8],
            more: true,
            broken: true,
            ecp: denc::dedup::encode_ecp(4, 16384),
        };
        assert_eq!(
            denc::from_slice::<VerifyOut>(&denc::to_vec(&o).unwrap()).unwrap(),
            o
        );
    }

    #[test]
    fn internal_link_ops() {
        use crate::classify::{is_pg_op, reads};
        for c in [op::LINK_RECORD, op::LINK_FIND] {
            assert!(is_pg_op(c) && reads(c) && !modifies(c), "{c:#x}");
        }
        for c in [op::LINK_PROBE, op::LINK_RESOLVE] {
            assert!(!is_pg_op(c) && reads(c) && !modifies(c), "{c:#x}");
        }
        assert!(modifies(op::LINK_CONVERT) && !is_pg_op(op::LINK_CONVERT));
        assert!(reads(op::DEDUP_READ) && !modifies(op::DEDUP_READ) && !is_pg_op(op::DEDUP_READ));
        assert!(modifies(op::DEDUP_APPLY) && !is_pg_op(op::DEDUP_APPLY));
        assert!(modifies(op::LINK_PROMOTE) && !is_pg_op(op::LINK_PROMOTE));
        assert!(
            reads(op::DEDUP_VERIFY) && !modifies(op::DEDUP_VERIFY) && !is_pg_op(op::DEDUP_VERIFY)
        );
        assert_eq!(op::DEDUP_VERIFY, 0x12fb);
        assert!(modifies(op::DEDUP_QUARANTINE) && !is_pg_op(op::DEDUP_QUARANTINE));
        assert!(reads(op::DEDUP_PENDING) && !modifies(op::DEDUP_PENDING));
        assert!(crate::classify::is_internal_only(op::DEDUP_QUARANTINE));
        assert!(crate::classify::is_internal_only(op::DEDUP_PENDING));
        for c in [
            op::LINK_RECORD,
            op::LINK_FIND,
            op::LINK_PROBE,
            op::LINK_CONVERT,
            op::LINK_RESOLVE,
            op::DEDUP_READ,
            op::DEDUP_APPLY,
            op::LINK_PROMOTE,
            op::DEDUP_VERIFY,
        ] {
            assert!(op::is_link_internal(c) && op::name(c).is_some());
            // the croit-flashstore-osd nr block, clear of DEDUP / UNREF
            assert!(c & 0xff >= 0xf2);
        }
        assert!(!op::is_link_internal(op::DEDUP) && !op::is_link_internal(op::READ));
    }

    #[test]
    fn master_names_and_keys() {
        let d: Vec<u8> = (0..32).collect();
        let n = master_name(1, &d).unwrap();
        assert_eq!(
            n,
            b"sha256.000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f".to_vec()
        );
        assert!(is_master_name(&n));
        assert!(master_name(1, &d[..31]).is_none() && master_name(3, &d).is_none());
        assert!(
            is_master_name(&master_name(2, &d).unwrap()),
            "ecsha256 masters"
        );
        assert!(!is_master_name(&n[..n.len() - 1]));
        assert!(!is_master_name(&n.to_ascii_uppercase()));
        assert!(!is_master_name(b"sha256.xyz"));
        assert_eq!(parse_master_name(&n), Some((1, d.clone())));
        let d2: Vec<u8> = (0..32).map(|i| 0xff - i * 7).collect();
        assert_eq!(
            parse_master_name(&master_name(1, &d2).unwrap()),
            Some((1, d2))
        );
        assert_eq!(parse_master_name(b"sha256.xyz"), None);
        let src = PendingSource {
            user_pool: 3,
            osd: 2,
            rec: RecordRef {
                onode_id: 0,
                pool: 3,
                alg: 1,
                digest: vec![0xaa, 0xbb],
                incarnation: 10,
                hash: 0x1122_3344,
            },
        };
        // u8 state, i64 user pool, i32 osd, RecordRef v1
        let b = KeyVal::Pending(src.clone()).encode();
        assert_eq!(
            b,
            hex(
                "00 0300000000000000 02000000 01 01 23000000 0300000000000000 01 02000000 aabb 0a00000000000000 0000000000000000 44332211"
            )
        );
        assert_eq!(KeyVal::decode(&b).unwrap(), KeyVal::Pending(src));
        assert_eq!(KeyVal::Active.encode(), vec![1]);
        assert_eq!(KeyVal::decode(&[1]).unwrap(), KeyVal::Active);
        assert!(KeyVal::decode(&[2]).is_err());
        let ids = encode_ids(&[1, 7]);
        assert_eq!(ids, hex("02000000 0100000000000000 0700000000000000"));
        assert_eq!(decode_ids(&ids).unwrap(), vec![1, 7]);
    }

    #[test]
    fn unref_req() {
        let m = UnrefReq {
            incarnation: 2,
            link_id: 5,
        };
        let b = denc::to_vec(&m).unwrap();
        assert_eq!(b, hex("01 01 10000000 0200000000000000 0500000000000000"));
        assert_eq!(denc::from_slice::<UnrefReq>(&b).unwrap(), m);
        assert_eq!(denc::from_slice::<UnrefReq>(&newer(b.clone())).unwrap(), m);
        assert!(denc::from_slice::<UnrefReq>(&compat2(b)).is_err());
    }
}

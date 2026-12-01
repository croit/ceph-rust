// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Dedup linking source calls (doc/spec/dedup-linking.md 2, 3, 5): OSD-addressed messages in croit-flashstore-osd's private block
//! 0x4e00..0x4eff, all v1 / compat 1. `MOSDDedupProbe` asks the recording OSD whether a dedup record is still valid (and
//! optionally for the object data), `MOSDDedupConvert` converts the source object into a link, `MOSDDedupResolve`
//! completes a pending link. `epoch` is the sender's map epoch; the tid is the header tid. Accepted only from `osd.N`
//! peers. A peer takes part only with [`FEATUREMASK_OSD_DEDUP_LINK`].

use crate::meta;
use crate::msg::{Message, Segments, front_with};
use bytes::Bytes;
use denc::{BufMut, Decode, Decoder, Encode, Encoder, Result};

/// `FEATURE_OSD_DEDUP_LINK`: bit 55 (a retired upstream bit), incarnation 2.
pub const FEATURE_OSD_DEDUP_LINK: u64 = 1 << 55;
/// `FEATUREMASK_OSD_DEDUP_LINK`: bit 55 plus the incarnation-2 bit 57; a peer has the feature only with both.
pub const FEATUREMASK_OSD_DEDUP_LINK: u64 = 1 << 55 | 1 << 57;
/// `FEATURE_OSD_DEDUP_ECLINK`: bit 54 (retired upstream `OSD_HITSET_GMT`), incarnation 2: the OSD links sources of
/// optimized EC pools (adr 0777-ec-dedup-source-linking).
pub const FEATURE_OSD_DEDUP_ECLINK: u64 = 1 << 54;
/// `FEATUREMASK_OSD_DEDUP_ECLINK`: bit 54 plus the incarnation-2 bit 57.
pub const FEATUREMASK_OSD_DEDUP_ECLINK: u64 = 1 << 54 | 1 << 57;

/// The feature an OSD needs to hold links of a user pool (classic guard, doc/spec/dedup-linking.md 10, 13): the EC link
/// feature for an EC pool, the link feature for a replicated one.
pub const fn link_feature_mask(ec_pool: bool) -> u64 {
    if ec_pool {
        FEATUREMASK_OSD_DEDUP_ECLINK
    } else {
        FEATUREMASK_OSD_DEDUP_LINK
    }
}

/// Names one dedup record: its pool, digest algorithm and digest, incarnation (creation time ns), onode id and raw object hash (the OSD
/// converts it to the key form of the record key). v1 / compat 1.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RecordRef {
    pub pool: i64,
    pub alg: u8,
    pub digest: Vec<u8>,
    pub incarnation: u64,
    pub onode_id: u64,
    pub hash: u32,
}

impl Encode for RecordRef {
    fn encode<B: BufMut>(&self, e: &mut Encoder<B>) -> Result<()> {
        e.versioned(1, 1, |e| {
            e.i64(self.pool)?;
            e.u8(self.alg)?;
            e.bytes(&self.digest)?;
            e.u64(self.incarnation)?;
            e.u64(self.onode_id)?;
            e.u32(self.hash)
        })
    }
}

impl<'a> Decode<'a> for RecordRef {
    fn decode(d: &mut Decoder<'a>) -> Result<Self> {
        d.versioned(1, |d, _| {
            Ok(RecordRef {
                pool: d.i64()?,
                alg: d.u8()?,
                digest: d.bytes()?.to_vec(),
                incarnation: d.u64()?,
                onode_id: d.u64()?,
                hash: d.u32()?,
            })
        })
    }
}

/// MOSDDedupProbe (0x4e00): is `rec` still valid on the receiving OSD; `want_data` = also return the object data.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MOSDDedupProbe {
    pub epoch: u32,
    pub rec: RecordRef,
    pub want_data: bool,
}

impl Message for MOSDDedupProbe {
    meta!(0x4e00, 1, 1);
    fn encode(&self, f: u64) -> Result<Segments> {
        Ok(Segments::front(front_with(f, |e| {
            e.u32(self.epoch)?;
            self.rec.encode(e)?;
            e.bool(self.want_data)
        })?))
    }
    fn decode(_v: u16, front: &[u8], _m: &[u8], _d: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(front);
        Ok(MOSDDedupProbe {
            epoch: d.u32()?,
            rec: RecordRef::decode(&mut d)?,
            want_data: d.bool()?,
        })
    }
}

/// MOSDDedupProbeReply (0x4e01): `r` = 0 valid or -ESTALE; `size` = object size; `data` (data segment) = the object's
/// data when requested and valid, else empty.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MOSDDedupProbeReply {
    pub epoch: u32,
    pub r: i32,
    pub size: u64,
    pub data: Bytes,
}

impl Message for MOSDDedupProbeReply {
    meta!(0x4e01, 1, 1);
    fn encode(&self, f: u64) -> Result<Segments> {
        let mut s = Segments::front(front_with(f, |e| {
            e.u32(self.epoch)?;
            e.i32(self.r)?;
            e.u64(self.size)
        })?);
        s.data = self.data.clone();
        Ok(s)
    }
    fn decode(v: u16, front: &[u8], _m: &[u8], data: &[u8]) -> Result<Self> {
        Self::decode_shared(v, front, &Bytes::copy_from_slice(data))
    }
}

impl MOSDDedupProbeReply {
    /// [`Message::decode`] that keeps `data` (the received data segment) by reference instead of copying it.
    pub fn decode_shared(_v: u16, front: &[u8], data: &Bytes) -> Result<Self> {
        let mut d = Decoder::new(front);
        Ok(MOSDDedupProbeReply {
            epoch: d.u32()?,
            r: d.i32()?,
            size: d.u64()?,
            data: data.clone(),
        })
    }
}

/// MOSDDedupConvert (0x4e02): convert the source object named by `rec` into a link to link `link_id` of master
/// incarnation `incarnation` in `tier_pool`; `master_size` must equal the object's size.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MOSDDedupConvert {
    pub epoch: u32,
    pub rec: RecordRef,
    pub tier_pool: i64,
    pub incarnation: u64,
    pub link_id: u64,
    pub master_size: u64,
}

impl Message for MOSDDedupConvert {
    meta!(0x4e02, 1, 1);
    fn encode(&self, f: u64) -> Result<Segments> {
        Ok(Segments::front(front_with(f, |e| {
            e.u32(self.epoch)?;
            self.rec.encode(e)?;
            e.i64(self.tier_pool)?;
            e.u64(self.incarnation)?;
            e.u64(self.link_id)?;
            e.u64(self.master_size)
        })?))
    }
    fn decode(_v: u16, front: &[u8], _m: &[u8], _d: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(front);
        Ok(MOSDDedupConvert {
            epoch: d.u32()?,
            rec: RecordRef::decode(&mut d)?,
            tier_pool: d.i64()?,
            incarnation: d.u64()?,
            link_id: d.u64()?,
            master_size: d.u64()?,
        })
    }
}

/// An answer of a source call that carries only `epoch` and `r` (CONVERT and RESOLVE replies): one wire layout, one type
/// id per message.
macro_rules! epoch_r_reply {
    ($(#[$doc:meta])* $name:ident, $ty:literal) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, Default)]
        pub struct $name {
            pub epoch: u32,
            pub r: i32,
        }

        impl Message for $name {
            meta!($ty, 1, 1);
            fn encode(&self, f: u64) -> Result<Segments> {
                Ok(Segments::front(front_with(f, |e| {
                    e.u32(self.epoch)?;
                    e.i32(self.r)
                })?))
            }
            fn decode(_v: u16, front: &[u8], _m: &[u8], _d: &[u8]) -> Result<Self> {
                let mut d = Decoder::new(front);
                Ok($name {
                    epoch: d.u32()?,
                    r: d.i32()?,
                })
            }
        }
    };
}

epoch_r_reply!(
    /// MOSDDedupConvertReply (0x4e03): `r` = 0 linked or -ESTALE.
    MOSDDedupConvertReply,
    0x4e03
);

/// MOSDDedupResolve (0x4e04): is the source object named by `rec` linked to link `link_id` of master incarnation
/// `incarnation` in `tier_pool` (completes a pending link).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MOSDDedupResolve {
    pub epoch: u32,
    pub rec: RecordRef,
    pub tier_pool: i64,
    pub incarnation: u64,
    pub link_id: u64,
}

impl Message for MOSDDedupResolve {
    meta!(0x4e04, 1, 1);
    fn encode(&self, f: u64) -> Result<Segments> {
        Ok(Segments::front(front_with(f, |e| {
            e.u32(self.epoch)?;
            self.rec.encode(e)?;
            e.i64(self.tier_pool)?;
            e.u64(self.incarnation)?;
            e.u64(self.link_id)
        })?))
    }
    fn decode(_v: u16, front: &[u8], _m: &[u8], _d: &[u8]) -> Result<Self> {
        let mut d = Decoder::new(front);
        Ok(MOSDDedupResolve {
            epoch: d.u32()?,
            rec: RecordRef::decode(&mut d)?,
            tier_pool: d.i64()?,
            incarnation: d.u64()?,
            link_id: d.u64()?,
        })
    }
}

epoch_r_reply!(
    /// MOSDDedupResolveReply (0x4e05): `r` = 0 linked or -ESTALE (fenced / not linked).
    MOSDDedupResolveReply,
    0x4e05
);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AnyMessage, decode_any};

    fn hex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn rec() -> RecordRef {
        RecordRef {
            onode_id: 0,
            pool: 3,
            alg: 1,
            digest: vec![0xaa, 0xbb],
            incarnation: 10,
            hash: 0x1122_3344,
        }
    }

    const REC_HEX: &str = "01 01 23000000 0300000000000000 01 02000000 aabb 0a00000000000000 0000000000000000 44332211";

    fn rt<M: Message + PartialEq + std::fmt::Debug>(m: &M) -> Segments {
        let s = m.encode(u64::MAX).unwrap();
        let back = M::decode(M::HEAD_VERSION, &s.front, &[], &s.data).unwrap();
        assert_eq!(&back, m);
        s
    }

    #[test]
    fn record_ref_vector() {
        let b = denc::to_vec(&rec()).unwrap();
        assert_eq!(b, hex(REC_HEX));
        assert_eq!(denc::from_slice::<RecordRef>(&b).unwrap(), rec());
        // newer struct version with trailing bytes
        let mut n = b.clone();
        n[0] = 2;
        n[2..6].copy_from_slice(&38u32.to_le_bytes());
        n.extend_from_slice(&[7, 7, 7]);
        assert_eq!(denc::from_slice::<RecordRef>(&n).unwrap(), rec());
        // compat too new
        let mut c = b;
        c[1] = 2;
        assert!(denc::from_slice::<RecordRef>(&c).is_err());
    }

    #[test]
    fn convert_vector() {
        let m = MOSDDedupConvert {
            epoch: 7,
            rec: rec(),
            tier_pool: 4,
            incarnation: 2,
            link_id: 5,
            master_size: 0x1000,
        };
        let s = rt(&m);
        assert_eq!(
            s.front,
            hex(&format!(
                "07000000 {REC_HEX} 0400000000000000 0200000000000000 0500000000000000 0010000000000000"
            ))
        );
        assert!(s.data.is_empty());
        // a newer record version inside the message is skipped; compat too new is refused
        let mut n = s.front.clone();
        n[4] = 2;
        n[6..10].copy_from_slice(&38u32.to_le_bytes());
        n.splice(45..45, [7, 7, 7]);
        assert_eq!(MOSDDedupConvert::decode(1, &n, &[], &[]).unwrap(), m);
        let mut c = s.front;
        c[5] = 2;
        assert!(MOSDDedupConvert::decode(1, &c, &[], &[]).is_err());
    }

    #[test]
    fn round_trips() {
        let p = MOSDDedupProbe {
            epoch: 9,
            rec: rec(),
            want_data: true,
        };
        let s = rt(&p);
        assert_eq!(s.front, hex(&format!("09000000 {REC_HEX} 01")));
        let r = MOSDDedupProbeReply {
            epoch: 9,
            r: -116,
            size: 5,
            data: Bytes::from_static(b"hello"),
        };
        let s = rt(&r);
        assert_eq!(s.front, hex("09000000 8cffffff 0500000000000000"));
        assert_eq!(&s.data[..], b"hello");
        rt(&MOSDDedupProbeReply::default());
        let shared = Bytes::from_static(b"hello");
        let z = MOSDDedupProbeReply::decode_shared(1, &s.front, &shared).unwrap();
        assert_eq!(z, r);
        assert_eq!(z.data.as_ptr(), shared.as_ptr(), "no copy");
        rt(&MOSDDedupConvertReply { epoch: 1, r: 0 });
        rt(&MOSDDedupResolve {
            epoch: 2,
            rec: rec(),
            tier_pool: 4,
            incarnation: 2,
            link_id: 6,
        });
        rt(&MOSDDedupResolveReply { epoch: 2, r: -116 });
    }

    #[test]
    fn registered() {
        assert_eq!(
            [
                MOSDDedupProbe::MSG_TYPE,
                MOSDDedupProbeReply::MSG_TYPE,
                MOSDDedupConvert::MSG_TYPE,
                MOSDDedupConvertReply::MSG_TYPE,
                MOSDDedupResolve::MSG_TYPE,
                MOSDDedupResolveReply::MSG_TYPE
            ],
            [0x4e00, 0x4e01, 0x4e02, 0x4e03, 0x4e04, 0x4e05]
        );
        let m = MOSDDedupConvertReply { epoch: 3, r: 0 };
        let s = m.encode(u64::MAX).unwrap();
        let any = decode_any(0x4e03, 1, &s.front, &[], &[]).unwrap();
        assert_eq!(any, AnyMessage::MOSDDedupConvertReply(m));
    }

    #[test]
    fn feature_mask() {
        assert_eq!(FEATURE_OSD_DEDUP_LINK, 0x0080_0000_0000_0000);
        assert_eq!(FEATUREMASK_OSD_DEDUP_LINK, 0x0280_0000_0000_0000);
        assert_eq!(FEATUREMASK_OSD_DEDUP_ECLINK, 0x0240_0000_0000_0000);
    }
}

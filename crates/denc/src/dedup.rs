// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Dedup linking system attr names (doc/spec/dedup-linking.md 4, 5): the one definition shared by the store (link flag,
//! pending index), opwire (link / master ops), replwire (scrub visibility) and peering (MemStore). System names: no `_`
//! prefix, so client xattr ops neither see nor change them. Here because every one of those crates depends on denc.

/// Link attr of a linked object (value: opwire `dedup_link::LinkAttr`); its presence sets the store's link flag.
pub const LINK_ATTR: &[u8] = b"dedup_link";
/// Wire-only marker of a punch-only backfill push (adr 0777-ec-dedup-source-linking 6, am. 1): an EC push whose attrset is
/// exactly this key (value: the link attr) asks the target to punch its copy of that version and link, nothing else.
/// Never stored; sent only to OSDs advertising `FEATUREMASK_OSD_DEDUP_ECLINK`.
pub const LINK_PUNCH_PUSH: &[u8] = b"dedup_link_punch";
/// Master attrs (u64 LE): incarnation (present = the object is a master), next link id, number of link keys.
pub const ATTR_INC: &[u8] = b"dedup_inc";
pub const ATTR_NEXT: &[u8] = b"dedup_next";
pub const ATTR_COUNT: &[u8] = b"dedup_count";
/// Link ids of a master's pending keys (`u32 n, n x u64` LE, ascending; absent = none); the store stages the pending
/// index record of every txn that sets it.
pub const ATTR_PEND: &[u8] = b"dedup_pend";
/// Quarantine marker: presence refuses data fetches and new links; value is the marking PG epoch (u64 LE).
pub const ATTR_BROKEN: &[u8] = b"dedup_broken";
/// EC geometry of an `ecsha256` master (`u32 k, u32 stripe_unit` LE): its content check and the sources it takes.
pub const ATTR_ECP: &[u8] = b"dedup_ecp";
/// Every dedup linking system attr (replicated by PG txns: scrub compares them across replicas).
pub const ATTRS: [&[u8]; 7] = [
    LINK_ATTR,
    ATTR_INC,
    ATTR_NEXT,
    ATTR_COUNT,
    ATTR_PEND,
    ATTR_BROKEN,
    ATTR_ECP,
];

/// `dedup_ecp` value of `(k, stripe_unit)`.
pub fn encode_ecp(k: u32, stripe_unit: u32) -> Vec<u8> {
    let mut v = k.to_le_bytes().to_vec();
    v.extend_from_slice(&stripe_unit.to_le_bytes());
    v
}

/// `(k, stripe_unit)` of a `dedup_ecp` value; `None` when malformed.
pub fn decode_ecp(b: &[u8]) -> Option<(u32, u32)> {
    let b: [u8; 8] = b.try_into().ok()?;
    Some((
        u32::from_le_bytes(b[..4].try_into().ok()?),
        u32::from_le_bytes(b[4..].try_into().ok()?),
    ))
}

/// A content digest algorithm of dedup records and masters: its code (adr 0593 record keys, `digest_alg` of listed
/// entries, link attrs), its name in master object names, its digest length and whether it is link-safe (collision
/// resistant: a source joins a master by digest equality alone).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Alg {
    pub code: u8,
    pub name: &'static str,
    pub len: usize,
    pub link_safe: bool,
}

/// SHA-256, the only algorithm today (MD5 collisions can be crafted).
pub const SHA256: Alg = Alg {
    code: 1,
    name: "sha256",
    len: 32,
    link_safe: true,
};

/// EC source fingerprint (doc/spec/dedup-collection.md 12.2): SHA-256 over the shard stream hashes of an EC object.
/// Matches only EC sources of equal (k, stripe unit); link-safe (a collision needs a SHA-256 collision): its master
/// keeps the geometry in [`ATTR_ECP`] and is checked by recomputing `F` from its bytes.
pub const ECSHA256: Alg = Alg {
    code: 2,
    name: "ecsha256",
    len: 32,
    link_safe: true,
};

/// Every known algorithm.
pub const ALGS: [Alg; 2] = [SHA256, ECSHA256];

/// The algorithm of `code`; `None` for an unknown code.
pub const fn alg(code: u8) -> Option<Alg> {
    let mut i = 0;
    while i < ALGS.len() {
        if ALGS[i].code == code {
            return Some(ALGS[i]);
        }
        i += 1;
    }
    None
}

/// Lowercase hex of `b`.
pub fn hex(b: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(2 * b.len());
    for x in b {
        s.push(D[usize::from(x >> 4)] as char);
        s.push(D[usize::from(x & 15)] as char);
    }
    s
}

/// Master object name `<alg name>.<lowercase hex digest>` of a link-safe algorithm with a digest of its length.
pub fn master_name(code: u8, digest: &[u8]) -> Option<String> {
    let a = alg(code).filter(|a| a.link_safe && a.len == digest.len())?;
    Some(format!("{}.{}", a.name, hex(digest)))
}

/// The algorithm of a master object name `<link-safe alg name>.<lowercase hex digest of its length>` (no allocation);
/// `None` for any other name.
pub fn master_name_alg(oid: &[u8]) -> Option<Alg> {
    ALGS.into_iter().filter(|a| a.link_safe).find(|a| {
        oid.len() == a.name.len() + 1 + 2 * a.len
            && oid.starts_with(a.name.as_bytes())
            && oid[a.name.len()] == b'.'
            && oid[a.name.len() + 1..]
                .iter()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(c))
    })
}

/// Algorithm code and digest named by a master object name (the inverse of [`master_name`] for link-safe algorithms).
pub fn parse_master_name(oid: &[u8]) -> Option<(u8, Vec<u8>)> {
    let a = master_name_alg(oid)?;
    let nib = |c: u8| {
        if c.is_ascii_digit() {
            c - b'0'
        } else {
            c - b'a' + 10
        }
    };
    let digest = oid[a.name.len() + 1..]
        .chunks(2)
        .map(|p| nib(p[0]) << 4 | nib(p[1]))
        .collect();
    Some((a.code, digest))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn master_names() {
        let d: Vec<u8> = (0..32).collect();
        let n = master_name(1, &d).unwrap();
        assert_eq!(
            n,
            "sha256.000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        );
        assert_eq!(master_name_alg(n.as_bytes()), Some(SHA256));
        assert_eq!(parse_master_name(n.as_bytes()), Some((1, d.clone())));
        assert!(master_name(1, &d[..31]).is_none() && master_name(3, &d).is_none());
        assert!(master_name_alg(&n.as_bytes()[..n.len() - 1]).is_none());
        assert!(master_name_alg(n.to_ascii_uppercase().as_bytes()).is_none());
        assert!(parse_master_name(b"sha256.xyz").is_none());
        assert_eq!(hex(&[0x0f, 0xa0]), "0fa0");
        assert_eq!(alg(1), Some(SHA256));
        assert_eq!(alg(2), Some(ECSHA256));
        assert!(alg(0).is_none() && alg(3).is_none());
        let e = master_name(2, &d).expect("ecsha256 is link-safe");
        assert_eq!(
            e,
            "ecsha256.000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        );
        assert_eq!(master_name_alg(e.as_bytes()), Some(ECSHA256));
        assert_eq!(parse_master_name(e.as_bytes()), Some((2, d.clone())));
        assert_eq!(decode_ecp(&encode_ecp(4, 16384)), Some((4, 16384)));
        assert_eq!(encode_ecp(2, 4096), [2, 0, 0, 0, 0, 16, 0, 0]);
        assert!(decode_ecp(&[1; 7]).is_none());
    }
}

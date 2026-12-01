// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! MOSDDedupEcFp (doc/spec/dedup-collection.md 12.4): round trip, versioned payload, registration.

use denc::types::*;
use messages::Message;
use replwire::*;

fn hobj(name: &str) -> Hobject {
    Hobject::new(name.as_bytes(), SnapId::NOSNAP, 0x1234, 5, b"")
}

fn sample() -> MOSDDedupEcFp {
    MOSDDedupEcFp {
        map_epoch: 77,
        pgid: SpgT {
            pgid: PgT::new(5, 3),
            shard: ShardId(0),
        },
        from_shard: ShardId(2),
        start: hobj("a"),
        end: Hobject::MAX(),
        entries: vec![
            EcFpEntry {
                oid: hobj("obj1"),
                j: 1,
                len: 4097,
                hash: [0xAB; 32],
                zero: false,
                version: Eversion {
                    version: 9,
                    epoch: 4,
                },
            },
            EcFpEntry {
                oid: hobj("obj2"),
                j: 1,
                len: 1,
                hash: [0x01; 32],
                zero: true,
                version: Eversion {
                    version: 10,
                    epoch: 4,
                },
            },
        ],
    }
}

#[test]
fn round_trip_and_registration() {
    let m = sample();
    assert_eq!(
        (
            MOSDDedupEcFp::MSG_TYPE,
            MOSDDedupEcFp::HEAD_VERSION,
            MOSDDedupEcFp::COMPAT_VERSION
        ),
        (0x4e06, 1, 1)
    );
    let s = m.encode(denc::features::ALL).unwrap();
    assert!(s.middle.is_empty() && s.data.is_empty());
    assert_eq!(MOSDDedupEcFp::decode(1, &s.front, &[], &[]).unwrap(), m);
    let empty = MOSDDedupEcFp::default();
    let s = empty.encode(denc::features::ALL).unwrap();
    assert_eq!(MOSDDedupEcFp::decode(1, &s.front, &[], &[]).unwrap(), empty);
    // through ReplMsg, by header type id
    let r: ReplMsg = m.into();
    let (ty, v, c, segs) = r.encode(denc::features::ALL).unwrap();
    assert_eq!((ty, v, c), (0x4e06, 1, 1));
    assert_eq!(decode_repl(ty, v, &segs).unwrap().unwrap(), r);
}

#[test]
fn newer_payload_fields_are_skipped_and_a_newer_compat_is_refused() {
    let m = sample();
    let s = m.encode(denc::features::ALL).unwrap();
    let mut f = s.front.to_vec();
    // a later version appended a field to the body
    let len = u32::from_le_bytes(f[2..6].try_into().unwrap()) + 5;
    f[2..6].copy_from_slice(&len.to_le_bytes());
    f[0] = 2;
    f.extend_from_slice(&[1, 2, 3, 4, 5]);
    assert_eq!(MOSDDedupEcFp::decode(2, &f, &[], &[]).unwrap(), m);
    // compat 2: a reader of this version cannot decode it
    f[1] = 2;
    assert!(MOSDDedupEcFp::decode(2, &f, &[], &[]).is_err());
    // a truncated payload and a count larger than the body
    assert!(MOSDDedupEcFp::decode(1, &s.front[..s.front.len() - 1], &[], &[]).is_err());
    let mut g = MOSDDedupEcFp::default()
        .encode(denc::features::ALL)
        .unwrap()
        .front
        .to_vec();
    let n = g.len();
    g[n - 4..].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(MOSDDedupEcFp::decode(1, &g, &[], &[]).is_err());
}

fn mismatch_sample() -> MOSDDedupMismatch {
    MOSDDedupMismatch {
        map_epoch: 77,
        pgid: SpgT {
            pgid: PgT::new(5, 3),
            shard: ShardId::NO_SHARD,
        },
        from: PgShard {
            osd: 2,
            shard: ShardId::NO_SHARD,
        },
        start: hobj("a"),
        end: Hobject::MAX(),
        objects: vec![hobj("obj1"), hobj("obj2")],
    }
}

#[test]
fn mismatch_round_trip_and_registration() {
    let m = mismatch_sample();
    assert_eq!(
        (
            MOSDDedupMismatch::MSG_TYPE,
            MOSDDedupMismatch::HEAD_VERSION,
            MOSDDedupMismatch::COMPAT_VERSION
        ),
        (0x4e07, 1, 1)
    );
    let s = m.encode(denc::features::ALL).unwrap();
    assert!(s.middle.is_empty() && s.data.is_empty());
    assert_eq!(MOSDDedupMismatch::decode(1, &s.front, &[], &[]).unwrap(), m);
    let empty = MOSDDedupMismatch::default();
    let s = empty.encode(denc::features::ALL).unwrap();
    assert_eq!(
        MOSDDedupMismatch::decode(1, &s.front, &[], &[]).unwrap(),
        empty
    );
    // through ReplMsg, by header type id
    let r: ReplMsg = m.into();
    let (ty, v, c, segs) = r.encode(denc::features::ALL).unwrap();
    assert_eq!((ty, v, c), (0x4e07, 1, 1));
    assert_eq!(decode_repl(ty, v, &segs).unwrap().unwrap(), r);
}

#[test]
fn mismatch_versioning_and_truncation() {
    let m = mismatch_sample();
    let s = m.encode(denc::features::ALL).unwrap();
    let mut f = s.front.to_vec();
    // a later version appended a field to the body
    let len = u32::from_le_bytes(f[2..6].try_into().unwrap()) + 5;
    f[2..6].copy_from_slice(&len.to_le_bytes());
    f[0] = 2;
    f.extend_from_slice(&[1, 2, 3, 4, 5]);
    assert_eq!(MOSDDedupMismatch::decode(2, &f, &[], &[]).unwrap(), m);
    // compat 2: a reader of this version cannot decode it
    f[1] = 2;
    assert!(MOSDDedupMismatch::decode(2, &f, &[], &[]).is_err());
    // a truncated payload and a count larger than the body
    assert!(MOSDDedupMismatch::decode(1, &s.front[..s.front.len() - 1], &[], &[]).is_err());
    let mut g = MOSDDedupMismatch::default()
        .encode(denc::features::ALL)
        .unwrap()
        .front
        .to_vec();
    let n = g.len();
    g[n - 4..].copy_from_slice(&u32::MAX.to_le_bytes());
    assert!(MOSDDedupMismatch::decode(1, &g, &[], &[]).is_err());
}

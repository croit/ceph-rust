// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! OOB delivery wire vectors (spec ceph-oob-rdma-delivery.md 2.1-2.5). Every byte vector here is derived by hand from
//! the spec and the denc rules, not captured from any implementation.
use denc::Encode;
use denc::types::{ObjectLocator, SpgT};
use messages::Message;
use opwire::*;

/// The exact v9 front of a default MOSDOp (no ops, no descriptors): the encoder must append nothing after `features`.
fn default_v9_front() -> Vec<u8> {
    let mut v = Vec::new();
    // spg_t ENV(1,1): pg_t { u8 1, u64 pool 0, u32 seed 0, i32 -1 } + i8 shard -1
    v.extend([1, 1, 18, 0, 0, 0]);
    v.push(1);
    v.extend([0u8; 8]);
    v.extend([0u8; 4]);
    v.extend([0xff, 0xff, 0xff, 0xff]);
    v.push(0xff);
    v.extend([0u8; 4]); // hash
    v.extend([0u8; 4]); // osdmap_epoch
    v.extend([0u8; 4]); // flags
    // osd_reqid_t ENV(2,2): entity_name_t { u8 0, i64 0 } + u64 tid 0 + i32 inc 0 (21-byte body)
    v.extend([2, 2, 21, 0, 0, 0]);
    v.extend([0u8; 9]);
    v.extend([0u8; 8]);
    v.extend([0u8; 4]);
    v.extend([0u8; 24]); // blkin trace
    v.extend([1, 1, 1, 0, 0, 0, 0]); // otel ENV(1,1){ u8 valid = 0 }
    v.extend([0u8; 4]); // client_inc
    v.extend([0u8; 8]); // mtime
    // object_locator_t ENV(6,3): i64 pool -1, i32 preferred -1, key, nspace, i64 hash -1
    v.extend([6, 3, 28, 0, 0, 0]);
    v.extend([0xff; 8]);
    v.extend([0xff, 0xff, 0xff, 0xff]);
    v.extend([0u8; 4]);
    v.extend([0u8; 4]);
    v.extend([0xff; 8]);
    v.extend([0u8; 4]); // oid
    v.extend([0u8; 2]); // op count
    v.extend([0xfe, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]); // snapid NOSNAP
    v.extend([0u8; 8]); // snap_seq
    v.extend([0u8; 4]); // snap list count
    v.extend([0u8; 4]); // retry_attempt
    v.extend([0u8; 8]); // features
    assert_eq!(v.len(), 178);
    v
}

/// The exact v8 front of a default MOSDOpReply: the encoder must append nothing after the trace.
fn default_v8_reply() -> Vec<u8> {
    let mut v = Vec::new();
    v.extend([0u8; 4]); // oid
    // pg_t { u8 1, u64 pool 0, u32 seed 0, i32 -1 }
    v.push(1);
    v.extend([0u8; 8]);
    v.extend([0u8; 4]);
    v.extend([0xff, 0xff, 0xff, 0xff]);
    v.extend([0u8; 8]); // flags
    v.extend([0u8; 4]); // result
    v.extend([0u8; 12]); // bad_replay_version
    v.extend([0u8; 4]); // osdmap_epoch
    v.extend([0u8; 4]); // op count
    v.extend([0u8; 4]); // retry_attempt
    v.extend([0u8; 12]); // replay_version
    v.extend([0u8; 8]); // user_version
    v.push(0); // redirect
    v.extend([0u8; 24]); // trace
    assert_eq!(v.len(), 102);
    v
}

fn desc(token: &[u8], base_offset: u64, flags: u32) -> Vec<u8> {
    let mut v = vec![1, 1];
    v.extend(((4 + token.len() + 8 + 4) as u32).to_le_bytes());
    v.extend((token.len() as u32).to_le_bytes());
    v.extend(token);
    v.extend(base_offset.to_le_bytes());
    v.extend(flags.to_le_bytes());
    v
}

fn message(ops: Vec<OsdOp>) -> MOSDOp {
    MOSDOp {
        pgid: SpgT::parse("3.5s2").unwrap(),
        oid: b"o".to_vec(),
        oloc: ObjectLocator {
            pool: 3,
            key: b"k".to_vec(),
            nspace: b"n".to_vec(),
            hash: -1,
        },
        ops,
        ..Default::default()
    }
}

#[test]
fn no_descriptor_request_stays_byte_identical_to_stock_v9() {
    let encoded = MOSDOp::default().encode_version(9, 0).unwrap();
    assert_eq!(encoded.front, default_v9_front());
    assert!(encoded.middle.is_empty() && encoded.data.is_empty());

    // A message with an op carries exactly the front the length formula predicts: no tail bytes.
    let request = message(vec![OsdOp::write(0, vec![7; 5])]);
    let front = request.encode_version(9, 0).unwrap().front;
    assert_eq!(
        front.len(),
        MOSDOp::front_len(9, 1, 1, 1, 1, 0, false).unwrap()
    );
    let decoded = MOSDOp::decode_shared(9, &front, &bytes::Bytes::from(vec![7; 5])).unwrap();
    assert!(decoded.delivery.is_empty());
    assert!(!decoded.delivery_aligned());
    assert!(!decoded.delivery_requested());
    assert_eq!(decoded.pull_refusal(), None);
    assert_eq!(decoded.declined_results(), None);

    // Only the v9 encode branch ever carries descriptors; v8 ignores them.
    let mut with_tail = request.clone();
    with_tail.delivery = vec![DeliveryDescriptor {
        token: b"tok".to_vec(),
        base_offset: 1,
        flags: req_flag::CRC64NVME,
    }];
    let v8 = with_tail.encode_version(8, 0).unwrap().front;
    assert_eq!(
        v8.len(),
        MOSDOp::front_len(8, 1, 1, 1, 1, 0, false).unwrap()
    );
}

#[test]
fn descriptor_vector_is_the_last_v9_field() {
    let plain = message(vec![OsdOp::read(0, 4096), OsdOp::write(9, vec![1u8; 3])]);
    let mut with_tail = plain.clone();
    with_tail.delivery = vec![
        DeliveryDescriptor {
            token: b"tok1".to_vec(),
            base_offset: 0x1122_3344_5566_7788,
            flags: req_flag::CRC64NVME | req_flag::PULL,
        },
        DeliveryDescriptor::default(),
    ];
    let a = plain.encode_version(9, 0).unwrap().front;
    let b = with_tail.encode_version(9, 0).unwrap().front;
    assert_eq!(&b[..a.len()], &a[..]);
    let mut tail = 2u32.to_le_bytes().to_vec();
    tail.extend(desc(
        b"tok1",
        0x1122_3344_5566_7788,
        req_flag::CRC64NVME | req_flag::PULL,
    ));
    tail.extend(desc(b"", 0, 0));
    assert_eq!(&b[a.len()..], &tail[..]);
    assert_eq!(b.len(), a.len() + 4 + 26 + 22);
}

#[test]
fn descriptor_tail_decodes_on_shared_and_refused() {
    let mut request = message(vec![OsdOp::write(0, vec![5u8; 4])]);
    request.delivery = vec![DeliveryDescriptor {
        token: b"window".to_vec(),
        base_offset: 0x40,
        flags: req_flag::CRC32C | req_flag::PRIOR_SETTLED,
    }];
    let wire = request.encode_version(9, 0).unwrap();
    let decoded = MOSDOp::decode_shared(9, &wire.front, &wire.data).unwrap();
    assert_eq!(decoded.delivery, request.delivery);
    assert!(decoded.delivery_aligned() && decoded.delivery_requested());
    assert_eq!(decoded.pull_refusal(), None, "a read is never a pull");
    assert_eq!(
        decoded.declined_results(),
        Some(vec![OobResult {
            flags: res_flag::DECLINED,
            ..Default::default()
        }])
    );

    // The receiver's pre-admission path (refused data segment) sees the same descriptors.
    let refused = MOSDOp::decode_refused(9, &wire.front, wire.data.len() as u32).unwrap();
    assert_eq!(refused.delivery, request.delivery);
    assert_eq!(refused.ops.len(), 1);
    assert!(refused.ops[0].indata.is_empty());

    // The front-only helpers stop before the tail and keep working with one present.
    assert_eq!(MOSDOp::front_may_write(9, &wire.front), Ok(true));
    let peek = MOSDOp::peek_write(9, &wire.front).unwrap();
    let written = peek.write.expect("one data-carrying op");
    assert_eq!((written.at, written.offset, written.len), (0, 0, 4));
    assert_eq!(peek.pgid, request.pgid);
}

#[test]
fn malformed_descriptor_count_is_ignored() {
    let request = message(vec![OsdOp::write(0, vec![5u8; 4])]);
    let wire = request.encode_version(9, 0).unwrap();
    // Append a vector of two descriptors for a one-op request: not aligned (spec 2.2).
    let mut front = wire.front.clone();
    let mut tail = 2u32.to_le_bytes().to_vec();
    tail.extend(desc(b"a", 0, req_flag::PULL));
    tail.extend(desc(b"b", 0, 0));
    front.extend(&tail);
    let decoded = MOSDOp::decode_shared(9, &front, &wire.data).unwrap();
    assert_eq!(decoded.delivery.len(), 2);
    assert!(!decoded.delivery_aligned());
    assert!(!decoded.delivery_requested());
    assert_eq!(decoded.pull_refusal(), None, "pulls are not executed");
    assert_eq!(decoded.declined_results(), None, "reads inline, no results");
}

#[test]
fn pull_refusal_follows_the_spec_order() {
    let pulled = |op: OsdOp, flags: u32| {
        let mut m = message(vec![op]);
        m.flags = flag::WRITE;
        m.delivery = vec![DeliveryDescriptor {
            token: b"tok".to_vec(),
            base_offset: 0,
            flags,
        }];
        m
    };
    // A pull without CEPH_OSD_FLAG_WRITE.
    let mut m = pulled(OsdOp::write(0, vec![]), req_flag::PULL);
    m.ops[0].set_extent(Extent {
        length: 16,
        ..Default::default()
    });
    m.flags = 0;
    assert_eq!(m.pull_refusal(), Some(errno::EINVAL));
    // A pull flag on an op that is not WRITE/WRITEFULL.
    let m = pulled(OsdOp::read(0, 16), req_flag::PULL);
    assert_eq!(m.pull_refusal(), Some(errno::EINVAL));
    // A foreign request flag on a pull.
    let m = pulled(OsdOp::write(0, vec![]), req_flag::PULL | 0x1000);
    assert_eq!(m.pull_refusal(), Some(errno::EOPNOTSUPP));
    // Inline data on a pull op.
    let m = pulled(OsdOp::write(0, vec![1, 2, 3]), req_flag::PULL);
    assert_eq!(m.pull_refusal(), Some(errno::EINVAL));
    // A well-formed pull with no executor.
    let m = pulled(OsdOp::write(0, vec![]), req_flag::PULL);
    assert_eq!(m.pull_refusal(), Some(errno::EOPNOTSUPP));
    // The empty token asks for nothing, whatever the flags say.
    let mut m = pulled(OsdOp::write(0, vec![]), req_flag::PULL);
    m.delivery[0].token.clear();
    assert_eq!(m.pull_refusal(), None);
    assert_eq!(m.declined_results(), None);
    // A read with a PULL bit is not a pull either: the descriptor names no payload source.
    let m = pulled(OsdOp::read(0, 16), 0);
    assert_eq!(m.pull_refusal(), None);
    assert_eq!(
        m.declined_results(),
        Some(vec![OobResult {
            flags: res_flag::DECLINED,
            ..Default::default()
        }])
    );
}

#[test]
fn no_result_reply_stays_byte_identical_to_stock_v8() {
    let reply = MOSDOpReply::default();
    let segs = reply.encode(0).unwrap();
    assert_eq!(segs.front, default_v8_reply());
    assert!(segs.middle.is_empty() && segs.data.is_empty());
    let decoded = MOSDOpReply::decode_shared(8, &segs.front, &segs.data).unwrap();
    assert!(decoded.results.is_empty());
}

#[test]
fn result_vector_round_trips_after_the_trace() {
    let range = CrcRange {
        ofs: 8,
        len: 0x1000,
        crc64: 0x0102_0304_0506_0708,
        crc32c: 0x0a0b_0c0d,
    };
    let results = vec![
        OobResult {
            flags: res_flag::DECLINED,
            ..Default::default()
        },
        OobResult {
            bytes: 0x1000,
            crc64: 0x1112_1314_1516_1718,
            flags: res_flag::CRC64NVME | res_flag::COMBINABLE | res_flag::RANGES | res_flag::CRC32C,
            ranges: vec![range],
            crc32c: 0xdead_beef,
        },
    ];
    let reply = MOSDOpReply {
        oid: b"o".to_vec(),
        ops: vec![OsdOp::read(0, 0x1000), OsdOp::read(0, 0x1000)],
        results: results.clone(),
        ..Default::default()
    };
    let segs = reply.encode(0).unwrap();
    let plain = MOSDOpReply {
        results: Vec::new(),
        ..reply.clone()
    }
    .encode(0)
    .unwrap();
    assert_eq!(&segs.front[..plain.front.len()], &plain.front[..]);
    // vector count + two ENV(1,1) results, the second holding one ENV(1,1) range.
    assert_eq!(
        segs.front.len(),
        plain.front.len() + 4 + (6 + 28) + (6 + 8 + 8 + 4 + (4 + 34) + 4)
    );
    let decoded = MOSDOpReply::decode_shared(8, &segs.front, &segs.data).unwrap();
    assert_eq!(decoded.results, results);
    assert_eq!(decoded.oid, b"o");
    assert_eq!(decoded.ops.len(), 2);
}

#[test]
fn hand_built_result_tail_is_read_by_a_stock_shaped_decoder() {
    // A v8 reply front whose trace is followed by one DECLINED result, built byte by byte from spec 2.3/2.4.
    let mut front = default_v8_reply();
    front.extend(1u32.to_le_bytes()); // vector<oob_result_t> count
    front.extend([1, 1, 28, 0, 0, 0]); // ENV(1,1), body 28
    front.extend([0u8; 8]); // bytes
    front.extend([0u8; 8]); // crc64
    front.extend(res_flag::DECLINED.to_le_bytes());
    front.extend(0u32.to_le_bytes()); // ranges
    front.extend(0u32.to_le_bytes()); // crc32c
    let decoded = MOSDOpReply::decode_shared(8, &front, &bytes::Bytes::new()).unwrap();
    assert_eq!(
        decoded.results,
        vec![OobResult {
            flags: res_flag::DECLINED,
            ..Default::default()
        }]
    );
}

#[test]
fn pull_record_is_thirty_bytes_with_flags_before_crc64() {
    let record = PullRecord {
        bytes: 0x2000,
        flags: res_flag::COMBINABLE | res_flag::RANGES | res_flag::CRC64NVME,
        crc64: 0x0011_2233_4455_6677,
        crc32c: 0x8899_aabb,
    };
    let mut want = vec![1, 1];
    want.extend(24u32.to_le_bytes()); // ENV(1,1) body: u64 bytes, u32 flags, u64 crc64, u32 crc32c
    want.extend(0x2000u64.to_le_bytes());
    want.extend((res_flag::COMBINABLE | res_flag::RANGES | res_flag::CRC64NVME).to_le_bytes());
    want.extend(0x0011_2233_4455_6677u64.to_le_bytes());
    want.extend(0x8899_aabbu32.to_le_bytes());
    assert_eq!(want.len(), PullRecord::ENCODED_LEN);
    assert_eq!(record.encode_to_vec().unwrap(), want);
    assert_eq!(denc::from_slice::<PullRecord>(&want).unwrap(), record);
    assert!(record.is_valid());

    // Not a record: bytes 0, a foreign flag, or a truncation.
    let mut empty = want.clone();
    empty[6..14].copy_from_slice(&0u64.to_le_bytes());
    assert!(denc::from_slice::<PullRecord>(&empty).is_err());
    let mut foreign = want.clone();
    foreign[14..18].copy_from_slice(&(res_flag::LANDED).to_le_bytes());
    assert!(denc::from_slice::<PullRecord>(&foreign).is_err());
    assert!(denc::from_slice::<PullRecord>(&want[..29]).is_err());
}

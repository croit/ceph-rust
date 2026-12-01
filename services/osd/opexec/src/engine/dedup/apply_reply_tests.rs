// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
use super::*;
use crate::test_common::{TDedup, TPg, engine, mkop, reply_of, settle};
use sha2::Digest;

#[test]
fn malformed_apply_incarnation_fails_without_converting() {
    for outdata in [None, Some(vec![]), Some(vec![1; 7]), Some(vec![0; 8])] {
        let mut pg = TPg::new();
        pg.dedup = Some(TDedup {
            user_pool: 3,
            apps: Default::default(),
            topology: Ok(()),
            features: true,
            link_max: 0,
            min_refs: 2,
            ec_src: None,
        });
        let mut eng = engine(&pg);
        let data = bytes::Bytes::from_static(b"master content");
        let digest = sha2::Sha256::digest(&data).to_vec();
        let name = dl::master_name(1, &digest).unwrap();
        let mut op = OsdOp::new(code::DEDUP);
        op.indata = denc::to_vec(&DedupReq {
            user_pool: 3,
            alg: 1,
            digest,
            sources: (0..2)
                .map(|i| dl::DedupSource {
                    osd: i,
                    incarnation: 2,
                    onode_id: i as u64,
                    hash: i as u32,
                })
                .collect(),
        })
        .unwrap()
        .into();
        let req = ClientReq::internal(7, 9, EntityName::client(7), mkop(&name, vec![op]));
        eng.on_op(&mut pg, req);
        let probes: Vec<_> = eng
            .take_out()
            .into_iter()
            .filter_map(|o| match o {
                Out::SrcCall { step, call, .. } => Some((step, call)),
                _ => None,
            })
            .collect();
        assert_eq!(probes.len(), 2);
        for (step, call) in probes {
            let want_data = matches!(call.kind, SrcKind::Probe { want_data: true });
            eng.on_src_reply(
                &mut pg,
                step,
                Ok(SrcReply {
                    r: 0,
                    size: data.len() as u64,
                    data: if want_data {
                        vec![data.clone()]
                    } else {
                        vec![]
                    },
                }),
            );
        }
        // Corrupt the actual txn 1 answer after execution, before its commit completion reaches the run.
        let txn = eng
            .inflight
            .values_mut()
            .find(|i| i.req.conn == DEDUP_CONN)
            .unwrap();
        if let Some(data) = outdata {
            txn.reply.ops[0].outdata = data.into();
        } else {
            txn.reply.ops.clear();
        }
        let mut outs = settle(&mut pg, &mut eng);
        assert!(
            !outs.iter().any(|o| matches!(o, Out::SrcCall { .. })),
            "invalid incarnation must never reach a source: {outs:?}"
        );
        assert_eq!(
            reply_of(&mut outs, 7, 9).expect("DEDUP failed").result,
            -errno::EIO
        );
        assert!(eng.dedups.is_empty());
    }
}

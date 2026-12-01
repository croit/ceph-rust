// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! A stalled active push must not block writes to the rest of its scan batch (#6). Queued overwrites, deletes,
//! and snapshot clones still have to reach the backfill target before its cursor advances.
mod common;
use common::*;
use denc::types::{CollT, Eversion, Ghobject, Hobject, SnapId, UTime};
use peering::{Body, PgStoreOps, WriteEntry, WriteReq};
use pgwire::LogOp;
use replwire::{ObjectInfo, ReplMsg, Transaction, TxnOp};
use std::collections::BTreeMap;

fn put(s: &mut Sim, name: &str, data: &[u8]) -> u64 {
    s.write_ops(
        1,
        0,
        name,
        &[EcOp::Touch, EcOp::Write(0, data.to_vec())],
        Some(data.len() as u64),
    )
    .expect("unselected object accepts a write")
}

/// Clone the queued head, then overwrite it in the same transaction, as make_writeable does. In particular,
/// executing this transaction on the stale target would clone its old payload, not our current one.
fn clone_and_overwrite(s: &mut Sim, name: &str, old_size: usize, data: &[u8]) -> (u64, Hobject) {
    let lead = s.lead_spg(1, 0);
    let primary = s.primary_of(lead.pgid);
    let v = s.pg(primary, lead).unwrap().next_version();
    let head = hobj(1, name);
    let mut clone = head.clone();
    clone.snap = SnapId(5);
    let mut t = Transaction::new();
    let cx = t.coll(&CollT::Pg(lead));
    let src = t.obj(&Ghobject::head(head.clone(), lead.shard));
    let dst = t.obj(&Ghobject::head(clone.clone(), lead.shard));
    t.push(
        cx,
        TxnOp::Clone {
            oid: src,
            dest_oid: dst,
        },
    );
    let ci = denc::to_vec(&ObjectInfo {
        soid: clone.clone(),
        version: v,
        size: old_size as u64,
        user_version: v.version,
        ..Default::default()
    })
    .unwrap();
    t.push(
        cx,
        TxnOp::SetAttr {
            oid: dst,
            name: b"_",
            value: &ci,
        },
    );
    let hv = Eversion::new(v.epoch, v.version + 1);
    let hi = denc::to_vec(&ObjectInfo {
        soid: head.clone(),
        version: hv,
        size: data.len() as u64,
        user_version: hv.version,
        ..Default::default()
    })
    .unwrap();
    t.push(
        cx,
        TxnOp::Write {
            oid: src,
            off: 0,
            data: replwire::Data::new(data),
        },
    );
    t.push(
        cx,
        TxnOp::SetAttr {
            oid: src,
            name: b"_",
            value: &hi,
        },
    );
    let entries = [(LogOp::CLONE, clone.clone(), v), (LogOp::MODIFY, head, hv)]
        .into_iter()
        .map(|(op, soid, version)| WriteEntry {
            op,
            soid,
            user_version: version.version,
            mtime: UTime::default(),
            snaps: if op == LogOp::CLONE {
                peering::snaps::encode_snaps(&[5])
            } else {
                vec![]
            },
            return_code: 0,
            op_returns: vec![],
            prior: None,
        })
        .collect();
    let tid = s
        .submit_raw(
            1,
            0,
            WriteReq {
                entries,
                txn_data: t.encode_v9().unwrap().into(),
                ..Default::default()
            },
        )
        .expect("queued head accepts a snapshot write");
    (tid, clone)
}

#[test]
fn queued_backfill_writes_finish_while_an_active_push_waits() {
    for mode in 0..3 {
        // replicated, legacy EC, optimized EC
        for read_after_queue in [false, true] {
            let mut s = Sim::new(860 + mode * 2 + u64::from(read_after_queue));
            s.read_after_queue = read_after_queue;
            for o in 0..3 {
                s.add_osd_cfg(o, |c| {
                    c.ec_enable = ec::EcEnable::All;
                    c.ec_enable_optimized = ec::EcEnable::All;
                    c.ec_primary = true;
                    c.ec_opt_primary = true;
                    c.min_pg_log_entries = 4;
                    c.pg_log_trim_min = 1;
                    c.pg_log_trim_max = 20;
                    c.recovery_max_active = 1;
                    c.backfill_scan_min = 64;
                    c.backfill_scan_max = 512;
                });
            }
            s.run_for(50 * MS);
            match mode {
                0 => s.create_pool(1, 3, 2, 1),
                1 => s.create_pool_ec(1, 2, 1, 4096, true, 1),
                _ => s.create_pool_ec_opt(1, 2, 1, 4096, true, 1),
            }
            s.run_until(60_000 * MS, "initial pool clean", |s| s.pool_clean(1));
            let lead = s.lead_spg(1, 0);
            let primary = s.primary_of(lead.pgid);
            let victim = *s
                .acting_of(lead.pgid)
                .iter()
                .rev()
                .find(|o| **o != primary)
                .unwrap();
            let mut model = BTreeMap::new();
            for i in 0..8 {
                let name = format!("a{i}");
                let data = vec![i as u8; 12288];
                let tid = put(&mut s, &name, &data);
                s.wait_writes(&[tid], lead);
                model.insert(hobj(1, &name), data);
            }
            s.kill(victim);
            s.run_for(300 * MS);
            // Every old head differs from the target's copy; new objects also exhaust the retained log.
            for i in 0..48 {
                let name = if i < 8 {
                    format!("a{i}")
                } else {
                    format!("b{i}")
                };
                let data = vec![i as u8 + 50; 12288];
                let tid = put(&mut s, &name, &data);
                s.wait_writes(&[tid], lead);
                model.insert(hobj(1, &name), data);
            }
            s.capture = true;
            s.drop_next.push((victim, primary, 107)); // retain one active transfer while clients write to its tail
            s.restart(victim);
            s.run_until(60_000 * MS, "backfill push reply held", |s| {
                s.dropped_lost > 0
            });
            let reply = s
                .captured
                .iter()
                .find_map(|(from, to, body)| match body {
                    Body::Repl(ReplMsg::PushReply(m)) if (*from, *to) == (victim, primary) => {
                        Some(m.clone())
                    }
                    _ => None,
                })
                .expect("captured reply");
            let active = reply.replies[0].soid.clone();
            assert!(s.pg(primary, lead).unwrap().obj_degraded(&active));
            let mut queued: Vec<_> = model
                .keys()
                .map(|oid| String::from_utf8(oid.oid.clone()).unwrap())
                .filter(|name| hobj(1, name) != active)
                .collect();
            queued.sort_by_key(|name| hobj(1, name));
            assert!(
                queued
                    .iter()
                    .all(|name| !s.pg(primary, lead).unwrap().obj_degraded(&hobj(1, name))),
                "mode {mode}: unselected batch must accept writes"
            );

            let overwrite = queued[0].clone();
            let snapshot = queued
                .iter()
                .find(|n| n.starts_with('a') && **n != overwrite)
                .unwrap()
                .clone();
            let delete = queued
                .iter()
                .find(|n| **n != overwrite && **n != snapshot)
                .unwrap()
                .clone();
            let data = vec![201; 12288];
            let t1 = put(&mut s, &overwrite, &data);
            model.insert(hobj(1, &overwrite), data);
            let clone_data = model[&hobj(1, &snapshot)].clone();
            let data = vec![202; 12288];
            let (t2, clone) = clone_and_overwrite(&mut s, &snapshot, clone_data.len(), &data);
            model.insert(hobj(1, &snapshot), data);
            model.insert(clone, clone_data);
            let t3 = s
                .write_ops(1, 0, &delete, &[EcOp::Remove], None)
                .expect("queued delete accepted");
            model.remove(&hobj(1, &delete));
            s.wait_writes(&[t1, t2, t3], lead);
            assert!(
                s.pg(primary, lead).unwrap().obj_degraded(&active),
                "clients finish before the active push"
            );
            // The changed queued head is still the stale version on the target; its write was log-only there.
            let replica = s.spg_on(victim, 1, 0);
            assert_ne!(
                s.nodes[&victim]
                    .store
                    .object_version(replica, &hobj(1, &overwrite))
                    .ok(),
                s.nodes[&primary]
                    .store
                    .object_version(lead, &hobj(1, &overwrite))
                    .ok(),
                "the target has not applied the queued overwrite"
            );
            // Release the active push while an older write to the next object is still uncommitted. Selection
            // must freeze it before waiting, so new client writes cannot keep its drain open indefinitely.
            s.pg_commit_hold = Some((primary, lead, s.now + 80 * MS));
            let data = vec![203; 12288];
            let t4 = put(&mut s, &overwrite, &data);
            model.insert(hobj(1, &overwrite), data);
            s.inject(victim, primary, Body::Repl(ReplMsg::PushReply(reply)));
            s.run_until(40 * MS, "next push waits for its older write", |s| {
                s.pg(primary, lead)
                    .unwrap()
                    .obj_degraded(&hobj(1, &overwrite))
            });
            assert!(
                !s.is_acked(lead, t4),
                "the selected object's older write is still draining"
            );
            assert!(
                matches!(
                    s.write_ops(1, 0, &overwrite, &[EcOp::Touch], Some(12288)),
                    Err(peering::WriteErr::Degraded(_))
                ),
                "new writes cannot race the drain"
            );
            let tail = queued
                .iter()
                .rev()
                .find(|n| **n != overwrite && **n != snapshot && **n != delete)
                .unwrap();
            let data = vec![204; 12288];
            let t5 = put(&mut s, tail, &data);
            model.insert(hobj(1, tail), data);
            s.wait_writes(&[t4, t5], lead);
            s.run_until(120_000 * MS, "backfill clean after queued writes", |s| {
                s.pool_clean(1)
            });
            s.run_for(500 * MS);

            let be = ecback::Backend::from_parts(
                "isa",
                "reed_sol_van",
                (2, 1),
                (8192, 4096),
                vec![0, 1, 2],
                true,
            )
            .unwrap();
            for (sh, osd) in s.acting_of(lead.pgid).iter().enumerate() {
                let spg = s.spg_on(*osd, 1, 0);
                let objs = s.nodes[osd].store.objects(spg);
                assert_eq!(objs.len(), model.len(), "mode {mode}: object count");
                for (oid, data) in &model {
                    let want = if mode == 0 {
                        data.clone()
                    } else {
                        let mut padded = data.clone();
                        padded.resize(data.len().div_ceil(8192) * 8192, 0);
                        let mut shard = be.encode_stripes(&padded)[sh].clone();
                        if mode == 2 {
                            shard.truncate(ec::geom::opt_shard_size(
                                data.len() as u64,
                                8192,
                                4096,
                                2,
                                sh as u32,
                            ) as usize);
                        }
                        shard
                    };
                    assert!(
                        objs[oid].data == want,
                        "mode {mode}, osd.{osd}, {oid:?}: payload differs"
                    );
                    assert_eq!(
                        s.nodes[osd].store.object_version(spg, oid).unwrap(),
                        s.nodes[&primary].store.object_version(lead, oid).unwrap(),
                        "object generation"
                    );
                }
            }
            s.assert_persisted_consistent();
        }
    }
}

// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Master verification of a deep scrub on an EC tier PG (doc/spec/dedup-linking.md 12.4, peering `scrubp.rs` `vfy`): the
//! primary hands out every clean master of its PG one at a time and finishes the scrub only after the answers; any
//! other end of the session cancels what is outstanding.
mod common;
use common::*;
use peering::PgStoreOps;
use peering::scrubp::vfy::VerifyOutcome;

const POOL: u64 = 1;

/// A 3-OSD EC pool (k=2, m=1) with masters `m1` / `m2` (they carry `dedup_inc`) and an ordinary object `plain`.
fn cluster(tier: bool) -> (Sim, denc::types::SpgT, i32) {
    let mut s = Sim::new(7);
    for o in 0..3 {
        s.add_osd_cfg(o, |c| {
            c.ec_enable = ec::EcEnable::All;
            c.ec_primary = true;
        });
    }
    s.run_for(50 * MS);
    s.create_pool_ec(POOL, 2, 1, 32, false, 1);
    s.run_for(2000 * MS);
    s.run_until(60_000 * MS, "ec pool clean", |s| s.pool_clean(POOL));
    let lead = s.lead_spg(POOL, 0);
    for (i, name) in ["m1", "m2", "plain"].into_iter().enumerate() {
        let d: Vec<u8> = (0..64).map(|j| (i * 7 + j) as u8).collect();
        let ss = denc::to_vec(&replwire::SnapSet::default()).unwrap();
        let mut ops = vec![
            EcOp::Touch,
            EcOp::Write(0, d.clone()),
            EcOp::Attr("snapset", ss),
        ];
        if name != "plain" {
            ops.push(EcOp::Attr("dedup_inc", 5u64.to_le_bytes().to_vec()));
        }
        let t = s
            .write_ops(POOL, 0, name, &ops, Some(d.len() as u64))
            .unwrap();
        s.wait_writes(&[t], lead);
    }
    s.run_for(300 * MS);
    if tier {
        for n in s.nodes.values() {
            n.store.set_dedup_tiers([POOL].into());
        }
    }
    let prim = s.primary_of(lead.pgid);
    (s, lead, prim)
}

fn deep_scrub(s: &mut Sim, prim: i32, lead: denc::types::SpgT) {
    s.call(prim, |set, now, st| {
        set.request_scrub(now, lead, true, false, st)
    });
}

fn answer(
    s: &mut Sim,
    prim: i32,
    lead: denc::types::SpgT,
    soid: &denc::types::Hobject,
    o: VerifyOutcome,
) {
    s.call(prim, |set, now, st| {
        set.with_pg(now, lead, st, |pg| pg.scrub_verify_done(soid, o))
            .map(|x| x.1)
            .unwrap_or_default()
    });
}

fn errs(s: &Sim, prim: i32, lead: denc::types::SpgT) -> i64 {
    s.pg(prim, lead)
        .unwrap()
        .info()
        .stats
        .stats
        .sum
        .num_deep_scrub_errors
}

/// The scrub hands out the masters one at a time (never a plain object), waits for each answer and finishes after the
/// last; a mismatch or a failed verification is one deep scrub error with a cluster log line, a dropped one is none.
#[test]
fn the_scrub_verifies_every_master_one_at_a_time_and_finishes_after_the_answers() {
    for (second, deep_errs, line) in [
        (VerifyOutcome::Clean, 0, None),
        (VerifyOutcome::Dropped, 0, None),
        (
            VerifyOutcome::Mismatch("data hash 00 does not match the name".into()),
            1,
            Some("data hash 00"),
        ),
        (VerifyOutcome::Failed(5), 1, Some("error 5")),
    ] {
        let (mut s, lead, prim) = cluster(true);
        deep_scrub(&mut s, prim, lead);
        s.run_until(60_000 * MS, "first master handed out", |s| {
            !s.verify.is_empty()
        });
        s.run_for(2000 * MS);
        assert_eq!(s.verify.len(), 1, "one master in flight: {:?}", s.verify);
        assert!(
            s.pg(prim, lead).unwrap().scrub_running(),
            "waits for the answer"
        );
        let (_, spg, first) = s.verify[0].clone();
        assert_eq!((spg, first.oid.as_slice()), (lead, b"m1".as_slice()));
        answer(&mut s, prim, lead, &first, VerifyOutcome::Clean);
        s.run_until(60_000 * MS, "second master handed out", |s| {
            s.verify.len() == 2
        });
        s.run_for(2000 * MS);
        assert_eq!(s.verify.len(), 2, "the third object is no master");
        assert!(s.pg(prim, lead).unwrap().scrub_running());
        let second_oid = s.verify[1].2.clone();
        assert_eq!(second_oid.oid, b"m2");
        answer(&mut s, prim, lead, &second_oid, second);
        s.run_until(60_000 * MS, "scrub finished", |s| {
            !s.pg(prim, lead).unwrap().scrub_running()
        });
        assert_eq!(errs(&s, prim, lead), deep_errs);
        let notes = s.nodes.get_mut(&prim).unwrap().set.take_notices();
        let got = notes
            .iter()
            .find(|n| n.contains("dedup master") && n.contains(":::m2:"));
        assert_eq!(got.is_some(), line.is_some(), "{notes:?}");
        if let (Some(l), Some(n)) = (line, got) {
            assert!(n.starts_with("ERROR") && n.contains(l), "{n}");
        }
        assert!(s.verify_cancels.is_empty());
    }
}

/// An answer for a master that is not outstanding (another one, a finished session) changes nothing.
#[test]
fn a_stray_answer_is_ignored() {
    let (mut s, lead, prim) = cluster(true);
    deep_scrub(&mut s, prim, lead);
    s.run_until(60_000 * MS, "first master handed out", |s| {
        !s.verify.is_empty()
    });
    let other = hobj(POOL, "m2");
    answer(&mut s, prim, lead, &other, VerifyOutcome::Failed(5));
    s.run_for(1000 * MS);
    assert_eq!(s.verify.len(), 1, "m1 is still the one in flight");
    let first = s.verify[0].2.clone();
    answer(&mut s, prim, lead, &first, VerifyOutcome::Clean);
    s.run_until(60_000 * MS, "second master", |s| s.verify.len() == 2);
    let second = s.verify[1].2.clone();
    answer(&mut s, prim, lead, &second, VerifyOutcome::Clean);
    s.run_until(60_000 * MS, "scrub finished", |s| {
        !s.pg(prim, lead).unwrap().scrub_running()
    });
    assert_eq!(errs(&s, prim, lead), 0);
    // a late answer after the session
    answer(&mut s, prim, lead, &second, VerifyOutcome::Failed(5));
    assert_eq!(errs(&s, prim, lead), 0);
}

/// Operator abort and interval change cancel the outstanding verification; the next deep scrub starts over.
#[test]
fn abort_and_interval_change_cancel_the_outstanding_verification() {
    let (mut s, lead, prim) = cluster(true);
    deep_scrub(&mut s, prim, lead);
    s.run_until(60_000 * MS, "master handed out", |s| !s.verify.is_empty());
    s.call(prim, |set, now, st| {
        set.with_pg(now, lead, st, |pg| pg.scrub_abort(now, st))
            .map(|x| x.1)
            .unwrap_or_default()
    });
    assert_eq!(s.verify_cancels, vec![(prim, lead)]);
    assert!(!s.pg(prim, lead).unwrap().scrub_running());
    // interval change: a replica goes away
    s.verify.clear();
    s.verify_cancels.clear();
    s.run_for(10_000 * MS);
    deep_scrub(&mut s, prim, lead);
    s.run_until(120_000 * MS, "master handed out again", |s| {
        !s.verify.is_empty()
    });
    let replica = s
        .acting_of(lead.pgid)
        .into_iter()
        .find(|o| *o != prim)
        .unwrap();
    s.kill(replica);
    s.mark_down(replica);
    s.run_until(60_000 * MS, "cancelled", |s| !s.verify_cancels.is_empty());
    assert_eq!(s.verify_cancels[0], (prim, lead));
    assert!(!s.pg(prim, lead).unwrap().scrub_running());
}

/// A pool that is no tier pool, a shallow scrub and a master the EC comparison found bad are not verified.
#[test]
fn only_clean_masters_of_tier_pools_in_deep_scrubs_are_verified() {
    let (mut s, lead, prim) = cluster(false);
    deep_scrub(&mut s, prim, lead);
    s.run_until(60_000 * MS, "scrub finished", |s| {
        s.pg(prim, lead).unwrap().scrub_counts().0 > 0
    });
    assert!(s.verify.is_empty(), "not a tier pool");

    let (mut s, lead, prim) = cluster(true);
    s.call(prim, |set, now, st| {
        set.request_scrub(now, lead, false, false, st)
    });
    s.run_until(60_000 * MS, "scrub finished", |s| {
        s.pg(prim, lead).unwrap().scrub_counts().0 > 0
    });
    assert!(s.verify.is_empty(), "shallow scrub");

    // m1's shard on a peer flipped: the EC comparison reports it, only m2 is handed out
    let (mut s, lead, prim) = cluster(true);
    let peer = s
        .acting_of(lead.pgid)
        .into_iter()
        .find(|o| *o != prim)
        .unwrap();
    let sp = s.spg_on(peer, POOL, 0);
    s.nodes
        .get_mut(&peer)
        .unwrap()
        .store
        .pgs
        .get_mut(&sp)
        .unwrap()
        .objects
        .get_mut(&hobj(POOL, "m1"))
        .unwrap()
        .data[3] ^= 0xFF;
    deep_scrub(&mut s, prim, lead);
    s.run_until(60_000 * MS, "master handed out", |s| !s.verify.is_empty());
    assert_eq!(s.verify[0].2.oid, b"m2", "{:?}", s.verify);
}

mod master_txn {
    //! A master txn as the engine builds it (doc/spec/dedup-linking.md 12.2: `DEDUP_APPLY` + `WRITEFULL` on creation,
    //! system attrs, link keys as omap, removal at `count == 0`) is an ordinary write of the optimized EC primary: the
    //! data chunks reach every shard, attrs every primary-capable shard, the omap its records.
    use super::common::*;
    use denc::types::{CollT, Eversion, Ghobject, Hobject};
    use peering::{WriteEntry, WriteReq};
    use replwire::oi::{ObjectInfo, flag};
    use replwire::txn::{Transaction, TxnOp};

    const POOL: u64 = 1;
    const NP: usize = 1;

    fn entry(op: pgwire::LogOp, soid: &Hobject, v: Eversion) -> WriteEntry {
        WriteEntry {
            op,
            soid: soid.clone(),
            user_version: v.version,
            mtime: Default::default(),
            snaps: vec![],
            return_code: 0,
            op_returns: vec![],
            prior: None,
        }
    }

    type ShardView = Option<(usize, Option<Vec<u8>>, Vec<Vec<u8>>)>;
    type Attrs<'a> = &'a [(&'a str, Vec<u8>)];

    /// One write of master `name`: `data` (WRITEFULL), `attrs`, omap `set` / `rm`, or removal.
    fn master_write(
        s: &mut Sim,
        name: &str,
        data: Option<&[u8]>,
        attrs: Attrs,
        set: &[(&[u8], &[u8])],
        rm: &[&[u8]],
        remove: bool,
    ) {
        let lead = s.lead_spg(POOL, 0);
        let osd = s.primary_of(lead.pgid);
        let soid = hobj(POOL, name);
        let version = s.pg(osd, lead).unwrap().next_version();
        let gh = Ghobject::new(soid.clone(), Ghobject::NO_GEN, lead.shard);
        let mut t = Transaction::new();
        let cx = t.coll(&CollT::Pg(lead));
        let ox = t.obj(&gh);
        let oi;
        if remove {
            t.push(cx, TxnOp::Remove { oid: ox });
        } else {
            t.push(cx, TxnOp::Touch { oid: ox });
            if let Some(d) = data {
                t.push(cx, TxnOp::Truncate { oid: ox, size: 0 });
                t.push(
                    cx,
                    TxnOp::Write {
                        oid: ox,
                        off: 0,
                        data: replwire::Data::new(d),
                    },
                );
            }
            for (k, v) in attrs {
                t.push(
                    cx,
                    TxnOp::SetAttr {
                        oid: ox,
                        name: k.as_bytes(),
                        value: v,
                    },
                );
            }
            if !set.is_empty() {
                t.push(
                    cx,
                    TxnOp::OmapSetKeys {
                        oid: ox,
                        pairs: set.iter().map(|(k, v)| (*k, *v)).collect(),
                    },
                );
            }
            if !rm.is_empty() {
                t.push(
                    cx,
                    TxnOp::OmapRmKeys {
                        oid: ox,
                        keys: rm.to_vec(),
                    },
                );
            }
            oi = denc::to_vec(&ObjectInfo {
                soid: soid.clone(),
                version,
                size: data.map_or_else(
                    || {
                        s.nodes[&osd]
                            .store
                            .pgs
                            .get(&lead)
                            .and_then(|p| p.objects.get(&soid))
                            .and_then(|o| o.xattrs.get(b"_".as_slice()))
                            .and_then(|b| denc::from_slice::<ObjectInfo>(b).ok())
                            .map_or(0, |oi| oi.size)
                    },
                    |d| d.len() as u64,
                ),
                user_version: version.version,
                flags: flag::OMAP,
                ..Default::default()
            })
            .unwrap();
            t.push(
                cx,
                TxnOp::SetAttr {
                    oid: ox,
                    name: b"_",
                    value: &oi,
                },
            );
        }
        let lop = if remove {
            pgwire::LogOp::DELETE
        } else {
            pgwire::LogOp::MODIFY
        };
        let req = WriteReq {
            entries: vec![entry(lop, &soid, version)],
            txn_data: t.encode_v9().unwrap().into(),
            ..Default::default()
        };
        let tid = s.submit_raw(POOL, 0, req).expect("accepted");
        s.wait_writes(&[tid], lead);
    }

    fn rolled_forward(s: &Sim) -> bool {
        let acting = s.acting_of(denc::types::PgT::new(POOL, 0));
        acting.iter().all(|o| {
            let pg = s.pg(*o, s.spg_on(*o, POOL, 0)).unwrap();
            pg.log().log.can_rollback_to == pg.log().head()
        })
    }

    /// The log is rolled forward everywhere and the idle roll-forward reached the peers' omap.
    fn settle(s: &mut Sim) {
        s.run_until(30_000 * MS, "rolled forward", rolled_forward);
        s.run_for(3000 * MS);
    }

    /// Per acting position: `(data length, attr value of dedup_count, omap keys)`; `None` = object absent there.
    fn shards(s: &Sim, name: &str) -> Vec<ShardView> {
        let acting = s.acting_of(denc::types::PgT::new(POOL, 0));
        let h = hobj(POOL, name);
        acting
            .iter()
            .map(|o| {
                s.nodes[o]
                    .store
                    .pgs
                    .get(&s.spg_on(*o, POOL, 0))
                    .and_then(|p| p.objects.get(&h))
                    .map(|x| {
                        (
                            x.data.len(),
                            x.xattrs.get(b"dedup_count".as_slice()).cloned(),
                            x.omap.keys().cloned().collect(),
                        )
                    })
            })
            .collect()
    }

    #[test]
    fn a_master_is_created_updated_and_removed_by_ordinary_ec_writes() {
        let mut s = Sim::new(11);
        for o in 0..4 {
            s.add_osd_cfg(o, |c| {
                c.ec_enable = ec::EcEnable::All;
                c.ec_enable_optimized = ec::EcEnable::All;
                c.ec_primary = true;
                c.ec_opt_primary = true;
            });
        }
        s.run_for(50 * MS);
        s.create_pool_ec_opt(POOL, 2, 2, 4096, true, 1);
        s.run_for(2000 * MS);
        s.run_until(60_000 * MS, "ec pool clean", |s| s.pool_clean(POOL));
        let data: Vec<u8> = (0..9000).map(|i| (i % 251) as u8).collect();
        let k = |id: u64| id.to_be_bytes();
        let attrs = |count: u64| -> Vec<(&'static str, Vec<u8>)> {
            vec![
                ("dedup_inc", 7u64.to_le_bytes().to_vec()),
                ("dedup_next", 3u64.to_le_bytes().to_vec()),
                ("dedup_count", count.to_le_bytes().to_vec()),
            ]
        };
        // creation: WRITEFULL + system attrs + two link keys in one txn
        master_write(
            &mut s,
            "sha256.m",
            Some(&data),
            &attrs(2),
            &[(&k(1), b"\x01"), (&k(2), b"\x01")],
            &[],
            false,
        );
        settle(&mut s);
        s.run_for(3000 * MS);
        for (pos, sh) in shards(&s, "sha256.m").into_iter().enumerate() {
            let (len, count, keys) = sh.unwrap_or_else(|| panic!("shard {pos} lacks the master"));
            assert!(len > 0, "shard {pos} holds a chunk column");
            if pos != NP {
                assert_eq!(count, Some(2u64.to_le_bytes().to_vec()), "pos {pos}");
                assert_eq!(keys, vec![k(1).to_vec(), k(2).to_vec()], "pos {pos}");
            }
        }
        // Quarantine is the ordinary attr-only master txn, replicated to primary-capable shards.
        master_write(
            &mut s,
            "sha256.m",
            None,
            &[("dedup_broken", 7u64.to_le_bytes().to_vec())],
            &[],
            &[],
            false,
        );
        settle(&mut s);
        for (pos, osd) in s
            .acting_of(denc::types::PgT::new(POOL, 0))
            .into_iter()
            .enumerate()
        {
            let spg = s.spg_on(osd, POOL, 0);
            let o = &s.nodes[&osd].store.pgs[&spg].objects[&hobj(POOL, "sha256.m")];
            if pos != NP {
                assert_eq!(
                    o.xattrs.get(b"dedup_broken".as_slice()),
                    Some(&7u64.to_le_bytes().to_vec())
                );
            }
        }
        // UNREF-like: one key less and the count attr, no data
        master_write(
            &mut s,
            "sha256.m",
            None,
            &[("dedup_count", 1u64.to_le_bytes().to_vec())],
            &[],
            &[&k(1)],
            false,
        );
        settle(&mut s);
        for (pos, sh) in shards(&s, "sha256.m").into_iter().enumerate() {
            let (len, count, keys) = sh.expect("still there");
            assert!(len > 0, "data untouched on shard {pos}");
            if pos != NP {
                assert_eq!(count, Some(1u64.to_le_bytes().to_vec()), "pos {pos}");
                assert_eq!(keys, vec![k(2).to_vec()], "pos {pos}");
            }
        }
        // the last key: removal
        master_write(&mut s, "sha256.m", None, &[], &[], &[], true);
        settle(&mut s);
        assert!(shards(&s, "sha256.m").iter().all(|x| x.is_none()));
    }
}

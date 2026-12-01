// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Gate fairness: named hits, skipped entries and ready operations share a bounded
//! visit budget; continuations make progress without another device wake.
mod common;
use common::*;
use denc::types::EntityAddr;
use opexec::{ClientReq, Engine, Out};
use opwire::OsdOp;
use peering::wake::{CAUSE_MAX, WakeSet};

fn read(tid: u64) -> ClientReq {
    ClientReq {
        placement_read: None,
        conn: 1,
        caps: None,
        tid,
        op: Box::new(mkop(format!("o{tid}").as_bytes(), vec![OsdOp::read(0, 8)])),
        who: client(7),
        addr: EntityAddr::default(),
        peer_addr: EntityAddr::default(),
        features: 0,
    }
}

fn wake(tokens: &[u64]) -> WakeSet {
    let mut w = WakeSet::default();
    for &t in tokens {
        w.push(t);
    }
    w
}

fn slice(pg: &mut TPg, eng: &mut Engine, w: &WakeSet) {
    let before = eng.c.gate_visit_steps + eng.c.parked_retry_steps;
    eng.retry_woken(pg, w);
    assert!(eng.c.gate_visit_steps + eng.c.parked_retry_steps - before <= 128);
}

fn finish(pg: &mut TPg, eng: &mut Engine) {
    for _ in 0..100 {
        if !eng.runs_again() {
            return;
        }
        slice(pg, eng, &WakeSet::NONE);
    }
    panic!("gate did not finish its continuation");
}

#[test]
fn a_large_named_wake_is_bounded_and_overlapping_wakes_do_not_duplicate_ops() {
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    for tid in 1..=4000 {
        pg.obj_pages
            .borrow_mut()
            .insert(format!("o{tid}").into_bytes(), vec![77]);
        eng.on_op(&mut pg, read(tid));
    }
    finish(&mut pg, &mut eng);
    assert!(eng.take_out().is_empty());
    pg.obj_pages.borrow_mut().clear();
    slice(&mut pg, &mut eng, &wake(&[77]));
    assert!(eng.parked_len() >= 4000 - 128);
    assert!(
        eng.runs_again(),
        "retained named hits must schedule a continuation"
    );
    assert!(
        !eng.quiet_without_wake(),
        "the host must keep scheduling retained hits"
    );
    // A second wake for the same token overlaps the retained hit batch.
    slice(&mut pg, &mut eng, &wake(&[77]));
    finish(&mut pg, &mut eng);
    let mut replies: Vec<_> = settle(&mut pg, &mut eng)
        .into_iter()
        .filter_map(|o| {
            if let Out::Reply { tid, .. } = o {
                Some(tid)
            } else {
                None
            }
        })
        .collect();
    replies.sort_unstable();
    assert_eq!(replies, (1..=4000).collect::<Vec<_>>());
    assert!(!eng.has_parked());
}

#[test]
fn an_unnamed_tail_cannot_make_one_slice_walk_a_deep_named_prefix() {
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    for tid in 1..=1000 {
        pg.obj_pages
            .borrow_mut()
            .insert(format!("o{tid}").into_bytes(), vec![tid]);
        eng.on_op(&mut pg, read(tid));
    }
    finish(&mut pg, &mut eng);
    pg.obj_pages.borrow_mut().insert(
        b"o1001".to_vec(),
        (5000..=5000 + CAUSE_MAX as u64).collect(),
    );
    let before = eng.c.gate_visit_steps;
    eng.on_op(&mut pg, read(1001));
    assert!(eng.c.gate_visit_steps - before <= 128);
    assert!(
        eng.runs_again(),
        "the unnamed tail must retain a sweep cursor"
    );
    finish(&mut pg, &mut eng);
    pg.obj_pages.borrow_mut().clear();
    slice(&mut pg, &mut eng, &WakeSet::ALL);
    assert!(
        eng.runs_again(),
        "ready ALL wakes must also yield at the visit budget"
    );
    finish(&mut pg, &mut eng);
    let replies = settle(&mut pg, &mut eng)
        .iter()
        .filter(|o| matches!(o, Out::Reply { .. }))
        .count();
    assert_eq!(replies, 1001);
    assert!(!eng.has_parked());
}

#[test]
fn gated_resends_keep_order_causes_and_latest_delivery_metadata() {
    for paused in [false, true] {
        let mut pg = TPg::new();
        let mut eng = engine(&pg);
        pg.admission_paused = paused;
        pg.obj_pages.borrow_mut().insert(b"o1".to_vec(), vec![77]);
        eng.on_op(&mut pg, read(1));
        let probes = eng.c.wake_probes;
        let mut resend = read(1);
        resend.op.osdmap_epoch = 11;
        resend.op.retry_attempt = 3;
        eng.on_op(&mut pg, resend);
        eng.on_op(&mut pg, read(1)); // older duplicate cannot replace newer metadata
        assert_eq!(eng.parked_len(), 1);
        assert_eq!(eng.c.wake_probes, probes, "resends must not probe again");
        assert!(eng.take_out().is_empty());
        pg.split_epoch = 11;
        pg.admission_paused = false;
        pg.obj_pages.borrow_mut().clear();
        slice(&mut pg, &mut eng, &wake(&[77]));
        finish(&mut pg, &mut eng);
        let out = settle(&mut pg, &mut eng);
        let replies: Vec<_> = out
            .iter()
            .filter_map(|o| match o {
                Out::Reply { tid, reply, .. } => Some((*tid, reply.retry_attempt)),
                _ => None,
            })
            .collect();
        assert_eq!(replies, vec![(1, 3)]);
        assert!(!eng.has_parked());
    }
}

#[test]
fn admission_pause_sleeps_and_resumes_named_and_all_continuations() {
    for all in [false, true] {
        let mut pg = TPg::new();
        let mut eng = engine(&pg);
        for tid in 1..=1000 {
            pg.obj_pages
                .borrow_mut()
                .insert(format!("o{tid}").into_bytes(), vec![77]);
            eng.on_op(&mut pg, read(tid));
        }
        finish(&mut pg, &mut eng);
        pg.obj_pages.borrow_mut().clear();
        slice(
            &mut pg,
            &mut eng,
            &if all { WakeSet::ALL } else { wake(&[77]) },
        );
        assert!(eng.runs_again());
        pg.admission_paused = true;
        slice(&mut pg, &mut eng, &WakeSet::NONE);
        assert!(!eng.runs_again());
        assert!(
            eng.quiet_without_wake(),
            "host must remove admission waits from its sticky set"
        );
        let visits = eng.c.gate_visit_steps;
        for _ in 0..100 {
            slice(&mut pg, &mut eng, &wake(&[77]));
            assert!(eng.skip_wake(&WakeSet::NONE, true, || false));
        }
        assert_eq!(eng.c.gate_visit_steps, visits);
        pg.admission_paused = false;
        // Admission/FIFO progress need not name the original page token.
        assert!(!eng.skip_wake(&wake(&[999]), true, || true));
        slice(&mut pg, &mut eng, &wake(&[999]));
        finish(&mut pg, &mut eng);
        let mut tids: Vec<_> = settle(&mut pg, &mut eng)
            .into_iter()
            .filter_map(|o| match o {
                Out::Reply { tid, .. } => Some(tid),
                _ => None,
            })
            .collect();
        tids.sort_unstable();
        assert_eq!(tids, (1..=1000).collect::<Vec<_>>());
        assert!(!eng.has_parked());
    }
}

#[test]
fn interval_reset_coalesces_inflight_duplicates_before_requeueing() {
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    let write = || {
        let mut r = read(1);
        r.op.ops = vec![OsdOp::write(0, b"data".to_vec())];
        r
    };
    eng.on_op(&mut pg, write());
    eng.on_op(&mut pg, write());
    assert_eq!(eng.in_flight(), 1);
    pg.done.clear();
    eng.reset(released(&pg), |_| {});
    assert_eq!(eng.parked_len(), 1);
    eng.retry(&mut pg);
    let replies = settle(&mut pg, &mut eng)
        .iter()
        .filter(|o| matches!(o, Out::Reply { tid: 1, .. }))
        .count();
    assert_eq!(replies, 1);
    assert_eq!(
        pg.entries.len(),
        1,
        "the original write must not execute twice"
    );
}

#[test]
fn resend_of_a_waiter_cannot_overtake_its_original_or_followers() {
    for parked in [false, true] {
        let mut pg = TPg::new();
        let mut eng = engine(&pg);
        pg.ec = true;
        let req = |tid, ops| {
            let mut r = read(tid);
            r.op.oid = b"ordered".to_vec();
            r.op.ops = ops;
            r
        };
        eng.on_op(&mut pg, req(1, vec![OsdOp::write(0, vec![9; 8])]));
        if parked {
            settle(&mut pg, &mut eng);
            pg.missing.insert(head("ordered"));
        }
        eng.on_op(&mut pg, req(2, vec![OsdOp::stat()]));
        eng.on_op(&mut pg, req(3, vec![OsdOp::truncate(1)]));
        pg.admission_paused = true;
        eng.on_op(&mut pg, read(4)); // unrelated X
        let mut resend = req(2, vec![OsdOp::stat()]);
        resend.op.retry_attempt = 1;
        eng.on_op(&mut pg, resend);
        assert_eq!(
            eng.dump_state().matches("gate=1 ").count(),
            1,
            "resend must remain with its original: {}",
            eng.dump_state()
        );
        if !parked {
            settle(&mut pg, &mut eng); // drain original waiters under closed admission
        } else {
            pg.missing.clear();
        }
        pg.admission_paused = false;
        eng.retry(&mut pg);
        finish(&mut pg, &mut eng);
        let mut out = settle(&mut pg, &mut eng);
        let stat = reply_of(&mut out, 1, 2).expect("STAT answered");
        assert_eq!(stat.result, 0);
        let bytes = &stat.ops[0].outdata;
        assert_eq!(u64::from_le_bytes(bytes[..8].try_into().unwrap()), 8);
        assert!(
            reply_of(&mut out, 1, 2).is_none(),
            "one reply for the coalesced STAT"
        );
        assert_eq!(reply_of(&mut out, 1, 3).unwrap().result, 0);
    }
}

#[test]
fn named_wakes_touch_only_their_refused_read_sessions() {
    let mut pg = TPg::new();
    pg.ec = true;
    let mut eng = engine(&pg);
    for tid in 1..=1000 {
        pg.obj_pages
            .borrow_mut()
            .insert(format!("o{tid}").into_bytes(), vec![tid]);
        eng.on_op(&mut pg, read(tid));
    }
    slice(&mut pg, &mut eng, &WakeSet::ALL);
    finish(&mut pg, &mut eng);
    for tid in 1..=1000 {
        pg.obj_pages
            .borrow_mut()
            .remove(format!("o{tid}").as_bytes());
        let before = eng.c.scan_wake_steps;
        slice(&mut pg, &mut eng, &wake(&[tid]));
        assert_eq!(
            eng.c.scan_wake_steps - before,
            1,
            "no unrelated session visits"
        );
    }
    assert!(!eng.has_parked());
    assert_eq!(eng.take_out().len(), 1000);
}

#[test]
fn parked_retries_and_cold_follower_transfers_share_the_visit_budget() {
    for reset in [false, true] {
        let mut pg = TPg::new();
        let mut eng = engine(&pg);
        pg.ec = true;
        pg.missing.insert(head("shared"));
        for tid in 1..=600 {
            let mut r = read(tid);
            r.op.oid = b"shared".to_vec();
            r.op.ops = vec![OsdOp::writefull(vec![(tid % 251) as u8; 8])];
            eng.on_op(&mut pg, r);
        }
        // A full blocked sweep ends and sleeps, rather than immediately retrying itself forever.
        slice(&mut pg, &mut eng, &WakeSet::ALL);
        finish(&mut pg, &mut eng);
        assert_eq!(eng.parked_len(), 600);
        assert!(eng.take_out().is_empty());
        pg.missing.clear();
        pg.obj_pages
            .borrow_mut()
            .insert(b"shared".to_vec(), vec![77]);
        slice(&mut pg, &mut eng, &WakeSet::ALL);
        assert!(eng.runs_again(), "retain unfinished follower moves");
        // A resend and a new write during the transfer cannot overtake old followers.
        for (tid, attempt) in [(599, 1), (601, 0)] {
            let mut r = read(tid);
            r.op.oid = b"shared".to_vec();
            r.op.retry_attempt = attempt;
            r.op.ops = vec![OsdOp::writefull(vec![(tid % 251) as u8; 8])];
            eng.on_op(&mut pg, r);
        }
        if reset {
            eng.reset(released(&pg), |_| {});
        }
        pg.obj_pages.borrow_mut().clear();
        slice(&mut pg, &mut eng, &wake(&[77]));
        finish(&mut pg, &mut eng);
        let mut tids: Vec<_> = settle(&mut pg, &mut eng)
            .into_iter()
            .filter_map(|o| match o {
                Out::Reply { tid, reply, .. } => {
                    assert_eq!(reply.result, 0);
                    Some(tid)
                }
                _ => None,
            })
            .collect();
        tids.sort_unstable();
        assert_eq!(tids, (1..=601).collect::<Vec<_>>());
        assert_eq!(pg.entries.len(), 601);
        // Each write's data is unique relative to its neighbours; log request IDs expose admission order.
        assert!(
            pg.entries
                .windows(2)
                .all(|w| w[0].reqid.tid < w[1].reqid.tid)
        );
    }
}

#[test]
fn interleaved_parked_objects_transfer_each_follower_once() {
    let mut pg = TPg::new();
    pg.ec = true;
    let mut eng = engine(&pg);
    for obj in 0..40 {
        pg.missing.insert(head(format!("p{obj}")));
    }
    for tid in 0..800 {
        let mut r = read(tid + 1);
        r.op.oid = format!("p{}", tid % 40).into_bytes();
        r.op.ops = vec![OsdOp::writefull(vec![tid as u8; 8])];
        eng.on_op(&mut pg, r);
    }
    pg.missing.clear();
    for obj in 0..40 {
        pg.obj_pages
            .borrow_mut()
            .insert(format!("p{obj}").into_bytes(), vec![77]);
    }
    let before = eng.c.parked_retry_steps;
    slice(&mut pg, &mut eng, &WakeSet::ALL);
    finish(&mut pg, &mut eng);
    assert_eq!(eng.c.parked_retry_steps - before, 800);
    assert_eq!(eng.parked_len(), 800);
    pg.obj_pages.borrow_mut().clear();
    slice(&mut pg, &mut eng, &wake(&[77]));
    finish(&mut pg, &mut eng);
    let replies = settle(&mut pg, &mut eng);
    assert_eq!(
        replies
            .iter()
            .filter(|o| matches!(o, Out::Reply { .. }))
            .count(),
        800
    );
    for obj in 0..40 {
        let tids: Vec<_> = pg
            .entries
            .iter()
            .filter(|e| (e.reqid.tid - 1) % 40 == obj)
            .map(|e| e.reqid.tid)
            .collect();
        assert_eq!(tids, (0..20).map(|n| n * 40 + obj + 1).collect::<Vec<_>>());
    }
}

#[test]
fn recovery_wake_during_a_parked_sweep_revisits_its_blocked_prefix() {
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    for tid in 1..=600 {
        pg.missing.insert(head(format!("o{tid}")));
        eng.on_op(&mut pg, read(tid));
    }
    slice(&mut pg, &mut eng, &WakeSet::ALL);
    assert!(eng.runs_again());
    pg.missing.clear();
    slice(&mut pg, &mut eng, &WakeSet::ALL);
    finish(&mut pg, &mut eng);
    assert!(!eng.has_parked());
    assert_eq!(eng.take_out().len(), 600);
}

#[test]
fn blocklisted_follower_anchor_cannot_reorder_transfer() {
    // Anchor, head only, middle follower, and every already-moved entry.
    for (lo, hi) in [(100, 140), (1, 1), (50, 60), (1, 140)] {
        let ip = [10, 0, 0, 5];
        let mut pg = TPg::new();
        let mut eng = engine(&pg);
        pg.ec = true;
        pg.missing.insert(head("shared"));
        for tid in 1..=600u64 {
            let mut r = read(tid);
            r.op.oid = b"shared".to_vec();
            r.op.ops = vec![OsdOp::writefull(vec![(tid % 251) as u8; 8])];
            if (lo..=hi).contains(&tid) {
                r.conn = 2;
                r.addr = EntityAddr::v4(EntityAddr::TYPE_MSGR2, 9, ip, 0);
                r.peer_addr = r.addr;
            }
            eng.on_op(&mut pg, r);
        }
        slice(&mut pg, &mut eng, &WakeSet::ALL);
        finish(&mut pg, &mut eng);
        assert_eq!(eng.parked_len(), 600);
        pg.missing.clear();
        pg.obj_pages
            .borrow_mut()
            .insert(b"shared".to_vec(), vec![77]);
        slice(&mut pg, &mut eng, &WakeSet::ALL);
        assert!(eng.runs_again(), "transfer must span turns");
        // This newer write is already gated. Re-anchoring at the object's tail
        // would incorrectly place the remaining older followers behind it.
        let mut later = read(601);
        later.op.oid = b"shared".to_vec();
        later.op.ops = vec![OsdOp::writefull(vec![1; 8])];
        eng.on_op(&mut pg, later);
        pg.blocklist.borrow_mut().push(ip);
        eng.check_blocklist(&mut pg);
        pg.obj_pages.borrow_mut().clear();
        slice(&mut pg, &mut eng, &wake(&[77]));
        finish(&mut pg, &mut eng);
        settle(&mut pg, &mut eng);
        let order: Vec<u64> = pg.entries.iter().map(|e| e.reqid.tid).collect();
        assert_eq!(
            order,
            (1..=601)
                .filter(|tid| !(lo..=hi).contains(tid))
                .collect::<Vec<_>>()
        );
        assert!(
            order.windows(2).all(|w| w[0] < w[1]),
            "reordered: {:?}",
            &order[..8]
        );
    }
}

#[test]
fn admission_flapping_does_not_restart_the_cold_prefix() {
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    for tid in 1..=1024 {
        pg.obj_pages
            .borrow_mut()
            .insert(format!("o{tid}").into_bytes(), vec![77]);
        eng.on_op(&mut pg, read(tid));
    }
    finish(&mut pg, &mut eng);
    pg.obj_pages.borrow_mut().remove(b"o1024".as_slice());
    let mut replied = false;
    for _ in 0..40 {
        pg.admission_paused = true;
        slice(&mut pg, &mut eng, &WakeSet::ALL);
        pg.admission_paused = false;
        slice(&mut pg, &mut eng, &wake(&[999]));
        replied |= eng
            .take_out()
            .iter()
            .any(|o| matches!(o, Out::Reply { tid: 1024, .. }));
        if replied {
            break;
        }
    }
    assert!(
        replied,
        "a ready tail must progress across repeated admission pauses"
    );
}

#[test]
fn sustained_named_hits_leave_a_share_for_unnamed_work() {
    let mut pg = TPg::new();
    pg.ec = true;
    let mut eng = engine(&pg);
    pg.obj_pages
        .borrow_mut()
        .insert(b"o1".to_vec(), (1..=CAUSE_MAX as u64 + 1).collect());
    eng.on_op(&mut pg, read(1));
    for tid in 2..=4000 {
        pg.obj_pages
            .borrow_mut()
            .insert(format!("o{tid}").into_bytes(), vec![77]);
        eng.on_op(&mut pg, read(tid));
    }
    finish(&mut pg, &mut eng);
    pg.obj_pages.borrow_mut().remove(b"o1".as_slice());
    let mut replied = false;
    for _ in 0..20 {
        slice(&mut pg, &mut eng, &wake(&[77]));
        replied |= eng
            .take_out()
            .iter()
            .any(|o| matches!(o, Out::Reply { tid: 1, .. }));
        if replied {
            break;
        }
    }
    assert!(
        replied,
        "a permanently busy hit queue must not starve an unnamed op"
    );
}

#[test]
fn unchanged_degraded_objects_sleep_after_one_bounded_sweep() {
    for explicit_state_change in [false, true] {
        let mut pg = TPg::new();
        let mut eng = engine(&pg);
        for tid in 1..=1000 {
            pg.missing.insert(head(format!("o{tid}")));
            eng.on_op(&mut pg, read(tid));
        }
        slice(&mut pg, &mut eng, &WakeSet::ALL);
        finish(&mut pg, &mut eng);
        pg.obj_pages
            .borrow_mut()
            .insert(b"o1001".to_vec(), vec![999]);
        eng.on_op(&mut pg, read(1001));
        finish(&mut pg, &mut eng);
        assert!(eng.quiet_without_wake());
        let before = eng.c.parked_retry_steps;
        for _ in 0..100 {
            slice(&mut pg, &mut eng, &WakeSet::NONE);
        }
        assert_eq!(eng.c.parked_retry_steps, before);
        pg.missing.clear();
        // Host PG state changes also wake parked objects without waking unrelated reads.
        if explicit_state_change {
            eng.parked_changed();
            slice(&mut pg, &mut eng, &WakeSet::NONE);
        } else {
            // A recovery wake need not name any unrelated gated read's cause.
            slice(&mut pg, &mut eng, &wake(&[77]));
        }
        finish(&mut pg, &mut eng);
        assert_eq!(eng.take_out().len(), 1000);
        assert_eq!(eng.parked_len(), 1);
        pg.obj_pages.borrow_mut().clear();
        slice(&mut pg, &mut eng, &wake(&[999]));
        finish(&mut pg, &mut eng);
        assert_eq!(eng.take_out().len(), 1);
        assert!(!eng.has_parked());
    }
}

#[test]
fn unrelated_named_read_runs_during_a_follower_transfer() {
    for named in [true, false] {
        let mut pg = TPg::new();
        pg.ec = true;
        let mut eng = engine(&pg);
        pg.missing.insert(head("shared"));
        for tid in 1..=600 {
            let mut r = read(tid);
            r.op.oid = b"shared".to_vec();
            r.op.ops = vec![OsdOp::writefull(vec![tid as u8; 8])];
            eng.on_op(&mut pg, r);
        }
        slice(&mut pg, &mut eng, &WakeSet::ALL);
        finish(&mut pg, &mut eng);
        pg.obj_pages.borrow_mut().insert(
            b"o1001".to_vec(),
            if named {
                vec![88]
            } else {
                (1..=CAUSE_MAX as u64 + 1).collect()
            },
        );
        eng.on_op(&mut pg, read(1001));
        finish(&mut pg, &mut eng);
        let transfer_start = eng.c.parked_retry_steps;
        pg.missing.clear();
        pg.obj_pages
            .borrow_mut()
            .insert(b"shared".to_vec(), vec![77]);
        slice(&mut pg, &mut eng, &WakeSet::ALL);
        assert!(eng.runs_again());
        let mut listing = read(2000);
        listing.op.oid.clear();
        listing.op.ops = vec![OsdOp::pgnls(1000, &denc::types::Hobject::MIN())];
        eng.on_op(&mut pg, listing);
        pg.obj_pages.borrow_mut().remove(b"o1001".as_slice());
        let mut replied = false;
        for _ in 0..12 {
            let parked_before = eng.c.parked_retry_steps;
            slice(
                &mut pg,
                &mut eng,
                &if named { wake(&[88]) } else { WakeSet::NONE },
            );
            let out = eng.take_out();
            assert!(
                !out.iter()
                    .any(|o| matches!(o, Out::Reply { tid: 2000, .. })),
                "PG-wide listing must wait for the incomplete transfer"
            );
            replied |= out
                .iter()
                .any(|o| matches!(o, Out::Reply { tid: 1001, .. }));
            if replied {
                assert!(
                    eng.c.parked_retry_steps - parked_before <= 32,
                    "ready unrelated work must keep its callback's transfer share bounded"
                );
                break;
            }
            assert!(eng.runs_again());
        }
        assert!(
            replied,
            "an unrelated ready read must not wait for the object's transfer"
        );
        assert!(
            eng.c.parked_retry_steps - transfer_start < 600,
            "unrelated work must run before all followers move, named={named}"
        );
        pg.obj_pages.borrow_mut().clear();
        slice(&mut pg, &mut eng, &wake(&[77]));
        finish(&mut pg, &mut eng);
        let out = settle(&mut pg, &mut eng);
        assert!(
            out.iter()
                .any(|o| matches!(o, Out::Reply { tid: 2000, .. })),
            "the listing must resume without another wake after transfer completion"
        );
        assert_eq!(
            pg.entries.iter().map(|e| e.reqid.tid).collect::<Vec<_>>(),
            (1..=600).collect::<Vec<_>>()
        );
    }
}

#[test]
fn unrelated_transfer_predecessor_can_run_after_blocklisting_the_moved_prefix() {
    let mut pg = TPg::new();
    pg.ec = true;
    let mut eng = engine(&pg);
    let ip = [10, 0, 0, 5];
    pg.missing.insert(head("shared"));
    for tid in 1..=600 {
        let mut r = read(tid);
        r.op.oid = b"shared".to_vec();
        r.op.ops = vec![OsdOp::writefull(vec![tid as u8; 8])];
        if tid <= 500 {
            r.conn = 2;
            r.addr = EntityAddr::v4(EntityAddr::TYPE_MSGR2, 9, ip, 0);
            r.peer_addr = r.addr;
        }
        eng.on_op(&mut pg, r);
    }
    slice(&mut pg, &mut eng, &WakeSet::ALL);
    finish(&mut pg, &mut eng);
    pg.obj_pages
        .borrow_mut()
        .insert(b"o1001".to_vec(), vec![88]);
    eng.on_op(&mut pg, read(1001));
    finish(&mut pg, &mut eng);
    pg.missing.clear();
    pg.obj_pages
        .borrow_mut()
        .insert(b"shared".to_vec(), vec![77]);
    slice(&mut pg, &mut eng, &WakeSet::ALL);
    pg.obj_pages.borrow_mut().remove(b"o1001".as_slice());
    // Its refused run moves this unrelated request in front of the transfer.
    pg.refuse_runs.set(1);
    slice(&mut pg, &mut eng, &wake(&[88]));
    assert!(eng.take_out().is_empty());
    pg.blocklist.borrow_mut().push(ip);
    eng.check_blocklist(&mut pg);
    // The surviving predecessor is allowed to run; removing it must update
    // the transfer boundary to the front, not leave a stale anchor key.
    slice(&mut pg, &mut eng, &WakeSet::ALL);
    assert!(
        eng.take_out()
            .iter()
            .any(|o| matches!(o, Out::Reply { tid: 1001, .. }))
    );
    pg.obj_pages.borrow_mut().clear();
    slice(&mut pg, &mut eng, &wake(&[77]));
    finish(&mut pg, &mut eng);
    settle(&mut pg, &mut eng);
    assert_eq!(
        pg.entries.iter().map(|e| e.reqid.tid).collect::<Vec<_>>(),
        (501..=600).collect::<Vec<_>>()
    );
}

#[test]
fn a_single_object_transfer_uses_the_full_budget_for_followers() {
    let mut pg = TPg::new();
    pg.ec = true;
    let mut eng = engine(&pg);
    pg.missing.insert(head("shared"));
    for tid in 1..=600 {
        let mut r = read(tid);
        r.op.oid = b"shared".to_vec();
        r.op.ops = vec![OsdOp::writefull(vec![tid as u8; 8])];
        eng.on_op(&mut pg, r);
    }
    slice(&mut pg, &mut eng, &WakeSet::ALL);
    finish(&mut pg, &mut eng);
    pg.missing.clear();
    pg.obj_pages
        .borrow_mut()
        .insert(b"shared".to_vec(), vec![77]);
    slice(&mut pg, &mut eng, &WakeSet::ALL);
    let (gate, parked) = (eng.c.gate_visit_steps, eng.c.parked_retry_steps);
    slice(&mut pg, &mut eng, &WakeSet::NONE);
    assert_eq!(
        eng.c.gate_visit_steps, gate,
        "no unrelated gate work to visit"
    );
    assert_eq!(eng.c.parked_retry_steps - parked, 128);
    pg.obj_pages.borrow_mut().clear();
    slice(&mut pg, &mut eng, &wake(&[77]));
    finish(&mut pg, &mut eng);
    settle(&mut pg, &mut eng);
    assert_eq!(
        pg.entries.iter().map(|e| e.reqid.tid).collect::<Vec<_>>(),
        (1..=600).collect::<Vec<_>>()
    );
}

// Admission can consume the only notification that a degraded object became ready.
fn parked_wake_across_admission_pause(intake: bool, partial: bool) {
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    let count = if partial { 600 } else { 1 };
    for tid in 1..=count {
        pg.missing.insert(head(format!("o{tid}")));
        eng.on_op(&mut pg, read(tid));
    }
    slice(&mut pg, &mut eng, &WakeSet::ALL);
    if partial {
        assert!(eng.runs_again());
    } else {
        finish(&mut pg, &mut eng);
        assert!(eng.quiet_without_wake());
    }
    assert!(eng.take_out().is_empty());
    pg.admission_paused = true;
    // Intake records the pause without waking the sleeping parked snapshot.
    eng.on_op(&mut pg, read(count + 1));
    assert!(!eng.runs_again());
    pg.missing.clear();
    // Deliberately omit parked_changed: this wake is the sole notification.
    assert!(eng.skip_wake(&wake(&[77]), true, || false));
    slice(&mut pg, &mut eng, &wake(&[77]));
    assert!(eng.take_out().is_empty());
    pg.admission_paused = false;
    if intake {
        eng.on_op(&mut pg, read(count + 2));
    } else {
        assert!(!eng.skip_wake(&WakeSet::NONE, true, || true));
        slice(&mut pg, &mut eng, &WakeSet::NONE);
    }
    finish(&mut pg, &mut eng);
    let mut tids: Vec<_> = eng
        .take_out()
        .into_iter()
        .filter_map(|out| match out {
            Out::Reply { tid, .. } => Some(tid),
            _ => None,
        })
        .collect();
    tids.sort_unstable();
    assert_eq!(
        tids,
        (1..=count + 1 + u64::from(intake)).collect::<Vec<_>>()
    );
    assert!(
        !eng.has_parked(),
        "must resume without the lost-wake watchdog"
    );
}

#[test]
fn admission_resume_replays_parked_wake_on_retry() {
    for partial in [false, true] {
        parked_wake_across_admission_pause(false, partial);
    }
}

#[test]
fn admission_resume_replays_parked_wake_on_intake() {
    for partial in [false, true] {
        parked_wake_across_admission_pause(true, partial);
    }
}

#[test]
fn overlapping_wake_includes_new_waiters_and_rearmed_causes() {
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    for tid in 1..=600 {
        pg.obj_pages
            .borrow_mut()
            .insert(format!("o{tid}").into_bytes(), vec![77]);
        eng.on_op(&mut pg, read(tid));
    }
    finish(&mut pg, &mut eng);
    // Keep o1 cold so its first hit re-arms the same cause.
    for tid in 2..=600 {
        pg.obj_pages
            .borrow_mut()
            .remove(format!("o{tid}").as_bytes());
    }
    slice(&mut pg, &mut eng, &wake(&[77]));
    pg.obj_pages.borrow_mut().insert(b"o601".to_vec(), vec![77]);
    eng.on_op(&mut pg, read(601));
    pg.obj_pages.borrow_mut().clear();
    slice(&mut pg, &mut eng, &wake(&[77]));
    finish(&mut pg, &mut eng);
    let mut tids: Vec<_> = eng
        .take_out()
        .into_iter()
        .filter_map(|o| match o {
            Out::Reply { tid, .. } => Some(tid),
            _ => None,
        })
        .collect();
    tids.sort_unstable();
    assert_eq!(tids, (1..=601).collect::<Vec<_>>());
    assert!(!eng.has_parked());
}

#[test]
fn transferred_ordered_followers_do_not_need_another_full_gate_sweep() {
    let mut pg = TPg::new();
    pg.ec = true;
    let mut eng = engine(&pg);
    pg.missing.insert(head("shared"));
    for tid in 1..=600 {
        let mut r = read(tid);
        r.op.oid = b"shared".to_vec();
        r.op.ops = vec![OsdOp::writefull(vec![tid as u8; 8])];
        eng.on_op(&mut pg, r);
    }
    slice(&mut pg, &mut eng, &WakeSet::ALL);
    finish(&mut pg, &mut eng);
    pg.missing.clear();
    pg.obj_pages
        .borrow_mut()
        .insert(b"shared".to_vec(), vec![77]);
    let before = eng.c.gate_visit_steps;
    slice(&mut pg, &mut eng, &WakeSet::ALL);
    finish(&mut pg, &mut eng);
    assert!(eng.c.gate_visit_steps - before < 128);
    let before = eng.c.gate_visit_steps;
    slice(&mut pg, &mut eng, &WakeSet::ALL);
    assert!(eng.c.gate_visit_steps - before <= 1);
    assert!(!eng.runs_again());
    assert!(eng.take_out().is_empty());
    pg.obj_pages.borrow_mut().clear();
    slice(&mut pg, &mut eng, &wake(&[77]));
    finish(&mut pg, &mut eng);
    settle(&mut pg, &mut eng);
    assert_eq!(
        pg.entries.iter().map(|e| e.reqid.tid).collect::<Vec<_>>(),
        (1..=600).collect::<Vec<_>>()
    );
}

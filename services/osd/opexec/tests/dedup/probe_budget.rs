// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
use super::*;

#[test]
fn dedup_probe_budget_waits_and_releases_on_commit_failure_and_reset() {
    for end in ["commit", "failure", "drop", "reset"] {
        let mut pg = tier();
        let budget = opexec::engine::CopyBudget::new(dl::DEDUP_MAX_OBJECT);
        let mut eng = engine(&pg);
        eng.set_copy_budget(budget.clone());
        let a = data(92);
        let b = data(93);
        let mut op = dedup_op(&a, vec![src(0, 1), src(1, 2)]);
        if end == "failure" {
            op.flags |= opwire::flag::FULL_TRY;
        }
        let mut outs = send(&mut pg, &mut eng, 1, 1, op, None);
        let probes = calls(&mut outs);
        assert_eq!(
            budget.used(),
            dl::DEDUP_MAX_OBJECT,
            "reserve before data PROBE"
        );
        let mut outs = send(
            &mut pg,
            &mut eng,
            2,
            2,
            dedup_op(&b, vec![src(0, 3), src(1, 4)]),
            None,
        );
        assert!(
            calls(&mut outs).is_empty(),
            "second run waits without requesting data"
        );
        assert!(eng.next_deadline().is_some());
        match end {
            "reset" => eng.reset(|_| {}, |_| {}),
            _ => {
                answer(&mut pg, &mut eng, probes[0].0, ok(a.len() as u64, Some(&a)));
                if end == "failure" || end == "drop" {
                    pg.full = (true, false);
                }
                eng.on_src_reply(&mut pg, probes[1].0, ok(a.len() as u64, None));
                if end == "commit" {
                    assert_eq!(
                        budget.used(),
                        dl::DEDUP_MAX_OBJECT,
                        "keep reservation through txn commit"
                    );
                    settle(&mut pg, &mut eng);
                }
            }
        }
        assert_eq!(budget.used(), 0, "released on {end}");
        if end != "reset" {
            pg.full = (false, false);
            pg.now += 20_000_000;
            let now = pg.now;
            eng.tick(&mut pg, now);
            let mut outs = eng.take_out();
            assert_eq!(calls(&mut outs).len(), 2, "waiting run resumes");
            assert_eq!(budget.used(), dl::DEDUP_MAX_OBJECT);
            eng.reset(|_| {}, |_| {});
            assert_eq!(budget.used(), 0);
        }
    }
}

#[test]
fn dedup_full_budget_probe_busy_releases_for_copy_and_retries() {
    use opexec::link::{LINK_CALL, LinkIn};

    for queued in [false, true] {
        let mut pg = tier();
        let start = pg.now;
        let mut eng = engine(&pg);
        let budget = opexec::engine::CopyBudget::new(1 << 30);
        eng.set_copy_budget(budget.clone());
        let d = data(100);
        send(
            &mut pg,
            &mut eng,
            2,
            100,
            mkop(b"copy-source", vec![OsdOp::writefull(d.clone())]),
            None,
        );
        let mut rounds = Vec::new();
        for i in 0..16 {
            let d = data(100 + i);
            let mut outs = send(
                &mut pg,
                &mut eng,
                1,
                u64::from(i) + 1,
                dedup_op(&d, vec![src(0, 1), src(1, 2)]),
                None,
            );
            rounds.push(calls(&mut outs));
        }
        assert_eq!(budget.used(), 1 << 30, "16 runs exhaust the shared budget");
        let copy = OsdOp::copy_from_req(
            code::COPY_FROM2,
            b"copy-source",
            &mkop(b"copy-source", vec![]).oloc,
            opwire::NOSNAP,
            0,
            0,
            None,
        );
        if queued {
            // Keep a write in flight so COPY_FROM is queued before it has a copying hold.
            submit(
                &mut pg,
                &mut eng,
                2,
                104,
                mkop(b"source", vec![OsdOp::writefull(d.clone())]),
                None,
            );
        }
        submit(&mut pg, &mut eng, 2, 101, mkop(b"source", vec![copy]), None);
        let mut outs = eng.take_out();
        assert!(
            reply_of(&mut outs, 2, 101).is_none(),
            "copy waits for budget"
        );

        // Deliver the first run's PROBE to the destination held by the queued copy.
        let mut probe = OsdOp::new(code::LINK_PROBE);
        probe.indata = denc::to_vec(&LinkIn::default()).unwrap().into();
        let mut outs = send(
            &mut pg,
            &mut eng,
            LINK_CALL | 102,
            102,
            mkop(b"source", vec![probe]),
            None,
        );
        let busy = reply_of(&mut outs, LINK_CALL | 102, 102)
            .expect("PROBE must answer immediately rather than queue behind the copy");
        assert_eq!(busy.result, -errno::EBUSY);
        // Exercise retry after a partial round, including discarding its earlier result.
        answer(&mut pg, &mut eng, rounds[0][1].0, stale());
        let mut outs = answer(
            &mut pg,
            &mut eng,
            rounds[0][0].0,
            Ok(SrcReply {
                r: busy.result,
                ..Default::default()
            }),
        );
        assert!(
            reply_of(&mut outs, 1, 1).is_none(),
            "busy is not a client result"
        );
        assert_eq!(budget.used(), 15 * dl::DEDUP_MAX_OBJECT);
        pg.now += 20_000_000;
        let now = pg.now;
        eng.tick(&mut pg, now);
        let mut outs = settle(&mut pg, &mut eng);
        assert_eq!(
            reply_of(&mut outs, 2, 101)
                .expect("copy completes on budget retry")
                .result,
            0
        );
        assert_eq!(
            read_all(&mut pg, &mut eng, b"source", 103).ops[0]
                .outdata
                .as_ref(),
            d
        );
        // Copy admission runs before DEDUP's timer; if it still held budget at the
        // first tick, the run must reserve again on the next tick.
        let mut retry = calls(&mut outs);
        if retry.is_empty() {
            pg.now += 20_000_000;
            let now = pg.now;
            eng.tick(&mut pg, now);
            retry = calls(&mut settle(&mut pg, &mut eng));
        }
        assert_eq!(retry.len(), 2, "restart the entire probe round");
        answer(&mut pg, &mut eng, retry[0].0, ok(d.len() as u64, Some(&d)));
        let mut outs = answer(&mut pg, &mut eng, retry[1].0, ok(d.len() as u64, None));
        let converts = calls(&mut outs);
        assert_eq!(converts.len(), 2);
        for (step, _) in converts {
            outs.extend(answer(&mut pg, &mut eng, step, ok(0, None)));
        }
        assert_eq!(
            results(&reply_of(&mut outs, 1, 1).expect("DEDUP completes after retry")),
            vec![(DEDUP_LINKED, 0); 2]
        );
        assert!(
            pg.now - start < 1_000_000_000,
            "progress without the source-call timeout"
        );
        eng.reset(|_| {}, |_| {});
        assert_eq!(budget.used(), 0);
    }
}

#[test]
fn dedup_probe_busy_discards_data_cancels_calls_and_ignores_late_replies() {
    let mut pg = tier();
    let mut eng = engine(&pg);
    let budget = opexec::engine::CopyBudget::new(dl::DEDUP_MAX_OBJECT);
    eng.set_copy_budget(budget.clone());
    let d = data(99);
    let mut outs = send(
        &mut pg,
        &mut eng,
        1,
        1,
        dedup_op(&d, vec![src(0, 1), src(1, 2), src(2, 3)]),
        None,
    );
    let initial = calls(&mut outs);
    answer(
        &mut pg,
        &mut eng,
        initial[0].0,
        ok(d.len() as u64, Some(&d)),
    );
    let outs = answer(
        &mut pg,
        &mut eng,
        initial[1].0,
        Ok(SrcReply {
            r: -errno::EBUSY,
            ..Default::default()
        }),
    );
    assert_eq!(budget.used(), 0, "drop data and its reservation on busy");
    assert!(
        outs.iter()
            .any(|o| matches!(o, Out::CallCancel { step, .. } if *step == initial[2].0))
    );
    assert!(answer(&mut pg, &mut eng, initial[2].0, stale()).is_empty());
    pg.now += 20_000_000;
    let now = pg.now;
    eng.tick(&mut pg, now);
    let retry = calls(&mut settle(&mut pg, &mut eng));
    assert_eq!(retry.len(), 3);
    assert_eq!(budget.used(), dl::DEDUP_MAX_OBJECT);
    assert!(matches!(
        retry[0].1.kind,
        SrcKind::Probe { want_data: true }
    ));
    for (step, _) in retry {
        answer(&mut pg, &mut eng, step, stale());
    }
    assert_eq!(budget.used(), 0);
    assert!(
        master(&pg, &name(&d)).is_none(),
        "old data cannot create a master"
    );
}

#[test]
fn probe_queues_behind_ordinary_writes_and_ordered_reads() {
    use opexec::link::{LINK_CALL, LinkIn};

    for ordered_read in [false, true] {
        let mut pg = tier();
        let mut eng = engine(&pg);
        submit(
            &mut pg,
            &mut eng,
            2,
            1,
            mkop(b"source", vec![OsdOp::writefull(data(101))]),
            None,
        );
        if ordered_read {
            submit(
                &mut pg,
                &mut eng,
                2,
                2,
                mkop(b"source", vec![OsdOp::read(0, 0)]),
                None,
            );
        }
        let mut probe = OsdOp::new(code::LINK_PROBE);
        probe.indata = denc::to_vec(&LinkIn::default()).unwrap().into();
        submit(
            &mut pg,
            &mut eng,
            LINK_CALL | 3,
            3,
            mkop(b"source", vec![probe]),
            None,
        );
        let mut outs = eng.take_out();
        assert!(
            reply_of(&mut outs, LINK_CALL | 3, 3).is_none(),
            "PROBE queues until the ordinary write commits"
        );
        outs.extend(settle(&mut pg, &mut eng));
        let rep = reply_of(&mut outs, LINK_CALL | 3, 3).expect("queued PROBE completes");
        assert_eq!(
            rep.result,
            -errno::ESTALE,
            "the dummy record is stale, never busy"
        );
        assert_eq!(reply_of(&mut outs, 2, 1).unwrap().result, 0);
        if ordered_read {
            assert_eq!(reply_of(&mut outs, 2, 2).unwrap().result, 0);
        }
    }
}

#[test]
fn continuous_probe_busy_expires_with_eagain_and_releases_master_and_budget() {
    for end in ["timer", "busy_reply", "backoff"] {
        let mut pg = tier();
        let mut eng = engine(&pg);
        let budget = opexec::engine::CopyBudget::new(dl::DEDUP_MAX_OBJECT);
        eng.set_copy_budget(budget.clone());
        let d = data(102);
        let start = pg.now;
        let deadline = start + 150_000_000_000;
        let mut outs = send(
            &mut pg,
            &mut eng,
            1,
            1,
            dedup_op(&d, vec![src(0, 1), src(1, 2)]),
            None,
        );
        let mut probes = calls(&mut outs);
        let mut outs = send(
            &mut pg,
            &mut eng,
            2,
            2,
            mkop(&name(&d), vec![OsdOp::writefull(d.clone())]),
            None,
        );
        assert!(reply_of(&mut outs, 2, 2).is_none(), "master is held");
        // All calls complete promptly with EBUSY. Cross many retry rounds without
        // letting any individual source call approach its age limit.
        for round in 0..10 {
            let mut outs = answer(
                &mut pg,
                &mut eng,
                probes[0].0,
                Ok(SrcReply {
                    r: -errno::EBUSY,
                    ..Default::default()
                }),
            );
            assert!(reply_of(&mut outs, 1, 1).is_none());
            assert_eq!(budget.used(), 0);
            assert!(
                outs.iter()
                    .any(|o| matches!(o, Out::CallCancel { step, .. } if *step == probes[1].0))
            );
            pg.now = start + (round + 1) * 10_000_000_000;
            let now = pg.now;
            eng.tick(&mut pg, now);
            probes = calls(&mut settle(&mut pg, &mut eng));
            assert_eq!(probes.len(), 2);
            assert_eq!(budget.used(), dl::DEDUP_MAX_OBJECT);
        }
        if end == "backoff" {
            pg.now = deadline - 1;
            answer(
                &mut pg,
                &mut eng,
                probes[0].0,
                Ok(SrcReply {
                    r: -errno::EBUSY,
                    ..Default::default()
                }),
            );
        }
        assert_eq!(
            eng.next_deadline(),
            Some(deadline),
            "deadline never restarts"
        );
        pg.now = deadline;
        let mut outs = if end == "busy_reply" {
            answer(
                &mut pg,
                &mut eng,
                probes[0].0,
                Ok(SrcReply {
                    r: -errno::EBUSY,
                    ..Default::default()
                }),
            )
        } else {
            eng.tick(&mut pg, deadline);
            settle(&mut pg, &mut eng)
        };
        assert_eq!(
            reply_of(&mut outs, 1, 1)
                .expect("DEDUP ends at deadline")
                .result,
            -errno::EAGAIN
        );
        assert_eq!(budget.used(), 0, "deadline releases the reservation");
        assert_eq!(
            reply_of(&mut outs, 2, 2)
                .expect("later master write is released")
                .result,
            0
        );
        assert_eq!(pg.link_warnings.len(), 1);
        assert!(pg.link_warnings[0].contains("DEDUP PROBE deadline exhausted"));
        for (step, _) in probes {
            assert!(answer(&mut pg, &mut eng, step, stale()).is_empty());
        }
    }
}

#[test]
fn failed_link_fold_rejects_queued_probe_when_read_starts_budget_wait() {
    use opexec::link::{LINK_CALL, LinkIn};
    use opwire::dedup_link::{LINK_ATTR, LinkAttr};

    let mut pg = tier();
    let start = pg.now;
    let mut eng = engine(&pg);
    let budget = opexec::engine::CopyBudget::new(dl::DEDUP_MAX_OBJECT);
    eng.set_copy_budget(budget.clone());
    let d = data(103);
    send(
        &mut pg,
        &mut eng,
        2,
        100,
        mkop(b"source", vec![OsdOp::writefull(d.clone())]),
        None,
    );
    let link = LinkAttr {
        tier_pool: pg.spg.pgid.pool as i64,
        alg: dl::ALG_SHA256,
        digest: digest(&d),
        incarnation: 77,
        link_id: 3,
        size: d.len() as u64,
    };
    pg.store
        .pgs
        .get_mut(&pg.spg)
        .unwrap()
        .objects
        .get_mut(&head(b"source"))
        .unwrap()
        .xattrs
        .insert(LINK_ATTR.to_vec(), denc::to_vec(&link).unwrap());
    pg.foreign();
    let mut outs = send(
        &mut pg,
        &mut eng,
        1,
        1,
        dedup_op(&d, vec![src(0, 1), src(1, 2)]),
        None,
    );
    let probes = calls(&mut outs);
    assert_eq!(probes.len(), 2);
    assert_eq!(budget.used(), dl::DEDUP_MAX_OBJECT);

    // The backend has not applied this WRITEFULL: only its projection removes the link.
    pg.deferred = true;
    submit(
        &mut pg,
        &mut eng,
        2,
        101,
        mkop(b"source", vec![OsdOp::writefull(d.clone())]),
        None,
    );
    submit(
        &mut pg,
        &mut eng,
        2,
        102,
        mkop(b"source", vec![OsdOp::read(0, 0)]),
        None,
    );
    let mut probe = OsdOp::new(code::LINK_PROBE);
    probe.indata = denc::to_vec(&LinkIn::default()).unwrap().into();
    submit(
        &mut pg,
        &mut eng,
        LINK_CALL | 103,
        103,
        mkop(b"source", vec![probe]),
        None,
    );
    let mut outs = eng.take_out();
    assert!(
        reply_of(&mut outs, LINK_CALL | 103, 103).is_none(),
        "projected unlinked state permits the PROBE to queue"
    );
    let done = std::mem::take(&mut pg.done);
    assert_eq!(done.len(), 1);
    eng.on_write_done(&mut pg, done[0].0, done[0].1, -errno::EIO);
    pg.deferred = false;
    let mut outs = settle(&mut pg, &mut eng);
    assert_eq!(reply_of(&mut outs, 2, 101).unwrap().result, -errno::EIO);
    let busy = reply_of(&mut outs, LINK_CALL | 103, 103)
        .expect("starting the link fetch must immediately reject the queued PROBE");
    assert_eq!(busy.result, -errno::EBUSY);
    assert!(
        reply_of(&mut outs, 2, 102).is_none(),
        "READ waits for budget"
    );
    assert!(
        !outs.iter().any(|o| matches!(o, Out::ClientOp { .. })),
        "no master fetch until the DEDUP releases budget"
    );
    assert_eq!(pg.now, start, "EBUSY requires no deadline or timer");

    answer(
        &mut pg,
        &mut eng,
        probes[0].0,
        Ok(SrcReply {
            r: busy.result,
            ..Default::default()
        }),
    );
    assert_eq!(budget.used(), 0);
    pg.now += 20_000_000;
    let now = pg.now;
    eng.tick(&mut pg, now);
    let mut outs = settle(&mut pg, &mut eng);
    let mut retry = calls(&mut outs);
    let (step, op) = outs
        .iter()
        .find_map(|o| match o {
            Out::ClientOp { step, op, .. } => Some((*step, op.clone())),
            _ => None,
        })
        .expect("READ acquires the released budget and fetches the master");
    let mut rep = MOSDOpReply::for_request_ops(&op, 10, Vec::new());
    for o in &op.ops {
        let mut r = o.echo();
        r.outdata = match o.op {
            code::GETXATTR => link.incarnation.to_le_bytes().to_vec().into(),
            code::STAT => denc::to_vec(&opwire::StatOut {
                size: d.len() as u64,
                ..Default::default()
            })
            .unwrap()
            .into(),
            code::READ => d.clone().into(),
            x => panic!("unexpected master op {x:#x}"),
        };
        rep.ops.push(r);
    }
    eng.on_client_reply(&mut pg, step, Ok(rep));
    let mut outs = settle(&mut pg, &mut eng);
    let read = reply_of(&mut outs, 2, 102).expect("READ completes after budget release");
    assert_eq!(read.result, 0);
    assert_eq!(read.ops[0].outdata.as_ref(), d);
    retry.extend(calls(&mut outs));
    if retry.is_empty() {
        pg.now += 20_000_000;
        let now = pg.now;
        eng.tick(&mut pg, now);
        retry = calls(&mut settle(&mut pg, &mut eng));
    }
    assert_eq!(retry.len(), 2, "DEDUP retries the entire probe round");
    answer(&mut pg, &mut eng, retry[0].0, ok(d.len() as u64, Some(&d)));
    let mut outs = answer(&mut pg, &mut eng, retry[1].0, ok(d.len() as u64, None));
    let converts = calls(&mut outs);
    assert_eq!(converts.len(), 2);
    for (step, _) in converts {
        outs.extend(answer(&mut pg, &mut eng, step, ok(0, None)));
    }
    assert_eq!(
        results(&reply_of(&mut outs, 1, 1).expect("DEDUP completes after retry")),
        vec![(DEDUP_LINKED, 0); 2]
    );
    assert_eq!(budget.used(), 0);
    assert!(pg.now - start < 1_000_000_000);
}

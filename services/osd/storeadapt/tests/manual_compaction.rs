// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH

mod common;

use common::*;
use denc::types::*;
use store::obj::{OTxn, StoreCfg, TOp};
use store::olsm::manifest::KeySpan;
use store::olsm::manual::{ManualCompactPhase, ManualCompactStart, ManualCompactStatus};

fn finish(ad: &Ad, helpers: bool) -> ManualCompactStatus {
    let mut rounds = 0;
    for _ in 0..10_000 {
        ad.with_store(|st| st.compaction_helpers(helpers, 1));
        ad.poll_store(&mut Vec::new());
        ad.with_store(|st| {
            if let Some(mut job) = st.take_compaction() {
                while !job.step(1) {}
                assert!(st.return_compaction(job, true));
                rounds += 1;
            }
            st.idle();
        });
        let mut status = ad.manual_compaction_status();
        assert_eq!(status.len(), 1);
        let status = status.pop().unwrap();
        if !status.phase.is_active() {
            assert_eq!(status.phase, ManualCompactPhase::Completed, "{status:?}");
            assert_eq!(rounds > 0, helpers);
            return status;
        }
    }
    panic!("job did not finish: {:?}", ad.manual_compaction_status());
}

#[test]
fn manual_compaction_publishes_below_threshold_work_and_preserves_shared_run_neighbors() {
    with_omap_lsm(|| {
        for helpers in [false, true] {
            let sim = sim_cfg(128, 7);
            let img = fresh_image(&sim, 1, 2048);
            let cfg = StoreCfg::default();
            let (disk, ad) = open(&img, &sim, &cfg);
            let a = spg(1, 0);
            let b = spg(2, 0);
            ad.submit_create(a);
            ad.submit_create(b);
            let ca = CollT::Pg(a);
            let cb = CollT::Pg(b);
            let oa = PgGen::new(a, 1).g(&Hobject::new(b"a", SnapId::NOSNAP, 0, 1, b""));
            let ob = PgGen::new(b, 1).g(&Hobject::new(b"b", SnapId::NOSNAP, 0, 2, b""));
            ad.with_store(|st| {
                let mut t = OTxn::new();
                t.touch(ca, &oa);
                for key in [b"a", b"b", b"c", b"d", b"e"] {
                    t.omap_set(ca, &oa, key, b"old");
                }
                st.commit(&store::Mounting::for_tests(), &t).unwrap();
                let mut t = OTxn::new();
                t.touch(cb, &ob).omap_set(cb, &ob, b"neighbor", b"shared");
                st.commit(&store::Mounting::for_tests(), &t).unwrap();
                assert_eq!(st.olsm_inventory_value(false)[0]["totals"]["runs"], 0);
            });
            let span = KeySpan::in_pool(1);
            assert!(matches!(
                ad.start_manual_compaction(1, std::slice::from_ref(&span)),
                ManualCompactStart::Started(_)
            ));
            assert!(matches!(
                ad.start_manual_compaction(2, &[KeySpan::in_pool(2)]),
                ManualCompactStart::AlreadyRunning(s) if s[0].job_id == 1
            ));
            let first = finish(&ad, helpers);
            assert_eq!(first.counters.flushes, 1);
            assert_eq!(first.counters.merges, 1);
            assert_eq!(first.counters.input_runs, 1);
            assert_eq!(ad.manual_compaction_status(), [first]);

            ad.with_store(|st| {
                st.set_omap_delete_range_threshold(0);
                let mut t = OTxn::new();
                t.push(TOp::OmapRmKeyRange {
                    cid: ca,
                    oid: oa.clone(),
                    first: b"b".as_slice().into(),
                    last: b"e".as_slice().into(),
                });
                t.push(TOp::OmapRmKeys {
                    cid: ca,
                    oid: oa.clone(),
                    keys: vec![b"e".as_slice().into()],
                });
                t.omap_set(ca, &oa, b"c", b"new");
                st.commit(&store::Mounting::for_tests(), &t).unwrap();
            });
            assert!(matches!(
                ad.start_manual_compaction(2, &[span]),
                ManualCompactStart::Started(_)
            ));
            let second = finish(&ad, helpers);
            assert_eq!(second.counters.flushes, 1);
            assert_eq!(second.counters.merges, 1);
            assert_eq!(second.counters.input_runs, 2);
            assert!(second.counters.input_bytes > second.counters.output_bytes);

            let img = disk.image();
            drop(ad);
            let (_, reopened) = open(&img, &sim, &cfg);
            assert!(reopened.manual_compaction_status().is_empty());
            reopened.with_store(|st| {
                assert_eq!(
                    st.omap_all(&ca, &oa).unwrap(),
                    [
                        (b"a".to_vec(), b"old".to_vec()),
                        (b"c".to_vec(), b"new".to_vec())
                    ]
                    .into()
                );
                assert_eq!(
                    st.omap_all(&cb, &ob).unwrap(),
                    [(b"neighbor".to_vec(), b"shared".to_vec())].into()
                );
            });
        }
    });
}

#[test]
fn empty_and_reversed_internal_ranges_and_btree_noop() {
    let (_, btree, _) = new_adapter(128, 1, 7);
    assert_eq!(
        btree.start_manual_compaction(1, &[KeySpan::whole()]),
        ManualCompactStart::Noop
    );
    assert!(btree.manual_compaction_status().is_empty());
    with_omap_lsm(|| {
        let (_, native, _) = new_adapter(128, 1, 7);
        let lo = KeySpan::in_pool(1).lo;
        let hi = KeySpan::in_pool(2).lo;
        assert_eq!(
            native.start_manual_compaction(
                1,
                &[KeySpan {
                    lo: hi,
                    hi: Some(lo.clone())
                }]
            ),
            ManualCompactStart::InvalidRange
        );
        assert!(matches!(
            native.start_manual_compaction(2, &[KeySpan { lo: lo.clone(), hi: Some(lo) }]),
            ManualCompactStart::Started(s)
                if s[0].phase == ManualCompactPhase::Completed && s[0].counters == Default::default()
        ));
    });
}

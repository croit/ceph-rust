// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! Runtime range policy changes are acknowledged only after every core's mounted shards apply them.
use super::*;
use crate::asok::CmdResult;
use crate::config::Level;
use crate::tell::ReplyTo;
use serde_json::{Value, json};
use std::sync::mpsc::{Receiver, TryRecvError};

const KEY: &str = "flashstore_omap_delete_range_threshold";

fn begin(mc: &mut Mc, command: Value) -> Receiver<CmdResult> {
    let (tx, rx) = std::sync::mpsc::channel();
    let control = &mut mc.osds[0];
    control.cmds.seq += 1;
    let token = control.cmds.seq;
    control.cmds.pending.insert(token, tx);
    control.set_now(mc.t);
    control.exec_command(&command.to_string(), ReplyTo::Asok(token));
    rx
}

fn ask(mc: &mut Mc, command: Value) -> (i32, Value) {
    let rx = begin(mc, command);
    mc.settle();
    let (r, rs, out) = rx.try_recv().expect("configuration command answered");
    (
        r,
        serde_json::from_slice(&out.into_bytes()).unwrap_or(Value::String(rs)),
    )
}

fn thresholds(mc: &Mc) -> Vec<Vec<u64>> {
    mc.osds
        .iter()
        .map(|o| {
            o.pg.store.with_store(|s| {
                s.shards
                    .iter()
                    .map(|s| s.sh.omap_delete_range_threshold())
                    .collect()
            })
        })
        .collect()
}

fn assert_threshold(mc: &Mc, threshold: u64) {
    let values = thresholds(mc);
    assert_eq!(values.iter().map(Vec::len).sum::<usize>(), S as usize);
    assert!(
        values.iter().flatten().all(|v| *v == threshold),
        "{values:?}"
    );
    for o in &mc.osds {
        assert_eq!(o.conf.u64(KEY, u64::MAX), threshold);
    }
}

#[test]
fn omap_range_threshold_runtime_set_waits_for_every_core_without_replacing_stores() {
    let mut mc = Mc::with_olsm(3, 512);
    mc.up();
    let original_stores: Vec<_> = mc
        .osds
        .iter()
        .map(|o| Rc::as_ptr(&o.pg.store.shared()))
        .collect();
    assert_threshold(&mc, 0);
    for threshold in [1_048_576, 32, 0] {
        mc.delay = Some(|dst, m| dst == 2 && matches!(m, XMsg::Query { .. }));
        let rx = begin(
            &mut mc,
            json!({"prefix": "config set", "var": KEY, "val": threshold.to_string()}),
        );
        assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
        mc.settle();
        assert!(!mc.delayed.is_empty(), "last worker update is held");
        assert!(
            matches!(rx.try_recv(), Err(TryRecvError::Empty)),
            "must wait for last core"
        );
        let partial = thresholds(&mc);
        assert!(partial[..2].iter().flatten().all(|v| *v == threshold));
        assert!(partial[2].iter().all(|v| *v != threshold));
        mc.release_delayed();
        assert_eq!(rx.try_recv().expect("all cores acknowledged").0, 0);
        assert_threshold(&mc, threshold);
        let stores: Vec<_> = mc
            .osds
            .iter()
            .map(|o| Rc::as_ptr(&o.pg.store.shared()))
            .collect();
        assert_eq!(stores, original_stores, "no remount or store replacement");
    }
    let other = Mc::with_olsm(1, 512);
    assert_threshold(&other, 0);
    assert_threshold(&mc, 0);
}

#[test]
fn omap_range_threshold_runtime_invalid_values_preserve_state_and_unset_restores_layers() {
    let mut mc = Mc::with_olsm(2, 512);
    mc.up();
    for o in &mut mc.osds {
        o.conf.set(Level::File, KEY, "1048576").unwrap();
        o.conf_changed();
    }
    assert_threshold(&mc, 1_048_576);
    assert_eq!(
        ask(
            &mut mc,
            json!({"prefix":"config set", "var":KEY, "val":"32"})
        )
        .0,
        0
    );
    for bad in ["", "-1", "not-a-number", "4.0", "18446744073709551616"] {
        let rx = begin(
            &mut mc,
            json!({"prefix":"config set", "var":KEY, "val":bad}),
        );
        assert_eq!(
            rx.try_recv()
                .expect("invalid input answered without scattering")
                .0,
            -22
        );
        assert_threshold(&mc, 32);
    }
    assert_eq!(ask(&mut mc, json!({"prefix":"config set", "var":"flashstore-omap-delete-range-threshold", "val":" 64 "})).0, 0);
    let (r, got) = ask(&mut mc, json!({"prefix":"config get", "var":KEY}));
    assert_eq!(r, 0);
    assert_eq!(got[KEY], "64");
    assert_threshold(&mc, 64);
    assert_eq!(
        ask(&mut mc, json!({"prefix":"config unset", "var":KEY})).0,
        0
    );
    assert_threshold(&mc, 1_048_576);
    for o in &mut mc.osds {
        o.conf.unset(Level::File, KEY);
        o.conf_changed();
    }
    assert_eq!(
        ask(
            &mut mc,
            json!({"prefix":"config set", "var":KEY, "val":u64::MAX.to_string()})
        )
        .0,
        0
    );
    assert_threshold(&mc, u64::MAX);
    assert_eq!(
        ask(&mut mc, json!({"prefix":"config unset", "var":KEY})).0,
        0
    );
    assert_threshold(&mc, 0);
}

#[test]
fn omap_range_threshold_runtime_injectargs_and_monitor_configuration_reach_worker_stores() {
    let mut mc = Mc::with_olsm(2, 512);
    mc.up();
    assert_eq!(ask(&mut mc, json!({"prefix":"injectargs", "injected_args":["--flashstore_omap_delete_range_threshold=32"]})).0, 0);
    assert_threshold(&mc, 32);
    assert_eq!(
        ask(&mut mc, json!({"prefix":"config unset", "var":KEY})).0,
        0
    );
    let update = BTreeMap::from([(KEY.to_owned(), "64".to_owned())]);
    assert!(mc.osds[0].conf.apply_mon(&update).is_empty());
    mc.osds[0].conf_changed();
    mc.osds[0].publish_conf();
    mc.settle();
    assert_threshold(&mc, 64);
    assert_eq!(
        ask(
            &mut mc,
            json!({"prefix":"config set", "var":KEY, "val":"32"})
        )
        .0,
        0
    );
    assert_threshold(&mc, 32);
    let other = Mc::with_olsm(1, 512);
    assert_threshold(&other, 0);
    assert_threshold(&mc, 32);
}

#[test]
fn olsm_debt_runtime_disable_waits_for_every_core_and_validates_thresholds() {
    fn configs(mc: &Mc) -> Vec<Vec<store::debt::Config>> {
        mc.osds
            .iter()
            .map(|o| {
                o.pg.store
                    .with_store(|s| s.shards.iter().map(|s| s.sh.olsm_debt_config()).collect())
            })
            .collect()
    }
    let mut mc = Mc::with_olsm(3, 512);
    mc.up();
    let key = "flashstore_olsm_debt_stall";
    mc.delay = Some(|dst, m| dst == 2 && matches!(m, XMsg::Query { .. }));
    let rx = begin(
        &mut mc,
        json!({"prefix":"config set", "var":key, "val":"false"}),
    );
    mc.settle();
    assert!(matches!(rx.try_recv(), Err(TryRecvError::Empty)));
    let partial = configs(&mc);
    assert!(partial[..2].iter().flatten().all(|c| !c.enabled));
    assert!(partial[2].iter().all(|c| c.enabled));
    mc.release_delayed();
    assert_eq!(rx.try_recv().unwrap().0, 0);
    assert!(configs(&mc).iter().flatten().all(|c| !c.enabled));
    assert_eq!(
        ask(
            &mut mc,
            json!({"prefix":"config set", "var":key, "val":"true"})
        )
        .0,
        0
    );
    for (key, value) in [
        ("flashstore_olsm_debt_stall", "wrong"),
        ("flashstore_olsm_debt_resume", "7"),
        ("flashstore_olsm_debt_soft", "32"),
        ("flashstore_olsm_debt_hard", "16"),
        ("flashstore_olsm_debt_max_delay_ms", "-1"),
    ] {
        let before = configs(&mc);
        let result = ask(
            &mut mc,
            json!({"prefix":"config set", "var":key, "val":value}),
        );
        assert_eq!(result.0, -22, "{key}");
        assert_eq!(configs(&mc), before);
    }
    assert_eq!(
        ask(&mut mc, json!({"prefix":"config unset", "var":key})).0,
        0
    );
    assert!(configs(&mc).iter().flatten().all(|c| c.enabled));
}

#[test]
fn olsm_debt_runtime_batches_report_the_applied_policy() {
    const SOFT: &str = "flashstore_olsm_debt_soft";
    const HARD: &str = "flashstore_olsm_debt_hard";
    const ENABLED: &str = "flashstore_olsm_debt_stall";
    fn check(mc: &mut Mc, soft: usize, hard: usize, enabled: bool) {
        for (key, value) in [
            (SOFT, soft.to_string()),
            (HARD, hard.to_string()),
            (ENABLED, enabled.to_string()),
        ] {
            let (rc, got) = ask(mc, json!({"prefix":"config get", "var":key}));
            assert_eq!(rc, 0);
            assert_eq!(got[key], value);
        }
        for o in &mc.osds {
            o.pg.store.with_store(|s| {
                for shard in &s.shards {
                    let c = shard.sh.olsm_debt_config();
                    assert_eq!((c.soft, c.hard, c.enabled), (soft, hard, enabled));
                }
            });
        }
    }
    let mut mc = Mc::with_olsm(2, 512);
    mc.up();
    assert_eq!(
        ask(
            &mut mc,
            json!({"prefix":"injectargs", "injected_args":["--flashstore_olsm_debt_soft=32"]})
        )
        .0,
        -22
    );
    check(&mut mc, 16, 32, true);
    assert_eq!(ask(&mut mc, json!({"prefix":"injectargs", "injected_args":["--flashstore_olsm_debt_soft=20 --flashstore_olsm_debt_hard=18"]})).0, -22);
    check(&mut mc, 16, 32, true);
    assert_eq!(ask(&mut mc, json!({"prefix":"injectargs", "injected_args":["--flashstore_olsm_debt_soft=40 --flashstore_olsm_debt_hard=48"]})).0, 0);
    check(&mut mc, 40, 48, true);
    assert_eq!(
        ask(&mut mc, json!({"prefix":"config unset", "var":HARD})).0,
        -22
    );
    check(&mut mc, 40, 48, true);
    assert_eq!(
        ask(
            &mut mc,
            json!({"prefix":"config set", "var":SOFT, "val":"16"})
        )
        .0,
        0
    );
    assert_eq!(
        ask(&mut mc, json!({"prefix":"config unset", "var":HARD})).0,
        0
    );
    check(&mut mc, 16, 32, true);
    assert_eq!(
        ask(&mut mc, json!({"prefix":"config unset", "var":SOFT})).0,
        0
    );
    let invalid = BTreeMap::from([
        (SOFT.to_owned(), "24".to_owned()),
        (HARD.to_owned(), "20".to_owned()),
    ]);
    assert!(!mc.osds[0].conf.apply_mon(&invalid).is_empty());
    mc.osds[0].conf_changed();
    mc.osds[0].publish_conf();
    mc.settle();
    check(&mut mc, 16, 32, true);
    let malformed = BTreeMap::from([
        (SOFT.to_owned(), "bad".to_owned()),
        (HARD.to_owned(), "48".to_owned()),
    ]);
    assert!(!mc.osds[0].conf.apply_mon(&malformed).is_empty());
    mc.osds[0].conf_changed();
    mc.osds[0].publish_conf();
    mc.settle();
    check(&mut mc, 16, 32, true);
    for alias in ["false", "0", "no", "off"] {
        assert_eq!(
            ask(
                &mut mc,
                json!({"prefix":"config set", "var":ENABLED, "val":"true"})
            )
            .0,
            0
        );
        assert_eq!(ask(&mut mc, json!({"prefix":"injectargs", "injected_args":[format!("--flashstore_olsm_debt_stall={alias} --flashstore_olsm_debt_soft=bad")]})).0, -22);
        for osd in &mc.osds {
            osd.pg.store.with_store(|s| {
                assert!(s.shards.iter().all(|sh| !sh.sh.olsm_debt_config().enabled));
            });
        }
    }
    // Simulate a pre-existing invalid effective tuple from an older daemon.
    for o in &mut mc.osds {
        o.conf.set(Level::File, SOFT, "32").unwrap();
    }
    assert_eq!(
        ask(
            &mut mc,
            json!({"prefix":"injectargs", "injected_args":["--flashstore_olsm_debt_stall=false"]})
        )
        .0,
        0
    );
    check(&mut mc, 32, 32, false);
    assert_eq!(
        ask(&mut mc, json!({"prefix":"config unset", "var":ENABLED})).0,
        -22
    );
    check(&mut mc, 32, 32, false);
    for o in &mut mc.osds {
        o.conf.unset(Level::File, SOFT);
    }
    assert_eq!(
        ask(&mut mc, json!({"prefix":"config unset", "var":ENABLED})).0,
        0
    );
    // The config-set escape hatch also works on a pre-existing invalid tuple.
    for o in &mut mc.osds {
        o.conf.set(Level::File, SOFT, "32").unwrap();
    }
    assert_eq!(
        ask(
            &mut mc,
            json!({"prefix":"config set", "var":ENABLED, "val":"false"})
        )
        .0,
        0
    );
    check(&mut mc, 32, 32, false);
    for o in &mut mc.osds {
        o.conf.unset(Level::File, SOFT);
    }
    assert_eq!(
        ask(&mut mc, json!({"prefix":"config unset", "var":ENABLED})).0,
        0
    );
    let disabled = BTreeMap::from([
        (SOFT.to_owned(), "32".to_owned()),
        (ENABLED.to_owned(), "false".to_owned()),
    ]);
    assert!(mc.osds[0].conf.apply_mon(&disabled).is_empty());
    mc.osds[0].conf_changed();
    mc.osds[0].publish_conf();
    mc.settle();
    check(&mut mc, 32, 32, false);
    assert!(mc.osds[0].conf.apply_mon(&BTreeMap::new()).is_empty());
    mc.osds[0].conf_changed();
    mc.osds[0].publish_conf();
    mc.settle();
    check(&mut mc, 16, 32, true);
}

#[test]
fn debt_stopped_shutdown_returns_outstanding_merge_and_remounts() {
    use denc::types::{CollT, Ghobject, Hobject, SnapId};
    let mut mc = Mc::with_olsm(2, 512);
    mc.up();
    let owner = 0;
    let helper = 1;
    let spg = *mc.osds[owner].pg.set.pgs().next().unwrap().0;
    let cid = CollT::Pg(spg);
    let oid = Ghobject::head(
        Hobject::new(
            b"shutdown-debt",
            SnapId::NOSNAP,
            7,
            spg.pgid.pool as i64,
            b"",
        ),
        spg.shard,
    );
    let si = mc.osds[owner].pg.store.with_store(|st| {
        st.set_olsm_debt(store::debt::Config {
            enabled: false,
            ..Default::default()
        })
        .unwrap();
        let si = st
            .shards
            .iter()
            .position(|sh| sh.idx as usize == st.shard_of(&cid))
            .unwrap();
        st.shards[si].sh.compaction_helpers(true, 1);
        si
    });
    let mut rng = store::rng::Rng::new(919);
    let value: [u8; 500] = std::array::from_fn(|_| rng.next_u64() as u8);
    // Service flushes only; the real merge remains prepared for a helper.
    for batch in 0..128 {
        mc.osds[owner].pg.store.with_store(|st| {
            let keys: Vec<_> = (batch * 128..(batch + 1) * 128)
                .map(|k| format!("key{k:08}"))
                .collect();
            let mut t = store::obj::OTxn::new();
            for key in &keys {
                t.omap_set(cid, &oid, key.as_bytes(), &value);
            }
            st.commit(&store::Mounting::for_tests(), &t).unwrap();
        });
        for _ in 0..200 {
            mc.osds[owner].pg.store.poll_store(&mut vec![]);
            let done = mc.osds[owner].pg.store.with_store(|st| {
                if let Some(mut job) = st.shards[si].sh.take_compaction(true) {
                    while !job.step(4096) {}
                    st.shards[si].sh.return_compaction(job, true);
                }
                st.clk.t += 100_000;
                st.shards[si].sh.olsm_flushed()
            });
            if done {
                break;
            }
        }
        if mc.osds[owner]
            .pg
            .store
            .with_store(|st| st.shards[si].sh.olsm_stats().unwrap().debt >= 12)
        {
            break;
        }
    }
    let job = mc.osds[owner].pg.store.with_store(|st| {
        st.set_olsm_debt(store::debt::Config {
            resume: 8,
            soft: 9,
            hard: 10,
            ..Default::default()
        })
        .unwrap();
        let stats = st.shards[si].sh.olsm_stats().unwrap();
        assert_eq!(stats.debt_state, store::debt::State::Stopped as u64);
        st.shards[si]
            .sh
            .take_compaction(false)
            .expect("real merge outstanding")
    });
    mc.osds[owner].cl.compact_inflight[helper] = Some(job.id());
    // Deliver the real outstanding round after shutdown started: the helper must
    // return the unstepped job, and the owner must finish it inline while stopping.
    for o in &mut mc.osds {
        o.conf
            .set(Level::Override, "osd_fast_shutdown_notify_mon", "false")
            .unwrap();
    }
    mc.osds[0].shutdown(mc.t);
    mc.osds[helper].state = State::Stopping;
    mc.osds[helper].on_xmsg(owner, XMsg::CompactWork(job), mc.t);
    mc.run_for(Duration::from_secs(5));
    assert_eq!(mc.osds[0].exit_code(), Some(0));
    assert!(mc.osds[owner].cl.compact_inflight[helper].is_none());
    assert!(mc.osds.iter().all(|o| o.cl.compact_work.is_empty()));
    assert!(mc.osds.iter().all(|o| {
        o.logs
            .iter()
            .any(|l| l.text.contains("shutdown: store checkpointed"))
    }));
    mc.local_cfg.extend([
        ("flashstore_olsm_debt_resume".into(), "8".into()),
        ("flashstore_olsm_debt_soft".into(), "9".into()),
        ("flashstore_olsm_debt_hard".into(), "10".into()),
    ]);
    mc.restart();
    let map = mc.map(12, 12);
    mc.deliver(map);
    mc.run_for(Duration::from_secs(3));
    mc.osds[owner].pg.store.with_store(|st| {
        assert_eq!(
            st.omap_get(&cid, &oid, &[b"key00000001".as_slice()])
                .unwrap()[b"key00000001".as_slice()],
            value.to_vec()
        );
        assert_ne!(
            st.shards[si].sh.olsm_stats().unwrap().debt_state,
            store::debt::State::Stopped as u64
        );
        let mut t = store::obj::OTxn::new();
        t.omap_set(cid, &oid, b"after-remount", b"resumed");
        st.commit(&store::Mounting::for_tests(), &t).unwrap();
        assert_eq!(
            st.omap_get(&cid, &oid, &[b"after-remount".as_slice()])
                .unwrap()[b"after-remount".as_slice()],
            b"resumed"
        );
    });
}

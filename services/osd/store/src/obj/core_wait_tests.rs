// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Blocking waits of a per-core store with two shards (adr 0754-store-waits-drive-the-core): a blocking operation on one
//! shard while the core's other shard holds the device admission window (adr 0643) must complete. Field shape: 16
//! shards on 8 cores, client writes on core 0's second shard, then an osdmap commit (meta collection, shard 0).
use super::*;
use crate::dev::{Nanos, SimClock, SimConfig, SimDev, SimDisk};
use crate::devidle::DevIdle;
use crate::layout::{MkfsParams, mkfs};
use crate::shard::Event;
use denc::types::{Hobject, PgT, ShardId, SnapId, SpgT};
use std::sync::Arc;

const KIB: usize = 1024;

/// Virtual clock that fails an armed blocking wait idling past `LIMIT` of virtual time (a wait that never ends
/// becomes a test failure instead of an endless `WARNING TIMEOUT shard wait` loop). Idle rounds without a device
/// deadline step 1 ms so the limit is reached quickly.
struct HangClock {
    inner: SimClock,
    armed: Option<Nanos>,
}

const LIMIT: Nanos = 10_000_000_000;

impl Clock for HangClock {
    fn now(&mut self) -> Nanos {
        self.inner.now()
    }
    fn idle(&mut self, hint: Option<Nanos>) {
        let t = self.inner.t;
        self.inner.idle(Some(hint.unwrap_or(t + 1_000_000)));
        if let Some(t0) = self.armed {
            assert!(
                self.inner.t - t0 < LIMIT,
                "blocking store wait made no progress for {LIMIT} ns of virtual time"
            );
        }
    }
    fn wall_time(&self) -> bool {
        false
    }
}

type St = Store<SimDev, HangClock>;

/// One per-core store owning both shards of a two-shard device (the field's 2 shards per core).
fn two_shard_core() -> (St, Arc<DevIdle>) {
    let mut sim = SimConfig::new(256 << 20);
    sim.jitter_ns = 0;
    let disk = SimDisk::new(sim);
    let params = MkfsParams {
        shards: 2,
        wal_blocks: 2048,
        align_blocks: 1,
        cell_pages: 128,
        ..Default::default()
    };
    mkfs(&mut disk.queue(), &mut SimClock::default(), &params).unwrap();
    let dev_idle = Arc::new(DevIdle::default());
    let cfg = StoreCfg {
        shard: ShardCfg {
            dev_idle: Some(dev_idle.clone()),
            ..ShardCfg::default()
        },
        ..StoreCfg::default()
    };
    let clk = HangClock {
        inner: SimClock::default(),
        armed: None,
    };
    let st = Store::mount(move || disk.queue(), clk, cfg).unwrap().0;
    assert_eq!(st.shards.len(), 2, "one store owns both shards");
    (st, dev_idle)
}

fn obj(name: &str) -> Ghobject {
    Ghobject::new(
        Hobject::new(name.as_bytes(), SnapId::NOSNAP, 0, 1, b""),
        Ghobject::NO_GEN,
        ShardId::NO_SHARD,
    )
}

/// A PG collection on shard 1 and the meta collection (shard 0).
fn colls(st: &mut St) -> CollT {
    st.set_placement(1, 0, 1);
    let pg = CollT::Pg(SpgT {
        pgid: PgT::new(1, 0),
        shard: ShardId::NO_SHARD,
    });
    assert_eq!(st.shard_of(&pg), 1);
    assert_eq!(st.shard_of(&CollT::Meta), 0);
    for c in [CollT::Meta, pg] {
        let mut t = OTxn::new();
        t.mkcoll(c);
        st.commit(&crate::Mounting::for_tests(), &t).unwrap();
    }
    pg
}

/// Client writes on shard 1 through the queued path (each submitted at once, data ticketed in the device window)
/// past a small window, without polling: shard 1's tickets stay unreaped, its later data waits in its backlog.
fn client_load(st: &mut St, dev_idle: &DevIdle, pg: CollT) {
    let win = 256 * KIB as u64;
    dev_idle.admit.set_window(win);
    let data = vec![7u8; 128 * KIB];
    for i in 0..8u64 {
        let mut t = OTxn::new();
        t.write(pg, &obj(&format!("rbd_data.{i}")), 0, &data);
        assert!(matches!(
            st.queue(&t, 1_000 + i).unwrap(),
            Queued::Submitted(_)
        ));
    }
    st.end_pass();
    assert!(
        dev_idle.admit.outstanding() > win,
        "shard 1 holds more than the window ({} of {win})",
        dev_idle.admit.outstanding()
    );
}

/// The field chain: an osdmap commit (meta collection, shard 0) on the core whose other shard holds the device window
/// unreaped. The commit's wait must drive shard 1 (reap, backlog) or it never ends.
#[test]
fn a_blocking_commit_completes_while_the_cores_other_shard_holds_the_window() {
    let (mut st, dev_idle) = two_shard_core();
    let pg = colls(&mut st);
    client_load(&mut st, &dev_idle, pg);
    let map = vec![9u8; 128 * KIB];
    let mut t = OTxn::new();
    t.write(CollT::Meta, &obj("osdmap.42"), 0, &map);
    st.clk.armed = Some(st.clk.inner.t);
    st.commit(&crate::Mounting::for_tests(), &t).unwrap();
    st.clk.armed = None;
    // the client writes complete through the normal poll
    let mut acks = Vec::new();
    for _ in 0..100_000 {
        st.poll(&mut acks).unwrap();
        if acks.len() == 8 {
            break;
        }
        st.end_pass();
        st.idle();
    }
    acks.sort_unstable();
    assert_eq!(acks, (1_000..1_008).collect::<Vec<u64>>());
    assert_eq!(dev_idle.admit.outstanding(), 0);
}

/// `Store::sync` (a synchronous driver: tools, mount, clean exit) with a queued meta write behind the window: the wait
/// for shard 0's durability comes first and must drive shard 1.
#[test]
fn a_blocking_sync_completes_while_the_cores_other_shard_holds_the_window() {
    let (mut st, dev_idle) = two_shard_core();
    let pg = colls(&mut st);
    client_load(&mut st, &dev_idle, pg);
    let map = vec![9u8; 128 * KIB];
    let mut t = OTxn::new();
    t.write(CollT::Meta, &obj("osdmap.43"), 0, &map);
    assert!(matches!(st.queue(&t, 2_000).unwrap(), Queued::Submitted(_)));
    st.clk.armed = Some(st.clk.inner.t);
    st.sync(&crate::Mounting::for_tests()).unwrap();
    st.clk.armed = None;
    assert_eq!(dev_idle.admit.outstanding(), 0);
}

/// The stall report of a blocking wait names the waiting shard's state and the core's other shards: the field log
/// named neither (`shard wait exceeded 30s (pump/idle loop)`).
#[test]
fn the_stall_report_names_the_shards_and_the_window() {
    let (mut st, dev_idle) = two_shard_core();
    let pg = colls(&mut st);
    client_load(&mut st, &dev_idle, pg);
    let own = st.shards[1].sh.wait_state().to_string();
    assert!(
        own.contains("(Window)") && own.contains("window 262144"),
        "{own}"
    );
    let (_, clk) = st.shard_io(0);
    let others = clk.to_string();
    assert!(
        others.starts_with("other shards of the core: [shard 1: lsn durable"),
        "{others}"
    );
}

/// Largest device write of the simulated device (64 LBAs of 4 KiB).
const XFER: usize = 256 * KIB;

/// `n` writes of one largest write each into collection `c`, queued (not polled): the first goes out on the
/// uncontended path, the rest through the device window (adr 0643-device-admission-fifo).
fn queue_writes(st: &mut St, c: CollT, tag: &str, n: u64, tok: u64) {
    let data = vec![5u8; XFER];
    for i in 0..n {
        let mut t = OTxn::new();
        t.write(c, &obj(&format!("{tag}.{i}")), 0, &data);
        assert!(matches!(
            st.queue(&t, tok + i).unwrap(),
            Queued::Submitted(_)
        ));
    }
    st.end_pass();
}

/// STORE-1 (rev6), one core: shard 0 holds window bytes and has data waiting for the window, and is not polled (a loop
/// on the core that drives shard 1 alone). Shard 1's writes must complete: an unpolled shard leaves every other shard
/// room for one largest write, at the lower bound of the window (one largest write per shard).
#[test]
fn a_shard_that_is_not_polled_leaves_its_core_sibling_room_in_the_window() {
    let (mut st, dev_idle) = two_shard_core();
    let pg = colls(&mut st);
    dev_idle.admit.set_window(2 * XFER as u64);
    queue_writes(&mut st, CollT::Meta, "meta", 8, 3_000);
    queue_writes(&mut st, pg, "rbd_data", 4, 4_000);
    let mut out = Vec::new();
    let mut acked = 0;
    for _ in 0..100_000 {
        let now = st.clk.now();
        st.shards[1].sh.poll(now, &mut out);
        acked += out
            .drain(..)
            .filter(|e| matches!(e, Event::Acked(_)))
            .count();
        if acked >= 4 {
            break;
        }
        let h = st.shards[1].sh.dev().next_deadline();
        st.clk
            .inner
            .idle(Some(h.unwrap_or(st.clk.inner.t + 1_000_000)));
    }
    assert!(
        acked >= 4,
        "shard 1's writes wait for unpolled shard 0: {}",
        st.shards[1].sh.wait_state()
    );
}

/// STORE-1 (rev6), two cores: per-core stores of one device, core 0's store has window bytes and data waiting for the
/// window and never runs again. Core 1's blocking commits must complete.
#[test]
fn a_core_that_does_not_run_leaves_the_other_cores_room_in_the_window() {
    let mut sim = SimConfig::new(256 << 20);
    sim.jitter_ns = 0;
    let disk = SimDisk::new(sim);
    let params = MkfsParams {
        shards: 2,
        wal_blocks: 2048,
        align_blocks: 1,
        cell_pages: 128,
        ..Default::default()
    };
    mkfs(&mut disk.queue(), &mut SimClock::default(), &params).unwrap();
    let dev_idle = Arc::new(DevIdle::default());
    let mount = |me: u32| {
        let cfg = StoreCfg {
            shard: ShardCfg {
                dev_idle: Some(dev_idle.clone()),
                ..ShardCfg::default()
            },
            ..StoreCfg::default()
        };
        let clk = HangClock {
            inner: SimClock::default(),
            armed: None,
        };
        Store::mount_shards(|| disk.queue(), clk, cfg, move |s| s == me)
            .unwrap()
            .0
    };
    let mut st0: St = mount(0);
    let mut st1: St = mount(1);
    let pg = CollT::Pg(SpgT {
        pgid: PgT::new(1, 0),
        shard: ShardId::NO_SHARD,
    });
    for (st, c) in [(&mut st0, CollT::Meta), (&mut st1, pg)] {
        st.set_placement(1, 0, 1);
        let mut t = OTxn::new();
        t.mkcoll(c);
        st.commit(&crate::Mounting::for_tests(), &t).unwrap();
    }
    dev_idle.admit.set_window(2 * XFER as u64);
    // core 0: window bytes in flight and data waiting for the window; it never runs again
    queue_writes(&mut st0, CollT::Meta, "meta", 8, 3_000);
    // core 1: blocking commits
    let data = vec![6u8; XFER];
    st1.clk.armed = Some(st1.clk.inner.t);
    for i in 0..4 {
        let mut t = OTxn::new();
        t.write(pg, &obj(&format!("rbd_data.{i}")), 0, &data);
        st1.commit(&crate::Mounting::for_tests(), &t).unwrap();
    }
    st1.clk.armed = None;
}

/// adr 0756 plan row 12: the exit checkpoint names each shard's target at request time and finishes through the store's
/// own polls. No call waits, the first step only asks the shards, and a finished checkpoint stays finished.
#[test]
fn the_exit_checkpoint_is_driven_by_the_polls_and_names_its_target_at_the_request() {
    let (mut st, dev_idle) = two_shard_core();
    let pg = colls(&mut st);
    queue_writes(&mut st, pg, "rbd_data", 4, 5_000);
    // the writes are durable (their acks) but no checkpoint covers them yet
    let mut acks = Vec::new();
    for _ in 0..100_000 {
        st.poll(&mut acks).unwrap();
        st.end_pass();
        if acks.len() == 4 {
            break;
        }
        st.idle();
    }
    assert_eq!(acks.len(), 4, "the queued writes acked");
    assert!(
        st.shards
            .iter()
            .any(|s| s.sh.next_lsn() - 1 > s.sh.ckpt_lsn()),
        "records are logged past the last checkpoint"
    );
    st.request_exit_checkpoint().unwrap();
    assert!(
        !st.exit_checkpoint().unwrap(),
        "the first step asks for the checkpoints: nothing is done yet"
    );
    let mut steps = 0;
    let mut done = false;
    for _ in 0..100_000 {
        st.poll(&mut acks).unwrap();
        acks.clear();
        st.end_pass();
        steps += 1;
        if st.exit_checkpoint().unwrap() {
            done = true;
            break;
        }
        st.idle();
    }
    assert!(done, "the requested checkpoint finished through the polls");
    assert!(steps > 0);
    for s in &st.shards {
        assert!(
            s.sh.ckpt_lsn() >= s.sh.next_lsn() - 1 && !s.sh.ckpt_active() && !s.sh.ckpt_starting(),
            "shard {}: a finished checkpoint, none active",
            s.idx
        );
    }
    assert_eq!(
        dev_idle.admit.outstanding(),
        0,
        "no device command left open"
    );
    assert!(
        st.exit_checkpoint().unwrap(),
        "a finished exit checkpoint stays finished"
    );
}

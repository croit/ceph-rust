// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! EC store reads as form R (adr 0756 step 8) in a cluster. The Sim stores are strict (`MemStore::nb_strict`): an EC
//! shard read outside a refusable run panics, as the daemon's store would wait for the device there. Cold sub-reads
//! are held and never forced (OQ 208): two OSDs that hold each other's sub-reads past the full mark of their queues
//! both drain once their own stores load. The primary's object-state and recovery reads answer `Later` and re-run.
mod common;
use common::*;
use std::collections::BTreeMap;

const POOL: u64 = 1;
const CHUNK: u64 = 4096;
const PGS: u32 = 8;
/// Client reads per PG: twice the full mark of a held queue (64 messages), where a write head would be forced.
const READS: u64 = 128;
const FULL: usize = 64;

fn payload(seed: u32, len: usize) -> Vec<u8> {
    (0..len)
        .map(|j| ((j * 7 + seed as usize * 13 + 3) % 251) as u8 | 1)
        .collect()
}

fn cluster(seed: u64, pg_num: u32) -> Sim {
    let mut s = Sim::new(seed);
    for o in [0, 1, 2] {
        s.add_osd_cfg(o, |c| {
            c.ec_enable = ec::EcEnable::All;
            c.ec_enable_optimized = ec::EcEnable::All;
            c.ec_primary = true;
            c.ec_opt_primary = true;
        });
    }
    s.run_for(50 * MS);
    s.create_pool_ec_opt(POOL, 2, 1, CHUNK as u32, true, pg_num);
    s.run_for(2000 * MS);
    s.run_until(60_000 * MS, "ec pool clean", |s| s.pool_clean(POOL));
    s
}

/// Start (or poll) the client reads of `reads` of `h` on the primary of PG `seed` in one call; true = all served.
fn start_reads(s: &mut Sim, seed: u32, h: &denc::types::Hobject, reads: &[(u64, u64)]) -> bool {
    let lead = s.lead_spg(POOL, seed);
    let prim = s.primary_of(lead.pgid);
    let mut ready = true;
    s.call(prim, |set, now, store| {
        let (r, acts) = set
            .with_pg(now, lead, store, |pg| {
                reads.iter().fold(true, |a, &(o, l)| {
                    pg.ec_wait(h, o, l, store) == Ok(None) && a
                })
            })
            .expect("pg");
        ready = r;
        acts
    });
    ready
}

/// OSDs other than the primary that hold a data shard of PG `seed` (the targets of its full-stripe sub-reads).
fn remote_data(s: &Sim, seed: u32) -> Vec<i32> {
    let pgid = s.lead_spg(POOL, seed).pgid;
    let prim = s.primary_of(pgid);
    s.acting_of(pgid)[..2]
        .iter()
        .copied()
        .filter(|o| *o != prim)
        .collect()
}

/// Write `len` bytes as object `name` of PG `seed` and wait for the ack.
fn write(s: &mut Sim, seed: u32, name: &str, data: &[u8]) {
    let tid = s
        .write_ops(
            POOL,
            seed,
            name,
            &[EcOp::Write(0, data.to_vec())],
            Some(data.len() as u64),
        )
        .expect("accepted");
    let lead = s.lead_spg(POOL, seed);
    s.wait_writes(&[tid], lead);
}

/// OQ 208: OSD a holds the sub-reads of b's PG and b those of a's PG, each queue past its full mark, every head cold.
/// No cold read runs blocking (the strict stores panic on one; that a full queue never forces a read head is
/// `held::tests::a_full_queue_never_forces_a_read_head`), and no held read waits for a peer: once the stores load,
/// both queues drain, every read answers exact bytes, no lease is left.
#[test]
fn mutually_held_sub_reads_past_the_full_mark_drain() {
    let mut s = cluster(81, PGS);
    let (x, y) = (0..PGS)
        .flat_map(|x| (0..PGS).map(move |y| (x, y)))
        .find(|&(x, y)| {
            let (a, b) = (
                s.primary_of(s.lead_spg(POOL, x).pgid),
                s.primary_of(s.lead_spg(POOL, y).pgid),
            );
            a != b && remote_data(&s, x).contains(&b) && remote_data(&s, y).contains(&a)
        })
        .expect("two PGs whose primaries hold each other's data shards");
    let len = (READS * 2 * CHUNK) as usize;
    let mut data = BTreeMap::new();
    for seed in [x, y] {
        let d = payload(seed, len);
        write(&mut s, seed, &format!("o{seed}"), &d);
        data.insert(seed, d);
    }
    s.run_for(100 * MS);
    for n in s.nodes.values() {
        n.store.data_waits.set(u32::MAX);
    }
    let reads: Vec<(u64, u64)> = (0..READS).map(|i| (2 * CHUNK * i, 2 * CHUNK)).collect();
    for seed in [x, y] {
        let h = hobj(POOL, &format!("o{seed}"));
        assert!(
            !start_reads(&mut s, seed, &h, &reads),
            "cold: sent to the shards"
        );
    }
    s.run_for(300 * MS);
    for (seed, other) in [(x, y), (y, x)] {
        let holder = s.primary_of(s.lead_spg(POOL, other).pgid);
        let spg = s.spg_on(holder, POOL, seed);
        let held = s.pg(holder, spg).expect("shard pg").repops_held();
        assert!(
            held > FULL,
            "osd.{holder} holds the sub-reads of PG {seed} past the full mark: {held}"
        );
    }
    for n in s.nodes.values() {
        n.store.data_waits.set(0);
    }
    let mut done = false;
    for _ in 0..2000 {
        done = [x, y].iter().all(|&seed| {
            let h = hobj(POOL, &format!("o{seed}"));
            start_reads(&mut s, seed, &h, &reads)
        });
        if done {
            break;
        }
        s.run_for(2 * MS);
    }
    assert!(done, "every held read drained");
    for seed in [x, y] {
        let h = hobj(POOL, &format!("o{seed}"));
        let lead = s.lead_spg(POOL, seed);
        let prim = s.primary_of(lead.pgid);
        let pg = s.pg(prim, lead).unwrap();
        let d = &data[&seed];
        for &(o, l) in &reads {
            let got = pg.ec_cache_read(&h, o, l, d.len() as u64).expect("read");
            assert_eq!(
                got,
                d[o as usize..(o + l) as usize],
                "PG {seed} bytes at {o}"
            );
        }
        s.ec_ops_ran(prim);
    }
    s.run_for(300 * MS);
    for (o, n) in &s.nodes {
        assert!(n.store.leases.borrow().is_empty(), "osd.{o} left a lease");
        for seed in [x, y] {
            let spg = s.spg_on(*o, POOL, seed);
            assert_eq!(s.pg(*o, spg).expect("pg").repops_held(), 0);
        }
    }
}

/// The primary's object-state reads of a client read (SnapSet, object_info size) run as one refusable run: a refusal
/// answers `Later` (the op parks for the store), nothing is sent; the re-run proceeds and serves exact bytes.
#[test]
fn primary_object_state_read_that_needs_a_load_answers_later() {
    let mut s = cluster(82, 1);
    let data = payload(0, (4 * CHUNK) as usize);
    write(&mut s, 0, "st", &data);
    s.run_for(100 * MS);
    let lead = s.lead_spg(POOL, 0);
    let prim = s.primary_of(lead.pgid);
    let h = hobj(POOL, "st");
    let len = data.len() as u64;
    s.nodes[&prim].store.ec_waits.set(1);
    s.captured.clear();
    s.capture = true;
    let mut first = None;
    s.call(prim, |set, now, store| {
        let (r, acts) = set
            .with_pg(now, lead, store, |pg| pg.ec_wait(&h, 0, len, store))
            .expect("pg");
        first = Some(r);
        acts
    });
    assert_eq!(first, Some(Err(peering::StoreReadError::Later)));
    assert_eq!(s.nodes[&prim].store.ec_waits.get(), 0, "refused once");
    s.run_for(10 * MS);
    assert!(
        !s.captured
            .iter()
            .any(|(_, _, b)| matches!(b, peering::Body::Ec(ecwire::EcMsg::Read(_)))),
        "a refused run sends nothing"
    );
    let mut ready = false;
    for _ in 0..1000 {
        ready = start_reads(&mut s, 0, &h, &[(0, len)]);
        if ready {
            break;
        }
        s.run_for(2 * MS);
    }
    assert!(ready, "the re-run is served");
    let pg = s.pg(prim, lead).unwrap();
    assert_eq!(pg.ec_cache_read(&h, 0, len, len).expect("read"), data);
    s.ec_ops_ran(prim);
}

/// The primary's recovery reads of its own shard (recovery info, object state, omap) are refusable: a refused round
/// waits (`RecState::Later`) and is re-run after a store load instead of reading the device in the PG handler; the
/// returning shard is recovered with exact bytes.
#[test]
fn primary_recovery_reads_that_need_a_load_wait_and_resume() {
    let mut s = cluster(83, 1);
    let lead = s.lead_spg(POOL, 0);
    let prim = s.primary_of(lead.pgid);
    let victim = s
        .acting_of(lead.pgid)
        .into_iter()
        .find(|o| *o != prim)
        .expect("a shard");
    s.kill(victim);
    s.run_until(30_000 * MS, "degraded active", |s| {
        let p = s.primary_of(lead.pgid);
        s.pg(p, lead).is_some_and(|pg| {
            pg.acting().contains(&pgwire::NONE_OSD)
                && pg.map_epoch() == s.epoch()
                && pg.state_bits() & pgwire::state::ACTIVE != 0
        })
    });
    let mut model = BTreeMap::new();
    for i in 0..4u32 {
        let d = payload(i, (CHUNK as usize) * (1 + i as usize));
        write(&mut s, 0, &format!("r{i}"), &d);
        model.insert(format!("r{i}"), d);
    }
    s.run_for(200 * MS);
    let prim = s.primary_of(lead.pgid);
    // several refusals: the first rounds wait, the store wake re-runs them
    s.nodes[&prim].store.ec_waits.set(6);
    s.restart(victim);
    s.run_until(60_000 * MS, "recovered and clean", |s| s.pool_clean(POOL));
    assert_eq!(
        s.nodes[&prim].store.ec_waits.get(),
        0,
        "the recovery reads were refused and re-run"
    );
    s.run_for(300 * MS);
    let pg = s.pg(prim, lead).unwrap();
    for (n, d) in &model {
        let h = hobj(POOL, n);
        assert_eq!(
            shard_obj_size(pg, &h, &s.nodes[&prim].store),
            Ok(Some(d.len() as u64))
        );
    }
    for (n, d) in model {
        let h = hobj(POOL, &n);
        let len = d.len() as u64;
        let mut ready = false;
        for _ in 0..1000 {
            ready = start_reads(&mut s, 0, &h, &[(0, len)]);
            if ready {
                break;
            }
            s.run_for(2 * MS);
        }
        assert!(ready, "{n} readable");
        let pg = s.pg(prim, lead).unwrap();
        assert_eq!(pg.ec_cache_read(&h, 0, len, len).expect("read"), d, "{n}");
        s.ec_ops_ran(prim);
    }
    let victim_objs = s.nodes[&victim].store.objects(s.spg_on(victim, POOL, 0));
    for n in ["r0", "r1", "r2", "r3"] {
        assert!(
            victim_objs.contains_key(&hobj(POOL, n)),
            "{n} recovered on osd.{victim}"
        );
    }
    assert!(
        s.nodes[&prim].store.leases.borrow().is_empty(),
        "no lease left"
    );
}

// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
use super::*;

#[test]
fn parked_link_fetch_follows_tier_pool_split() {
    let mut p = tier_pair();
    let mut initial = map_without(&p, 12, &[]);
    initial.pools.get_mut(&TIER).unwrap().size = 1;
    p.deliver(initial);
    p.run_for(Duration::from_secs(30));
    let (o, n, _) = link_two(&mut p, 1);
    let d = content_at(&p, 1);
    let map = p.a.osds[0].osdmap().unwrap();
    let raw = map
        .object_to_raw_pg(TIER, n.as_bytes(), b"", b"", -1)
        .unwrap();
    let old = map.pool(TIER).unwrap().raw_pg_to_pg(raw);
    let new_n = [64, 128, 256, 512]
        .into_iter()
        .find(|n| pgwire::pgmath::object_pg(raw.seed, *n) != old.seed)
        .unwrap();
    let cl = p.a.client(0);
    let op = p.a.op(POOL, &o[0].name, vec![OsdOp::read(0, 0)]);
    assert!(p.a.call(0, cl, 700, op).is_empty());
    settle_dropping_ops(&mut p);
    let core =
        p.a.osds
            .iter()
            .position(|x| !x.pg.calls.op_pgids().is_empty())
            .unwrap();
    let id = p.a.osds[core].pg.calls.last_id();
    p.a.osds[core].call_back(id, Err(opwire::errno::EAGAIN));
    assert!(p.a.osds[core].pg.calls.call_state(id, p.a.t).unwrap().1);
    let mut m = map_without(&p, 13, &[]);
    let pool = m.pools.get_mut(&TIER).unwrap();
    pool.size = 1;
    pool.pg_num = new_n;
    pool.pgp_num = 32; // split first; placement changes are a separate map step
    pool.pg_num_pending = new_n;
    pool.pg_num_target = new_n;
    pool.last_change = 13;
    p.deliver(m);
    p.run_for(Duration::from_secs(40));
    let r = p.a.replies(0, cl);
    assert_eq!(r.len(), 1, "parked fetch must finish after split");
    assert_eq!(r[0].1.result, 0);
    assert_eq!(&r[0].1.ops[0].outdata[..], &d[..]);
    assert!(!calls_in_flight(&p));
}

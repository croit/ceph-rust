// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Per-op messenger CPU of a lossless OSD-style link: reply send, wire delivery, ACK, trim_sent.
//! A/B tool for the knet OSD overhead attribution; deterministic (no NIC, no store, one thread).
//! `cargo test --release -p msgr2 --test ack_cost -- --ignored --nocapture`.
mod common;
use common::*;
use denc::types::EntityName;
use msgr2::*;
use std::time::Instant;

#[test]
#[ignore = "T4: timing tool, compare arms on the same runner in release"]
fn ack_cost_ns_per_op() {
    let mut a = Node::new(EntityName::OSD, 1, 1, PolicyTable::osd_cluster());
    let mut b = Node::new(EntityName::OSD, 2, 2, PolicyTable::osd_cluster());
    let mut rng = Rng(5);
    let mut c = a.dial(&b, t(0));
    let mut s = b.accept(1, t(0));
    c.send_message(msg(1, 42, 10));
    exchange(&mut c, &mut s, t(1), &mut rng, 4096);
    events(&mut s);
    events(&mut c);
    let batch = 16u64;
    let mut tid = 100u64;
    let mut round = |n: u64| {
        for _ in 0..n {
            for _ in 0..batch {
                tid += 1;
                s.send_message(msg(tid, 43, 64));
            }
            let out = s.poll_output_chunks().concat();
            c.on_bytes(&out, t(2));
            while c.poll_event().is_some() {}
            let ack = c.poll_output();
            s.on_bytes(&ack, t(2));
            while s.poll_event().is_some() {}
        }
    };
    round(20_000);
    let mut best = f64::MAX;
    for _ in 0..7 {
        let n = 100_000u64;
        let t0 = Instant::now();
        round(n);
        best = best.min(t0.elapsed().as_nanos() as f64 / (n * batch) as f64);
    }
    println!("ACKCOST ns/op {best:.1}");
}

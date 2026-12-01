// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! `cls_current_subop_num` through the real executor (spec cls.md s4.4): the number is the outer op index plus the
//! primitives the method has run so far, so an outer op is never added a second time and two entries of one
//! `log.add` (key suffix `<version>.<subop>`) get distinct ids.
mod common;
use cls::log::{AddOp, Entry};
use common::*;
use denc::Encode;
use opexec::Engine;
use opwire::{OmapValsOut, OsdOp};

fn add(entries: usize) -> OsdOp {
    let op = AddOp {
        entries: (0..entries)
            .map(|i| Entry {
                name: format!("e{i}").into_bytes(),
                ..Default::default()
            })
            .collect(),
        ..Default::default()
    };
    OsdOp::call(b"log", b"add", &op.encode_to_vec().unwrap())
}

/// Subop numbers of the entries `log.add` stored on `oid` (key `1_<sec>.<usec>_<version>.<subop>`), in key order.
fn subops(pg: &mut TPg, eng: &mut Engine, tid: u64, oid: &[u8]) -> Vec<String> {
    let mut outs = run(
        pg,
        eng,
        1,
        tid,
        client(7),
        mkop(oid, vec![OsdOp::omap_get_vals(b"", 100, b"1_")]),
    );
    let r = reply_of(&mut outs, 1, tid).expect("reply");
    assert_eq!(r.result, 0);
    let out: OmapValsOut = denc::from_slice(&r.ops[0].outdata).unwrap();
    out.vals
        .keys()
        .map(|k| {
            let k = std::str::from_utf8(k).unwrap();
            k.rsplit('.').next().unwrap().to_owned()
        })
        .collect()
}

#[test]
fn outer_ops_before_the_call_count_once() {
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    // no outer op: the method's own header read is the only primitive so far
    run(&mut pg, &mut eng, 1, 1, client(7), mkop(b"a", vec![add(1)]));
    assert_eq!(subops(&mut pg, &mut eng, 2, b"a"), ["1"]);
    // one outer WRITE before the call: 1 + the header read (NOT 1 + write + header)
    run(
        &mut pg,
        &mut eng,
        1,
        3,
        client(7),
        mkop(b"b", vec![OsdOp::write(0, b"x".to_vec()), add(1)]),
    );
    assert_eq!(subops(&mut pg, &mut eng, 4, b"b"), ["2"]);
    // two outer writes: one increment per outer op, so 2 + 1
    run(
        &mut pg,
        &mut eng,
        1,
        5,
        client(7),
        mkop(
            b"c",
            vec![
                OsdOp::write(0, b"x".to_vec()),
                OsdOp::write(1, b"y".to_vec()),
                add(1),
            ],
        ),
    );
    assert_eq!(subops(&mut pg, &mut eng, 6, b"c"), ["3"]);
}

#[test]
fn nested_primitives_inside_the_call_move_the_number() {
    let mut pg = TPg::new();
    let mut eng = engine(&pg);
    // cur = 1; then the header read (1 nested) and the first entry's omap set (2 nested)
    run(
        &mut pg,
        &mut eng,
        1,
        1,
        client(7),
        mkop(b"s", vec![OsdOp::write(0, b"x".to_vec()), add(2)]),
    );
    assert_eq!(subops(&mut pg, &mut eng, 2, b"s"), ["2", "3"]);
}

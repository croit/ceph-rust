// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! `netct.rs`: the per-core network counters of `dump_net_cores` (document shape, core order, kind slots).
use crate::netct::{Kind, NetCores, net_cores_doc, net_cores_plain};
use serde_json::{Value, json};

/// One core's part as [`crate::osd::Osd::net_cores_part`] builds it, for the merge tests.
fn part(core: u64, cpu: Value, rx_peer: u64, peers: Value) -> Value {
    json!({
        "core": core,
        "cpu": cpu,
        "conns": {"client": 1, "peer_osd": 2, "mon": 0, "mgr": 1, "other": 0},
        "peers_in": peers,
        "rx_bytes": {"client": 11, "peer_osd": rx_peer, "mon_mgr": 13},
        "tx_bytes": {"client": 21, "peer_osd": 22, "mon_mgr": 23},
        "rx_msgs": {"client": 31, "peer_osd": 32, "mon_mgr": 33},
        "placement": {"accepted": 4, "handoff_sent": 1, "handoff_recv": 3},
        "steer": {
            "in_direct": 5,
            "in_relayed_or_moved": 1,
            "dial_port_ok": 6,
            "dial_port_fallback": 1,
        },
    })
}

/// One object per core, in core index order whatever order the parts arrived in, and the transport's steering
/// configuration at the top level.
#[test]
fn parts_merge_into_one_object_per_core_in_core_order() {
    let parts = vec![
        (0, part(1, json!(9), 200, json!([{"osd": 7, "dir": "out"}]))),
        (0, part(0, json!(null), 100, json!([]))),
    ];
    let d = net_cores_doc(&parts, 2, false, true);
    assert_eq!(d["n_cores"], 2);
    assert_eq!(d["steer"], "hash");
    assert_eq!(d["port_steer"], true);
    let cores = d["cores"].as_array().expect("cores");
    assert_eq!(cores.len(), 2);
    assert_eq!(cores[0]["core"], 0, "sorted by core, not by arrival");
    assert_eq!(cores[1]["core"], 1);
    assert_eq!(cores[0]["rx_bytes"]["peer_osd"], 100);
    assert_eq!(cores[1]["rx_bytes"]["peer_osd"], 200);
    assert_eq!(cores[0]["tx_bytes"]["peer_osd"], 22);
    assert_eq!(cores[0]["rx_msgs"]["mon_mgr"], 33);
    assert_eq!(cores[0]["conns"]["mgr"], 1);
    assert_eq!(cores[0]["placement"]["handoff_recv"], 3);
    assert_eq!(cores[0]["steer"]["in_relayed_or_moved"], 1);
    assert_eq!(cores[0]["peers_in"], json!([]));
    assert_eq!(cores[1]["peers_in"][0], json!({"osd": 7, "dir": "out"}));
    assert_eq!(net_cores_doc(&parts, 2, true, false)["steer"], "cpu");
}

/// `plain` is the header followed by one row per core in document order; an unknown CPU and a core without peers
/// show `-`.
#[test]
fn plain_has_a_header_and_one_row_per_core() {
    let parts = vec![
        (0, part(0, json!(null), 100, json!([]))),
        (
            0,
            part(
                1,
                json!(9),
                200,
                json!([{"osd": 4, "dir": "in"}, {"osd": 4, "dir": "out"}]),
            ),
        ),
    ];
    let text = net_cores_plain(&net_cores_doc(&parts, 2, false, false));
    let mut lines = text.lines();
    let header: Vec<&str> = lines.next().expect("header").split_whitespace().collect();
    assert_eq!(header.len(), 24);
    assert_eq!((header[0], header[1]), ("core", "cpu"));
    assert_eq!(header[header.len() - 1], "peers");
    let first: Vec<&str> = lines.next().expect("core 0").split_whitespace().collect();
    assert_eq!(first.len(), 24);
    assert_eq!((first[0], first[1]), ("0", "-"));
    assert_eq!(first[8], "100", "rx_peer_osd");
    assert_eq!(first[first.len() - 1], "-", "no peers");
    let second: Vec<&str> = lines.next().expect("core 1").split_whitespace().collect();
    assert_eq!((second[0], second[1]), ("1", "9"));
    assert_eq!(
        second[second.len() - 1],
        "4:in,4:out",
        "peers in part order"
    );
    assert!(lines.next().is_none(), "one row per core");
}

/// Byte and message counters land in the slot of their kind; `other` traffic has no byte key and stays uncounted.
#[test]
fn counters_land_in_the_slot_of_their_kind() {
    let mut c = NetCores::default();
    c.rx(Kind::Client, 10);
    c.rx(Kind::PeerOsd, 20);
    c.rx(Kind::Mon, 30);
    c.rx(Kind::Mgr, 40);
    c.rx(Kind::Other, 1000);
    c.tx(Kind::PeerOsd, 7);
    c.msg(Kind::Mon);
    c.msg(Kind::Mgr);
    c.msg(Kind::Other);
    assert_eq!(c.rx_bytes, [10, 20, 70], "mon and mgr share mon_mgr");
    assert_eq!(c.tx_bytes, [0, 7, 0]);
    assert_eq!(c.rx_msgs, [0, 0, 2]);
}

// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Queue-pair scale check of one core (crate rdma, feature `verbs`): one process opens `QPS` QPs to one peer process and
//! reports the pinned (`VmPin`) and locked (`VmLck`) memory of its own process. Cell of lab/rdma-session-scale.sh (adr
//! 0469 am. 7): with the client core's sizing the per-QP delta of two runs is the per-session pinned cost (send buffer
//! plus completion-queue share) of the RDMA carrier.
//! usage: rdma_qp_scale [--format plain|json|json-pretty] [SIZING] serve PORT QPS
//!        rdma_qp_scale [--format ...] [SIZING] open HOST:PORT QPS
//! SIZING (give both sides the same values; defaults = `CoreCfg::default()`):
//!   --srq N receive slots | --slot BYTES receive slot | --tx-slots N send slots | --tx-slot BYTES send slot
//!   --window N largest session window | --sq N send queue depth per QP | --inline N inline bytes
//!   --sessions N session limit (QPs the core admits; >= QPS)
//! No data is sent: the memory of the QPs and the core is the measurement.
use rdma::grant::SessionCap;
use rdma::verbs::{Core, CoreCfg, Device, Qp};
use rdma::{Endpoint, gid_of};
use serde_json::json;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};

fn die(m: &str) -> ! {
    eprintln!("rdma_qp_scale: {m}");
    std::process::exit(2)
}

/// `VmPin:` (pinned) and `VmLck:` (locked) user memory of this process in bytes.
fn proc_status(field: &str) -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .unwrap_or_default()
        .lines()
        .find_map(|l| l.strip_prefix(field))
        .and_then(|v| v.trim().strip_suffix("kB"))
        .and_then(|v| v.trim().parse::<u64>().ok())
        .map_or(0, |kb| kb << 10)
}

/// Sizing options of `a` (see the usage) applied to the defaults; returns the rest.
fn parse_sizing<'a>(mut a: &'a [&'a str]) -> (CoreCfg, &'a [&'a str]) {
    let mut cfg = CoreCfg::default();
    let mut sessions = cfg.srq_depth;
    while let [opt, v, rest @ ..] = a {
        let n: u32 = match *opt {
            "--window" | "--slot" | "--srq" | "--tx-slots" | "--tx-slot" | "--sq" | "--inline"
            | "--sessions" => v
                .parse()
                .unwrap_or_else(|_| die(&format!("{opt}: not a number: {v}"))),
            _ => break,
        };
        match *opt {
            "--window" => cfg.max_window = n,
            "--slot" => cfg.slot = n,
            "--srq" => cfg.srq_depth = n,
            "--tx-slots" => cfg.tx_slots = n,
            "--tx-slot" => cfg.tx_slot = n,
            "--sq" => cfg.sq_depth = n,
            "--inline" => cfg.inline = n,
            _ => sessions = n,
        }
        a = rest;
    }
    if !cfg.slot.is_power_of_two() || cfg.slot < rdma::MIN_SLOT {
        die("--slot: a power of two >= MIN_SLOT");
    }
    if !cfg.tx_slot.is_power_of_two() || cfg.tx_slot < rdma::MIN_SLOT {
        die("--tx-slot: a power of two >= MIN_SLOT");
    }
    if cfg.max_window < rdma::credit::MIN_WINDOW || cfg.max_window > cfg.srq_depth {
        die("--window: MIN_WINDOW..=SRQ depth");
    }
    cfg.session_limit = Some(sessions);
    (cfg, a)
}

fn emit(fmt: outfmt::Format, rec: &serde_json::Value) {
    if fmt.is_json() {
        println!("{}", fmt.doc(rec));
    } else {
        let pairs: Vec<String> = rec
            .as_object()
            .map(|m| m.iter().map(|(k, v)| format!("{k}={v}")).collect())
            .unwrap_or_default();
        println!("{}", pairs.join(" "));
    }
}

/// The core on the device of `ip`'s RoCEv2 GID (the TCP local address binds the device, as on the carrier).
fn core_on(ip: std::net::IpAddr, cfg: CoreCfg) -> Core {
    let dev = Device::open(gid_of(ip)).unwrap_or_else(|e| die(&format!("device for {ip}: {e}")));
    Core::new(&dev, cfg).unwrap_or_else(|e| die(&format!("core: {e}")))
}

/// Create `qps` QPs, exchange the endpoint records over `tcp`, connect and attach them all. Both sides write their own
/// records first, so neither waits for the other's read.
fn connect(core: &mut Core, tcp: &mut TcpStream, qps: u32) {
    let h = core.handles();
    let created: Vec<Qp> = (0..qps)
        .map(|i| {
            Qp::create(core.device(), h, i + 1).unwrap_or_else(|e| die(&format!("qp {i}: {e}")))
        })
        .collect();
    let own: Vec<u8> = created
        .iter()
        .flat_map(|q| q.endpoint(&h).encode())
        .collect();
    tcp.write_all(&own)
        .unwrap_or_else(|e| die(&format!("handover write: {e}")));
    let mut peer = vec![0u8; qps as usize * Endpoint::LEN];
    tcp.read_exact(&mut peer)
        .unwrap_or_else(|e| die(&format!("handover read: {e}")));
    let peers: Vec<Endpoint> = peer
        .as_chunks::<{ Endpoint::LEN }>()
        .0
        .iter()
        .map(|c| Endpoint::decode(c).unwrap_or_else(|| die("bad peer endpoint record")))
        .collect();
    let cap = SessionCap::new(0);
    for (qp, p) in created.into_iter().zip(&peers) {
        qp.connect(&h, p)
            .unwrap_or_else(|e| die(&format!("connect: {e}")));
        core.attach(qp, p, cap.acquire().expect("unlimited"))
            .unwrap_or_else(|_| die("attach refused (session limit / receive pool)"));
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (fmt, a) = outfmt::extract(&args, false).unwrap_or_else(|e| die(&e));
    let a: Vec<&str> = a.iter().map(String::as_str).collect();
    let (cfg, a) = parse_sizing(&a);
    let (mode, tcp, qps) = match a {
        ["serve", port, qps] => {
            let n: u32 = qps.parse().unwrap_or_else(|_| die("QPS"));
            let l = TcpListener::bind(format!("0.0.0.0:{port}"))
                .unwrap_or_else(|e| die(&format!("bind {port}: {e}")));
            let (s, _) = l.accept().unwrap_or_else(|e| die(&format!("accept: {e}")));
            s.set_nodelay(true).unwrap_or(());
            ("serve", s, n)
        }
        ["open", hp, qps] => {
            let n: u32 = qps.parse().unwrap_or_else(|_| die("QPS"));
            let s = TcpStream::connect(hp).unwrap_or_else(|e| die(&format!("{hp}: {e}")));
            s.set_nodelay(true).unwrap_or(());
            ("open", s, n)
        }
        _ => die("usage: rdma_qp_scale [SIZING] serve PORT QPS | open HOST:PORT QPS"),
    };
    let ip = tcp
        .local_addr()
        .unwrap_or_else(|e| die(&format!("{e}")))
        .ip();
    let mut core = core_on(ip, cfg);
    let mut tcp = tcp;
    connect(&mut core, &mut tcp, qps);
    let (pinned, locked) = (proc_status("VmPin:"), proc_status("VmLck:"));
    let rec = json!({
        "tool": "rdma_qp_scale", "mode": mode, "qps": qps, "device": core.device().name(),
        "pinned_bytes": pinned, "locked_bytes": locked, "pinned_per_qp": pinned / u64::from(qps.max(1)),
        "slot": cfg.slot, "tx_slot": cfg.tx_slot, "srq": cfg.srq_depth, "tx_slots": cfg.tx_slots,
        "window": cfg.max_window, "sq": cfg.sq_depth, "inline": cfg.inline,
    });
    emit(fmt, &rec);
}

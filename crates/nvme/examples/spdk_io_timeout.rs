// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! SPDK IO timeout probe (rev6 NVME-3, `internal/spdk-io-timeout-cell.sh`): attach a namespace by transport-id string (the
//! cell: an NVMe-oF/TCP target whose namespace delays writes far beyond the command timeout), read one LBA (must
//! work), then write one LBA and wait for the outcome. A device that stops completing must fail the queue loudly
//! (`WARNING TIMEOUT` line from the shim, an error completion or `is_dead`) after the 30 s command timeout instead of
//! hanging. Prints one JSON line `{"read_ok":..,"outcome":"error|dead|completed|hang","secs":..}`; exit 0 only for
//! error/dead within 29..=`limit` seconds (30 s timeout, TSC vs monotonic skew), 1 otherwise (completed too early/late, hang), 2 usage.
//! Usage: spdk_io_timeout <trid> [limit-secs, default 60]   (writes LBA 0 of the namespace)
use nvme::spdk::{SpdkCtrlr, env_init};
use nvme::{BlockDev, Completion, IoBuf};
use std::time::{Duration, Instant};

fn main() {
    let a: Vec<String> = std::env::args().collect();
    let Some(trid) = a.get(1) else {
        eprintln!("usage: spdk_io_timeout <trid> [limit-secs]");
        std::process::exit(2);
    };
    let limit: u64 = a.get(2).and_then(|s| s.parse().ok()).unwrap_or(60);
    // env init refuses an empty PCI allow list (never a blank probe); a TCP transport id needs no device, so the list
    // names an address that no host has (bus 0xff)
    let none = format!("{:04x}:{:02x}:{:02x}.{}", 0, 0xff, 0, 0);
    env_init("spdk_io_timeout", None, 256, &[none.as_str()]).expect("env init");
    let c = SpdkCtrlr::attach(trid, 1).expect("attach");
    let ls = c.geometry().lba_size as usize;
    let mut q = c.open_queue(8).expect("qpair");
    let mut out: Vec<Completion<_>> = Vec::new();

    let b = q.alloc_buf(ls);
    q.submit_read(0, b, 1).map_err(|r| r.err).unwrap();
    let t = Instant::now();
    while out.is_empty() && t.elapsed() < Duration::from_secs(10) {
        q.poll(0, &mut out);
    }
    let read_ok = out.first().is_some_and(|c| c.result.is_ok());

    out.clear();
    let mut b = q.alloc_buf(ls);
    b.as_mut_slice().fill(0xA5);
    // the clock starts before the submit: the driver's command timeout counts from its own submit tick
    let t = Instant::now();
    q.submit_write(0, b, 2).map_err(|r| r.err).unwrap();
    let outcome = loop {
        q.poll(0, &mut out);
        if let Some(c) = out.first() {
            break if c.result.is_ok() {
                "completed"
            } else {
                "error"
            };
        }
        if q.is_dead() {
            break "dead";
        }
        if t.elapsed() >= Duration::from_secs(limit) {
            break "hang";
        }
    };
    let secs = t.elapsed().as_secs_f64();
    println!(r#"{{"read_ok":{read_ok},"outcome":"{outcome}","secs":{secs:.3}}}"#);
    // the driver times commands with the TSC, this clock is CLOCK_MONOTONIC: allow 1 s of skew between the two
    let pass = read_ok && matches!(outcome, "error" | "dead") && secs >= 29.0;
    // a hung queue cannot be torn down cleanly (its drain would wait): exit without running destructors
    std::process::exit(if pass { 0 } else { 1 });
}

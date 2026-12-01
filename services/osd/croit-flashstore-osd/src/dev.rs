// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Dev driver CLI: `croit-flashstore-osd --id N --data DIR [--mon-host ADDR] [--public-addr IP] [--cluster-addr IP]
//! [--port-base N] [--hostname H] [--set key=val]...`
//!
//! The start goes through the same planner as the production kernel tier (`crate::plan`): families, addresses
//! (`*_network`, `--ip`, the route towards the mon), the port search, the local config layers and the `OsdConfig`
//! skeleton, so `ceph osd metadata` carries the same placement/iface keys where this driver can provide them. Reduced
//! steps, each for a reason of its own:
//! - no core placement (`flashstore_placement`): std::net runs the OSD on the calling thread, there are no cores to place;
//! - no zcrx / RDMA / source-pull: those are io_uring and RDMA transport features, this driver has plain TCP sockets;
//! - no device metadata (`flashstore_store_backend`, SMART): the store is a file or an in-process dev backend.
use crate::plan::Plan;
use osd::Osd;
use osd::kdrv::{self, Binds};
use std::time::Instant;

pub fn main() -> i32 {
    let a = outfmt::normalize_args(&std::env::args().collect::<Vec<_>>());
    let dev = crate::args::arg(&a, "--dev");
    let Some(data) = crate::args::arg(&a, "--data").or_else(|| dev.clone()) else {
        eprintln!(
            "usage: croit-flashstore-osd (--dev file:PATH|spdk:PCI | --data DIR) [--mon-host ADDR] [--public-addr IP] [--cluster-addr IP] [--port-base N] [--hostname H] [--set k=v]..."
        );
        return 2;
    };
    // the local config layers of the production start (`--conf-set`, `--env-set`, `--set`); a direct dev start passes
    // `--set` only, so the two higher layers stay empty
    let (lc, sources) = crate::args::local_config(&a);
    let plan = match Plan::new(&a, lc, sources) {
        Ok(p) => p,
        Err(e) => return crate::args::die(2, e),
    };
    let kinds = plan.kinds();
    let (ports, listeners) = match osd::portsel::bind_with(&plan.psel, kinds, |p| {
        kdrv::bind_listeners(&Binds::of(kinds, &p))
    }) {
        Ok(v) => v,
        Err(e) => return crate::args::die(1, e),
    };
    // no core placement, no io_uring/RDMA transport features, no device metadata: see the module doc
    let cfg = plan.config(&ports, data.clone(), false, false, false, None);
    if let Some(spec) = &dev {
        return match osd::nvmestore::open_dev_spec(spec) {
            Ok((p, r)) => {
                println!("croit-flashstore-osd: {r}");
                match Osd::<osd::Nvme<nvme::any::AnyDev, store::dev::MonoClock>>::with_pg_store(
                    cfg, p.meta, p.pgs,
                ) {
                    Ok(o) => drive(o, listeners),
                    Err(e) => crate::args::die(1, e),
                }
            }
            Err(e) => crate::args::die(1, format!("--dev {spec}: {e}")),
        };
    }
    let store = match osd::FileMetaStore::open(&data, osd::FileMetaStore::DEFAULT_SIZE) {
        Ok(s) => s,
        Err(e) => return crate::args::die(1, e),
    };
    match Osd::new(cfg, store) {
        Ok(o) => drive(o, listeners),
        Err(e) => crate::args::die(1, e),
    }
}

fn drive<B: osd::Backend>(mut osd: Osd<B>, listeners: kdrv::Listeners) -> i32 {
    let _obs = crate::obs::setup(&mut osd);
    let stop = kdrv::stop_flag_on_signals();
    let t0 = Instant::now();
    let r = kdrv::run_osd(&mut osd, listeners, &stop, |l| {
        crate::obs::emit(
            t0,
            osd::LogLine {
                prio: 0,
                text: l.to_owned(),
                ring_only: false,
            },
        );
    });
    match r {
        Ok(c) => c,
        Err(e) => {
            eprintln!("croit-flashstore-osd: {e}");
            1
        }
    }
}

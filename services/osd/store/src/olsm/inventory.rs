// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
//! Resident-only diagnostics. All picker calls and their bookkeeping operate on detached snapshots.

use super::*;
use serde_json::{Value, json};

fn key(id: OmapId, k: &[u8]) -> Value {
    let hex: String = k.iter().take(32).map(|b| format!("{b:02x}")).collect();
    json!({
        "pool": id.pool, "hash": id.hash, "object_id": id.onode,
        "hex": hex, "length": k.len(), "truncated": k.len() > 32
    })
}

fn bound(k: &Gk) -> Value {
    key(k.id, &k.key)
}

impl Manifest {
    /// Snapshot inventory; never changes this manifest, including its interior counters/caches.
    pub fn inventory(&self, detail: bool) -> Value {
        self.inventory_options(detail, self.max_inputs, self.tombstone_cleanup)
    }

    pub fn inventory_options(&self, detail: bool, max_inputs: usize, cleanup: bool) -> Value {
        const MAX_PARTITIONS: usize = 16;
        const MAX_RUNS: usize = 64;
        const MAX_RANGES: usize = 128;
        const MAX_PROBE_METADATA: usize = 256;
        let m = self;
        let mut run_left = MAX_RUNS;
        let mut range_left = MAX_RANGES;
        // Exact picker explanations have a separate whole-manifest budget. Never clone a large manifest.
        let probe_allowed = m.total.runs <= MAX_RUNS as u64
            && m.locks.len() <= MAX_RUNS
            && m.runs()
                .map(|r| r.fences.len() + r.ranges.len())
                .sum::<usize>()
                <= MAX_PROBE_METADATA;

        let mut groups = Vec::new();
        for (tier, index, runs, spaces, lo, hi) in
            std::iter::once((0, 0, &m.top, &m.top_spaces, &Gk::MIN, None))
                .chain(m.tiers.iter().enumerate().flat_map(|(t, ps)| {
                    ps.iter().enumerate().map(move |(i, p)| {
                        (t as u32 + 1, i, &p.runs, &p.spaces, &p.lo, p.hi.as_ref())
                    })
                }))
                .take(if detail { MAX_PARTITIONS } else { 0 })
        {
            let run_values: Vec<_> = runs.iter().zip(spaces).enumerate().take(run_left).map(|(position, (r, s))| {
                let range_take = r.ranges.len().min(range_left);
                range_left -= range_take;
                json!({"range_bounds_truncated": r.ranges.len() - range_take, "run_id": r.id, "position_newest_first": position,
                    "entries": s.puts + s.tombs, "point_tombstones": s.tombs,
                    "range_tombstones": r.ranges.len(), "payload_bytes": s.bytes,
                    "device_bytes": s.blocks * crate::BLK as u64,
                    "min_entry_key": r.fences.first().map(|f| key(f.first_id, &f.first)),
                    "max_entry_key": r.fences.last().map(|f| key(f.last_id, &f.last)),
                    "range_bounds": r.ranges.iter().take(range_take).map(|r| json!({"first": key(r.id, &r.first),
                        "end_exclusive": r.end.as_ref().map(|k| key(r.id, k))})).collect::<Vec<_>>(),
                    "garbage_bytes_estimate": m.garbage(s), "range_shadow_bytes_estimate": s.shadow})
            }).collect();
            run_left -= run_values.len();
            groups.push(json!({"tier": tier, "partition": index,
                "lo": bound(lo), "hi_exclusive": hi.map(bound), "runs": run_values, "runs_truncated": runs.len() - run_values.len()}));
        }
        let mut verdicts = serde_json::Map::new();
        for (name, idle, pressure) in [
            ("idle", true, true),
            ("pressure", false, true),
            ("routine", false, false),
        ] {
            if !probe_allowed {
                verdicts.insert(
                    name.into(),
                    json!({"would_pick": null, "reason": "diagnostic probe budget exceeded"}),
                );
                continue;
            }
            let mut probe = m.clone();
            probe.set_reservation(None, pressure);
            probe.set_max_inputs(max_inputs);
            probe.set_tombstone_cleanup(cleanup);
            probe.set_density_read_allowed(true);
            probe.set_overwrites(idle);
            let cached = probe.idle == Some(pressure);
            let pick = probe.pick_merge(pressure);
            verdicts.insert(name.into(), match pick {
                Some(p) => json!({"would_pick": true, "reason": if probe.density_picked { "tombstone density" } else if p.gc { "garbage" } else { "size tier" },
                    "input_run_ids": p.inputs.iter().take(MAX_RUNS).map(|r| r.id).collect::<Vec<_>>(),
                    "source_tier": p.src_tier, "destination_tier": p.dst_tier}),
                None => json!({"would_pick": false, "reason": if cached { "cached no pick" }
                    else { "no eligible unlocked column within input limit or size-tier candidate; diagnostic probe found no pick" }}),
            });
        }
        json!({"detail": detail, "totals": {"runs": m.total.runs, "point_tombstones": m.total.tombs,
            "range_tombstones": m.total.range_tombs, "payload_bytes": m.total.bytes},
            "truncated": {"partitions": 1 + m.tiers.iter().map(Vec::len).sum::<usize>() - groups.len(),
                "runs": m.total.runs - (MAX_RUNS - run_left) as u64,
                "range_tombstones": m.total.range_tombs - (MAX_RANGES - range_left) as u64},
            "limits": {"partitions": MAX_PARTITIONS, "runs": MAX_RUNS, "range_tombstones": MAX_RANGES,
                "picker_metadata_entries": MAX_PROBE_METADATA}, "partitions": groups, "picker": verdicts, "max_inputs": max_inputs,
            "garbage_bytes_estimate": m.garbage_with(&m.total, m.total_dup.get().unwrap_or(0)),
            "overwrite_estimate_cached": m.total_dup.get().is_some(),
            "note": "Resident counts are exact; garbage bytes and overwrite counts are estimates. Total garbage includes overwrites only when their estimate is already cached. Run garbage excludes sketch overwrites, which are estimated per column. Picker probes are skipped above the diagnostic metadata budget. Keys are truncated hex; null entry bounds mean no point entries."})
    }
}

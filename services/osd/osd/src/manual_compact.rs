// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
//! OSD-wide manual OMAP compaction admission and status. The store owners establish independent start
//! boundaries and publish their own results. The control core resolves the scope once and tracks one job.
use crate::backend::Backend;
use crate::osd::{Osd, State};
use crate::tell::{EINVAL, EIO, ENOENT, Out, Res};
use crate::tellx::{EAGAIN, EBUSY, EOPNOTSUPP};
use crate::xcore::XMsg;
use osdmap::OsdMap;
use serde_json::{Value, json};
use std::time::Duration;
use store::olsm::manifest::KeySpan;
use store::olsm::manual::{
    ManualCompactCounters, ManualCompactPhase, ManualCompactStart, ManualCompactStatus,
};

const JOB_TIMEOUT: Duration = Duration::from_secs(24 * 60 * 60);

const SAMPLE_INTERVAL: Duration = Duration::from_millis(100);

#[derive(Default)]
pub(crate) struct ManualCompaction {
    /// Last accepted OSD job (control core only), retained through terminal completion.
    job: Option<Job>,
    /// The job that still needs status reporting on this store owner.
    owner: Option<OwnerJob>,
}

struct Job {
    id: u64,
    scope: Value,
    start: Duration,
    end: Option<Duration>,
    error: Option<&'static str>,
    cores: Vec<Option<CoreStatus>>,
}

struct OwnerJob {
    id: u64,
    next_sample: Duration,
    last: Vec<ManualCompactStatus>,
}

struct CoreStatus {
    shards: Vec<ManualCompactStatus>,
    error: Option<String>,
}

impl CoreStatus {
    fn active(&self) -> bool {
        self.error.is_none() && self.shards.iter().any(|s| s.phase.is_active())
    }

    fn failed(&self) -> bool {
        self.error.is_some()
            || self
                .shards
                .iter()
                .any(|s| s.phase == ManualCompactPhase::Failed)
    }
}

impl Job {
    fn state(&self) -> &'static str {
        if self.end.is_none() {
            "active"
        } else if self.error.is_some() || self.cores.iter().flatten().any(CoreStatus::failed) {
            "failed"
        } else {
            "completed"
        }
    }

    fn start_reply(&self, result: &str) -> Value {
        json!({"result": result, "state": self.state(), "job_id": self.id, "scope": self.scope})
    }

    fn status(&self, now: Duration) -> Value {
        let mut counters = ManualCompactCounters::default();
        let cores: Vec<_> = self
            .cores
            .iter()
            .enumerate()
            .map(|(core, status)| {
                let Some(status) = status else {
                    return json!({"core": core, "state": "pending", "shards": []});
                };
                let shards: Vec<_> = status
                    .shards
                    .iter()
                    .map(|s| {
                        counters += s.counters;
                        let mut v = json!({
                            "shard": s.shard,
                            "phase": phase_name(s.phase),
                            "elapsed_time": Duration::from_nanos(s.elapsed_ns).as_secs_f64(),
                            "counters": counters_json(s.counters),
                        });
                        if let Some(e) = &s.error {
                            v["error"] = json!(e);
                        }
                        v
                    })
                    .collect();
                let state = if status.active() {
                    "active"
                } else if status.failed() {
                    "failed"
                } else {
                    "completed"
                };
                let mut v = json!({"core": core, "state": state, "shards": shards});
                if let Some(e) = &status.error {
                    v["error"] = json!(e);
                }
                v
            })
            .collect();
        let mut v = json!({
            "state": self.state(),
            "job_id": self.id,
            "scope": self.scope,
            "elapsed_time": self.end.unwrap_or(now).saturating_sub(self.start).as_secs_f64(),
            "counters": counters_json(counters),
            "cores": cores,
        });
        if let Some(e) = self.error {
            v["error"] = json!(e);
        }
        v
    }
}

fn phase_name(phase: ManualCompactPhase) -> &'static str {
    match phase {
        ManualCompactPhase::Flushing => "flushing",
        ManualCompactPhase::Selecting => "selecting",
        ManualCompactPhase::Compacting => "compacting",
        ManualCompactPhase::Publishing => "publishing",
        ManualCompactPhase::Completed => "completed",
        ManualCompactPhase::Failed => "failed",
    }
}

fn counters_json(c: ManualCompactCounters) -> Value {
    json!({
        "flushes": c.flushes,
        "merges": c.merges,
        "input_runs": c.input_runs,
        "output_runs": c.output_runs,
        "input_bytes": c.input_bytes,
        "output_bytes": c.output_bytes,
    })
}

fn error(r: i32, message: impl Into<String>) -> Res {
    (r, message.into(), Out::default())
}

/// With a non-power-of-two pg_num, two k-bit residues map to certain PGs. When a residue and
/// its high-half partner map to the same PG, both form one (k-1)-bit low-hash prefix.
fn pg_hash_bits(seed: u32, pg_num: u32) -> u32 {
    store::obj::keys::OmapId::pg_hash_bits(seed, pg_num)
}

enum ScopeArg<'a> {
    Whole,
    Pool(&'a str),
    Pg(&'a str),
}

impl<'a> ScopeArg<'a> {
    fn parse(v: &'a Value) -> Option<Self> {
        if !v
            .as_object()?
            .keys()
            .all(|k| matches!(k.as_str(), "prefix" | "format" | "scope" | "pool" | "pg"))
        {
            return None;
        }
        let scope = match (v.get("scope"), v.get("pool"), v.get("pg")) {
            (None, None, None) => Self::Whole,
            (Some(scope), None, None) => match scope.as_str()?.split_once('=')? {
                ("pool", name) => Self::Pool(name),
                ("pg", name) => Self::Pg(name),
                _ => return None,
            },
            (None, Some(pool), None) => Self::Pool(pool.as_str()?),
            (None, None, Some(pg)) => Self::Pg(pg.as_str()?),
            _ => return None,
        };
        match scope {
            Self::Pool("") | Self::Pg("") => None,
            _ => Some(scope),
        }
    }

    fn resolve(self, map: &OsdMap, osd: i32) -> Result<(KeySpan, Value), Res> {
        let epoch = map.epoch;
        match self {
            Self::Whole => Ok((KeySpan::whole(), json!({"type": "whole"}))),
            Self::Pool(name) => {
                let mut ids = map
                    .pool_name
                    .iter()
                    .filter(|(id, n)| n.as_bytes() == name.as_bytes() && map.pool(**id).is_some());
                let Some((&id, _)) = ids.next() else {
                    return Err(error(ENOENT, format!("unknown pool '{name}'")));
                };
                if ids.next().is_some() {
                    return Err(error(EINVAL, format!("ambiguous pool name '{name}'")));
                }
                if id < 0 {
                    return Err(error(EINVAL, "reserved pool identity"));
                }
                let pool = id as u64;
                Ok((
                    KeySpan::in_pool(pool),
                    json!({"type": "pool", "pool": name, "pool_id": pool, "map_epoch": epoch}),
                ))
            }
            Self::Pg(name) => {
                let Some(pg) = crate::pgs::parse_pgid(name) else {
                    return Err(error(EINVAL, format!("invalid PG name '{name}'")));
                };
                if pg.pool > i64::MAX as u64 {
                    return Err(error(EINVAL, "reserved pool identity"));
                }
                let Some(pool) = map.pool(pg.pool as i64).filter(|p| pg.seed < p.pg_num) else {
                    return Err(error(ENOENT, format!("unknown PG {pg}")));
                };
                let mapping = map.pg_to_up_acting(pg);
                if !mapping.up.contains(&osd) && !mapping.acting.contains(&osd) {
                    return Err(error(ENOENT, format!("PG {pg} is not mapped to osd.{osd}")));
                }
                let bits = pg_hash_bits(pg.seed, pool.pg_num);
                Ok((
                    KeySpan::in_pg(pg.pool, pg.seed, bits),
                    json!({
                        "type": "pg", "pg": pg.to_string(), "pool_id": pg.pool,
                        "pg_num": pool.pg_num, "hash_bits": bits, "map_epoch": epoch,
                    }),
                ))
            }
        }
    }
}

impl<B: Backend> Osd<B> {
    pub(crate) fn manual_compact_start(&mut self, v: &Value) -> Res {
        let Some(arg) = ScopeArg::parse(v) else {
            return error(EINVAL, "compact accepts at most one pool=NAME or pg=ID");
        };
        self.manual_compact_stop_if_needed(self.now);
        let resolved = match arg {
            ScopeArg::Whole => Ok((KeySpan::whole(), json!({"type": "whole"}))),
            arg => {
                let Some(map) = self.osdmap() else {
                    return error(EAGAIN, "compact requires an OSD map");
                };
                arg.resolve(map, self.id.whoami)
            }
        };
        let (span, scope) = match resolved {
            Ok(scope) => scope,
            Err(e) => return e,
        };
        if self.pg.dead || self.state == State::Stopping {
            return error(EIO, "OSD is stopping or its store has failed");
        }
        let previous = self.cmds.manual_compaction.job.as_ref();
        if let Some(job) = previous.filter(|job| job.end.is_none()) {
            return Self::ok(job.start_reply("already_running"));
        }
        let Some(job_id) = previous.map_or(Some(1), |job| job.id.checked_add(1)) else {
            return error(EIO, "manual compaction job IDs exhausted");
        };
        let shards =
            match B::start_manual_compaction(&self.pg.store, job_id, std::slice::from_ref(&span)) {
                ManualCompactStart::Started(shards) => shards,
                ManualCompactStart::AlreadyRunning(_) => {
                    return error(EBUSY, "an internal manual compaction is already running");
                }
                ManualCompactStart::Noop => {
                    return Self::ok(json!({
                        "result": "noop", "state": "idle", "scope": scope,
                        "elapsed_time": 0.0, "engine": "btree",
                        "note": "the mounted B-tree OMAP engine uses no manual compaction",
                    }));
                }
                ManualCompactStart::Unsupported => {
                    let engine = B::manual_compaction_engine(&self.pg.store).unwrap_or("unknown");
                    return error(
                        EOPNOTSUPP,
                        format!(
                            "manual OMAP compaction is unsupported by the mounted {engine} engine"
                        ),
                    );
                }
                ManualCompactStart::InvalidRange => return error(EINVAL, "invalid range"),
            };
        self.cmds.manual_compaction.job = Some(Job {
            id: job_id,
            scope,
            start: self.now,
            end: None,
            error: None,
            cores: (0..self.cores()).map(|_| None).collect(),
        });
        // Address every owner using the accepted hash bounds. A local move or split can leave matching
        // keys on multiple shards. Owners take their boundaries in message order on their own cores.
        for core in 1..self.cores() {
            self.xsend(
                core,
                XMsg::ManualCompactStart {
                    job_id,
                    span: Box::new(span.clone()),
                },
            );
        }
        self.manual_compact_track_local(job_id, shards);
        Self::ok(
            self.cmds
                .manual_compaction
                .job
                .as_ref()
                .expect("job installed above")
                .start_reply("started"),
        )
    }

    pub(crate) fn manual_compact_status(&mut self, v: &Value) -> Res {
        if v.as_object()
            .is_some_and(|o| o.keys().any(|k| !matches!(k.as_str(), "prefix" | "format")))
        {
            return error(EINVAL, "compact status takes no scope or other arguments");
        }
        self.manual_compact_stop_if_needed(self.now);
        Self::ok(
            self.cmds
                .manual_compaction
                .job
                .as_ref()
                .map_or_else(|| json!({"state": "idle"}), |job| job.status(self.now)),
        )
    }

    pub(crate) fn manual_compact_start_local(&mut self, job_id: u64, span: &KeySpan) {
        let failure = if self.pg.dead || self.state == State::Stopping {
            "owner is stopping or its store has failed"
        } else {
            match B::start_manual_compaction(&self.pg.store, job_id, std::slice::from_ref(span)) {
                ManualCompactStart::Started(shards) => {
                    self.manual_compact_track_local(job_id, shards);
                    return;
                }
                ManualCompactStart::AlreadyRunning(_) => "owner already has an internal compaction",
                ManualCompactStart::Noop | ManualCompactStart::Unsupported => {
                    "owner's store lacks native OMAP compaction"
                }
                ManualCompactStart::InvalidRange => "owner rejected the resolved key range",
            }
        };
        self.manual_compact_send(job_id, Vec::new(), Some(failure.into()));
    }

    fn manual_compact_track_local(&mut self, id: u64, shards: Vec<ManualCompactStatus>) {
        if shards.iter().any(|s| s.phase.is_active()) {
            self.cmds.manual_compaction.owner = Some(OwnerJob {
                id,
                next_sample: self.now + SAMPLE_INTERVAL,
                last: shards.clone(),
            });
        }
        self.manual_compact_send(id, shards, None);
    }

    pub(crate) fn manual_compact_deadline(&self) -> Option<Duration> {
        let owner = self
            .cmds
            .manual_compaction
            .owner
            .as_ref()
            .map(|job| job.next_sample);
        let deadline = self
            .cmds
            .manual_compaction
            .job
            .as_ref()
            .filter(|job| job.end.is_none())
            .map(|job| job.start + JOB_TIMEOUT);
        owner.into_iter().chain(deadline).min()
    }

    pub(crate) fn poll_manual_compaction(&mut self, now: Duration) {
        self.manual_compact_stop_if_needed(now);
        let Some(owner) = self.cmds.manual_compaction.owner.as_mut() else {
            return;
        };
        if now < owner.next_sample {
            return;
        }
        let id = owner.id;
        owner.next_sample = now + SAMPLE_INTERVAL;
        let shards = B::manual_compaction_status(&self.pg.store);
        if shards.len() != owner.last.len() || shards.iter().any(|s| s.job_id != id) {
            let last = std::mem::take(&mut owner.last);
            self.cmds.manual_compaction.owner = None;
            self.manual_compact_send(id, last, Some("owner lost its compaction status".into()));
            return;
        }
        if shards.iter().zip(&owner.last).all(|(new, last)| {
            new.shard == last.shard
                && new.phase == last.phase
                && new.counters == last.counters
                && new.error == last.error
        }) {
            return;
        }
        if shards.iter().any(|s| s.phase.is_active()) {
            owner.last.clone_from(&shards);
        } else {
            self.cmds.manual_compaction.owner = None;
        }
        self.manual_compact_send(id, shards, None);
    }

    fn manual_compact_stop_if_needed(&mut self, now: Duration) {
        if let Some(job) = self.cmds.manual_compaction.job.as_mut()
            && job.end.is_none()
            && now.saturating_sub(job.start) >= JOB_TIMEOUT
        {
            job.end = Some(now);
            job.error = Some("manual compaction deadline exceeded (owner unavailable or stalled)");
        }
        let why = if self.pg.dead {
            "OSD store failed"
        } else if self.state == State::Stopping {
            "OSD is shutting down"
        } else {
            return;
        };
        if let Some(job) = self.cmds.manual_compaction.job.as_mut()
            && job.end.is_none()
        {
            job.end = Some(now);
            job.error = Some(why);
        }
        if let Some(job) = self.cmds.manual_compaction.owner.take() {
            self.manual_compact_send(job.id, job.last, Some(why.into()));
        }
    }

    fn manual_compact_send(
        &mut self,
        job_id: u64,
        shards: Vec<ManualCompactStatus>,
        error: Option<String>,
    ) {
        if self.is_control() {
            self.manual_compact_progress(0, job_id, shards, error);
        } else {
            self.xsend(
                0,
                XMsg::ManualCompactProgress {
                    job_id,
                    shards,
                    error,
                },
            );
        }
    }

    pub(crate) fn manual_compact_progress(
        &mut self,
        from: usize,
        job_id: u64,
        shards: Vec<ManualCompactStatus>,
        error: Option<String>,
    ) {
        let Some(job) = self.cmds.manual_compaction.job.as_mut() else {
            return;
        };
        if job.id != job_id || job.end.is_some() {
            return;
        }
        let Some(core) = job.cores.get_mut(from) else {
            return;
        };
        // A terminal owner report subsumes earlier snapshots, even when its completion is observed
        // before another core has accepted the job.
        if core.as_ref().is_some_and(|s| !s.active()) {
            return;
        }
        *core = Some(CoreStatus { shards, error });
        if job
            .cores
            .iter()
            .all(|c| c.as_ref().is_some_and(|s| !s.active()))
        {
            job.end = Some(self.now);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use store::obj::keys::OmapId;
    use store::olsm::Gk;

    #[test]
    fn reserved_pool_name_is_rejected() {
        let mut map = OsdMap::default();
        map.pools.insert(-1, Default::default());
        map.pool_name.insert(-1, "reserved".into());
        assert_eq!(
            ScopeArg::Pool("reserved").resolve(&map, 0).unwrap_err().0,
            EINVAL
        );
    }

    #[test]
    fn pg_spans_match_stable_mod() {
        let pool = (1u64 << 55) + 7;
        for pg_num in 1..=32 {
            let mask = pgwire::pg_num_mask(pg_num);
            for seed in 0..pg_num {
                let span = KeySpan::in_pg(pool, seed, pg_hash_bits(seed, pg_num));
                for hash in 0..=mask {
                    let key = Gk::new(OmapId::from_parts(pool, hash, 1), b"k");
                    assert_eq!(
                        span.lo <= key && span.hi.as_ref().is_none_or(|hi| key < *hi),
                        pgwire::stable_mod(hash, pg_num, mask) == seed,
                        "pg_num={pg_num} seed={seed} hash={hash}",
                    );
                }
            }
        }
        assert_eq!(pg_hash_bits(0, u32::MAX), 32);
        assert_eq!(pg_hash_bits(0x7fff_ffff, u32::MAX), 31);
        assert_eq!(pg_hash_bits(u32::MAX - 1, u32::MAX), 32);
    }
}

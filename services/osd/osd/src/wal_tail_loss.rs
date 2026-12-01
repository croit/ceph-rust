// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! Operator reporting of durable WAL tail loss incidents (ADR 0828).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

use serde_json::{Value, json};
use store::wal_tail_loss::{Entry, Origin};

use crate::backend::Backend;
use crate::osd::Osd;
use crate::tell::{EIO, ENOENT, Out, PENDING, ReplyTo, Res};
use crate::tellx::EAGAIN;
use crate::xcore::XMsg;

pub(crate) struct AckWait {
    query: (usize, u64),
    tokens: Vec<u64>,
}

pub(crate) struct LogWait {
    core: usize,
    shard: u32,
    id: Box<str>,
    seq: u64,
}

fn group(rows: Vec<Value>) -> Vec<Value> {
    let mut origins = BTreeMap::new();
    let mut groups = BTreeMap::<String, (Value, BTreeSet<String>)>::new();
    for mut row in rows {
        let id = row["incident"]
            .as_str()
            .expect("local incident ID")
            .to_owned();
        if let Some(pg) = row.as_object_mut().and_then(|r| r.remove("pending_pg")) {
            let (_, pending) = groups.entry(id).or_insert_with(|| (row, BTreeSet::new()));
            pending.insert(pg.as_str().expect("local pending PG").to_owned());
        } else {
            origins.insert(id, row);
        }
    }
    groups
        .into_iter()
        .map(|(id, (fallback, pending))| {
            let mut info = origins.remove(&id).unwrap_or(fallback);
            info["pending_pgs"] = json!(pending);
            info
        })
        .collect()
}

fn origin_row(origin: &Origin) -> Value {
    let scope = match &origin.scope {
        None => json!("all PGs of this store"),
        Some(pgs) => json!(pgs.iter().map(ToString::to_string).collect::<Vec<_>>()),
    };
    json!({
        "incident": origin.id(),
        "store_id": origin.store_id,
        "cut_generation": origin.generation,
        "shard": origin.shard,
        "first_dropped_lsn": origin.first_lsn,
        "cause": origin.reason,
        "scope": scope,
    })
}

fn row(e: &Entry) -> Value {
    json!({
        "incident": e.incident,
        "pending_pg": e.pending_pg.to_string(),
    })
}

impl<B: Backend> Osd<B> {
    pub(crate) fn start_wal_tail_loss(&mut self) {
        let origins = B::wal_tail_loss_origins(&self.pg.store);
        for origin in origins {
            let id = origin.id();
            if B::wal_tail_loss_reported(&self.pg.store, &id) {
                continue;
            }
            let info = origin_row(&origin);
            let message = format!(
                "OSD_WAL_TAIL_LOSS osd.{} incident {id}, shard {}, first dropped LSN {}, {}, scope {}",
                self.id.whoami,
                info["shard"],
                info["first_dropped_lsn"],
                origin.reason,
                info["scope"],
            );
            let shard = origin.shard;
            let id = id.into_boxed_str();
            if self.is_control() {
                self.emit_wal_tail_loss(0, shard, id, &message);
            } else {
                self.xsend(
                    0,
                    XMsg::WalTailLossLog {
                        shard,
                        id,
                        message: message.into_boxed_str(),
                    },
                );
            }
        }
    }

    pub(crate) fn emit_wal_tail_loss(
        &mut self,
        core: usize,
        shard: u32,
        id: Box<str>,
        message: &str,
    ) {
        debug_assert!(self.is_control());
        let seq = self
            .mc
            .log_tracked(messages::clog::WARN, "cluster", message);
        self.cmds.wal_tail_loss_logs.push(LogWait {
            core,
            shard,
            id,
            seq,
        });
    }

    pub(crate) fn mark_wal_tail_loss_reported(&mut self, shard: u32, id: &str) {
        if let Err(e) = B::wal_tail_loss_mark_reported(&self.pg.store, shard, id) {
            self.log(format!("persist WAL tail loss report marker {id}: {e}"));
        }
    }

    pub(crate) fn wal_tail_loss_part(&self) -> Value {
        let mut rows: Vec<_> = B::wal_tail_loss_entries(&self.pg.store)
            .iter()
            .map(row)
            .collect();
        rows.extend(
            B::wal_tail_loss_origins(&self.pg.store)
                .iter()
                .map(origin_row),
        );
        Value::Array(rows)
    }

    pub(crate) fn wal_tail_loss_status(v: &Value, rows: Vec<Value>) -> Res {
        let fmt = match Self::cmd_format(v, "wal tail loss status", false) {
            Ok(f) => f,
            Err(r) => return r,
        };
        let incidents = group(rows);
        let output = if fmt == outfmt::Format::Plain {
            let mut text = String::new();
            if incidents.is_empty() {
                text.push_str("No pending WAL tail loss incidents\n");
            }
            for i in &incidents {
                let _ = writeln!(
                    text,
                    "{} store {:08x} generation {} shard {} first dropped LSN {} {} scope {} pending PGs {}",
                    i["incident"].as_str().unwrap_or(""),
                    i["store_id"].as_u64().unwrap_or_default(),
                    i["cut_generation"],
                    i["shard"],
                    i["first_dropped_lsn"],
                    i["cause"].as_str().unwrap_or_default(),
                    i["scope"]
                        .as_str()
                        .map(str::to_owned)
                        .unwrap_or_else(|| i["scope"].to_string()),
                    i["pending_pgs"]
                );
            }
            text
        } else {
            fmt.doc(&json!({"incidents": incidents}))
        };
        (0, String::new(), output.into_bytes().into())
    }

    pub(crate) fn wal_tail_loss_ack_check(&self, v: &Value) -> Value {
        let id = v["incident"].as_str().unwrap_or_default();
        Value::Array(
            B::wal_tail_loss_pgs(&self.pg.store, id)
                .into_iter()
                .map(|pg| Value::String(pg.to_string()))
                .collect(),
        )
    }

    pub(crate) fn wal_tail_loss_ack_checked(
        &mut self,
        mut v: Value,
        to: &ReplyTo,
        parts: Vec<(i32, Value)>,
        round: u64,
    ) -> Option<Res> {
        if let Some(pg) = parts
            .iter()
            .filter_map(|(_, part)| part.as_array())
            .flatten()
            .filter_map(|pg| denc::types::PgT::parse(pg.as_str()?).ok())
            .find(|&pg| self.mig_busy(pg))
        {
            return Some((
                EAGAIN,
                format!("PG {pg} is migrating between cores, retry"),
                Out::default(),
            ));
        }
        // A move keeps its source entry until the destination's import is durable. Recheck if a
        // new round started during the inventory. Any later round's Gate or MigRetry follows
        // the apply queries on each core, so its export sees the queued deletions.
        if round != self.mig_rounds() {
            return self.scatter(&v, to);
        }
        v["prefix"] = json!("wal tail loss apply acknowledgement");
        self.scatter(&v, to)
    }

    pub(crate) fn wal_tail_loss_ack_part(&mut self, v: &Value) -> (i32, Value) {
        let id = v["incident"].as_str().unwrap_or_default();
        let map = self.pg.set.current_map();
        let size_one = |pg: denc::types::SpgT| {
            map.and_then(|map| map.pool(pg.pgid.pool))
                .is_some_and(|p| !p.is_erasure && p.size == 1)
        };
        match B::wal_tail_loss_acknowledge(&self.pg.store, id, size_one) {
            Ok(tokens) if tokens.is_empty() => (0, json!(false)),
            Ok(tokens) => {
                let query = self.cmds.cur_query.expect("scattered WAL acknowledgement");
                self.cmds.wal_tail_loss_acks.push(AckWait { query, tokens });
                (PENDING, Value::Null)
            }
            Err(e) => (EIO, json!(e)),
        }
    }

    pub(crate) fn wal_tail_loss_ack_reply(&mut self, v: &Value, parts: Vec<(i32, Value)>) -> Res {
        let id = v["incident"].as_str().unwrap_or_default();
        if let Some((code, err)) = parts.iter().find(|(r, _)| *r != 0) {
            return (
                *code,
                err.as_str()
                    .unwrap_or("WAL tail loss acknowledgement failed")
                    .into(),
                Out::default(),
            );
        }
        if !parts.iter().any(|(_, v)| v == &json!(true)) {
            return (
                ENOENT,
                format!("incident {id} has no pending size-1 PGs"),
                Out::default(),
            );
        }
        let message = format!(
            "osd.{} acknowledged size-1 PGs of WAL tail loss incident {id}",
            self.id.whoami
        );
        self.clog(messages::clog::INFO, &message);
        (0, message, Out::default())
    }

    /// Return deferred admin answers and record startup logs after monitor acknowledgement.
    pub(crate) fn poll_wal_tail_loss(&mut self) {
        let failed = self.pg.dead;
        let logs = std::mem::take(&mut self.cmds.wal_tail_loss_logs);
        for log in logs {
            if self.mc.log_pending(log.seq) {
                self.cmds.wal_tail_loss_logs.push(log);
                continue;
            }
            if log.core == self.core_id() {
                self.mark_wal_tail_loss_reported(log.shard, &log.id);
            } else {
                self.xsend(
                    log.core,
                    XMsg::WalTailLossLogged {
                        shard: log.shard,
                        id: log.id,
                    },
                );
            }
        }
        let waits = std::mem::take(&mut self.cmds.wal_tail_loss_acks);
        for wait in waits {
            if !failed
                && wait
                    .tokens
                    .iter()
                    .any(|&t| B::wal_tail_loss_waiting(&self.pg.store, t))
            {
                self.cmds.wal_tail_loss_acks.push(wait);
                continue;
            }
            let (core, id) = wait.query;
            let (r, out) = if failed {
                (EIO, json!("store failed"))
            } else {
                (0, json!(true))
            };
            if core == self.core_id() {
                self.on_query_reply(core, id, r, out);
            } else {
                self.xsend(
                    core,
                    XMsg::QueryReply {
                        id,
                        r,
                        out: Box::new(out),
                    },
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_keeps_original_scope_when_only_a_split_child_is_pending() {
        let id = "00000001-1-0-3";
        let scope = json!(["1.0", "2.0"]);
        let origin = json!({"incident": id, "scope": scope, "cause": "unreadable data extent"});
        let child = json!({"incident": id, "pending_pg": "1.4"});
        let rows = group(vec![child, origin.clone(), json!({"incident": "cleared"})]);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["scope"], origin["scope"]);
        assert_eq!(rows[0]["pending_pgs"], json!(["1.4"]));
    }
}

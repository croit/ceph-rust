# How to monitor the OSD

Use the admin socket for checks on the host and `ceph tell` for checks from anywhere in the cluster. Both return the same data. The command names and their output are listed in [reference: admin commands](../reference/admin-commands.md).

## 1. Check that the OSD is up and active

```
croit-flashstore-tool asok --id 0 status
ceph tell osd.0 status
```

The `status` reply includes these fields:

| Field | Meaning |
|---|---|
| `state` | Daemon state: `initializing`, `preboot`, `booting`, `active`, `waiting_for_healthy`, `stopping`. Expect `active` in normal operation. |
| `whoami` | OSD id. |
| `num_pgs` | PGs hosted by this OSD. |
| `oldest_map`, `newest_map` | OSD map epochs held in the store. |
| `client_ops_parked` | Client operations waiting for a PG or a map right now. |
| `client_ops_parked_total` | Client operations that were parked since start. |
| `client_ops_dropped` | Client operations dropped without a reply, counted per reason. |
| `ignored_options` | Ceph options set with `--set` that croit-flashstore-osd does not use. |

A state other than `active` for more than a few minutes needs a log check (section 4).

## 2. Check performance counters

```
croit-flashstore-tool asok --id 0 perf dump
croit-flashstore-tool asok --id 0 perf schema
```

`perf dump` returns the counter values. `perf schema` returns their definitions. Use `perf reset` to start a new measurement window. It resets the baseline for all counters.

For a stage breakdown of sampled operations, set `flashstore_trace_sample` (see [reference: configuration](../reference/configuration.md)) and run:

```
croit-flashstore-tool asok --id 0 trace_summary
```

It reports p50, p99, p99.9 and max for each stage. `trace_reset` clears the sample.

### Device utilization

`iostat` does not see an SPDK-driven device. The OSD counts device time per core in the `perf dump` logger `flashstore_store_<core>`:

| Counter | Meaning |
|---|---|
| `dev_busy_ns` | Time with at least one command in flight on the core's device queues, in ns. |
| `dev_completions` | Device commands completed. |
| `dev_read_bytes`, `dev_write_bytes` | Bytes of completed device reads and writes. |
| `dev_qpairs` | Device queues (store shards) of the core. |
| `slow_io_count`, `slow_io_max_ns` | Device commands at or above `flashstore_slow_io_ms` and the worst latency among them, in ns. |
| `slow_io_last_op`, `slow_io_last_lba`, `slow_io_last_ns` | The newest slow command: operation (0 write, 1 read, 2 deallocate, 3 write zeroes), first LBA, latency in ns. |

Read `perf dump` twice and compute the utilization of a core as `Δdev_busy_ns / (Δt × dev_qpairs)`, and the device throughput as `Δdev_read_bytes / Δt` and `Δdev_write_bytes / Δt`. Sum the cores for the OSD. These counters count from daemon start; `perf reset` does not change them. Values of other cores are refreshed every second, so use intervals of 10 s or more.

The value is the share of time the device had work queued, like `%util` in `iostat`. An NVMe device runs many commands in parallel, so 100 % does not mean the device is saturated. Compare `dev_completions` per second with the device's rated IOPS for that.

### Background defrag

The store moves data in the background to keep free space contiguous. Each round ends with a drain: the blocks the data moved out of become free once a checkpoint has passed and no read still uses them. A drain has no time limit. Its state is in the `perf dump` logger `flashstore_store_<core>`:

| Counter | Meaning |
|---|---|
| `defrag_drains_waiting` | Drains waiting now (store shards of the core). |
| `defrag_drains_on_readers` | Waiting drains whose checkpoint has passed: only reads still hold their blocks. |
| `defrag_drain_held_blocks` | Blocks the waiting drains hold. |
| `defrag_drain_wait_max_ms` | How long the longest waiting drain has waited, in ms. |

A drain normally ends shortly after it starts. A `defrag_drain_wait_max_ms` that keeps growing while `defrag_drains_on_readers` is 1 means a read never finished; report it together with the `dump_ops_in_flight` output.

### Core load and receive stalls

Each core's `perf dump` logger `flashstore_core_<core>` also counts:

| Counter | Meaning |
|---|---|
| `busy_ns` | Time the core spent working, in ns (counted with every network tier). |
| `rx_bytes` | Bytes received on the core's connections. |
| `rx_pauses`, `rx_pause_ms` | How often the core stopped reading its sockets because the receive buffer pool was full, and for how long in total. |
| `long_1ms`, `long_10ms`, `long_100ms` | Work loop passes that took at least 1, 10 or 100 ms. During such a pass the core reads none of its sockets. |

Compute per interval as above. A core whose `Δbusy_ns / Δt` is near 1 while other cores are lower limits the OSD. Rising `rx_pause_ms` or `long_100ms` during a load usually shows up as high tail latency at the clients. The counters stay at 0 with other network tiers.

### PG state timings (`recoverystate_perf`)

`perf dump recoverystate_perf` shows the time a PG spent in each state, one sample per completed visit, timed by the state machine's transitions. Primary PGs: `peering`, `active`, `clean`, `recovering`, `backfilling`, `incomplete`, `down`, `activating`, `recovery_wait`, `recovery_toofull`, `backfill_wait`, `backfill_toofull`, `remapped`, `recovery_unfound`, `backfill_unfound`, `snaptrim`, `snaptrim_wait`, `snaptrim_error`, `creating`, `deep`, `inconsistent`, `repair`; `replicaactive` covers a replica PG that is active. Each value is a time average: `avgcount` (visits), `sum` and `avgtime` in seconds, and `max_inc` (longest single visit). A state a PG is still in has no sample yet. States without a classic counter (`undersized`, `degraded`, `scrubbing`, `peered`, `premerge`, `forced_recovery`, `forced_backfill`, `failed_repair`, `wait`) are not reported. The logger has priority 0, so the monitor does not ship it; read it on the host or with `ceph tell`.

### Op scheduler (QoS)

Client, recovery and background best-effort work share each core as the scheduler class allows (`osd_op_queue`, `osd_mclock_profile`; see [reference: configuration](../reference/configuration.md)). The `perf dump` logger `osd` reports, summed over the cores:

| Counter | Meaning |
|---|---|
| `mclock_client_queue_len`, `mclock_recovery_queue_len`, `mclock_best_effort_queue_len` | Units of the class waiting for admission now. A client op waits only at a client limit (`custom` profile); recovery dispatches and scrub chunks wait for their class's share. |
| `qos_<class>_ops` | Units of the class started since the reset. |
| `qos_<class>_bytes` | Cost of those units (`mclock_scheduler`: payload bytes at the cost floor; `wpq`: the configured cost). |
| `qos_<class>_by_res`, `qos_<class>_by_weight` | Started below the class's reservation rate / in the weight phase. Their sum is `qos_<class>_ops`. |
| `qos_<class>_held_limit`, `qos_<class>_held_weight` | Admissions held at the class's limit / behind a class ahead in the weight phase. |
| `qos_strict_ops` | Units at or above `osd_op_queue_cut_off`: never held, never charged. |

`<class>` is `client`, `recovery` or `best_effort`. `ceph daemon osd.N dump_op_pq_state` shows the same numbers per core together with the class settings.

### Snap trimming

The `perf dump` logger `osd` reports the trimmer's engine counters, summed over the cores:

| Counter | Meaning |
|---|---|
| `snaptrim_steps` | Trim steps committed (logged and acked by every replica). |
| `snaptrim_errors` | Trim steps refused or failed, plus an unreadable SnapMapper and a failed pre-slot seek. The PG stops the run until the next map epoch (`snaptrim_error` state, spec snaptrim.md 7.3). |
| `snaptrim_clones_removed` | Clone objects deleted by committed steps (a step that only shrinks a clone's snap set deletes none). |
| `snaptrim_snaps_purged_empty` | Queued snap ids retired in one pass because this PG has no clone of them (no Trim slot, no QoS charge; spec snaptrim.md 7.3). |

## 3. Check operations in flight

```
ceph tell osd.0 dump_ops_in_flight
ceph tell osd.0 dump_blocked_ops
ceph tell osd.0 dump_historic_slow_ops
```

`dump_blocked_ops` lists operations that have waited longer than `osd_op_complaint_time` (default 30 s). A non-empty list needs the cause: a PG that is not active, a peer that is down, or a full device.

## 4. Read the log

The log is written live. Log entries that matter for monitoring:

| Message | Meaning | Action |
|---|---|---|
| `client op parked (osd <state>, ...)` | A client operation waits because the OSD or the PG is not ready. | Check `state` and the PG state. The OSD runs parked operations once it is `active` and has a map at least as new as the operation's. |
| `client op parked ... pg not here yet` | The PG is not hosted by this OSD yet. | Normal during a map change. Persistent parking needs a PG check. |
| `client op dropped (<reason>)` | An operation was dropped without a reply. | See the reasons below. |
| `slow ops on this core, oldest blocked for <n> s` | Operations wait longer than `osd_op_complaint_time`. | See section 3. |

The reasons for a dropped operation are: `passive pg`, `pg host dead`, `local failsafe full`, `stale epoch`, `object not in this pg`, `no connection info`, `not in acting set`, `not primary`, `osd stopping`, `move park list full`.

The first five occurrences of a reason are logged. After that a message is logged only at powers of two. The `client_ops_dropped` count in `status` is always complete.

After log rotation, reopen the log file with `croit-flashstore-tool asok --id 0 log reopen`. The daemon also reopens it on `SIGHUP`.

## 5. Monitor from the cluster

Classic Ceph tools see the OSD like any other OSD. Check the cluster view with:

```
ceph osd tree
ceph pg stat
ceph health detail
```

A down OSD appears in `ceph osd tree`. A PG that is not active appears in `ceph pg stat`.

## Signals for alerts

| Signal | Source | Meaning |
|---|---|---|
| Blocked operations | `dump_blocked_ops` | Operations older than `osd_op_complaint_time` (default 30 s) |
| Daemon state | `status`, `state` | Any value other than `active` |
| Dropped operations | `status`, `client_ops_dropped` | Counter increases |

The project does not define alert thresholds. Choose them for your cluster.

## Related

- [Reference: admin commands](../reference/admin-commands.md)
- [Reference: configuration](../reference/configuration.md)
- [How to troubleshoot](troubleshoot.md)

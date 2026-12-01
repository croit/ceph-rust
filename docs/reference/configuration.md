# Reference: configuration

Options are read from `/etc/ceph/<cluster>.conf`, in `[osd]` or `[osd.N]` sections. Options can also be set with `--set key=value` on the `croit-flashstore-osd run` command line, and changed in a running daemon with `ceph tell osd.N config set <option> <value>`. Whether a running change takes effect immediately depends on the option (`Applies when` below). A line without `=` (not a section header or comment) is ignored with a `WARNING conf <file>:<line>: ignored line without '=': <text>` message on stderr and the daemon starts.

Defaults are taken from the source. Options marked `prepare only` are read when the store is created; changing them later has no effect on an existing store.

Own options are named `flashstore_*`. `croit-flashstore-osd run` accepts a `flashstore_<key>` conf entry as the flag `--<key>` (spaces and dashes count as underscores), and forwards the options the daemon interprets from its own config as settings. Only the own options listed on this page are known: any other `flashstore_*` name is stored as given and reported once at start with `WARNING CONFIG <name>=<value> is unknown: not a declared flashstore_* option (stored as given, no consumer reads it)` — never a start failure, so a typo shows up instead of silently having no effect (`flashstore_*` options have no Ceph schema: spec osd-lifecycle.md 2.9 stores them as given and leaves the parsing to the consumer). An option whose `Values/range` column gives a range is checked on the way in: an out-of-range or unparsable value is refused with the bound in the message and the option keeps its previous value — in the conf file or on the command line the value is dropped with a `parse error setting ...` warning and the default applies, a `config set` answers `error setting '<option>' to '<value>' (22) Invalid argument`. Ranges that depend on the host (CPU count, hugepages, driver capability) are checked at start and refuse the start with the value to use. A name that is neither a Ceph option nor `flashstore_*` stays a start error (exit 3).

## Network and identity

| Option | Default | Values/range | Applies when | Effect |
|---|---|---|---|---|
| `flashstore_ip` | none | address/prefix | daemon start | Address of the OSD on the data network: the fallback for the public address when neither `public_addr` nor `public_network`/`public_network_interface` names one (before the address towards the mon is used), and the cluster address falls back to it while no cluster address and no cluster network is configured. The RDMA devices are taken from the resulting public and cluster addresses. |
| `flashstore_dev` | none | `spdk:<pci>[,ns=N]`; `kernel:<path>` on the kernel tier; `file:<path>` in development builds | daemon start, and host preparation | Store device; the prepared OSD dir holds the one it was prepared with, and a conf value that disagrees with it refuses the start. `croit-flashstore-prep` binds the PCI function only when this key is in the conf (it never reads the OSD data dir); a `spdk:` OSD therefore needs it. |
| `flashstore_hostname` | short host name | text | daemon start | Host name the OSD reports to mons and mgrs and the value `$host` expands to in path options. |
| `flashstore_report_objectstore` | `bluestore` | `bluestore`, `flashstore` | daemon start | Store name the OSD reports to mons, mgrs and CLIs; any other value refuses the start. Monitors enable some features (for example `allow_ec_overwrites`) only when every OSD reports `bluestore`, so keep the default unless your monitors are patched. `flashstore` renames the `osd_objectstore` metadata value and default, the `bluestore_bdev_*` device metadata keys to `flashstore_bdev_*`, the `bluestore` perf logger, the `bluestore ...` tell/admin-socket commands (then only `flashstore ...` is accepted) and the `BLUESTORE_*` health codes to `FLASHSTORE_*`. Ceph option names such as `bluestore_compression_mode`, `bluestore_log_op_age` and `bluestore_slow_ops_warn_threshold` are never renamed. |
| `flashstore_store_backend` | as the device spec says | `spdk`, `kernel`, `kernel-cmd` | daemon start | Which driver opens the device. With `kernel` / `kernel-cmd` an `spdk:<pci>[,ns=N]` spec becomes the kernel node of that namespace and the controller stays on the kernel nvme driver; the OSD dir keeps the `spdk:` spec, only what is opened changes. A build without the kernel backend ignores the key. |
| `flashstore_port_base` | none (search `ms_bind_port_min`..`ms_bind_port_max`, 6800..7568) | 1..65532 | daemon start | The four listeners take exactly `N..N+3`, no search, no retry. Combining it with a port in `public_addr` / `cluster_addr` refuses the start. |
| `flashstore_rdma` | `false` | `true`, `false` | daemon start | Upgrade connections to RDMA (RoCEv2) when both peers support it; otherwise they stay on TCP. Needs a binary built with the `rdma` feature; the daemon refuses to start without the feature. The devices of the public and cluster addresses are used; an address without a usable RoCE port (interface MTU below 1120, i.e. RoCE path MTU below 1024; 1500 works, 9000 is best, see [enable RDMA](../how-to/enable-rdma.md#fabric)) stays on TCP, logged once at start. IPv4 addresses are required. |
| `flashstore_rdma_memory` | 256 MiB | bytes, `K`/`M`/`G` suffix | daemon start | Pinned (registered) RDMA buffers of the whole OSD process, split evenly over cores x RDMA devices; only with `flashstore_rdma = true`. Separate from, and on top of, `osd_memory_target`. Each (core, device) part needs at least 6 MiB, else the daemon refuses to start (the default 256 MiB covers 8 cores on two devices: 16 MiB per part); `RLIMIT_MEMLOCK` must cover it (`LimitMEMLOCK=infinity`). The memory is per core and never grows with the number of peers: the receive slots are shared by all sessions of a core, each starts with a 3-credit window and borrows more while it is busy (see `flashstore_rdma_max_sessions` for the session limit). A core holds at most `receive slots / 3` sessions (113 at the default 256 MiB over 8 cores and one device: 341 receive slots per core); a connection beyond that stays on TCP and counts in `rdma_sessions_capped`. Large output chunks (>= 64 KiB) in the payload hugepage heap are sent without a copy (always on): the heap is registered once per RDMA device at start and counts against `RLIMIT_MEMLOCK` once per device on top of this budget; without a heap (binary without `spdk`, no `kernel:`/`spdk:` store) everything is copied. Counters `rdma_zc_bytes`, `rdma_zc_misses`. |
| `flashstore_rdma_max_sessions` | 0 (unlimited) | number | daemon start | Most RDMA sessions of the whole OSD process (all cores and devices). A connection beyond it stays on TCP, a normal connection, never an error; it is counted in `rdma_sessions_capped` and logged to the cluster log as a warning (`rdma: max_sessions N reached, new connections stay on TCP`, then at most one summary per 10 minutes, one line when the session count falls back). Only with `flashstore_rdma = true`. |
| `flashstore_rdma_placement` | `false` | `true`, `false` | daemon start | Lab builds only: qualifies plain READ placement over RDMA. Needs `flashstore_rdma = true`; a production build refuses an explicit `true` instead of ignoring it. |
| `flashstore_rdma_source_pull` | `false` | `true`, `false` | daemon start | Lab builds only: advertises the object write-source extension on public client sessions. Needs `flashstore_rdma = true`; a production build refuses an explicit `true`. The OSD also keeps it off when a device cannot answer or post RDMA READs. |
| `flashstore_steer` | `hash` | `hash`, `cpu` | daemon start | How a connection picks its core: `hash` follows the kernel's 4-tuple hash, `cpu` follows the NIC queue's core. Any other value refuses the start. |
| `flashstore_knet_balance` | `on` | `on`, `off` | daemon start | Client connections go to the least loaded core. On only with more than one core and `flashstore_steer = hash`. |
| `flashstore_knet_peer_steer` | `on` with `steer = hash`, `off` with `steer = cpu` | `on`, `off` | daemon start | The cluster listener picks the core by TCP source port and dials to peer OSDs bind a source port that selects their owner core there. A wrong guess, a peer of another build or a busy port only costs the relay. |
| `flashstore_knet_peer_cores` | own core count | 1..1024 | daemon start | Core count of the peer OSDs, used by peer steering; 1 = off. |
| `flashstore_knet_wake` | `on` | `on`, `off` | daemon start | Wake handles of the cores: a cross-core sender pokes an eventfd the sleeping core reads through io_uring, so a mesh message, an admin-socket command, a store worker completion and a stop signal reach a sleeping core at once. `off` is the kill switch back to spinning with capped sleeps. |
| `flashstore_knet_zcrx` | `off` | `auto`, `off`, `nodev` | daemon start | Public-port connections are received through io_uring zero-copy receive where kernel, NIC and host steering offer it, else by copy; queues beyond the core count stay plain. `nodev` is the device-less functional test mode of lab builds. The startup line names the outcome and, on refusal, the fix. |
| `flashstore_knet_bufs` | 512 | power of two, at most 32768 | daemon start | Receive buffers per core. |
| `flashstore_knet_buf_kb` | 64 | KiB, at least 4 | daemon start | Bytes per receive buffer. |
| `flashstore_knet_zc_min` | 262144 | bytes, `0` = never | daemon start | Send batches of at least this size go out with `SENDMSG_ZC`. |
| `flashstore_knet_send_chunk_kb` | 0 | KiB, `0` = whole queue | daemon start | Most bytes one send request carries (up to 32 runs). |
| `flashstore_knet_store_park` | 10 | percent, 0..90 | daemon start | Share of the learned short-IO latency an idle core sleeps in the ring after a store span starts; `0` = off. Above 90 refuses the start: an idle core would sleep the whole learned device latency and stop polling. |
| `flashstore_knet_store_irq_park` | 100 | percent, 0..100 | daemon start | The same parking for a `kernel:` device, whose completions wake the ring: share of the learned latency slept on a timer before polling; 100 = sleep until the completion wakes the core. |
| `flashstore_net` | — | obsolete | daemon start | Dropped with one warning that the key is obsolete; never a start failure. One transport only. |

## Cores and memory

| Option | Default | Values/range | Applies when | Effect |
|---|---|---|---|---|
| `flashstore_lcores` | none | CPU range, `FIRST[-LAST]` | daemon start | Fixed CPUs of the OSD. Explicit and authoritative: the automatic placement does not touch them, and they are claimed host-wide so other OSDs of the host stay off them. A CPU outside the affinity mask refuses the start; CPUs shared with another OSD are a warning. |
| `flashstore_cores` | CPUs in the affinity mask, at most the store's shard count, at least 1 | 1..CPUs in the mask | daemon start | Core count. Cores beyond the shard count stay unused (a warning names the balance); a count above the mask refuses the start. |
| `flashstore_l3_placement` | `true` | `true`, `false` | daemon start | `true` packs the cores into one L3 domain, NIC-local NUMA node first, among the CPUs no other OSD of the host holds, and uses CPUs that take the data NICs' queue IRQs last. `false` takes the first CPUs of the affinity mask. |
| `osd_numa_node` | `-1` (unset) | NUMA node id, `-1` | daemon start | Read once at start: the node the OSD is pinned to, overriding the automatic NUMA/L3 choice. The OSD's cores come from that node's CPUs only (it needs at least one CPU per core), and the memory the OSD allocates prefers the node (`MPOL_PREFERRED`, so an allocation the node cannot serve falls back instead of failing). A node this host does not offer, or one with fewer CPUs than the OSD's cores, logs `WARNING placement: osd_numa_node=...` with the fix and keeps the automatic placement. `flashstore_lcores` or `l3-placement false` decide the cores instead; a set `osd_numa_node` is then reported as not honoured. |
| `flashstore_idle` | `sleep` | `spin`, `sleep` | daemon start | Idle policy of a core; the sleep times are derived from the measured wake latency. The retired `sleep:US:AFTER` form refuses the start. |
| `osd_memory_target` | 4 GiB (4294967296) | bytes | daemon start | Total budget of normal operation. Store caches are sized from it. Pinned RDMA buffers are not part of it (`flashstore_rdma_memory`, on top). |
| `osd_memory_base` | 768 MiB (805306368) | bytes | daemon start | Fixed overhead subtracted from the target. |
| `osd_memory_target_autotune` | `false` | `true`, `false` | daemon start | Read once at start: when `osd_memory_target` is set by no source (file, command line, mon), the target follows a finite cgroup memory limit (`/proc/self/cgroup`: v2 `memory.max`, v1 `memory.limit_in_bytes`; `max`, v1's "unlimited" and a missing file mean no limit). An explicit `osd_memory_target` always wins; without a finite limit the 4 GiB default stays (known gap: no host-memory autotune). |
| `osd_memory_target_cgroup_limit_ratio` | `0.8` | ratio, 0..1 | daemon start | Share of that cgroup limit: `limit * ratio` bytes, floored, becomes `osd_memory_target`. Only with autotune on; the startup line names `cgroup` as the source. |
| `osd_memory_cache_min` | 128 MiB (134217728) | bytes | daemon start | Floor for the store caches. |
| `flashstore_hugepages_mb` | 2048 | MB, or a `K`/`M`/`G`/`T` size | daemon start, and host preparation | Hugepages the host must reserve for the OSD, outside `osd_memory_target`. On the SPDK tier half goes to network payloads; the rest must cover the device queues and the store's DMA buffers, and the last quarter of that share must hold the largest single device command — a budget too small refuses the start with the value to set. |
| `flashstore_mem` | 2048 | as `flashstore_hugepages_mb` | daemon start, and host preparation | Alias of `flashstore_hugepages_mb`; setting both requires the same value. |
| `flashstore_huge_dir` | the EAL default (`/dev/hugepages`) | path | daemon start | hugetlbfs mount the hugepages are mapped from (the mount host preparation reserved them in). |
| `flashstore_map_pending_bytes` | 67108864 | bytes | daemon start, runtime config set | osdmap events that may wait in memory behind a map commit or boot load. Above it the OSD stops reading the mon socket and asks for the epochs again once the commit is through; the queue can exceed the budget by at most one map message. |
| `flashstore_map_reask_s` | 30 | seconds, `0` = off | daemon start, runtime config set | While any core parks peering messages, mon creates, scrub commands or client ops for a newer osdmap epoch (or has a map request outstanding) and nothing was applied, queued at the mon or re-asked for that long since the wait began, the control core asks the mon for the epochs after the newest one it (or the mon client) holds and resets the ask latches, so a lost or swallowed map answer cannot park PG traffic forever. One re-ask per interval at most (the re-ask itself counts as progress); a current OSD never re-asks; a wait for an epoch the OSD already holds is a PG-move gate — no ask, one rate-limited WARN while the wait stays the same. `0` disables the check. |

### Client message ingress

Received input is bounded by the ingress share of `osd_memory_target`, split into one client pool and one peer pool of half each. Each core holds its own client and peer window over these pools, and the windows of a class share its pool, so the aggregate bound is per pool, not per core: more cores do not raise it, only a larger `osd_memory_target` does. A full pool parks the affected connections at the message header (TCP backpressure); no operation fails for it. `dump_mempools` shows both pools (`used`, `limit`, `stalls`, `waiters`).

| Option | Default | Values/range | Applies when | Effect |
|---|---|---|---|---|
| `osd_client_message_cap` | `256` | messages in flight | daemon start, runtime config set | Nothing: not enforced. Messages in flight are bounded by the client pool's frame slots, which belong to the whole OSD, not to one core. |
| `osd_client_message_size_cap` | 500 MiB (`524288000`) | bytes (the segments after a MESSAGE's header), `0` = off | daemon start, runtime config set | The public links' per-message size threshold: a MESSAGE above it is admitted as the client pool's single reservation instead of waiting for a turn; it never resizes the pool. |
| `ms_dispatch_throttle_bytes` | 100 MiB (`104857600`) | bytes | daemon start, runtime config set | Nothing: there is no dispatch queue and no dispatch throttler, so the client pool's byte limit is the aggregate byte bound. |
| `osd_dispatch_throttle*` | — | — | — | No such option in the pinned release; it is not read. |

### Work sharing per core

Client, recovery and background work share each core by the standard op scheduler options: `osd_op_queue` (`mclock_scheduler` or `wpq`, read at start), `osd_op_queue_cut_off` (read at start), `osd_mclock_profile` (`balanced`, `high_client_ops`, `high_recovery_ops`, `custom` with the nine `osd_mclock_scheduler_*` options), `osd_mclock_max_sequential_bandwidth_ssd` and `osd_mclock_max_capacity_iops_ssd` (capacity, no start-up benchmark), `osd_recovery_max_single_start` and the recovery, snap trim, scrub and PG delete priorities and costs. Client operations are never queued; background work (recovery, backfill, snap trim, scrub chunks, PG deletion) starts as its class share allows. Runtime changes apply at once. `ceph daemon osd.N dump_op_pq_state` shows each core's scheduler state. With `mclock_scheduler` all recovery, delete, snap trim and scrub sleeps read 0, and a PG deletion is never paced by `osd_delete_sleep*` on any scheduler: the next deletion step follows the previous one's durability and its op QoS admission.

## Store layout (fixed at prepare)

These options are read by `croit-flashstore-tool prepare` and written into the store. Changing them has no effect until the store is re-created.

| Option | Default | Values/range | Applies when | Effect |
|---|---|---|---|---|
| `flashstore_store_shards` | `8` | `auto` or 1..256 | prepare only (fixed in the store) | Store shards. `auto` = the same default 8, not the configured cores. On the SPDK tier every shard needs a core of its own at start, so the start fails while `flashstore_cores` is below the shard count. |
| `flashstore_store_base_pct` | 25 on devices of 256 GiB or more; otherwise plain | 10..90, or 100 | prepare only (fixed in the store) | Share of each shard that is fixed; the rest becomes the shared chunk pool the lend/reclaim options below move. `100` gives the plain static layout. |
| `flashstore_omap_engine` | `lsm` | `btree`, `lsm`, `rocksdb`, `splinterdb` | prepare only (fixed in the store) | OMAP engine the store is created with (default `lsm`; `btree` keeps OMAP in the B+tree); it is recorded as superblock feature bits and the store selects its engine from them at every mount. `rocksdb` needs `flashstore_rocksdb_dir` and a build with the RocksDB feature, `splinterdb` needs `flashstore_store_splinterdb_dir`, `--splinterdb-capacity` and a build with that feature. An encrypted store refuses `rocksdb` and `splinterdb`: both keep OMAP keys and values in files outside the encrypted device. |
| `flashstore_omap_lsm` | unset | `true`, `false` | prepare only (fixed in the store) | Legacy switch for the same choice: `true` = `flashstore_omap_engine = lsm`, `false` = `btree` when `flashstore_omap_engine` is unset. Combining `true` with a different `flashstore_omap_engine` refuses the prepare. |
| `flashstore_omap_pile` | `false` | `true`, `false` | prepare only (fixed in the store) | Prototype (ADR 0815): a B-tree OMAP store gets the pile tier (without an engine choice the store is made with `flashstore_omap_engine = btree`), spilled sorted run files in front of the tree that are filed into it per object; recorded as a superblock feature bit. Refused together with an LSM, RocksDB or SplinterDB OMAP engine, on read-only mounts and by the tree-to-LSM OMAP conversion. |

## Store runtime

The `flashstore_store_*` options below are read once at daemon start from the local configuration (conf file, environment, command line): a mon or runtime value has no effect. An on/off value with an unknown spelling refuses the start instead of flipping the option. `flashstore_obj_cache`, `flashstore_prewrite` and `flashstore_repop_credit` are read from the layered config, so a mon or runtime value applies there too.

| Option | Default | Values/range | Applies when | Effect |
|---|---|---|---|---|
| `flashstore_store_lend_auto` | `true` | `true`, `false` | daemon start | Shards borrow chunks from the shared pool; `false` stops borrowing. Needs a chunked store (`flashstore_store_base_pct`). |
| `flashstore_store_lend_wm_pct` | `25` | percent, 0..100 | daemon start | A shard asks the pool when its free space drops below this share of a chunk. |
| `flashstore_store_lend_retry_ms` | `100` | milliseconds | daemon start | Pause after the pool gives no chunk. |
| `flashstore_store_reclaim_mbps` | `64` | MB/s, `0` = store default | daemon start | Evacuation rate; data is moved only while another shard of the OSD waits for space. |
| `flashstore_store_reclaim_hyst_pct` | `10` | percent of base, 0..100 | daemon start | Headroom kept per shard before chunks are returned. |
| `flashstore_store_shared_clone` | `true` | `true`, `false` | daemon start | Clones share the source's data blocks on a store created with that format; `false` is the kill switch and clones copy. |
| `flashstore_store_pf_retain` | `true` | `true`, `false` | daemon start | A prefetched data run stays in the prefetch table after the read it served, so a read-modify-write overwrite re-reads it from memory; `false` is a read-cache bypass for device-path measurements. |
| `flashstore_store_defrag_cells` | `true` | `true`, `false` | daemon start | While metadata growth is blocked for want of a contiguous cell, sweeps the cheapest cell-sized window group to make room. |
| `flashstore_store_keep_windows` | `8` | windows, `0` = off | daemon start | With at most this many whole free windows left, short data runs fill holes in partly used windows before allocation may break a whole one. Elastic stores only, and only on shards with at least 4 x this many windows. |
| `flashstore_store_small_dense` | `16` | blocks, `0` = kill switch | daemon start | Data runs of at most this many blocks are placed hole-first, so next-fit keeps long free runs for large writes (16 = 64 KiB). |
| `flashstore_store_wal_coalesce` | `1` | units, `0` = off | daemon start | WAL units in flight per shard before the open unit waits for a completion and collects the transactions queued meanwhile; an idle WAL seals at submit. |
| `flashstore_store_ckpt_delta_leaves` | `0` | leaves, `0` = no bound | daemon start | Most dirty leaves one checkpoint turns into deltas; the rest are written whole. Building a delta costs core time inside the checkpoint start, which stalls the shard's ops. |
| `flashstore_store_ckpt_slice` | `32` | pages, `0` = kill switch | daemon start | Dirty pages a checkpoint freezes per core poll; `0` freezes everything in one call at the checkpoint start. |
| `flashstore_store_pile_file_slice` | `2048` | entries, `0` = old pacing | daemon start | Entries per pile filing record, one record per core poll (stores made with `--omap-pile`); `0` files up to 8 records of a quarter of the txn page budget per poll. |
| `flashstore_store_pile_run_min` | `1` | keys | daemon start | Smallest omap batch that becomes a blind run on a store made with `--omap-pile` (smaller batches take the tree path: leaf read, whole-leaf rewrite at the checkpoint); `64` behaves as a store without the pile. |
| `flashstore_store_pile_scan_ahead` | `8` | chunks, `0` = off | daemon start | Pile chunks per pile run an overlay scan (omap listing of a piled object, store made with `--omap-pile`) reads ahead of a window that reads, bounded by the entries the page still takes; reads pause while the pile point-read cache is half full. |
| `flashstore_store_pile_merge_drop_removals` | `1` | `0` = off, `1` = on | daemon start | A tiered merge of pile runs (store made with `--omap-pile`) leaves out the removals of an object whose oldest live pile entries it reads when the tree does not hold their keys, so removals of objects under put+remove churn do not wait for the object's filing to leave the pile. |
| `flashstore_store_pile_scan_file` | `1` | `0` = off, `1` = on | daemon start | Client omap listings of a pile store (`--omap-pile`) that keep walking the removals of a piled object not being written (windows walking more removals than they return entries, as many as the object has waiting entries since its last spill) queue it for an unpressed filing, so a purged range below the filing budget stops costing every listing. |
| `flashstore_store_pile_spill_slice` | `2048` | run entries, `0` = one step | daemon start | Run entries a pile spill (stores made with `--omap-pile`) builds per core poll; `0` builds the whole spill in one step. |
| `flashstore_store_park_lookahead` | `32` | transactions, `0` = off | daemon start | While the shard's queue head waits, the object pages (name, object state, `_` attribute) of up to this many transactions behind it are loaded, so their misses overlap instead of stalling one device read at a time. Read order is unchanged. |
| `flashstore_store_val_ext_min` | `2048` | bytes, `0` = off | daemon start | Omap/xattr/header values of at least this size are written as data blocks and the tree keeps a small reference. Part of the default store format; a store created without that feature ignores the value. |
| `flashstore_store_val_comp_min` | `64` | bytes, `0` = off | daemon start | User omap values (counted objects, not PG logs) of at least this size are stored compressed inline when that saves at least 1/8. Part of the default store format; a store created without that feature ignores the value. |
| `flashstore_store_compact_helpers` | `true` | `true`, `false` | daemon start | Run compaction runs on free helper cores (one job per free helper core); `false` keeps every compaction on the owner core. |
| `flashstore_store_trim` | `false` | `true`, `false` | daemon start | `true` tells the drive which freed space no longer holds data, in short commands while the drive is idle; under sustained load nothing is sent. `false` (default) sends no such command at run time. `tell status` shows the state as `store.trim`; counters `trim_*` in the `flashstore_store_<core>` sections of `perf dump`. |
| `flashstore_obj_cache` | `true` | `true`, `false` | daemon start, runtime config set | Object-state cache of each PG, sized from the cache share of `osd_memory_target` over the PGs the OSD hosts; `false` turns it off. |
| `flashstore_prewrite` | `true` | `true`, `false` | daemon start, runtime config set | Writes the data of a large write (from 256 KiB, less on drives with a lower transfer limit; block aligned; replicated pool without compression) to free space on the drive while it still arrives; the write becomes visible only after the whole message is verified, as before. Avoids waiting for the whole message before its data goes to the drive at low queue depth. Counters `pre_writes`, `pre_claimed`, `pre_released`, `pre_skipped` and `pre_rx_*` in the `flashstore_store_<core>` sections of `perf dump`. Not used on secure-mode connections and for erasure-coded pools. |
| `flashstore_repop_credit` | `false` | `true`, `false` | daemon start, runtime config set | Sender-side credits for replica writes between croit-flashstore-osd peers; `false` keeps the receive-side pausing only. |

## OMAP (common)

The listing and range-delete options below are read by the LSM engine only; they are listed here because they carry no engine prefix. All are read at daemon start from the local configuration, the threshold also at run time.

| Option | Default | Values/range | Applies when | Effect |
|---|---|---|---|---|
| `flashstore_olsm_tombstone_cleanup` | `true` | `true`, `false` | daemon start | LSM only. Point-tombstone cleanup (ADR 0782): flushes a tombstone-heavy memtable and merges dense tombstone runs with the overlapping deeper data when the shard is idle, under space pressure, or while listings on the shard keep skipping tombstones. `false` keeps the byte-share garbage collection only. No reformat. |
| `flashstore_omap_delete_range_threshold` | `0` | unsigned 64-bit integer | daemon start, runtime config set | LSM only. `0` always uses native range tombstones. A resident upper bound on the entries (puts and point tombstones) the removal would visit below a positive threshold selects exact key enumeration and point tombstones; otherwise a range tombstone is used. The threshold also bounds the records enumerated synchronously on the owner core, so keep it to a few chunks of entries (a 64 KiB chunk holds about 200 entries with 256-byte values). Loose bounds can retain range tombstones for short live spans. Changeable at runtime without restart or cache clearing; no reformat. |
| `flashstore_olsm_read_consolidation` | `true` | `true`, `false` | daemon start | LSM only. Read-driven consolidation (ADR 0782): when listings keep visiting the same object (at least 65536 keys in each of two consecutive one-second windows), the shard merges overlapping runs at the listed position once the other merge policies have nothing to do, within its own input cap, cooldown and byte budget. `false` leaves the run layout to the size, garbage and density policies. No reformat. |
| `flashstore_olsm_debt_stall` | `true` | `true`, `false` | runtime | Native engine structural admission; when enabled requires `7 < resume < soft < hard`. Enable byte pacing and hysteretic stop for foreground OMAP mutations. |
| `flashstore_olsm_debt_soft` | `16` | unsigned integer | runtime | Native engine structural admission; when enabled requires `7 < resume < soft < hard`. Debt at which byte pacing starts. |
| `flashstore_olsm_debt_hard` | `32` | unsigned integer | runtime | Native engine structural admission; when enabled requires `7 < resume < soft < hard`. Debt at which foreground OMAP admission stops. |
| `flashstore_olsm_debt_resume` | `12` | unsigned integer | runtime | Native engine structural admission; when enabled requires `7 < resume < soft < hard`. Stopped admission resumes at or below this debt. |
| `flashstore_olsm_debt_max_delay_ms` | `250` | unsigned integer | runtime | Native engine structural admission; when enabled requires `7 < resume < soft < hard`. Maximum pacing delay per memtable-sized admitted byte unit, in milliseconds. |
| `flashstore_omap_scan_prefetch` | `true` | `true`, `false` | daemon start | LSM only. Batches foreground listing head misses and enables read-ahead of the next chunks; `false` selects demand-only reads. |
| `flashstore_omap_scan_prefetch_adaptive` | `true` | `true`, `false` | daemon start | LSM only. Adapts the listing window per shard from one chunk up to `flashstore_omap_scan_prefetch_max_chunks`; requires `flashstore_omap_scan_prefetch`. |
| `flashstore_omap_scan_prefetch_chunks` | `1` | 1..16 | daemon start | LSM only. Fixed logical next chunks per active cursor. Ignored while adaptive is on. An invalid value refuses the start, also when prefetch is off. |
| `flashstore_omap_scan_prefetch_max_chunks` | `16` | 1..16 | daemon start | LSM only. Ceiling of the adaptive window. An invalid value refuses the start, also when prefetch is off. |

An invalid debt tuple in a monitor snapshot preserves the previous debt options and
reports the rejection; unrelated option updates and removals still apply. A later
valid snapshot replaces the debt tuple. The runtime disable escape hatch accepts
`false`, `0`, `no`, and `off`, including in a batch with malformed thresholds.

The debt controller defaults above are initial development values pending qualification;
the controller remains enabled by maintainer decision. Disabling always takes effect,
even with an invalid threshold tuple. While disabled, thresholds may be staged; enabling
requires a valid effective tuple. Runtime injectargs debt options are validated together,
and invalid monitor updates are rejected atomically. While remaining Slow, changing
thresholds or maximum delay preserves already borrowed virtual-clock debt, recomputes
future spacing and burst allowance, and wakes waiting admission to recheck its deadline.
Setting delay to zero does not erase previously borrowed time; disabling does.

### Changing the OMAP range-delete threshold

```sh
ceph tell osd.N config set flashstore_omap_delete_range_threshold 1024
ceph tell osd.N config set flashstore_omap_delete_range_threshold 32
ceph tell osd.N config get flashstore_omap_delete_range_threshold
ceph tell osd.N config unset flashstore_omap_delete_range_threshold
```

A successful set/unset waits for every OSD core to apply the effective threshold. Invalid or overflowing values
are rejected without changing the running value. Unset restores the configured file/monitor value, or `0`.
Runtime overrides do not survive restart; use the local configuration file for a persistent value.

## Scrub and read errors

| Option | Default | Values/range | Applies when | Effect |
|---|---|---|---|---|
| `flashstore_scrub_slice_bytes` | `1048576` | bytes, at least 4096 | daemon start, runtime config set | Bytes scrubbed per slice. |
| `flashstore_scrub_max_inconsistent_reports` | `1000` | number, at least 1 | daemon start, runtime config set | Inconsistency reports kept per PG for `list-inconsistent-obj`/`-snapset`; the overflow count is reported (`scrubs` tell, WARN log). |
| `flashstore_scrub_operator_limits` | `true` | `true`, `false` | daemon start, runtime config set | Operator scrubs observe `osd_max_scrubs` and the replica reservations; `false` = unlimited, no reservations. |
| `flashstore_deep_scrub_reformat` | empty | `<pool id>=<engine list>` entries separated by `\|` (for example `3=collect_csum,recompress\|5=defragment`) | daemon start, runtime config set | Deep-scrub reformat engines per pool when the pool option `deep_scrub_reformat` is unset; the pool option wins. Unknown engine names are logged once per pool and ignored. |
| `flashstore_warn_on_read_errors` | `true` | `true`, `false` | daemon start, runtime config set | Health alert `FLASHSTORE_READ_ERRORS` while client reads failed with EIO within `flashstore_read_errors_warn_lifetime`; the text names the count and the window. |
| `flashstore_read_errors_warn_lifetime` | `86400` | seconds | daemon start, runtime config set | How long a failed client read keeps counting toward that alert. |
| `flashstore_slow_io_ms` | `1000` | ms, `0` = off | daemon start, runtime config set | A device command (read, write, deallocate, write zeroes) at or above this latency counts as slow: `perf dump` `slow_io_*` counters, one rate-limited `WARNING SLOW IO` line per device per 10 s, and the health alert `FLASHSTORE_SLOW_IO` at `bluestore_slow_ops_warn_threshold` within `bluestore_slow_ops_warn_lifetime`. |

The scrub option trades background progress against client latency. Measure client latency before changing it.

## Erasure coding

| Option | Default | Values/range | Applies when | Effect |
|---|---|---|---|---|
| `ec_enable_pools` | `all` | `off`, `all`, or pool ids or names | daemon start, runtime config set | Erasure-coded pools served as a shard. |
| `ec_enable_primary` | `true` | `true`, `false` | daemon start, runtime config set | `false` leaves PGs led by this OSD frozen. Use primary-affinity 0 instead. |
| `ec_decline_unsupported` | `true` | `true`, `false` | daemon start, runtime config set | Declines pools the support gate rejects. See [how-to/erasure-pools.md](../how-to/erasure-pools.md). |
| `flashstore_warn_isa_decode_cache` | `true` | `true`, `false` | daemon start, runtime config set | Health alert `FLASHSTORE_EC_ISA_DECODE_CACHE` when OSDs older than ceph 21.1.2 share acting sets with this OSD in ISA erasure pools of several k/m shapes (Ceph tracker 74943: wrong decode table in the ISA plugin). |
| `ec_enable_optimized` | `all` | `off`, `all` or a pool list | daemon start, runtime config set | Optimized EC. Pools with `allow_ec_optimizations` are declined while this is off. |
| `ec_enable_optimized_primary` | `true` | `true`, `false` | daemon start, runtime config set | Lead optimized EC PGs. `false`: led optimized PGs stay frozen (the OSD still serves as shard). |
| `ec_optimized_direct` | `false` | `true`, `false` | daemon start, runtime config set | Direct shard reads; opt-in. |
| `ec_pdw` | `off` | `off`, `auto`, `always` | daemon start, runtime config set | Parity-delta writes of an EC primary; opt-in. |

## Object classes

| Option | Default | Values/range | Applies when | Effect |
|---|---|---|---|---|
| `osd_class_load_list` | the 20 stock class names | whitespace-separated class names, `*` = every class | daemon start, runtime config set | Classes this OSD serves at all. A `call` to any other class fails with `EPERM` before the caps are checked. `sdk` (a test probe) is not on the list. |
| `osd_class_default_list` | the 20 stock class names | whitespace-separated class names | daemon start, runtime config set | Classes a plain `class-read`/`class-write` cap (`allow rwx`) reaches. A class off this list needs an explicit `allow class NAME` (or `allow *`). |

An empty value loads or default-allows nothing. Add a class to both lists only if clients use them.

## Dedup (feature, default off)

The feature is off by default (`flashstore_dedup_link = false`, `flashstore_dedup_list = false`).

`bluestore dedup stats` reports `current_skipped`, the OSD-wide count since mount of replicated objects whose
record timestamp deep scrub refreshed using the current digest. Scrub still reads the data and checks its CRC.

| Option | Default | Values/range | Applies when | Effect |
|---|---|---|---|---|
| `flashstore_dedup_link` | `false` | `true`, `false` | daemon start, runtime config set | Enables dedup linking: DEDUP on masters, the source calls, and the link feature bit. The bit is advertised in the boot message, so change it and restart the OSD. Must be on for every OSD of a user pool and its tier pool before `dedup_tier` is set; an OSD with it off counts as not offering the feature (health warning `FLASHSTORE_DEDUP_LINK_CLASSIC_OSD`, affected PGs stay passive). Existing links are served regardless. |
| `flashstore_dedup_ec_link` | `false` | `true`, `false` | daemon start, runtime config set | Also links sources in optimized EC user pools: advertises the EC-link feature bit, admits EC user pools in DEDUP and links their sources. Needs `flashstore_dedup_link`. Restart to change the advertised bit. |
| `flashstore_dedup_link_max` | `1000000` | number, `0` = no cap | daemon start, runtime config set | Most links one master object may hold; sources beyond it are reported `full`. |
| `flashstore_dedup_write_records` | `true` | `true`, `false` | Changeable at runtime. A primary of a replicated pool with `collect_csum` caches staged device runs at submit for whole-object writes (WRITEFULL or create plus one write of the full size) and complete recovery pulls. After the quiet period set by `flashstore_dedup_write_records_quiet_us` without a client admission, cross-core arrival or reply, or a RepOp, EC Write or EC Read arrival or reply, and when QoS sees spare capacity, the core hashes the cached bytes in slices set by `flashstore_dedup_write_records_slice_kib` and records the object for linking before deep scrub. Admission skips the copy for 100 ms after a candidate ends as `dropped_evicted` (adapter clock), when candidate depth including the active job reaches 4096 (half the queue limit), or when the copy would take unhashed bytes above half the core's effective written-cache ceiling. Unhashed bytes include admissions awaiting durability, queued candidates and the active job's remaining bytes. These refusals count as `dropped_busy` before a ticket or cache hint is created. Moderate or bursty client load can still admit eligible writes when the hasher keeps up. Admitted writes pay a memcpy and a budget check. Deep scrub covers refused or evicted candidates and records EC pools. Set `false` to stop admission and empty the queue. The collection filters apply (`flashstore_dedup_min_object_size`, 64 MiB maximum, the zero-object setting and no clones), and each copy is at most 4 MiB. `bluestore dedup stats` shows `write_records`. |
| `flashstore_dedup_write_records_quiet_us` | `1000` | uint, `0..=100000` µs | Changeable at runtime. Per-core quiet period since the last client or replication activity. Set `0` to allow hashing immediately when QoS sees spare capacity. |
| `flashstore_dedup_write_records_slice_kib` | `32` | uint, `4..=1024` KiB | Changeable at runtime. Maximum bytes hashed per slice, rounded up to a multiple of the store block size. An active job uses the new size at its next slice. |
| `flashstore_dedup_write_records_budget` | empty | bytes (size suffixes), `0` = disabled | Changeable at runtime. Optional further ceiling for unread written data-cache entries, OSD total divided over cores and shards. Empty uses one quarter of each shard's current data-cache capacity. Written runs enter probation newest; over the cap the oldest written run is evicted first. A read hit promotes normally and ceases counting against this ceiling. No separate memory-envelope reservation. Objects over `min(4 MiB, configured per-core ceiling / 8)` are refused. Eviction before hashing counts as `dropped_evicted`; no data read-back. |
| `flashstore_dedup_tier` | empty | `<user pool id>=<tier pool id>` entries separated by `\|` | daemon start, runtime config set | Fallback tier mapping when the pool option `dedup_tier` is not set; the last entry for a pool wins. |
| `flashstore_dedup_min_object_size` | `4096` | bytes | daemon start, runtime config set | Dedup info collection records objects of at least this size; smaller ones get no record (up to the inline threshold linking saves nothing). |
| `flashstore_dedup_zero_objects` | `false` | `true`, `false` | daemon start, runtime config set | `true` records objects whose bytes are all zero too; `false` leaves such objects without a record. |
| `flashstore_dedup_list` | `false` | `true`, `false` | daemon start, runtime config set | Serves the dedup listing request and sets the PG deep-scrub start stamp (newer PG history/stat version in the PG state). Off = the request answers `EOPNOTSUPP` and the feature bit is not advertised; restart to change the advertised bit. |
| `flashstore_dedup_list_slice_ms` | `5` | milliseconds, at least 1 | daemon start, runtime config set | CPU budget of one core's part of a listing request; past it the reply is partial. It also caps `osd_dedup_list_max_duration` (`1` s, `0` = unlimited) of one request per core. |
| `flashstore_dedup_list_duty_pct` | `10` | percent, 1..100 | daemon start, runtime config set | Per-core synchronous listing work budget shared by all clients; 100 disables pacing. |
| `flashstore_dedup_list_max_entries` | `64` | number, at least 1 | daemon start, runtime config set | Maximum examined records per core and returned records per reply, independent of the client's batch. |

`ceph tell osd.N config get` and the `bluestore dedup list` admin command (`flashstore dedup list` when `flashstore_report_objectstore = flashstore`) are the listing entry points; `osd_dedup_list_max_duration` (`1` s, `0` = unlimited) bounds one request per core and is capped by `flashstore_dedup_list_slice_ms`.

## Encryption / Opal

Read by `croit-flashstore-tool sed-unlock`, which must run before the daemon starts. See [enable at-rest encryption](../how-to/sed-opal-encryption.md).

| Option | Default | Values/range | Applies when | Effect |
|---|---|---|---|---|
| `flashstore_sed_opal_enable` | `false` | boolean | tool run (before daemon start) | Gate for `prepare --sed-opal`, `sed-unlock`, `sed-lock`, `sed-reset` and `sed-psid-revert`. While false they refuse with exit 3 and change nothing. An unparsable value also refuses. Set it in the root-owned local configuration file. The read-only `sed-status`, `sed-key-export` and `sed-key-check` and the key restore `sed-key-import` (mon custody and local files only, never the drive) are not gated: they are needed most when something is broken. |
| `flashstore_sed_unlock_wait` | `600` | seconds, whole | tool run (before daemon start) and daemon start | How long `sed-unlock` and the daemon's start-up store-key fetch wait for the mon before giving up. The lockbox-key fetch is retried on connection/timeout errors (one 60 s mon-hunting session per attempt, a `WARNING TIMEOUT ... still waiting` line every 60 s) until this budget is spent; on expiry `sed-unlock` fails with a final `WARNING TIMEOUT` and exit 1, without having touched the drive, and an encrypted store's OSD start fails with exit 1 (restart the unit once the mons are reachable). After a full-site power outage the mons can come up later than the OSD hosts, so raise this if your mons need longer. An answered mon error (missing key, EACCES, auth rejected) is never retried: the unit fails immediately. The unit that runs `sed-unlock` needs a start timeout above this budget (default 600 s plus margin); raise it together with this option. |

## Diagnostics and tracing

| Option | Default | Values/range | Applies when | Effect |
|---|---|---|---|---|
| `flashstore_trace_sample` | `0` (off) | number | daemon start, runtime config set | Traces 1 of N client operations per core. `1` traces every operation. |
| `flashstore_trace_ring` | `16384` | events per core | daemon start, runtime config set | Events kept per core; rounded up to a power of two. |
| `flashstore_peering_trace_ms` | `0` (off) | milliseconds | daemon start, runtime config set | Logs every primary whose peering took at least this long, with the time per phase. |
| `flashstore_delete_log_s` | `10` | seconds, at least 1 | daemon start, runtime config set | Seconds between PG deletion progress lines (objects left, objects/s). |
| `flashstore_delete_idle_fast` | `true` | `true`/`false` | daemon start, runtime config set | A core whose PGs had no client op, recovery unit or peer message for 10 ms, with no write of its PGs still committing and a calm store (omap LSM merge debt below half its soft threshold), runs its PG deletion without the best-effort limit (adr 0524 am. 8); `false` keeps the scheduled pace (stock mClock behaviour). |
| `flashstore_accept_wal_loss` | `false` | present/absent | daemon start | A corrupt WAL is cut at the damage and the transactions acked in it are lost. The flag is read by presence: any set value, also `false`, enables it, so remove the option to turn it off. Loud `WARNING` at start: only for recovery of a store whose data is otherwise lost. |

### Logging

`debug_<subsys>` takes `N` or `N/M`. A message of a subsystem at level `L` is written to the log sinks when `L <= N`
and kept in the in-memory recent ring (`log dump`, the crash tail) when `L <= M`; `N` alone means `N/N`. A higher
level means more lines. Invalid values are refused (`config set` answers `-EINVAL`, the file/`--set` value is dropped
with a `WARNING parse error setting ...`) and the running level stays. Changeable at runtime, no restart.

| Stock subsystem | Level here gates | Stock default |
|---|---|---|
| `debug_osd` | the OSD/PG lines (`log`, `logl`) | `1/5` |
| `debug_ms` | msgr2 link acceptance (one line per accepted connection) | `0/0` |
| `debug_monc` | mon map updates of the mon client | `0/10` |
| `debug_mgrc` | mgr session open and MgrMap lines | `1/5` |
| `debug_auth` | auth/rotating-key lines | `1/5` |
| `debug_asok` | admin socket command lines (denied `tell`) | `1/5` |
| `debug_crush` | the CRUSH location/weight command at start | `1/1` |
| `debug_heartbeatmap` | heartbeat peer set changes | `1/5` |
| `debug_bluestore` | store lines (slow commits) | `1/5` |
| `debug_ceph_dedup` | dedup scans | `0/5` |
| `debug_mclock` | the op scheduler's state on `dump_op_pq_state` | `1/5` |
| `debug_optracker` | per-op completion lines at level 20 | `0/5` |
| `debug_perfcounter` | the 1 s counter sample | `1/5` |
| `debug_reserver` | recovery/scrub reservation state | `1/1` |
| `debug_throttle` | ingress pools with a waiting frame | `1/1` |
| `debug_trace` | op trace commands | `1/5` |

The other `debug_<subsys>` options (`debug_compressor`, `debug_crypto`, `debug_rocksdb`, `debug_bluestore_compression`,
`debug_objclass`) are `not_applicable`: the layer they name has no log output here (compression codecs, the crypto
backend and the optional RocksDB tier are silent; cls methods run inside the op engine). `config show` prints their
class and reason.

## Engine-specific options

These options exist while the engines are evaluated. All are read at daemon start from the local configuration; an out-of-range value refuses the start instead of being clamped.

### B+tree

No options of its own. The store runtime options above apply to it, and the LSM listing options above do not.

### LSM

No options of its own beyond the listing prefetch options and the range-delete threshold in "OMAP (common)"; the engine reads them when the store's OMAP engine is LSM.

### RocksDB

The engine is fixed in the store (`flashstore_omap_engine = rocksdb` at prepare). Without `flashstore_rocksdb_dir` no RocksDB store can open, and the other `flashstore_rocksdb_*` keys are ignored and reset to their defaults, so a native OSD sharing this configuration does not refuse to start on keys it never reads.

| Option | Default | Values/range | Applies when | Effect |
|---|---|---|---|---|
| `flashstore_rocksdb_dir` | empty | absolute directory | daemon start (and prepare) | External RocksDB root; every shard gets its own child directory. Must be a canonical directory on direct NVMe or strictly validated linear LVM, with no symlink or parent traversal in the path. Also used by the offline tools. |
| `flashstore_rocksdb_profile` | `false` | `true`, `false` | daemon start | Opt-in worker timing and counter diagnostics; never changes write or sync policy. |
| `flashstore_rocksdb_worker_cpu` | `next` | `next`, `owner`, `float` | daemon start | Placement of the blocking RocksDB worker inside the service CPU budget: the next selected service CPU (`next`), the owner's own CPU (`owner`), or any CPU of the budget (`float`). Placement only. |
| `flashstore_rocksdb_low_threads` | `2` | 1..8 | daemon start | Shared low-priority (compaction) pool threads of the process. |
| `flashstore_rocksdb_high_threads` | `1` | 1..4 | daemon start | Shared high-priority (flush) pool threads of the process. |
| `flashstore_rocksdb_background_jobs` | `4` | 1..16 | daemon start | Background jobs per database. |
| `flashstore_rocksdb_write_buffer_number` | `2` | 2..8 | daemon start | Active plus immutable memtables per database. |
| `flashstore_rocksdb_l0_slowdown_trigger` | `0` | 0..1024 | daemon start | L0 file count that starts write slowdown; `0` = library default. |
| `flashstore_rocksdb_l0_stop_trigger` | `0` | 0..1024 | daemon start | L0 file count that stops writes; `0` = library default; must not be below the slowdown trigger when both are set. |
| `flashstore_rocksdb_wal` | `false` | `true`, `false` | daemon start | `false` keeps the native WAL the only log (RocksDB batches skip its WAL); `true` also writes each batch to a synced RocksDB WAL. |

### SplinterDB

The engine is fixed in the store (`flashstore_omap_engine = splinterdb` at prepare, with `--splinterdb-capacity`). `flashstore_store_splinterdb_dir` is required; the other keys are validated and then ignored when no root is set.

| Option | Default | Values/range | Applies when | Effect |
|---|---|---|---|---|
| `flashstore_store_splinterdb_dir` | empty | absolute directory | daemon start (and prepare) | External SplinterDB root, one child per shard. Required: the store cannot open without it. Also used by `prepare`. |
| `flashstore_store_splinterdb_io` | `buffered` | `buffered`, `direct` | daemon start | Device IO mode of the library. |
| `flashstore_store_splinterdb_prefetch_bytes` | `1048576` | bytes | daemon start | Soft extent look-ahead budget; not a physical IO ceiling. |
| `flashstore_store_splinterdb_scan_readahead_pages` | `4` | logical pages | daemon start | Owned logical pages per scan window; 1 disables the extra look-ahead. |
| `flashstore_store_splinterdb_cache_stats` | `false` | `true`, `false` | daemon start | Library cache statistics. Cannot be on together with `flashstore_store_splinterdb_normal_maintenance`. |
| `flashstore_store_splinterdb_cleaner_isolation` | `false` | `true`, `false` | daemon start | The cleaner gets a CPU of its own from the service budget instead of running lazily on a worker. Required for normal maintenance. |
| `flashstore_store_splinterdb_normal_maintenance` | `false` | `true`, `false` | daemon start | One normal-maintenance worker instead of the lazy path. Requires cleaner isolation and cache statistics off. |
| `flashstore_store_splinterdb_memtable_maintenance` | `false` | `true`, `false` | daemon start | Adds a memtable worker on top of normal maintenance. Requires normal maintenance. |
| `flashstore_store_splinterdb_apply_threads` | `1` | 1..4 | daemon start | Threads applying one overlay flush (1 = the worker alone); the extra threads float over the service CPU set. |
| `flashstore_store_splinterdb_checkpoint_log_bytes` | `0` | `0`, or 64 MiB..4 GiB | daemon start | Log growth per automatic checkpoint; `0` keeps the library default (one cache size). A set value must also stay within a quarter of the creation capacity. |
| `flashstore_store_splinterdb_pipelined_barrier` | `false` | `true`, `false` | daemon start | A registered durability thread runs each flush's barriers and watermark while the worker applies the next flush; one flush always awaits durability. |
| `flashstore_store_splinterdb_defer_log_writeback` | `false` | `true`, `false` | daemon start | Filled log pages are written at the next durability wait instead of by the inserting thread. |

## Ceph options

`config show` prints, for every option of the pinned Ceph release, its effective value plus an `option_class` and an `option_reason`. The classes:

- `implemented` — a consumer in this OSD reads the value.
- `missing` — accepted and shown, no effect.
- `not_applicable` — the concept does not exist in this OSD: a fixed behaviour (the value is not read) or, for example, a block-device or BlueFS option.

`missing` and `not_applicable` count as unused.

An unused option set in the local configuration (file, environment, command line) to a value other than its built-in default is reported once at daemon start, one line per option: `WARNING CONFIG <option>=<value> is <class>: <reason>` in the daemon log. A value the mon sends is reported the same way when the mon configuration arrives. Reaching the built-in default is no setting, so it reports nothing.

A runtime `ceph tell osd.N config set` of an unused option is accepted and changes nothing. Nothing is warned at the set point: the class and reason appear only in `config show`, and `tell status` lists the unread, non-default settings of the start configuration under `ignored_options`, with `ignored_options_count`, `option_class` and `option_reason`.

Setup-time options this OSD reads (a change takes effect at the next daemon start):

- `ms_tcp_rcvbuf` (bytes, stock default `0` = kernel autotuning): `SO_SNDBUF`/`SO_RCVBUF` of the four listeners and of every dialed socket (the stock daemon sets `SO_RCVBUF` only). A setting the kernel refuses fails the listener bind.
- `ms_tcp_listen_backlog` (stock default `512`): the `listen(2)` backlog of the four listeners. `0` or a negative value refuses the start.
- `admin_socket_mode` (octal, stock default empty = `0660`): the file mode of the admin socket, for example `0660`, `660` or `0600`. A value that is no octal mode is a startup error and the daemon starts without an admin socket (never a silent `0660`).

The authoritative list of names, classes and reasons is [services/osd/osd/data/ceph-config-classes.txt](../../services/osd/osd/data/ceph-config-classes.txt); options of other Ceph daemons are classified by name prefix, so every option of the pinned release has exactly one class.

## Checking a value

```
ceph tell osd.N config get <option>
ceph tell osd.N config show
```

Verify a change with `config get`. If a change does not show the effect you expect, restart the OSD with `systemctl restart croit-flashstore-osd@N` and check again.

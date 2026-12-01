<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
<!-- SPDX-FileCopyrightText: 2026 croit GmbH -->
<!-- SPDX-FileContributor: Martin Verges, croit GmbH -->

# croit ceph-rust preview snapshot · 1 December 2026

Changes since the 10 November 2026 preview. This snapshot targets Ceph v21.2.0.

## RBD and librbd compatibility

- **The source snapshot includes the C++ ABI.** The November preview documented C-only packages. This snapshot adds the Rust implementation of the optional `librbd.hpp` ABI and its reference inventories for 286 function and seven data symbols. The adapter covers synchronous and asynchronous I/O, image management, snapshots, groups, trash, migration and mirroring APIs. This gives C++ applications a library to test against. Linux builds enable it with `cargo build --locked --profile rados -p rbd-ffi --features librbd-cxx`.
- **More of the C API behaves like stock librbd.** The implementation closes the tracked C API gaps around format-1 images, live migration, feature changes and encrypted I/O. Format-1 images gain write, resize, snapshot, copy and migration operations, making older images usable in more workflows.
- **More ways to import and recover images.** Sparse raw and QCOW imports gain HTTP and S3 readers and expanded NBD support, including STARTTLS. Imports can skip unallocated ranges reported by the source. Live image migration now covers more snapshot and clone cases, and supports completing or aborting more interrupted migrations.
- **Journaling and encryption work together in more paths.** Journal replay preserves the atomicity of compare-and-write. LUKS support expands across copy-up, migration and journaled I/O. Fixes also cover QCOW reads that start inside a cluster and object selection for fast-diff.
- **Mirror image and peer management has broader coverage.** Image creation with mirroring, promote and demote, peer removal and trash restore now handle more of the stock API lifecycle. Interoperability with the separate `rbd-mirror` daemon still needs qualification.

## RADOS client

- Pending monitor commands survive monitor reconnects. Temporary watch errors preserve registrations, and disconnects from a watch's previous OSD no longer disrupt the current watch.
- Request preparation and dispatch do less work on the I/O thread. Eligible reads can receive data directly into caller buffers, and eligible writes reuse caller-owned segments, reducing copying.
- The package implementation adds support for applications that pass a stock Ceph context to librados, preserving its lifetime and configuration. This broadens compatibility with existing Ceph tooling once the packaged combinations are verified.

## FlashStore OSD and NVMe

- **New OSDs use the native OMAP LSM by default.** Batched reads, adaptive read-ahead and scoped compaction reduce the work required for metadata-heavy listings and give operators finer control over maintenance.
- **Background work shares capacity with client I/O.** Ceph's mClock and WPQ settings govern client, recovery and background work. Snapshot trimming advances on I/O completion and uses concurrency sized for NVMe, helping reclaim space without fixed pauses between batches.
- **Opt-in dedup linking** lets identical objects share storage in replicated and eligible erasure-coded pools. The source snapshot contains the OSD implementation.
- **Disk diagnostics and maintenance improve.** Slow NVMe commands produce a warning and counters. Optional idle-only discard lets the drive reclaim unused space while keeping discard commands out of sustained I/O.

## Recovery and correctness

- An OSD that falls behind re-requests missing maps so placement group creation and peering can resume.
- After a device read error during WAL replay, the OSD raises `OSD_WAL_TAIL_LOSS` and marks affected redundant copies for backfill.
- Scrub avoids repairing from an ambiguous copy and checks EC parity before repair. Repair selection can outvote an inconsistent EC primary, protecting healthy copies.
- Recovery acknowledgements match the exact chunk in flight, and EC reconstruction uses source shards from the correct object generation. This helps keep late replies and stale data from being accepted as current recovery work.

## Networking

- RDMA loads the host's `libibverbs.so.1` at runtime to use the Linux distribution's RDMA stack, including vendor providers and driver updates. Hosts without it can still run the OSD over TCP.
- OSD peers can opt in to msgr2 compression with Snappy, zlib, Zstandard or LZ4 to reduce traffic when bandwidth is limited. Compression remains off by default.
- RDMA clients use less receive memory per OSD session. Credit and teardown fixes help connections make progress under backpressure and keep buffers valid until outstanding work retires.

## Deployment and operations

- Store-level AES-256-XTS encryption protects data on newly formatted devices. TCG Opal provides a separate drive-level option for supported NVMe hardware. The operator manual covers key escrow, startup and device replacement.
- Native and container deployments share the same systemd unit, so operators use the same commands to start, stop and inspect OSDs. Proxmox examples cover service ordering and access to Ceph configuration.
- Provisioning checks device ownership and existing data before writes. An explicit `zap` command gives operators a separate workflow for reusing a drive.
- Client and shared Rust code offers MPL-2.0, LGPL-2.1-only or LGPL-3.0-only licensing as specified in the per-file headers.

## Package status

The new Linux packages are pending. The intended RBD package build enables `librbd-cxx`. The built ELF still needs the C and C++ export checks and installation smoke tests before the package can advertise those ABIs.

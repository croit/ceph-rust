<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
<!-- SPDX-FileCopyrightText: 2026 croit GmbH -->
<!-- SPDX-FileContributor: Martin Verges, croit GmbH -->
# How-to: run croit-flashstore-osd in containers

An OSD can run natively or in a podman container. Both modes use the same unit, `croit-flashstore-osd@N.service`, the same package, the same host preparation and the same exit codes. Container mode only changes how the unit starts the daemon: from an image, with podman. The terse reference is section 3 of `doc/ops/deploy.md` (installed as `/usr/share/doc/croit-flashstore-osd/deploy.md`); the decision is ADR 0760.

## Before you start

- Prepare the host as for a native OSD: [prepare-host.md](prepare-host.md). The container cannot reserve hugepages, bind drivers or set device ownership. `croit-flashstore-prep@N.service` does this on the host before every start, and hands the OSD dir, the vfio group nodes and the directories the daemon writes to the daemon user.
- Install the croit-flashstore-osd package on the container host too ([build-and-install-packages.md](build-and-install-packages.md)). It carries the unit, the preparation unit and the tool it needs, the container runner `/usr/libexec/croit-flashstore-osd/croit-flashstore-container`, the drop-in `/usr/share/croit-flashstore-osd/container.conf`, the conf snapshot helper `/usr/libexec/croit-flashstore-osd/croit-flashstore-conf-snapshot` and the container's seccomp profile `/usr/share/croit-flashstore-osd/seccomp.json`.
- The seccomp profile is the runtime's default profile plus `io_uring_setup`, `io_uring_enter` and `io_uring_register`: the kernel tier and knet need io_uring, and the runtime default returns `ENOSYS` for it. The runner passes it with `--security-opt seccomp=...` for podman and docker. Never use `seccomp=unconfined`, which drops every other syscall restriction the default applies.
- Install podman. The unit runs podman as root. docker is supported only without systemd (see [Without systemd](#without-systemd)).
- Prepare the OSD with the host tool, the same binary as in the image: [prepare-and-activate.md](prepare-and-activate.md).

## Get the image

The image is built from the binaries of the package, so use the image of the same version as the installed package. To build it yourself from the binaries the packages were built from:

```
services/osd/deploy/container/build.sh ARTIFACTS_DIR registry.example/croit-flashstore-osd:21.2.0-git0123456789ab
```

`ARTIFACTS_DIR` holds `croit-flashstore-osd` and `croit-flashstore-tool`, directly or in `bin/`. The recommended tag is the package version with `+` replaced by `-`. Set `PUSH=1` to push the image after the build. There is no default registry.

A start never pulls. Pull the image on each host before you use it:

```
podman pull registry.example/croit-flashstore-osd:21.2.0-git0123456789ab
podman run --rm registry.example/croit-flashstore-osd:21.2.0-git0123456789ab version
```

`version` also lists the store tiers the image supports. The SPDK tier needs binaries built with SPDK support.

## Configure the OSD

The unit reads `/etc/default/croit-flashstore-osd` for every OSD of the host, then `/etc/default/croit-flashstore-osd-N` for OSD N. A value in the per-OSD file wins.

```
# /etc/default/croit-flashstore-osd
IMAGE=registry.example/croit-flashstore-osd:21.2.0-git0123456789ab
```

```
# /etc/default/croit-flashstore-osd-7, kernel tier
DEVICES="/dev/nvme2n1"
```

```
# /etc/default/croit-flashstore-osd-8, SPDK tier: the vfio group of the NVMe controller
VFIO_GROUPS="/dev/vfio/41"
CPUSET=16-23
MEMS=1
```

| variable | meaning |
|---|---|
| `IMAGE` | image reference, required, must be present locally |
| `DEVICES` | device nodes the store opens. Kernel tier: the namespace (`/dev/nvmeXnY`); add its generic node (`/dev/ngXnY`) with `flashstore_store_backend = kernel-cmd`, and `/dev/infiniband/uverbsN` with RDMA |
| `VFIO_GROUPS` | SPDK tier: the vfio group nodes of the controller (`readlink /sys/bus/pci/devices/<address>/iommu_group` gives the number) |
| `CPUSET`, `MEMS` | CPUs and NUMA nodes of the container. Unset: the daemon places its cores itself, as natively. Use these instead of a `CPUAffinity=` drop-in, which confines podman but not reliably the daemon |
| `OSD_DIR` | the prepared OSD dir, default `/var/lib/ceph/osd/$CLUSTER-$N`; must be the OSD's `osd_data`. The daemon runs as its owner (see [Which user the daemon runs as](#which-user-the-daemon-runs-as)) |
| `OSD_CONF` | the host file mounted read-only at `/etc/ceph/$CLUSTER.conf`. Default: the unit's root snapshot `/run/croit-flashstore-$N/ceph.conf`; without it (a hand start) `/etc/ceph` is mounted read-only as a whole |
| `OSD_UID`, `OSD_GID` | run as these ids instead of the OSD dir's owner (default), or instead of the host user `ceph` with `NONROOT=1` |
| `NONROOT=1` | start as root and drop to `OSD_UID`/`OSD_GID` (default: the host user `ceph`) with only IPC_LOCK and SYS_NICE; use it where those capabilities must be effective |
| `NODE_NAME` | container hostname, the CRUSH host of the OSD (default: the short host name) |
| `CLUSTER`, `NETWORK`, `STOP_TIMEOUT`, `HUGE_DIR` | cluster name (ceph), podman network (host), stop timeout in seconds (60), hugetlbfs mount (/dev/hugepages) |

The configuration file, the OSD directory, the admin socket directory, the crash directory and hugetlbfs are mounted into the container. The conf is the unit's root snapshot (`ExecStartPre` in the drop-in: `/etc/ceph/<cluster>.conf` as root, mode 0640, into the runtime dir) mounted read-only at `/etc/ceph/<cluster>.conf`: on Proxmox the host file is a symlink into `/etc/pve` (`root:www-data` 0640), which the daemon user cannot read. The helper `croit-flashstore-conf-snapshot` makes the copy: it takes the owner and group from the runner (`croit-flashstore-container identity N`), so they are the run identity above, and an identity it cannot resolve fails the start (exit 3) instead of installing a copy the daemon could not read. A hand start without the snapshot mounts `/etc/ceph` read-only, and `OSD_CONF` names another file. `ceph daemon osd.N ...` on the host works as for a native OSD.

## Which user the daemon runs as

The daemon runs as the owner of the prepared OSD dir. `croit-flashstore-prep@N` hands that directory (mode 0750) and the keyring (0600) to the daemon user, `flashstore_user` (default `ceph`); the runner reads the owner of `/var/lib/ceph/osd/<cluster>-N` on the host and starts the container with `--user <uid>:<gid>`. This is the same user the native unit runs as, so a switch between the modes does not change ownership or permissions.

Container root cannot replace that: the container drops all capabilities and never gets `CAP_DAC_OVERRIDE` or `CAP_DAC_READ_SEARCH`, so root inside a container can read neither the 0750 dir nor the 0600 keyring. `OSD_UID`/`OSD_GID` override the owner (for example when the OSD dir is not the user you want to run as); an OSD dir that does not exist is refused (exit 3) instead of being created empty.

Device access comes from group ownership, not from capabilities: the runner passes the host gids of the `DEVICES` and `VFIO_GROUPS` nodes (and, on the SPDK tier, of `/run/croit-flashstore-osd`) as supplementary groups (`--group-add`). Requirements on the host:

- The device nodes must be readable for their group: `/dev/nvme*` and `/dev/ng*` (`root:disk` 0660 is enough), `/dev/vfio/N` (`root:ceph` 0660, set by `croit-flashstore-prep@N`), `/dev/infiniband/uverbsN` for RDMA. A node that is only readable for its owner (`root:root` 0600) is not reachable for the daemon user; give it a group or a udev rule for the OSD's devices.
- `/dev/hugepages` is `root:ceph` 1770 (prep), `/run/croit-flashstore-osd` is `root:ceph` 1770 (claim files).
- `/var/run/ceph`, `/var/log/ceph` and `/var/lib/ceph/crash` belong to the daemon user (prep).

`NONROOT=1` is the other route: the container starts as root, the entry drops to `OSD_UID:OSD_GID` (default `ceph`) with `setpriv` and keeps IPC_LOCK + SYS_NICE as ambient capabilities. A runtime gives a non-root `--user` no ambient capabilities, so this is the path for a tier that needs them effective; it requires the device nodes and directories to belong to that uid/gid, and its `--clear-groups` drop leaves no supplementary groups. IPC_LOCK is only needed to pin more than the memlock limit: the container runs with `--ulimit memlock=-1`, which covers pinned memory on the kernel tier (ADR 0056, amendment 3).

## Switch an OSD to container mode

Do this with the OSD stopped. Link the drop-in; do not copy it, a copy does not follow package upgrades.

```
systemctl stop croit-flashstore-osd@7
mkdir -p /etc/systemd/system/croit-flashstore-osd@7.service.d
ln -s /usr/share/croit-flashstore-osd/container.conf /etc/systemd/system/croit-flashstore-osd@7.service.d/container.conf
systemctl daemon-reload
systemctl enable --now croit-flashstore-osd@7
```

`systemctl cat croit-flashstore-osd@7` shows the drop-in. To put every OSD of the host in container mode, link it into `/etc/systemd/system/croit-flashstore-osd@.service.d/` instead.

Back to native: stop the unit, remove the link, `systemctl daemon-reload`, start the unit. Never add or remove the link while the unit runs.

systemd runs one instance per unit name, so the native and the container daemon of one OSD never run at the same time. Enabling is the same in both modes.

## Operate

- Status and start-up: `systemctl status croit-flashstore-osd@7`. The unit is active once the daemon inside the container reports ready; the watchdog works as natively.
- Logs: `journalctl -t croit-flashstore-7` for the daemon, `journalctl -u croit-flashstore-osd@7` for the unit and podman.
- Health: `podman healthcheck run croit-flashstore-7` or `croit-flashstore-tool asok --id 7 status` on the host.
- Reopen log files (logrotate): `systemctl reload croit-flashstore-osd@7`.
- A shell in the image for maintenance with the OSD stopped: `podman run --rm -it --entrypoint /bin/bash IMAGE`.

## Upgrade and roll back

1. Upgrade the package and pull the image of the same version.
2. Set `IMAGE` to the new image, first in `/etc/default/croit-flashstore-osd-N` of one OSD as a canary.
3. `systemctl restart croit-flashstore-osd@N`, wait for `active+clean` (`ceph pg stat`), then the next OSD.

Roll back by setting the previous `IMAGE` and restarting. Exit code 78 means the store needs an offline upgrade step or was written by a newer build, as natively: see [upgrade-rolling.md](upgrade-rolling.md).

## Move from the lab unit croit-flashstore-ctr@N

Hosts set up from the earlier lab instructions may run OSDs with a unit `croit-flashstore-ctr@N.service`. A package upgrade leaves such an OSD running and enabled, and prints one notice per OSD. Nothing moves on its own. Until you migrate, starting `croit-flashstore-osd@N` stops `croit-flashstore-ctr@N` first, and the runner refuses to start while `croit-flashstore-ctr@N` is active or enabled.

For each OSD:

```
systemctl disable --now croit-flashstore-ctr@7
```

Move the settings of the old unit (`IMAGE`, `CPUSET`, `MEMS`, `VFIO_GROUPS`, from `/etc/default/croit-flashstore-osd` and `/etc/systemd/system/croit-flashstore-ctr@7.service.d/`) into `/etc/default/croit-flashstore-osd-7`. Kernel tier OSDs set `DEVICES` instead of `VFIO_GROUPS`. Then switch the OSD to container mode as above. Delete the old unit file and its runner copy afterwards; they were never part of the package.

## Without systemd

The runner also starts an OSD with plain podman or docker. Prepare the host first (`systemctl start croit-flashstore-prep@7`), then:

```
IMAGE=registry.example/croit-flashstore-osd:21.2.0-git0123456789ab DEVICES=/dev/nvme2n1 \
  RUNTIME=docker RESTART=unless-stopped HOLD="0 2 3 65 78" DETACH=1 \
  /usr/libexec/croit-flashstore-osd/croit-flashstore-container 7
```

A restart policy restarts after every exit, also after exit 0 (OSD purged) and 3 (refused). `HOLD` makes the container wait instead, until you stop it. See [reference/exit-codes.md](../reference/exit-codes.md#containers).

## When the start fails

The runner checks its configuration before it starts podman and exits with code 3, which the unit does not restart. The message in `journalctl -u croit-flashstore-osd@N` names the fix:

| message contains | fix |
|---|---|
| `set IMAGE` | set `IMAGE` in one of the two files |
| `is not present locally` | `podman pull IMAGE` |
| `no store device` | set `DEVICES` or `VFIO_GROUPS` |
| `no OSD dir` | prepare the OSD first (`croit-flashstore-prep@N` creates and owns the dir); set `OSD_DIR` when `osd_data` is not the default |
| `legacy container unit` | migrate `croit-flashstore-ctr@N` (above) |
| `is active: one runner per OSD id` | you started the runner by hand while the unit runs; use the unit |
| `needs podman` | the unit supports podman only |
| `io_uring refused` | the container was started without the package's seccomp profile; use the runner, or pass `--security-opt seccomp=/usr/share/croit-flashstore-osd/seccomp.json` |

Other exit codes come from the daemon and mean the same as natively.

# Reference: hardware and host requirements

This page lists the host checks that croit-flashstore-osd runs and the result each one can produce. Run the checks read-only before `prepare` and `mkfs`.

```
croit-flashstore-osd --check
croit-flashstore-osd --check --format json-pretty
```

- `--format` accepts `plain` (default), `json` and `json-pretty`.
- Exit code `0`: no check failed (warnings pass). Exit code `1`: at least one check failed. Exit code `2`: usage error.

Check results have four states: `OK`, `WARN`, `FAIL` and `N/A`. `N/A` means the check could not run on this host, for example because sysfs is not available.

## Network card selection

The OSD runs on any Ethernet NIC with kernel TCP. Some features need specific NIC capabilities. The OSD probes every capability at start and falls back to the plain path when one is missing; the startup line names what is missing.

| Feature | NIC capability needed |
|---|---|
| Kernel TCP (default) | Several RX/TX queues (one per NIC-local cpu), large rings, hardware GRO where the driver supports it. |
| Zero-copy receive (`flashstore_knet_zcrx`) | Physical function (no SR-IOV VF, no virtio), driver with queue memory providers, TCP header/data split with threshold 0, ntuple flow rules, configurable RSS table. |
| RDMA (`flashstore_rdma`) | RoCEv2 with a kernel RDMA driver; lossless class (PFC) and ECN on the switches, jumbo frames end to end. |

Recommended NICs (kernel 7.2):

| NIC family (driver) | Kernel TCP | Zero-copy receive | RDMA (RoCEv2) | GPU direct | Recommendation |
|---|---|---|---|---|---|
| NVIDIA ConnectX-7, ConnectX-8 (`mlx5`) | yes | yes (4 KiB receive buffers) | yes | yes | Recommended when all features are wanted, including GPU direct. |
| Broadcom NetXtreme-E BCM575xx, e.g. BCM57508, BCM57608 (`bnxt_en`, `bnxt_re`) | yes | yes (receive buffers up to 32 KiB) | yes | not validated | Recommended for storage without GPU direct. |
| NVIDIA ConnectX-6 and older (`mlx5`) | yes | no (no header/data split) | yes | yes | Supported; no zero-copy receive. |
| Intel E810 (`ice`, `irdma`) | yes | no (driver has no queue memory providers yet) | yes | not validated | Supported; no zero-copy receive. |
| Other NICs, SR-IOV VFs, virtio | yes | no | depends on the NIC | no | Kernel TCP only. |

Notes:

- Zero-copy receive is off by default until it is validated (`flashstore_knet_zcrx = off`). The NIC setup it needs is in [how to tune the host](../how-to/tune-host.md#5-zero-copy-receive-zcrx-nic-setup).
- On a bond or VLAN the OSD resolves the physical ports below it; every port of the bond needs the capabilities above.
- Driver support for zero-copy receive comes with the kernel. The table reflects mainline Linux 7.2; distribution kernels may carry more or less. `croit-flashstore-tool hwcheck` shows what the running host offers (`os.zcrx`, `net.<if>.zcrx_ready`).

## Checks

### NVMe devices

| Check | Result | Condition |
|---|---|---|
| Volatile write cache (power-loss protection) | FAIL | A volatile write cache is reported. `mkfs` refuses such a device. |
| Volatile write cache (power-loss protection) | OK | No volatile write cache is reported. |
| Volatile write cache (power-loss protection) | N/A | Not probed. The check does not bind the device to read the state. |
| LBA format | WARN | The namespace does not offer a 4096-byte format. |
| LBA format | OK | The active format is 4096 bytes. |
| PCIe link | WARN | The current speed or width is below the maximum the device reports. |
| NUMA node | WARN | `flashstore_lcores` of the OSD that uses the device lists cores outside the device's NUMA node. |
| In use | FAIL | The namespace has partitions, mounts, holders (md, LVM) or swap. The prepare step refuses it. |

### IOMMU and VFIO

| Check | Result | Condition |
|---|---|---|
| IOMMU groups | OK | At least one IOMMU group exists. |
| IOMMU groups | WARN | No IOMMU group exists. The VFIO tier cannot run. |
| Kernel argument `iommu=pt` | WARN | The IOMMU is active but not in passthrough mode. |

The IOMMU check records why VFIO is needed: DMA isolation, MSI-X interrupts and non-root operation. Without an IOMMU only `uio_pci_generic` remains, which is for lab use and needs root.

### Memory and hugepages

| Check | Result | Condition |
|---|---|---|
| RAM | FAIL | Total memory is below 4 GiB. |
| RAM | WARN | Total memory is below the need of the [memory size](../how-to/choose-hardware.md) formula: 16 GiB for the operating system plus, per OSD, the hugepage pool, `osd_memory_target` and 0.08 GiB per TB of drive capacity. |
| RAM | OK | Total memory covers the need. |
| Hugepages | FAIL | No hugepages are reserved. |
| Hugepages | WARN | Free hugepages are below the need. |
| Hugepages | OK | Free hugepages cover the need. |

The need is the sum of `flashstore_hugepages_mb` over the OSDs in the configuration file. Without a configuration file the check assumes 2048 MiB per OSD. The RAM need adds `osd_memory_target` (default 4 GiB) per OSD, 0.08 GiB per TB of drive capacity and 16 GiB for the operating system. The capacity comes from `sys/block/<dev>/size` when the store device is a block device path (`/dev/nvme0n1`, `/dev/disk/by-id/...`) or a PCI NVMe controller on the kernel `nvme` driver; several namespaces of one controller are summed. Without a readable device (SPDK on vfio-pci/uio, an unbound controller, no `flashstore_dev`) the capacity part is left out and the value names those OSDs: `device capacity unknown for osd.N (base only)`. The need is a recommendation in the check output. The daemon does not enforce it.

### CPU

| Check | Result | Condition |
|---|---|---|
| `isolcpus` / `nohz_full` | WARN | Neither is set. This check is optional latency tuning. |
| Core budget | WARN | An OSD has fewer than 4 physical cores. `flashstore_lcores` is mapped through the sysfs topology, so SMT siblings share one core; a bare `flashstore_cores` count is assumed at the host's threads per core. 4 = entry minimum, 6 = recommended, 8 = optimum ([how to choose hardware](../how-to/choose-hardware.md)). |

### Network

| Check | Result | Condition |
|---|---|---|
| Link speed | WARN | Speed is below 25 Gbit/s. |
| Link state | WARN | The link is down. |
| NIC rings | WARN | Receive or transmit ring is below its reported maximum. |
| NIC IRQs | WARN | NIC queue interrupts are concentrated: fewer queues than NIC-local cpus, or several queues on one cpu while another NIC-local cpu has none. |

### RDMA (optional)

Only relevant with `flashstore_rdma = true`. Without RDMA devices the section reports `N/A`. Checks run per RDMA device and port; the QoS check runs on a live host only. See [how to enable RDMA](../how-to/enable-rdma.md).

| Check | Result | Condition |
|---|---|---|
| Port | OK | The port is ACTIVE and its link layer is Ethernet (RoCE). |
| Port | WARN | The port is not ACTIVE. |
| Port | N/A | The link layer is not Ethernet (InfiniBand is not supported). |
| RoCEv2 GID | OK | The device has a RoCEv2 GID with an IP address. |
| RoCEv2 GID | WARN | No RoCEv2 GID with an IP on the netdev. The OSD's IP must be configured there. |
| RoCE path MTU | OK | The interface MTU is 4192 or more (RoCE path MTU 4096, the best; 9000 is recommended). |
| RoCE path MTU | WARN | The interface MTU is below 4192. From 1120 (1500 on a standard network) RDMA works with lower throughput; below 1120 RDMA stays off for the device. Fix: `ip link set <netdev> mtu 9000` and jumbo frames on every switch port of the path. |
| RoCE QoS | OK | PFC is on for the priority that the RoCE TOS maps to, and global pause is off. |
| RoCE QoS | WARN | PFC is off (lossy), the TOS priority is not PFC-protected, or global pause and PFC are both on. |
| RoCE QoS | N/A | DCB is not readable on the netdev. |
| DCQCN | OK | ECN notification and reaction point are enabled (on the RoCE priority where DCB is readable). |
| DCQCN | WARN | Notification or reaction point disabled. |
| DCQCN | N/A | The driver does not expose the setting. |
| RoCE loss | OK | The NIC recorded no RoCE drop since the driver loaded. |
| RoCE loss | WARN | The NIC recorded RoCE drops (out-of-sequence packets, sequence-error NAKs, ACK timeouts). The value says whether the switches marked ECN; without marks the NIC slows down only after drops. Fix: the lossless class (PFC on the RoCE priority) and ECN marking on the switch queue. |
| RoCE loss | N/A | The port has no RoCE loss counters. |
| PCIe link | WARN | The current speed or width is below the maximum. |

Requirements behind the checks: a RoCEv2 NIC (for example ConnectX-class or Broadcom NetXtreme-E with the kernel RDMA driver loaded), the host package `libibverbs1` + `ibverbs-providers` (Debian/Ubuntu) or `libibverbs` (AlmaLinux/Rocky/RHEL) on every host that runs RDMA (the library is loaded at run time, adr 0809; rdma-core headers are a build-time need only), jumbo frames end to end (best; 1500 works with lower throughput), and `RLIMIT_MEMLOCK` (or `CAP_IPC_LOCK`) that covers `flashstore_rdma_memory`. The memlock limit is checked by the daemon at start, not by `croit-flashstore-osd --check`.

### Kernel and OS

Kernel version: Linux 5.19 or newer (the store ring uses 128-byte submission entries). NVMe passthrough (`kernel-cmd`, `/dev/ngXnY`) as the non-root OSD needs Linux 6.2 or newer. RHEL/Alma 9 (5.14.0-687 or newer) carries these io_uring features as backports and works; its kernel refuses passthrough to a non-root process, so the OSD reads the namespace geometry from sysfs and runs `kernel-cmd` as direct block I/O (startup line `missing=[UNPRIV_PASSTHRU]`, no NVMe SMART data). The OSD probes every capability at start and never gates on the version number. Recommended: Linux 7.2.

| Check | Result | Condition |
|---|---|---|
| `kernel.numa_balancing` | WARN | Not `0`. |
| `init_on_alloc` | WARN | Page zeroing on allocation is on (cmdline or kernel config default). Fix: kernel cmdline `init_on_alloc=0`, reboot. Trade-off: gives up an info-leak hardening of the kernel. |
| io_uring | OK | The kernel tier ring works, the required features are present and SEND_ZC is available. |
| io_uring | WARN | The required features are present but SEND_ZC is not available. The tier works without it. |
| io_uring | FAIL | A ring cannot be created, or a required feature is missing. |
| io_uring | FAIL | `kernel.io_uring_disabled` keeps the OSD user `ceph` from creating rings (`2`, the RHEL 9 default, or `1` without the `ceph` group in `kernel.io_uring_group`). The OSD refuses to start with one line naming the exact `sysctl` command. Fix: `sysctl -w kernel.io_uring_group=<gid of ceph> kernel.io_uring_disabled=1` (io_uring for the OSD group only) or `kernel.io_uring_disabled=0` (every process); `croit-flashstore-tool host-tune --check os.io_uring --apply` applies the first. Persist it in `/etc/sysctl.d/`. |
| `CAP_IPC_LOCK` and `CAP_SYS_NICE` | OK | Both are in the effective capability set of the process running the check. |
| `CAP_IPC_LOCK` and `CAP_SYS_NICE` | WARN | At least one is missing. |
| Virtualization | WARN | The host is a virtual machine. Production runs on bare metal. |

### At-rest encryption (optional)

Only needed for OSDs prepared with `--sed-opal`. `prepare` refuses a drive that does not meet them; `croit-flashstore-tool sed-status --device <dev>` shows each item read-only.

| Requirement | Why |
|---|---|
| TCG Opal 2 with Locking and media encryption | The drive encrypts; the OSD only locks and unlocks it. TCG Enterprise, Ruby, Pyrite and drives without TCG support are refused. |
| Kernel with `CONFIG_BLK_SED_OPAL` | The OSD uses the kernel sed-opal interface. |
| One active namespace per drive | Ownership is per drive, so one OSD owns the whole drive. |
| BlockSID off at boot (firmware setting) | BlockSID blocks taking ownership until the next power cycle. |
| PSID recorded from the label | Last-resort factory reset (`sed-psid-revert`). |

## Related

- [How to prepare the host](../how-to/prepare-host.md)
- [Reference: exit codes](exit-codes.md)
- [Explanation: network tiers](../explanation/network-tiers.md)
- [How to tune the host: zero-copy receive](../how-to/tune-host.md#5-zero-copy-receive-zcrx-nic-setup)

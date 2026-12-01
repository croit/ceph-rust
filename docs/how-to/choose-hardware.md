<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
<!-- SPDX-FileCopyrightText: 2026 croit GmbH -->
<!-- SPDX-FileContributor: Martin Verges, croit GmbH -->
# How to choose hardware for croit FlashStore OSD hosts

These are purchase recommendations, not a validated hardware list. Every configuration must be checked by the system vendor or certified by the hardware manufacturer. Run `croit-flashstore-osd --check` on every new host (see [hardware requirements](../reference/hardware-requirements.md)).

Hardware manufacturers: to validate your platform for croit FlashStore OSD, contact croit at contact@croit.io.

The three configurations below are RADOS hosts (OSDs only). For MDS or RGW on the same host see [Collocated services](#collocated-services-mds-rgw).

## Principles

- **One socket.** Drives, NIC and memory on one NUMA domain. The OSD places its cores, queues and memory itself; a second socket adds cross-socket traffic the OSD cannot use.
- **PCIe 5.0 minimum, PCIe 6.0 where available**, for drives, NICs and the platform. No PCIe 4.0 devices.
- **Enterprise TLC NVMe with power-loss protection (PLP).** The OSD acknowledges a write only when it is durable; PLP makes this fast. Drives without PLP are not supported.
- **One OSD per NVMe drive.**
- **Cores per OSD** (physical cores, SMT on): 4 = entry, 6 = recommended, 8 = optimum. More cores per OSD raise small-block IOPS.
- **The network is the bandwidth limit.** With 3 replicas every host receives the client writes plus two replica copies, and 12 PCIe 5.0 drives read faster than any NIC sends. Size the NIC for bandwidth, the CPU for IOPS.
- **Two ports, not one.** Two ports on two switches survive a link, cable or switch failure. Prefer 2 × 400 GbE over 1 × 800 GbE.
- **NIC slot bandwidth.** A PCIe 5.0 x16 slot carries about 500 Gbit/s per direction. 2 × 400 GbE at line rate needs a PCIe 6.0 x16 NIC, or two PCIe 5.0 x16 NICs, on the socket of the drives.
- **Memory size:** per OSD 6 GiB (hugepages `flashstore_hugepages_mb` 2 GiB + `osd_memory_target` 4 GiB) plus 0.08 GiB per TB of drive capacity, plus 16 GiB for the operating system. The capacity part holds the allocation map of the drive and does not shrink under memory pressure.
- **Memory bandwidth:** every network byte crosses memory 3 to 4 times (NIC, checksum, drive, replica send). For 2 × 200 GbE, 8 channels are enough. For 2 × 400 GbE populate every memory channel of the CPU.
- **Identical DIMMs** in a channel count the CPU supports. Use the smallest DIMM that reaches the required size (16 GB).
- **L3 cache per core.** At equal core count prefer the model with more L3 cache.

## Drive size

| Size (TLC) | Memory per OSD | Use |
|---|---|---|
| 7.68 TB | 6.6 GiB | Entry systems, small clusters, workloads where IOPS per TB matters most. |
| 15.36 TB | 7.2 GiB | Default. Best balance of cost per TB, IOPS per TB and recovery time. |
| 30.72 TB | 8.5 GiB | Large clusters with enough hosts. |
| 61.44 TB | 10.9 GiB | Very large clusters only; long recovery after a drive failure. |

Rules:
- Buy 15.36 TB or larger for cost efficiency. Larger drives cost less per TB, per slot and per watt; one failed drive leaves more data to re-replicate, and IOPS per TB fall.
- Keep the cluster at or below 80 % fill. The data of a failed host must fit on the remaining hosts: at least 4 hosts for 3 replicas, 5 or more for 30.72 TB drives and larger.
- Do not mix drive sizes within a host; avoid large size differences between hosts.

## Configuration A: entry

| Component | Recommendation |
|---|---|
| Chassis | 1U, 12 × NVMe (E3.S or U.2), PCIe 5.0 |
| CPU | 1 × 48 cores: AMD EPYC 9455P (EPYC 9005); EPYC 9456P (EPYC 9006, SP8) when available |
| Memory | 8 × 16 GB DDR5 RDIMM = 128 GB |
| Drives | 12 × 7.68 TB enterprise TLC, PCIe 5.0, PLP |
| NIC | 1 × 2 × 200 GbE, PCIe 5.0 x16 |
| Raw capacity | 92 TB per host |

Pros: lowest cost per host, smallest memory.
Cons: bandwidth limited by 2 × 200 GbE; highest cost per TB of the three.

## Configuration B: midrange (default recommendation)

| Component | Recommendation |
|---|---|
| Chassis | 1U, 12 × NVMe (E3.S or U.2), PCIe 5.0 or 6.0 |
| CPU | 1 × 72–96 cores: AMD EPYC 9565 (72) or 9655P (96) (EPYC 9005); EPYC 9646P (96, EPYC 9006 SP8) when available |
| Memory | 12 × 16 GB DDR5 RDIMM = 192 GB (every channel, for 2 × 400 GbE bandwidth) |
| Drives | 12 × 15.36 TB enterprise TLC, PCIe 5.0 or 6.0, PLP |
| NIC | 2 × 400 GbE: one PCIe 6.0 x16 NIC, or two PCIe 5.0 x16 NICs |
| Raw capacity | 184 TB per host |

Pros: best cost per TB; drive bandwidth reaches the network.
Cons: 400 GbE switch ports; a PCIe 5.0 platform needs two NICs for full 2 × 400 GbE.

## Configuration C: maximum performance

| Component | Recommendation |
|---|---|
| Chassis | 1U or 2U, 16 × E3.S, PCIe 6.0 |
| CPU | 1 × 128 cores: AMD EPYC 9756 (EPYC 9006, SP7) |
| Memory | 16 × 16 GB DDR5 RDIMM = 256 GB (all 16 channels) |
| Drives | 16 × 30.72 TB enterprise TLC, PCIe 6.0, PLP |
| NIC | 1 × 2 × 400 GbE, PCIe 6.0 x16 |
| Raw capacity | 492 TB per host |

Pros: highest IOPS and bandwidth per host and per rack unit; 8 cores per OSD.
Cons: highest cost; PCIe 6.0 platforms and drives are new on the market; needs at least 5 hosts for recovery headroom.

## Collocated services (MDS, RGW)

The configurations above run OSDs only. To run an MDS or RGW on the same host, populate every memory channel, add memory for the service, and plan additional cores.

## Components

Current models, alphabetical by manufacturer.

Drives, enterprise TLC with PLP:

| Manufacturer | PCIe 5.0 | PCIe 6.0 |
|---|---|---|
| Kioxia | CM9 | CM10 |
| Micron | 9550 | 9650 |
| Samsung | PM1753 | PM1763 |
| Sandisk | SN861 | – |
| Solidigm / SK hynix | D7-PS1010 | – |

NICs:

| Manufacturer | Model | PCIe | Ports |
|---|---|---|---|
| AMD | Pensando Pollara 400 | 5.0 x16 | 1 × 400 / 2 × 200 GbE |
| Broadcom | NetXtreme-E BCM57608 (P2200G) | 5.0 x16 | 2 × 200 / 1 × 400 GbE |
| NVIDIA | ConnectX-7 | 5.0 x16 | 2 × 200 / 1 × 400 GbE |
| NVIDIA | ConnectX-8 (C8240) | 6.0 x16 | 2 × 400 GbE |

NIC features (zero-copy receive, RDMA): see [hardware requirements](../reference/hardware-requirements.md).

## QLC

QLC drives (61.44 TB to 245.76 TB, PCIe 5.0) are not yet measured with croit FlashStore OSD. They write internally in units of 16 KiB or more (the drive reports it as its preferred write granularity); smaller writes cost endurance and throughput. Memory per OSD grows with capacity (about 26 GiB for a 245.76 TB drive). Contact croit before planning QLC.

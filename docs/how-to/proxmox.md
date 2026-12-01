# How to run croit-flashstore-osd on a Proxmox VE node

Proxmox VE 8 (Debian 12) and 9 (Debian 13) install the `.deb` packages of the same Debian release ([build and install](build-and-install-packages.md)). Everything else on this page is what differs from a plain Debian host.

## Supported Ceph versions

croit-flashstore-osd on Proxmox is supported only for clusters that run **Ceph v21** (the release this project pins: v21.2.0). A Reef, Squid or Tentacle cluster must be upgraded to v21 first, including the Proxmox-side Ceph packages and all mons, mgrs and OSDs; only then add croit-flashstore-osd OSDs. Classic v21 OSDs and croit-flashstore-osd OSDs may share pools and acting sets.

## Coexistence with classic OSDs

- A node can run classic OSDs (`pveceph osd create`) and croit-flashstore-osd OSDs side by side. Each NVMe controller carries one OSD, classic or ours.
- Never run both on one OSD id. `croit-flashstore-osd@N` conflicts with `ceph-osd@N`: starting one stops the other.
- The packages create the `ceph` user and group only when they are missing; on a Proxmox node they exist already (Proxmox's Ceph packages create them) and are reused.
- Ceph's own `ceph-osd.target` is used as it is; the packaged fallback target is created only when none exists.

## Replace a Proxmox-created OSD

There is no in-place conversion of a BlueStore device. Free the device through Proxmox, then prepare it:

1. `ceph osd out N`, wait for `active+clean`, and `ceph osd safe-to-destroy osd.N` reports safe ([replace or remove an OSD](replace-or-remove-osd.md)).
2. `pveceph osd destroy N --cleanup` (stops the OSD, removes it from the cluster, wipes the volume).
3. Disable leftover ceph-volume units of that OSD, so a reboot does not try to activate it: `systemctl list-units --all 'ceph-volume@lvm-N-*'`, then `systemctl disable ceph-volume@lvm-N-<uuid>.service` and `systemctl reset-failed`.
4. `croit-flashstore-tool prepare --dev <spec> --id N ...` only on the freed device ([prepare and activate](prepare-and-activate.md)), then `systemctl enable --now croit-flashstore-osd@N`.

## Files on a Proxmox node

| what | location |
|---|---|
| cluster conf | `/etc/pve/ceph.conf`; `/etc/ceph/ceph.conf` is a symlink to it |
| admin keyring | `/etc/pve/priv/ceph.client.admin.keyring` (root only) |
| bootstrap keyring for `prepare` | `/var/lib/ceph/bootstrap-osd/ceph.keyring` |
| OSD keyring | in the OSD directory `/var/lib/ceph/osd/ceph-N/`, written by `prepare` |

`/etc/pve` is the cluster file system (pmxcfs). It exists only after `pve-cluster.service` has started, and the conf in it is `root:www-data` mode 0640.

### Start-up ordering and conf access

The unit runs as user `ceph`, which cannot read the conf behind the symlink (root:www-data 0640). Every croit-flashstore-osd unit therefore copies `/etc/ceph/<cluster>.conf` as root into its runtime directory (`/run/croit-flashstore-N/ceph.conf`, 0640 root:ceph, symlinks followed) before `activate`, and `activate` and the daemon read that copy. A missing or unreadable source fails the start. Edits of `/etc/pve/ceph.conf` apply at the next restart of the OSD. This is the default on every distro; nothing to configure for it. Container mode (`container.conf`) keeps the same snapshot: the runner mounts that one file read-only at `/etc/ceph/<cluster>.conf` inside the container.

What a Proxmox node needs on top is ordering: `/etc/pve` exists only after `pve-cluster.service`. Install the two drop-ins shipped with the package (ordering only, no command lines):

```
mkdir -p /etc/systemd/system/croit-flashstore-osd@.service.d /etc/systemd/system/croit-flashstore-prep@.service.d
cp /usr/share/croit-flashstore-osd/proxmox.conf.example /etc/systemd/system/croit-flashstore-osd@.service.d/proxmox.conf
cp /usr/share/croit-flashstore-osd/proxmox-prep.conf.example /etc/systemd/system/croit-flashstore-prep@.service.d/proxmox.conf
systemctl daemon-reload
```

## Proxmox GUI start and stop

The OSD panel calls `systemctl start|stop|restart ceph-osd@N`. Make that name an alias of the croit-flashstore-osd unit:

```
croit-flashstore-tool pve-alias --id N            # creates /etc/systemd/system/ceph-osd@N.service -> croit-flashstore-osd@N.service
croit-flashstore-tool pve-alias --id N --remove   # back to the classic unit name
```

Both names then address one unit and one daemon. The command refuses while a classic `ceph-osd@N` is active or enabled, when the OSD directory is a BlueStore one, or when it does not exist. Use it per OSD, after `prepare`. The panel shows the unit state; creating and destroying OSDs through the panel or `pveceph` still works on classic OSDs only.

## Kernel and host requirements

- SPDK tier: IOMMU on the kernel command line (`intel_iommu=on` or `amd_iommu=on`, plus `iommu=pt`), `vfio-pci` loadable. The NVMe is bound to `vfio-pci` by `croit-flashstore-prep@N` and is then invisible to the host and to Proxmox.
- Kernel tier: needs io_uring, so `kernel.io_uring_disabled` must be 0 (or `io_uring_group` set, see `tier-knet.conf.example`).
- Check everything read-only before `prepare`: `croit-flashstore-osd --check` ([hardware requirements](../reference/hardware-requirements.md)).

## Client libraries on a Proxmox node

QEMU on Proxmox links librbd. Activating `librustyrbd`/`librustyrados` would move the VM disk I/O to this implementation at the next VM start. The package therefore does not activate the libraries when `pve-qemu-kvm` or `qemu-server` is installed. Keep it that way unless intended; `croit-flashstore-lib-ctl status` shows the state and `croit-flashstore-lib-ctl deactivate` returns to the distribution's libraries. To switch on purpose: `croit-flashstore-lib-ctl activate`, then restart or live-migrate the VMs ([client libraries](build-and-install-packages.md#5-client-libraries-next-to-the-distributions-librados-and-librbd)).

## Related

[Migrate from classic OSDs](migrate-from-classic.md), [replace or remove an OSD](replace-or-remove-osd.md), [prepare the host](prepare-host.md).

# How to replace or remove an croit-flashstore-osd OSD

Removing an OSD is a cluster operation first and a host operation second. Never wipe the device while the cluster still depends on it.

## Remove a healthy OSD

```
ceph osd out osd.N
ceph osd safe-to-destroy osd.N     # repeat until it reports safe
systemctl stop croit-flashstore-osd@N
ceph osd purge osd.N --yes-i-really-mean-it
```

Wait for `active+clean` and for `safe-to-destroy` to report safe before you stop the OSD. `safe-to-destroy` reports "not safe" while the OSD still holds PGs that would lose their last copy.

The device still holds the old store after the purge; `croit-flashstore-tool objectstore --op list-pgs` lists it and is never empty, so it is not a check. To reuse the device, prepare it again with `croit-flashstore-tool prepare --dev spdk:<pci> --id <new-id> --wipe`. Confirm the flag with `--help` before running; the device is destroyed.

`prepare --wipe` asks the mon before it destroys anything. It reads the store already on the device (read-only) and refuses with exit 3, nothing erased or written, when:

- the mon is unreachable or refuses the bootstrap session;
- the store belongs to another cluster than the one this run targets;
- the mon still has the OSD that store belongs to in service (not destroyed and not purged) — retire it as below;
- the `--id N` you asked for is still in service in the mon with another uuid — an id the mon already carries with this run's own OSD uuid (a resumed prepare, `--osd-uuid`) passes (this one is checked on a device without a store too: it is destroyed all the same);
- the store is encrypted (its identity cannot be read without the OSD's key: purge it and remove its OSD directory, or prepare it again on a host of its own cluster).

After the checks pass, the wipe proceeds: whole-namespace deallocate, then format. `prepare --wipe --sed-opal` runs the same check before it claims the drive and before the first Opal state change, because a failed provisioning crypto-erases it; after the claim it re-reads the probe ranges through the claimed handle and refuses (exit 3, nothing changed, re-run) if the device changed in between. A race in which the mon changes between that check and the registration stays possible; `osd new` then refuses afterwards and reports it.

### A disk from a dissolved cluster

A store that belongs to another cluster is refused by `prepare --wipe` on purpose: no mon on this host can retire that OSD. When the other cluster is gone and the disk is free to reuse, repurpose it deliberately with `croit-flashstore-tool zap --dev spdk:<pci> --yes-destroy-all-data`. `zap` takes the device exclusively, refuses a drive whose Opal locking is enabled (use `sed-reset` / `sed-psid-revert` first), deallocates the namespace, zeroes the ranges a blank probe reads and verifies them blank without contacting any mon. Then prepare the disk as usual: `croit-flashstore-tool prepare --dev spdk:<pci> --id <new-id>` reads it as a blank device. Details: [croit-flashstore-tool](../reference/croit-flashstore-tool.md#zap).

## Replace a failed device

1. Run `ceph osd out osd.N` while the failed OSD is still up, if possible, so backfill starts early.
2. Confirm the cluster no longer needs the OSD before wiping anything: run `ceph osd safe-to-destroy osd.N`. It reports "not safe" while the OSD still holds PGs that would lose their last copy. Repeat the command and wait until it reports safe; do not wipe the device before it does.
3. Stop the OSD: `systemctl stop croit-flashstore-osd@N`.
4. Remove the OSD but keep its id: `ceph osd destroy osd.N --yes-i-really-mean-it`. Use `destroy`, not `purge`, when the id is reused; `purge` removes the id from the map.
5. Replace the drive.
6. Prepare the replacement with the same id: `croit-flashstore-tool prepare --dev spdk:<pci> --id N --wipe`. Confirm the flag with `--help` before running; the device is destroyed.
7. Start the OSD and wait for `active+clean`.

## Encrypted (Opal) OSDs

An OSD prepared with `--sed-opal` locks its drive with a key the mon holds. Reset the drive before the mon forgets the key:

1. Follow the steps above up to stopping the OSD.
2. Reset the drive: `croit-flashstore-tool sed-reset --id N --yes-destroy-all-data`. This crypto-erases all data, returns the drive to factory state and removes the OSD's encryption marker and lockbox keyring.
3. Then `ceph osd destroy` or `ceph osd purge` as above.
4. A replacement keeps encryption only when you prepare it with `--sed-opal` again.

If an encrypted OSD was purged without step 2, the drive stays locked, but `sed-reset --device <pci, /dev/nvmeX or kernel:/dev/nvmeXnY> --yes-destroy-all-data` still recovers it: it needs no key, no mon and no network. Details: [how to enable at-rest encryption](sed-opal-encryption.md).

To move an encrypted OSD's drive to another host instead (the data stays), keep the OSD registered and restore its key on the new host with `sed-key-import --id N --in FILE` from the escrow you took at deploy time ([recover the key](sed-opal-encryption.md#host-loss-or-a-drive-moved-to-another-host)). `ceph osd purge` removes the key from the mon: without an escrow copy, a purged OSD's data cannot be recovered.

## Verify

```
ceph osd tree
ceph pg stat
```

## Destructive points

- `prepare` deallocates the whole namespace. Run it only on the replacement device.
- `purge` removes the OSD from the map. The data it held is re-replicated from the remaining copies.
- Do not run `purge` while PGs are still degraded on that OSD, unless the loss is accepted.

## Related

- [Proxmox VE nodes](proxmox.md): `pveceph osd destroy`, stale ceph-volume units, GUI start/stop.

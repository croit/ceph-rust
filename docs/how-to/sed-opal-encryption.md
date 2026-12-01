<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
<!-- SPDX-FileCopyrightText: 2026 croit GmbH -->
<!-- SPDX-FileContributor: Martin Verges, croit GmbH -->
# How to enable at-rest encryption (TCG Opal SED)

croit-flashstore-osd encrypts an NVMe namespace at rest with the drive's own TCG Opal 2 self-encryption, driven through the Linux kernel sed-opal interface (`CONFIG_BLK_SED_OPAL`). There is no software encryption layer. The mon holds the key, and the drive is unlocked at boot with `sed-unlock`.

> **Disabled by default.** `prepare --sed-opal`, `sed-unlock`, `sed-lock`, `sed-reset` and `sed-psid-revert` refuse (exit 3) until you set `flashstore_sed_opal_enable = true` in the OSD host's local configuration file (see [configuration](../reference/configuration.md#sed-opal-at-rest-encryption)). The feature has not yet passed its hardware gate; do not enable it on production drives. The read-only `sed-status`, `list` and `inspect` and the key escrow commands `sed-key-export`, `sed-key-import` and `sed-key-check` work with the flag off.

> **Losing the key loses the data.** The mon holds the only key that opens the drive. Escrow it when you deploy (see [Escrow the key](#escrow-the-key-at-deploy-time)), or a mon store loss also loses every Opal OSD's data.

## What is protected

The drive is locked whenever the host is powered off or the drive is removed. A locked drive returns no readable data: reading it needs the Admin1 PIN, which is derived from the mon key and never stored on the host or the drive. The SID (the reset authority) is a fixed public constant, so it cannot read data either.

The drive stays unlocked while the host runs the OSD. At-rest protection is for a powered-off or removed drive, not for a running host.

## Firmware trust

Encryption is done by the drive firmware; there is no software layer on top. Security therefore rests on the drive firmware, and `prepare` verifies that the drive really encrypts (Opal 2 with MediaEncryption). A drive without Opal, an Enterprise/Ruby SSC, or a BlockSID-blocked drive is refused loudly at `prepare`, never silently left unencrypted. Use drives whose Opal firmware you trust; there is no software fallback.

## No PSID is ever needed

You do not need the drive's PSID for any drive croit-flashstore-osd provisions. The tool is built so that it always holds a working credential:

- `prepare` takes ownership only of a drive in factory state: Opal 2, locking not enabled, and the SID still equal to the factory MSID (BlockSID's "SID value" bit, when the drive reports it). Any other drive is refused untouched, and the refusal names the state it found.
- Ownership is taken one step at a time, and each new credential is proven before the next step: set the SID, then authenticate with it; activate the Locking SP; set Admin1, then authenticate as Admin1; only then enable read/write locking. If a step fails, the tool reverts the drive to factory state with the SID it has just proven, and stops. A credential that was not proven is never sent (the one exception is the key at unlock time), and a rejected PIN is never retried.
- If the drive does not accept the SID right after it was set, nothing is locked yet. The tool never sends that SID again. Instead it checks once whether the drive is still in factory state: it reads the drive's own SID report, or, on drives without one, makes a single authentication with the factory MSID. It reports the result, records it in the OSD directory's `sed-opal-journal`, and stops.
- The SID is a public constant, so `sed-reset` returns the drive to factory state without any secret: no mon, no key, no marker.

The PSID on the label is only for a drive that someone else owns (see [Last resort: PSID revert](#last-resort-psid-revert)), or for faulty firmware that stores a SID it cannot authenticate and no longer accepts its factory MSID either. `prepare` refuses such a drive loudly before anything is locked, so its data stays readable.

## Before you start

- Check the drive: `croit-flashstore-tool sed-status --device <pci, /dev/nvmeX or kernel:/dev/nvmeXnY> --format json` must show Opal 2 with media encryption and `"factory": true` in `discovery` (locking not enabled, SID not changed or blocked; otherwise `factory` names the reason `prepare` would refuse). Drives with only TCG Enterprise, Ruby, Pyrite or no TCG support are refused.
- Make sure the kernel has `CONFIG_BLK_SED_OPAL` (`grep BLK_SED_OPAL /boot/config-$(uname -r)`).
- Some firmware sets BlockSID at boot, which blocks taking ownership. `prepare` then refuses with a message naming BlockSID; power-cycle the host with BlockSID disabled in the firmware setup.
- A drive that holds data or a store is refused unless you pass `--wipe`: a failed provisioning step crypto-erases the drive when it reverts it. `--wipe` asks the mon first whether that OSD may be retired, and refuses before anything is destroyed when the mon still has it in service (see [replace or remove an OSD](replace-or-remove-osd.md)).
- `--wipe` on a device whose OSD is already Opal-encrypted is refused: an encrypted OSD must never silently become unencrypted. With `--sed-opal` the drive must be in factory state first, so run `croit-flashstore-tool sed-reset --id N --yes-destroy-all-data` (crypto-erases the drive) explicitly if you really want to re-provision it.

Whether a drive is capable needs no extra command: the OSD boot (`croit-flashstore-prep@N`) and `prepare` print `INFO drive <serial> supports Opal 2 self-encryption; not enabled for osd.N (see docs/how-to/sed-opal-encryption.md)` for a drive that reports Opal 2 with a supported Locking feature while the OSD runs unencrypted, `prepare --format json` carries the same verdict in the field `opal_capable` (`null` when the drive was not probed), and `croit-flashstore-tool sed-status --device ... --format json` shows it in `discovery`.

## Enable

```
croit-flashstore-tool prepare --dev kernel:/dev/nvme0n1 --id 7 --sed-opal
```

- `flashstore_sed_opal_enable = true` must be set, else `prepare` refuses with exit 3 and changes nothing.
- `--sed-opal` requires `--id N`: the OSD directory (pending record + lockbox keyring) is created before the mon allocates anything.
- `--osd-uuid U` fixes the OSD uuid. A re-run that finds a `sed-opal-pending` record for another uuid is refused (exit 3) and names both: the identity is never switched mid-provisioning. Finish that OSD with its own uuid (or without `--osd-uuid`), or `sed-reset` the drive and remove the pending record and `lockbox.keyring` before preparing a different OSD.
- Works for the kernel tier (`kernel:/dev/nvmeXnY`) only. `spdk:...` is refused: the SPDK tier cannot keep an Opal drive unlocked across a controller reset yet (open question 211).
- Requires an Opal 2 drive and `CONFIG_BLK_SED_OPAL` in the running kernel. `prepare` refuses anything else with exit 3.
- One OSD owns the whole drive (exactly one active namespace, the global range).

`prepare` stores the key in the mon and reads it back before it touches the drive:

1. It checks that the drive is in factory state (see [No PSID is ever needed](#no-psid-is-ever-needed)), and that the drive is empty or `--wipe` was given.
2. It writes the lockbox keyring and a pending record to the OSD directory.
3. It registers the key with the mon (`osd new`), then fetches it again through the lockbox entity and compares it byte for byte. If the mon stores a different value or none, `prepare` refuses (exit 3) and the drive is never locked.
4. Only then does it take ownership of the drive, one proven step at a time.

`prepare` is safe to re-run after a crash or a failure at any step. A re-run reuses the key that is already in the mon and never generates a second one. A drive that was left partly provisioned is either finished with that key or refused with a message that tells you to `sed-reset` it and run `prepare` again.

At every start the drive must be unlocked before the daemon runs. The packaged `croit-flashstore-prep@N` unit runs `croit-flashstore-tool sed-unlock --id N` when the OSD directory has a `sed-opal` marker. `sed-unlock` fetches the key from the mon first and touches the drive only after it has the key. If the mons stay unreachable for longer than `flashstore_sed_unlock_wait` (default 600 s), it exits 1, the drive stays locked and untouched, and the unit fails. Restart it once the mons are back (`systemctl restart croit-flashstore-osd@N`). A refusal (wrong drive, a key that does not match the marker, the drive rejecting the key) is exit 3.

## Verify

```
croit-flashstore-tool sed-status --device /dev/nvme0 --id 7
croit-flashstore-tool inspect --id 7
croit-flashstore-tool sed-key-check --id 7
```

`sed-status` shows the drive's Opal discovery, lock state and the matching marker. `inspect` reports `encrypted` (`opal`, `none`, or `unknown` when the drive cannot be probed: an unprobeable drive is never reported as unencrypted). `sed-key-check` proves that the key in the mon opens the drive. It runs one read-only Admin1 session and changes nothing. The Opal ioctls always run on a namespace block device: a controller-only selector (`BDF` or `/dev/nvmeX`) uses the controller's single active namespace, and a drive with several active namespaces must name one with `kernel:/dev/nvmeXnY`.

## If the marker is deleted

The `sed-opal` marker lives in the OSD directory, which the OSD's daemon user can write. The tool therefore never treats a missing marker as proof that an OSD is unencrypted: it cross-checks the drive's own Locking state. If the drive's Locking SP is active without a marker, `sed-unlock` refuses (exit 3), `activate` refuses to start the OSD, and `list`/`inspect`/`sed-status` report `encrypted=opal` with a loud error. A drive that cannot be probed is reported as `unknown`, never `none`, and `sed-unlock` refuses. Restore the marker with `sed-key-import` (see [Recover the key](#recover-the-key)); it recreates the marker with the layers the OSD actually carries and only after the key has proved itself against each of them. If the drive's data is to be destroyed instead, `sed-reset` it explicitly.

## Escrow the key at deploy time

The mon config-key `dm-crypt/osd/<uuid>/luks` is the only copy of the key. Export a second copy for every Opal OSD right after `prepare` and keep it offline, for example in your secret store or on removable media in a safe:

```
croit-flashstore-tool sed-key-export --id 7 --out /root/osd.7.sed-key
croit-flashstore-tool sed-key-check --id 7 --in /root/osd.7.sed-key
```

- The file is created with mode 0600 and is never overwritten. It holds the OSD id and uuid, the cluster fsid, the drive's serial, model and firmware, the key, a non-secret key check value and a SHA-256 checksum over all of it.
- The key is printed only if you pass `--stdout` instead of `--out FILE`, never by default, and it is never logged.
- `sed-key-export` reads the key as the OSD's lockbox entity. If the lockbox keyring is gone, read it as an admin: `--name client.admin --keyring /etc/ceph/ceph.client.admin.keyring`. If the OSD marker is gone too, pass `--osd-uuid U` (from `ceph osd dump`).
- `sed-key-check --in FILE` proves that the escrowed key opens the drive without changing anything.

Anyone with the file can unlock the drive. Protect it like the drive's data.

## Recover the key

`sed-key-import` restores an escrowed key. It verifies the file's checksum and key check value, and it refuses if the OSD id, the OSD uuid (marker and osdmap) or the cluster fsid does not match, or if the mon already holds a different key. It then restores what is missing:

- the mon config-key (set when absent, kept when equal);
- the lockbox auth entity `client.osd-lockbox.<uuid>` (added when absent, with the caps that allow it to read only that key);
- the local `lockbox.keyring` in the OSD directory;
- the rootfs `sed-opal` marker, if it is missing. It is recreated with the layers the OSD actually carries: the store's plaintext superblock (`FEAT_ENCRYPTED`) decides the store (XTS) layer, the drive's Locking state the Opal layer. An OSD that carries only the store layer therefore needs no Opal drive and no Opal authentication. Before the marker is written the key must prove itself against every layer it names: the store's key id for the store layer, and for the Opal layer one read-only Admin1 session on the drive configured in `flashstore_dev`, whose serial must also match the file.

Once an Opal drive has been power-cycled its range is locked and the store blocks are unreadable, so the import proves the escrowed key first, then unlocks that range with the proven key (the same single unlock `sed-unlock` and `activate` perform) and only then reads the store. The range stays unlocked afterwards, exactly as `sed-unlock`/`activate` leave it; a wrong key never unlocks. A superblock that still cannot be read (device absent, no store) is a refusal: no layer is guessed.

It proves the result with a fetch through the lockbox entity. It never changes the drive. It runs as an admin (`--name`, default `client.admin`; `--keyring`, default `/etc/ceph/<cluster>.<name>.keyring`). Running it twice is harmless.

### Mon store loss

After you rebuild the mon store, the OSD's registration must exist again: `sed-key-import` checks the OSD uuid against the osdmap. Then, for each Opal OSD:

```
croit-flashstore-tool sed-key-import --id 7 --in /root/osd.7.sed-key
croit-flashstore-tool sed-key-check --id 7
```

Then start the OSD as usual (`systemctl start croit-flashstore-osd@7`). If the lockbox entity survived but the config-key was lost, the import restores only the config-key.

### Host loss or a drive moved to another host

The drive carries its data; the new host needs the OSD's local files and the key. On the new host:

1. Put `/etc/ceph/<cluster>.conf` (with `fsid` and `mon_host`) and an admin keyring in place, and set `flashstore_dev` for the OSD to the moved drive.
2. Make sure the controller is on the `nvme` driver.
3. Run `croit-flashstore-tool sed-key-import --id 7 --in /root/osd.7.sed-key`.

This recreates the lockbox keyring from the mon (or adds the entity if the mon lost it), writes it to the OSD directory, and recreates the marker with the layers the OSD carries, after the key has proved itself against each of them (a store-only OSD is proven by its store's key id, without touching the drive). Then run `croit-flashstore-tool sed-unlock --id 7` (or start the unit), and activate the OSD as usual.

If the mon still has the key but you have no escrow file, export it first from any host with an admin keyring (`sed-key-export --id 7 --osd-uuid U --name client.admin --keyring F --out FILE`), then import it on the new host.

### What cannot be recovered

- If both the mon key and every escrow copy are lost, the data on the drive is lost. Neither the tool nor the drive vendor can read it.
- `ceph osd purge` removes the OSD's config-key and lockbox entity. Without an escrow copy, a purged OSD's data is lost.
- `sed-reset` and `sed-psid-revert` crypto-erase the drive. The data is gone even if you still have the key.

In every one of these cases the drive itself stays reusable: `sed-reset` returns it to factory state without any secret.

## Recover a drive: sed-reset

Every drive croit-flashstore-osd ever owned can be returned to factory state without any secret, because the SID is a public constant. This works after a `ceph osd purge`, total mon loss, a host reinstall, or a move to another cluster:

```
croit-flashstore-tool sed-reset --device /dev/nvme0 --yes-destroy-all-data
```

`--device` takes a PCI BDF, `/dev/nvmeX` or `kernel:/dev/nvmeXnY`; a controller-only selector uses the controller's single active namespace. The command crypto-erases all data (Revert TPer) and needs no mon, no key, no marker, no network. A drive owned by someone else is refused and never touched. `--yes-destroy-all-data` is required and confirms the erase. After a reset, run `prepare --sed-opal` again to provision the drive afresh.

## Remove or reuse an Opal OSD

Destroy the drive's Opal state before the mon forgets the key, so the order below matters (the reset needs only the drive, the unlock needs the mon key):

1. Stop the OSD.
2. `croit-flashstore-tool sed-reset --id N --yes-destroy-all-data` — reverts the OSD's drive (the device configured for the OSD) to factory state, crypto-erases all data and removes the OSD's encryption marker and lockbox keyring.
3. `ceph osd destroy osd.N --yes-i-really-mean-it` (or `ceph osd purge osd.N --yes-i-really-mean-it`).

If you `ceph osd purge` an Opal OSD without resetting it first (no zap), the mon removes the lockbox key and the drive can no longer be unlocked by the OSD. `sed-reset` still recovers it: the public SID reverts any drive we own, so the drive is reusable — its data is destroyed.

A `prepare --sed-opal` that fails after the drive was provisioned keeps the OSD's mon registration (no `osd purge-new`), because the key lives only there. Fix the cause and re-run `prepare`, or `sed-reset` the drive before you purge the OSD.

## Lock a drive on demand

A drive is locked by a power loss, and unlocked again at the next start. To lock one without a power cycle — before transport, before you remove the drive, before you decommission the host, or in a hardware test on a VM that cannot power-cycle a passthrough NVMe — use:

```
croit-flashstore-tool sed-lock --id 7
```

- The OSD must be stopped first: `sed-lock` refuses (exit 3) while the OSD's admin socket answers, because the drive is locked behind a running OSD's back. Stop it with `systemctl stop croit-flashstore-osd@7`.
- It needs the mon key and the OSD's `sed-opal` marker, exactly like `sed-unlock`: it fetches the key as the OSD's lockbox entity, verifies the drive identity and the key check value, and only then locks the global range read+write. A missing marker is a refusal, never "not encrypted".
- Running it twice is harmless: an already locked drive reports `osd.7 already locked` with `"changed": false`, and no lock command is sent.
- The drive stays locked until the next start, which unlocks it through the normal start path (`croit-flashstore-prep` / `sed-unlock`) exactly as after a power loss. Nothing else changes: the marker, the keyring and the mon key stay in place, so the OSD starts normally.
- Exit codes: `0` locked (or already locked), `2` usage, `3` refused (OSD running, feature gate off, no marker, foreign or mismatched drive, key mismatch, PIN rejected, drive locked out), `1` failure (mon unreachable past `flashstore_sed_unlock_wait`, protocol error, I/O).

## Last resort: PSID revert

Drives that croit-flashstore-osd provisioned never need this. If a drive no longer accepts the public SID (someone else owns it), the only factory reset is the PSID on the physical label. `--serial` is required: it is the serial printed on the drive the PSID belongs to, and it is compared with the controller's serial before anything is claimed or sent (a PSID that belongs to another drive is refused with exit 3, both serials shown). The tool reads the PSID from stdin, or from a file that only its owner can read (mode 0600):

```
croit-flashstore-tool sed-psid-revert --device /dev/nvme0 --serial S6B8NJ0T512345 --yes-destroy-all-data   # type the PSID at the prompt
croit-flashstore-tool sed-psid-revert --device /dev/nvme0 --serial S6B8NJ0T512345 --psid-file /root/psid --yes-destroy-all-data
```

`sed-status --device ...` prints the serial to compare against. The PSID is never accepted on the command line, where other users could see it in the process list. A person reads it from the drive label; it is never automated. This destroys all data on the whole controller.

## Exclusive claim of the whole controller

`REVERT_TPR` (both `sed-reset` and the PSID revert) and Opal provisioning act on the controller, not on one namespace. Every mutating command therefore claims the OSD's controller first: each active namespace block device is opened exclusively, all or nothing, before the first ioctl. If any of them is in use — a running OSD, a mount, another tool — the command refuses with exit 3 and "in use" and sends nothing, even when the namespace you named is idle. `prepare --sed-opal` decides a `--wipe` first (the store on the drive read read-only, one mon session), then takes the same claim (every namespace) before its erase guard and before the first Opal state change; the store mkfs that follows takes the same claim again. The erase guard's reads are the whole first and last MiB of the namespace, and a read that outlives 10 s prints `WARNING TIMEOUT device probe read exceeded 10s (used-device check)` and fails the guard closed.

## Commands and exit codes

| Command | Purpose |
|---|---|
| `prepare --dev SPEC --id N --sed-opal [--wipe]` | Format + register an OSD with at-rest encryption. |
| `sed-unlock --id N [--cluster C] [--conf F] [--mon-host H] [--data-dir D]` | Fetch the mon key, verify the drive, unlock the range (run before the OSD starts). |
| `sed-lock --id N [--cluster C] [--conf F] [--mon-host H] [--data-dir D]` | Fetch the mon key, verify the drive, lock the range read+write (the state a power loss leaves); the OSD must be stopped. |
| `sed-status --device (BDF \| /dev/nvmeX \| kernel:/dev/nvmeXnY) [--id N] [--cluster C]` | Read-only discovery + lock state + marker. |
| `sed-key-export --id N (--out FILE \| --stdout) [--osd-uuid U] [--name E --keyring F]` | Escrow the OSD's key (0600 file, never overwritten; read-only). |
| `sed-key-import --id N --in FILE [--name E] [--keyring F]` | Restore an escrowed key into the mon, the lockbox entity, the local keyring and the marker; verified by read-back. |
| `sed-key-check --id N [--in FILE]` | Prove the mon key (or the escrowed key) opens the drive; read-only. |
| `sed-reset --device (BDF \| /dev/nvmeX \| kernel:/dev/nvmeXnY) --yes-destroy-all-data` | Revert the whole controller to factory state with the public SID (crypto-erase); needs no OSD, mon or key. |
| `sed-reset --id N --yes-destroy-all-data` | Same for the OSD's configured device, then remove the OSD's encryption marker and lockbox keyring. |
| `sed-psid-revert --device (BDF \| /dev/nvmeX \| kernel:/dev/nvmeXnY) --serial SERIAL [--psid-file FILE] --yes-destroy-all-data` | Last-resort PSID factory revert of the whole controller, bound to the drive serial (PSID from stdin or a 0600 file). |

Every command takes `--format plain|json|json-pretty`. Exit codes: `0` ok (`sed-unlock` also `0` when the drive is provably not encrypted: no marker and its LockingEnabled flag clear), `1` runtime/transient failure (mon unreachable, I/O; the drive was not changed by an unlock), `2` usage, `3` refused (drive not in factory state, a provisioning step failed and the drive was reverted, a partly provisioned drive that needs `sed-reset`, a foreign or mismatched drive, a drive with LockingEnabled but no marker at `sed-unlock`/`activate`, a markerless drive that cannot be probed at `sed-unlock`, the OSD still running or a missing marker at `sed-lock`, a key that does not match the marker, PIN rejected, drive locked out, a key check or escrow mismatch, missing the destructive flag, a controller not on the `nvme` driver when an ioctl needs it, or several active namespaces with none named). See [reference: exit codes](../reference/exit-codes.md).

## Related

- [How to prepare, activate, and list OSDs](prepare-and-activate.md)
- [How to replace or remove an OSD](replace-or-remove-osd.md)
- [How to troubleshoot](troubleshoot.md)
- [Reference: croit-flashstore-tool](../reference/croit-flashstore-tool.md)

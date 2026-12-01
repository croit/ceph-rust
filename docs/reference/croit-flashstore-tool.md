# Reference: croit-flashstore-tool

`croit-flashstore-tool` provisions and maintains an croit-flashstore-osd OSD offline. It refuses to touch a device that a running OSD holds.

## Device selection

Every store command takes one of:

| Form | Meaning |
|---|---|
| `--dev spdk:0000:03:00.0[,ns=N]` | NVMe controller by PCI address; `ns=N` selects a namespace. |
| `--dev file:PATH` | File device (development builds only). |
| `--id N [--cluster C] [--conf F]` | OSD by id; resolves the device from the configuration. |
| `--data-path DIR` | OSD data directory. |

One OSD owns one NVMe controller. A controller with several namespaces still gets one OSD.

## Commands

| Command | Purpose | Modifies device? |
|---|---|---|
| `prepare` | Format a new store for an id. `--sed-opal` adds the drive's TCG Opal layer, `--encrypt` the store's own AES-256-XTS layer (both need `--id N`, both may be combined). See [store encryption](../how-to/store-encryption.md). | Yes (destructive) |
| `activate` | Check preconditions before start. | No |
| `list` | List OSDs on the host. | No |
| `inspect` | Superblock, OSD dir, LBA geometry, controller, SMART. | No |
| `fsck [--deep]` | Read-only consistency check. `--deep` checks every data block checksum. | No |
| `repair [--deep]` | Replay WAL, checkpoint, check. | Yes |
| `sizes` | Device vs store size and expandable bytes. | No |
| `expand` | Grow the store into a grown device. | Yes |
| `free [--extents]` | Free space and fragmentation. | No |
| `upgrade [--omap-lsm] [--dry-run]` | Convert the store to the format of this build; resumes an interrupted run. `--omap-lsm`: also convert the omap to the omap LSM engine (optional). See [how-to/store-maintenance.md](../how-to/store-maintenance.md). | Yes (`--dry-run`: no) |
| `objectstore --op ...` | PG export, import, and surgery. See [how-to/recover-pg.md](../how-to/recover-pg.md). | Depends on op |
| `dump --dev SPEC --out DIR` | Read-only forensic copy of the store metadata (superblock, shard roots, WAL rings, meta regions). Never mounts. See [how-to/support-bundle.md](../how-to/support-bundle.md). | No |
| `support-bundle (--id N \| --dev SPEC) --out DIR` | Read-only support collection: `dump`, `fsck`, `inspect`, `free`, `list`, version, config and log tail. See [how-to/support-bundle.md](../how-to/support-bundle.md). | No |
| `asok [--id N] [--timeout S] ...` | Admin socket client (also in the production build). The reply wait has no deadline unless `--timeout` is given (exit 124 when it fires). | No |
| `mkfs --dev SPEC ...` | Create the store and register the OSD with the mon, without the OSD directory; production build too. `prepare` is the operator command (adds the OSD directory and keyring). Refuses `--encrypt` and `--sed-opal` (exit 2): neither can be done without the mon custody, and `mkfs` would write a plaintext store. | Yes |
| `zap --dev SPEC --yes-destroy-all-data` | Repurpose a disk deliberately (a disk of a dissolved cluster): exclusive claim, refuse an Opal-locked drive, deallocate the whole namespace, zero the ranges a blank probe reads, verify blank. No mon. See [`zap`](#zap). | Yes (destructive) |
| `sed-unlock --id N ...` | Unlock the Opal range of an encrypted OSD at boot. See [how-to/sed-opal-encryption.md](../how-to/sed-opal-encryption.md). | No |
| `sed-lock --id N ...` | Lock the Opal range of a stopped encrypted OSD read+write (the state a power loss leaves) without a power cycle. See [how-to/sed-opal-encryption.md](../how-to/sed-opal-encryption.md#lock-a-drive-on-demand). | Yes (lock state) |
| `sed-status --device (BDF \| /dev/nvmeX \| kernel:/dev/nvmeXnY) [--id N]` | Read-only Opal discovery + lock state + marker. | No |
| `sed-hint --id N` | Read-only: an INFO line when the drive is Opal 2 capable and the OSD is not Opal-encrypted (run by `croit-flashstore-prep` at start). | No |
| `sed-reset --device (BDF \| /dev/nvmeX \| kernel:/dev/nvmeXnY) --yes-destroy-all-data` | Revert the whole controller to factory state with the public SID (crypto-erase); claims every active namespace first. | Yes (destructive) |
| `sed-reset --id N --yes-destroy-all-data` | Same for the OSD's configured device; also removes its encryption marker and lockbox keyring. | Yes (destructive) |
| `sed-key-export --id N (--out FILE \| --stdout)` | Escrow the OSD's Opal key (0600 file with OSD uuid, fsid, checksum; stdout only with `--stdout`). Not gated. See [how-to/sed-opal-encryption.md](../how-to/sed-opal-encryption.md#escrow-the-key-at-deploy-time). | No |
| `sed-key-import --id N --in FILE` | Restore an escrowed key: mon config-key, lockbox entity, local keyring, missing marker; verified by read-back. Never changes the drive. Not gated. | Mon and OSD directory only |
| `sed-key-check --id N [--in FILE]` | Prove the mon (or escrowed) key opens the drive; one read-only session. Not gated. | No |
| `sed-psid-revert --device (BDF \| /dev/nvmeX \| kernel:/dev/nvmeXnY) --serial SERIAL [--psid-file FILE] --yes-destroy-all-data` | Last-resort PSID factory revert of the whole controller; `--serial` must equal the drive's serial (checked before any claim or ioctl), the PSID comes from stdin or a 0600 file, never the command line. | Yes (destructive) |
| `bench*`, `crash` | Benchmarks and crash tests. | Development builds only |

Machine-readable output: `--format json` or `--format json-pretty` (default `plain`, for people); `list`, `raw` and `upgrade` (progress) also offer `--format jsonl` (one record per line). Text-only commands accept only `plain`. `croit-flashstore-osd --check` takes the same option.

## Which bytes `--wipe` protects (`prepare`, `mkfs`)

`prepare` and direct `mkfs` refuse a device that is not blank unless `--wipe` is passed. "Not blank" is decided on exactly these byte ranges of the namespace, read in chunks of at most the controller's maximum transfer:

- the first 1 MiB: the GPT primary header and its partition entries, the MBR/boot sector, the ext2/3/4 superblock, the bluestore, XFS and LUKS labels, the btrfs primary superblock (64 KiB), and this tool's own store superblock copies and shard directory;
- the last 1 MiB of the namespace: the GPT backup header and its partition entries.

Any non-zero byte in them is refused, and the message names the byte offset. Data that lives only between these two ranges is not detected: the probe proves a device blank within those ranges, never across the whole namespace. The same probe is `prepare --sed-opal`'s erase guard, which reads it through the claim it already holds; a read that outlives 10 s prints `WARNING TIMEOUT device probe read exceeded 10s (used-device check)` and the probe fails closed (a slow device is never "blank").

With `--wipe` nothing is destroyed before every check that can fail has run (adr 0034 am. 14): the store already on the device is read read-only, and one mon session decides whether the OSD it belongs to may be retired. The run refuses, before the first erase, format or write, when the mon is unreachable or refuses the session, when the store belongs to another cluster, when the mon still has that OSD in service (`ceph osd destroy` retires an id), or when a requested `--id N` is still in service with another uuid. An id the mon already carries with this run's own OSD uuid (`--osd-uuid`, a resumed `prepare`'s pending record, the custody's `osd new`) passes: `prepare --wipe --sed-opal --id N` (and `--encrypt`) registers it before the store is formatted. An encrypted store is refused too: `--wipe` cannot read its identity without the key. A device without a store has nothing to identify, but it is destroyed all the same: there the requested `--id N` decides, before Format NVM, the namespace deallocate and the mkfs write. `prepare --wipe --sed-opal` runs this decision again before it claims the drive and before the first Opal state change, because a failed provisioning crypto-erases the drive; after the claim it reads the same probe ranges through the claimed handle and refuses (exit 3, nothing changed, re-run) a device that changed in between, so the pre-flight approval cannot go stale. A store of another cluster is refused here on purpose; `zap --dev SPEC --yes-destroy-all-data` repurposes such a disk deliberately (see [`zap`](#zap)).

## `zap`

`croit-flashstore-tool zap --dev SPEC --yes-destroy-all-data [--format plain|json|json-pretty]` repurposes a disk on purpose, e.g. a disk from a dissolved cluster. `prepare` and `mkfs --wipe` keep refusing a store of another cluster or of an OSD in service; `zap` is the separate escape hatch for exactly that case and never contacts the mon.

- `SPEC` takes the same forms as `prepare`/`mkfs`: `spdk:BDF[,ns=N]`, `kernel:/dev/nvmeXnY`, `file:PATH` (development builds).
- Admission first: the same exclusive claim every store command takes (kernel `O_EXCL` + flock, SPDK PCI claim). A device a running OSD or another tool holds is refused (exit 3) before anything is written. Without `--yes-destroy-all-data` it is a usage error (exit 2) that names the flag.
- `zap` never touches the Opal state. A drive whose controller reports Opal `LockingEnabled` is refused (exit 3) with a pointer to `croit-flashstore-tool sed-reset` / `sed-psid-revert`. Detection is the kernel sed-opal discovery (one read-only `IOC_OPAL_GET_STATUS` through the controller's namespace node, the same one `sed-status` uses). The SPDK tier (controller bound to `vfio-pci`/`uio_pci_generic`) and `file:` devices have no kernel namespace node, so the Opal state cannot be read there: the zap prints a WARNING that it was not checked and proceeds. Run `croit-flashstore-tool sed-status --device ...` on the kernel tier first when the drive is Opal-provisioned.
- It deallocates the whole namespace (the DSM path of `mkfs`) and then writes zeros over exactly the ranges listed above (whole LBAs, chunks of at most the controller's maximum transfer). The zero pass is what makes a following `prepare` read the device as blank regardless of what the drive returns for deallocated blocks. It verifies with the same probe: if a range is still not blank, the zap fails (exit 1) and names the first non-zero byte. Every device step has a loud `WARNING TIMEOUT <operation> exceeded <n>s (...)`.
- Output: `plain` is one summary line; `json`/`json-pretty` are `{"device": "...", "status": "zapped", "deallocated": true|false, "zeroed_bytes": N}`, where `deallocated` is `false` when the device reports no deallocate support (it was zeroed only).

## Store encryption fields (`list`, `inspect`)

`list` rows (`list --scan-devices` too) and the `superblock` object of `inspect` carry the store's at-rest encryption as its plaintext superblock head names it (no key needed):

| Field | Type | Meaning |
|---|---|---|
| `cipher` | string or `null` | Cipher name, `aes-256-xts` today. `null` for a plain store, and for a cipher id this build does not know (a mount refuses such a store). |
| `key_id` | string or `null` | Key id: 32 lowercase hex characters, the check value of the derived key. `null` for a plain store. |

Both are `null` when the store cannot be probed (the device is held by a running OSD, or holds no store). `inspect --format plain` prints the same fields in its document; a `list` plain row adds `cipher=<name> key-id=<hex>` only for an encrypted store.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | OK |
| 1 | Error or inconsistent store |
| 2 | Usage error |
| 3 | Refused: OSD running, or device held |
| 4 | Already prepared (for `prepare`) |
| 5 | Not enough free space (for `upgrade`); nothing was changed |

For the objectstore subcommand, see its own codes in [how-to/recover-pg.md](../how-to/recover-pg.md).

## Examples

```
croit-flashstore-tool fsck --id 7 --deep
croit-flashstore-tool free --id 7 --format json
croit-flashstore-tool sizes --id 7 --format json
croit-flashstore-tool expand --id 7 --format json
```

## Device lock

Every store command takes the device exclusively, through an SPDK PCI claim, a file lock, or `O_EXCL` for kernel devices. A held device returns exit 3. Stop the OSD first. A store command can still write: a mount may rewrite a differing superblock copy, and `repair` writes a checkpoint.

## Not provided

BlueStore label commands, `quick-fix`, BlueFS and RocksDB commands, and separate DB or WAL devices have no equivalent here. Identity is shown by `inspect`. Keys are stored in `<osd dir>/keyring` and managed with `ceph auth`.

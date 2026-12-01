<!-- SPDX-License-Identifier: CC-BY-SA-4.0 -->
<!-- SPDX-FileCopyrightText: 2026 croit GmbH -->
<!-- SPDX-FileContributor: Martin Verges, croit GmbH -->
# How to enable at-rest encryption (store, AES-256-XTS)

croit-flashstore-osd encrypts the store on the device with AES-256-XTS in its own device layer, on the kernel tier and the SPDK tier alike. There is no dm-crypt, no LUKS and no device-mapper; the cipher is AWS-LC's `EVP_aes_256_xts`. The mon custodies the key exactly as it does for `ceph-volume --dmcrypt`, and the OSD fetches it at start.

> **Losing the key loses the data.** The mon holds the only key that decrypts the store. Escrow it when you deploy (see [Escrow the key](#escrow-the-key-at-deploy-time)); a mon store loss without an escrow file means every encrypted OSD's data is gone.

This is the software layer. The drive's own TCG Opal self-encryption is a second, independent layer ([how to enable at-rest encryption (TCG Opal)](sed-opal-encryption.md)); an OSD may carry both.

## What is protected

- Encrypted: every data extent, all metadata (tree pages, onodes, omap runs, allocator bitmaps, shard directory, lend table, root slots) and the WAL ring.
- Not encrypted: the superblock (the two A/B copies at the start of the device). It must be readable before a key exists and holds no user data: geometry, format version, feature bits, cipher id and the non-secret key id.
- Blocks the store does not own are never written; a deallocated block's residual ciphertext is useless without the key.

Protection covers the device content: a removed drive, a copied image or a device read elsewhere yields ciphertext. While the host runs the OSD, the key is in the daemon's memory; process memory, swap and core dumps are out of scope, as they are for LUKS (the daemon disables core dumps).

## Mapping to the stock dm-crypt workflow

| Stock `ceph-volume --dmcrypt` | croit-flashstore-osd `--encrypt` |
|---|---|
| `ceph-volume lvm create --dmcrypt` creates a LUKS header + dm-crypt mapping around the OSD device | `croit-flashstore-tool prepare --encrypt` formats the store encrypted (`FEAT_ENCRYPTED`, cipher id, key id) |
| mon config-key `dm-crypt/osd/<uuid>/luks` holds the key (128 random bytes, base64) | the same config-key, written by the same `osd new` |
| cephx entity `client.osd-lockbox.<uuid>` reads the key, `lockbox.keyring` is its credential | identical |
| `ceph-volume` asks the mon for the key and opens the mapping at activate | the daemon fetches the key as the lockbox entity before it mounts the store |
| `cryptsetup luksSuspend`/`close` on shutdown | the key lives in the daemon's memory only; nothing to close |
| a lost key = lost data | identical (crypto erase = dropping the key) |

The key derivation is HKDF-SHA256 under the domain prefix `croit-flashstore-osd xts ` with labels `xts-key` (64-byte key) and `xts-key-check` (the key id). The derivation is separate from the Opal layer's, so one root secret serves both layers without any derived value coinciding.

## Prepare

```
croit-flashstore-tool prepare --dev kernel:/dev/nvme0n1 --id 7 --encrypt
```

- `--encrypt` requires `--id N`: the OSD directory (pending record + `lockbox.keyring`) exists before the mon allocates anything.
- Only OMAP engines that live inside the device are allowed: RocksDB (`--rocksdb-dir`) and SplinterDB (`--splinterdb-dir`) keep keys and values in their own files outside the encrypted device. `prepare --encrypt --omap-engine rocksdb|splinterdb` is refused (exit 3) before any database directory or device format exists, and an encrypted store that names one of them is refused at mount. Use `--omap-engine lsm` (default) or `btree`.
- It requires a cephx cluster (a bootstrap keyring): the key custody is a mon config-key, so an auth-none cluster is refused (exit 3).
- Combine it with the drive layer by adding `--sed-opal`: `prepare --dev kernel:/dev/nvme0n1 --id 7 --encrypt --sed-opal`. The marker then reads `encrypted=opal+xts`; both layers derive from the same mon key.
- Default is off: without `--encrypt` (or `--sed-opal`) the store is plain, the marker is not written and nothing changes.
- `mkfs` refuses `--encrypt` (exit 2, usage) and names `prepare --dev SPEC --id N --encrypt`: it resolves no mon custody, so it would write a plaintext store. The same refusal covers `mkfs --sed-opal`.
- `--osd-uuid U` fixes the OSD uuid; a re-run resumes the interrupted prepare and reuses the key the mon holds.

Order of operations (the custody is proven before anything is written to the device):

1. It writes `lockbox.keyring` and then the `sed-opal-pending` record to the OSD directory.
2. It takes the mon's `dmcrypt_key` if one exists, else generates one, runs `osd new` with the cephx secret, the lockbox secret and the key, then reads the key back through `client.osd-lockbox.<uuid>` in a fresh mon session and compares it byte for byte. The read-back waits for the mon to commit the entity (bounded, a `WARNING TIMEOUT lockbox read-back` line names the limit).
3. Only after the read-back proved the key does the store mkfs run, with the decoded `dmcrypt_key` as the root secret. It stores only the cipher id and the key id, never the key.
4. Last, it writes the rootfs marker (`encrypted=xts`, plus `key_check`, the non-secret Opal check value of the same key) and removes the pending record.

A read-back failure stops the prepare with exit 3 (a mon that never answered: exit 1) and no store, no marker and no device write: fix the cause and re-run, it resumes with the same uuid and key.

## Activate and start

```
systemctl start croit-flashstore-osd@7
```

At start (`croit-flashstore-osd run`), before any core mounts the store:

1. The daemon reads the OSD directory's marker. A marker without the `xts` layer (or no marker) fetches nothing; the start is exactly the plain one.
2. With the `xts` layer it reads `lockbox.keyring`, fetches `dm-crypt/osd/<uuid>/luks` as `client.osd-lockbox.<uuid>` (the same call `sed-unlock` uses) and keeps the decoded bytes as the root secret.
3. Every core then mounts through the encryption decorator; each queue gets its own cipher over the same key.

Without a mon (or with the key gone) the start fails loudly and the OSD stays down:

```
croit-flashstore-osd: store key: config-key get: no such key (ENOENT): the store of osd.7 is encrypted
(marker encrypted=xts) and is never mounted without its key, so the OSD stays down. ...
```

- Mon unreachable, key missing or lockbox credential rejected: exit 1. The fetch is retried for `flashstore_sed_unlock_wait` seconds (default 600, the boot mon budget), so an OSD host that boots before the mons comes up on its own. Restart the unit once the mons are back.
- The mon's value does not decode to a root secret: exit 3.
- A marker without the Opal layer needs no unlock: `croit-flashstore-prep@` runs `sed-unlock` for any `sed-opal` marker, and for a store-only OSD it reports `opal-not-encrypted` and does nothing (no gate, no mon, no drive ioctl).
- A wrong key (the escrow file of another OSD, or a replaced mon key) fails the store mount: `FATAL: mount core 0: mount: the store is encrypted ... wrong key: the root secret derives key id X but the store was made with key id Y`. The daemon never falls back to an unencrypted mount.

There is no key file and no `cryptsetup` step: the key exists in the mon, in the daemon's memory and (if you exported it) in the escrow file.

## Escrow the key at deploy time

The same three commands serve Opal, store-encryption and combined OSDs:

```
croit-flashstore-tool sed-key-export --id 7 --out /root/osd.7.key     # 0600, never overwritten
croit-flashstore-tool sed-key-check  --id 7 --in /root/osd.7.key      # proves the key against the store/drive
```

- `sed-key-export` writes a `croit-flashstore-sed-key/1` document: osd id and uuid, cluster fsid, config-key name, drive identity (empty for a store-only OSD), the key, its non-secret check value and a SHA-256 checksum over all fields. Mode 0600, created exclusively. The key goes to stdout only with an explicit `--stdout`.
- `sed-key-check` compares the key's check value with the marker first (a known-wrong key never reaches the device), then proves it: for a store-only OSD it derives the store key and compares its key id with the superblock's (one read-only device open); for an Opal OSD it makes one read-only Admin1 session.
- `sed-key-check` (and `sed-key-import` when it has to recreate a missing marker) takes the device from `flashstore_dev` of `[osd.N]` in the root-owned `/etc/ceph/<cluster>.conf` — the OSD data dir never names the device. Set it for a store-only OSD too (`flashstore_dev = kernel:/dev/nvme0n1`); without it the command refuses with `no flashstore_dev in [osd.N] of the conf`.
- Store the file offline, outside the cluster and outside the backup of the OSD host.

Recovery after a lost mon store or a purged config-key:

```
croit-flashstore-tool sed-key-import --id 7 --in /root/osd.7.key --name client.admin --keyring /etc/ceph/ceph.client.admin.keyring
```

It verifies the document (checksum, key check value, key format, osd id / uuid / fsid against the conf, the marker and the osdmap) and restores the custody chain: the config-key (set when absent, kept when equal, refused when different), the lockbox entity, the local `lockbox.keyring`, then proves it with a lockbox read-back. As `client.admin` it needs the mon caps to set `dm-crypt/osd/*` and add `client.osd-lockbox.*`.

If the marker is missing too, the import recreates it with the layers the OSD actually carries — the store's `FEAT_ENCRYPTED` from its plaintext superblock for the store (XTS) layer, the drive's Locking state for the Opal layer — after the key has proved itself against each of them (the store's key id, and for Opal one read-only Admin1 session on the escrowed drive). A store-only OSD needs no Opal drive. When the store's superblock cannot be read (device absent, no store on it), the import refuses loudly instead of guessing a layer.

## Replace or destroy an encrypted OSD

`--wipe` never re-creates an encrypted OSD: the store key is bound to the OSD identity and its directory, so a wiped device would hold a store its old key does not open (and the old key would still be in the mon). `prepare --wipe` on an OSD with an encryption marker is refused (exit 3) for both layers.

To destroy an encrypted OSD, drop its key — crypto erase, no block rewrite and no wipe pass:

```
ceph osd purge 7 --yes-i-really-mean-it                    # removes the OSD, its key and the lockbox entity
ceph config-key rm dm-crypt/osd/<uuid>/luks                # only if anything is left
rm -f /var/lib/ceph/osd/ceph-7/sed-opal /var/lib/ceph/osd/ceph-7/lockbox.keyring
```

Then prepare the device as a fresh OSD (`prepare --dev <spec> --id N --encrypt`, or add `--wipe` on that fresh prepare to destroy what the device still holds). An OSD with both layers needs both halves: `croit-flashstore-tool sed-reset --id N --yes-destroy-all-data` crypto-erases the Opal drive, dropping the mon key destroys the store key.

**Losing the key loses the data.** Without the mon key and an escrow file the device holds ciphertext nobody can read; the space is only recoverable by reformatting it.

## Status

```
croit-flashstore-tool list --format json
croit-flashstore-tool inspect --id 7 --format json
```

The `encrypted` field names the layers: `xts` (store only), `opal` (drive only), `opal+xts` (both), `none` (provably plain), `unknown` (a probe did not answer: never read as plain). `locked` reports the drive's Opal state and is `null` for a store-only OSD. `inspect --id 7` dumps the plaintext superblock's identity and geometry (OSD uuid, shards, size, version) and the store's `cipher` (the cipher name, `aes-256-xts`) and `key_id` (32 hex characters, the check value of the derived key) — both `null` for a plain store. `croit-flashstore-tool sed-key-check --id 7 --in FILE` proves a key against that key id. `mkfs --dev <spec>` refuses an encrypted store it cannot read without the key.

## Performance

The transform is one extra pass per block in each direction, before the device sees a write and after a read completes, plus a staging copy for write buffers that are shared. Encryption costs CPU per replicated operation. This page gives no figures; the measurements are in the repository's performance notes.

## Troubleshooting

| Message / symptom | Meaning and fix |
|---|---|
| `prepare: --encrypt requires --id N` | Add `--id N`: the OSD directory must exist before the mon allocates. |
| `prepare: refused: encrypted OSDs need a cephx cluster` | The key custody is a mon config-key; use a cephx cluster with a bootstrap keyring. |
| `prepare: ... the mon returned a different dm-crypt key ... (read-back mismatch); the drive was not touched` | Exit 3. The mon stored another value; check the lockbox entity and its caps, then re-run. |
| `prepare: refused: the device holds a store that is not encrypted ...` | `--encrypt` only formats at mkfs; pass `--wipe` to recreate, or use a fresh device. |
| `prepare: refused: --encrypt cannot be combined with the rocksdb OMAP engine ... outside the encrypted device` | Exit 3, nothing created. RocksDB/SplinterDB keep OMAP data in files outside the encrypted device; use `--omap-engine btree` or `lsm`. |
| `the store is encrypted (FEAT_ENCRYPTED) but names an OMAP engine that keeps keys and values in files outside the encrypted device` | The OSD refuses the mount and stays down. That store was made with an unsupported combination: prepare the OSD unencrypted or with `--omap-engine btree`/`lsm`. |
| `store key: ... the store of osd.N is encrypted ... so the OSD stays down` | Exit 1. Mon unreachable, key purged or credential rejected. Bring the mons back and restart, or `sed-key-import` the escrow file. |
| `FATAL: mount core 0: mount: ... wrong key: the root secret derives key id X but the store was made with key id Y` | The mon key (or the imported escrow key) is not this store's key. Restore the right one; there is no unencrypted fallback. |
| `the store names cipher id N and this build knows only AES-256-XTS` | The store was made by a build with another cipher; use that build. |
| `the store is not encrypted (no FEAT_ENCRYPTED)` with a key | A key was handed to a plain store (a stale marker). Re-prepare the OSD dir or remove its marker. |
| `sed-key-check: the ... key derives store key id X, the store was made with Y: wrong key` | Exit 3. The escrow file belongs to another OSD or predates a re-prepare. |
| `no flashstore_dev in [osd.N] of the conf: cannot resolve the device to unlock` | Exit 3. `sed-key-check` / `sed-key-import` read the device from the root-owned conf. Set `flashstore_dev = kernel:/dev/nvme0n1` (or `spdk:<PCI>`) in `[osd.N]` of `/etc/ceph/<cluster>.conf`. |
| `sed-key-import: ... osd id / uuid / fsid mismatch` | Exit 3. The document belongs to another OSD or cluster; nothing was changed. |

Exit codes: the full table is in [the exit-code reference](../reference/exit-codes.md).

## Related

- [How to prepare and activate an OSD](prepare-and-activate.md)
- [How to enable at-rest encryption (TCG Opal)](sed-opal-encryption.md)
- [How to secure the OSD](security.md)
- [Reference: exit codes](../reference/exit-codes.md)

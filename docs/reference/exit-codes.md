# Reference: exit codes

| Program | Code | Meaning | Restart policy |
|---|---|---|---|
| `croit-flashstore-osd run` | 0 | Clean stop, or the id was purged or re-created | Do not restart |
| `croit-flashstore-osd run` | 1 | Runtime error | Restart |
| `croit-flashstore-osd run` | 2 | Usage error | Do not restart |
| `croit-flashstore-osd run` | 3 | Refused by policy: `require_osd_release` outside the supported window, bad configuration, or failed precondition | Do not restart hot |
| `croit-flashstore-osd run` | 65 | Store damaged (permanent): the store mount found damage a restart cannot cure — a lost WAL (acked transactions unreadable), an unrecovered media read, a tag or deallocated-block error on stored data, or corrupt on-disk metadata (tree page or structure checksum/validation). The one-line message starts `FATAL STORE DAMAGED (permanent):`, names cause, place and shard/lsn, and how to recover: the data comes back from the other copies once the OSD is out, then redeploy it on a healthy device (`croit-flashstore-tool prepare --dev SPEC --id N`, `--wipe` when that device still carries an old store); a lost WAL also names `croit-flashstore-osd run --accept-wal-loss` (DATA LOSS) | Do not restart |
| `croit-flashstore-osd run` | 78 | Store format: an offline upgrade step is needed or was interrupted (the message names the `croit-flashstore-tool upgrade` command), or a newer build wrote the store (no downgrade) | Do not restart |
| `croit-flashstore-osd run` | 134, 137 | Killed or crashed | Restart |
| `croit-flashstore-osd --check` | 0 | No FAIL (WARN passes) | - |
| `croit-flashstore-osd --check` | 1 | At least one FAIL | - |
| `croit-flashstore-osd --check` | 2 | Usage error | - |
| `croit-flashstore-tool` | 0 | OK | - |
| `croit-flashstore-tool` | 1 | Error or inconsistent store | - |
| `croit-flashstore-tool` | 2 | Usage error | - |
| `croit-flashstore-tool` | 3 | Refused (a `refused: <why>` precondition of `prepare`/`mkfs`, or a `--wipe`/`sed-*` pre-flight refused): the OSD is running or the device is held, the device is not empty or holds another OSD's or cluster's store, a namespace format a store cannot use, the mon still has the OSD in service, the drive serial does not match, a sibling namespace is in use. `prepare --wipe`/`mkfs --wipe` refuse before anything is erased, formatted or written | - |
| `croit-flashstore-tool` | 4 | Already prepared (`prepare` rerun) | - |
| `croit-flashstore-tool activate` | 78 | Store format (EX_CONFIG): an offline upgrade step is needed or was interrupted (the message names `croit-flashstore-tool upgrade --dev`), or a newer build wrote the store (no downgrade). Refused before the daemon starts; same code and meaning as `croit-flashstore-osd run` | Do not restart |
| `croit-flashstore-tool asok` | 124 | A timeout fired: socket connect, or the reply wait bounded by `--timeout <s>` (a `WARNING TIMEOUT` line names it) | - |
| `croit-flashstore-tool upgrade` | 5 | A shard lacks the free space for the upgrade; nothing was changed | - |
| `croit-flashstore-tool host-tune` | 0 | OK (a dry run is OK) | - |
| `croit-flashstore-tool host-tune` | 1 | A command failed, a re-checked item is still not ok, or a `--revert` refused a recorded undo (another boot / another IRQ owner device / a schema-1 state file) | - |
| `croit-flashstore-tool host-tune` | 2 | Usage error | - |
| `croit-flashstore-tool host-tune` | 3 | `--apply` or `--revert` without root | - |
| `croit-flashstore-tool objectstore` | 10 | Pool of the imported PG no longer exists | - |
| `croit-flashstore-tool objectstore` | 12 | Pool split or merged since export; child or merge target already exists | - |
| `croit-rbd migration recover` | 0 | Recovered, including the cleanup of an already finished commit | - |
| `croit-rbd migration recover` | 1 | Refused or failed at run time; the errno is in the report and nothing was written | - |
| `croit-rbd migration recover` | 2 | Usage error | - |
| `croit-rbd migration recover` | 3 | No flag given: the state was reported, nothing was written | - |
| `cephfs-fuse` | 0 | OK (`version`, `status`, or a mount that ended cleanly) | - |
| `cephfs-fuse` | 1 | Configuration, backend or mount error. Backend `direct`: rustycephfs client-to-BE metadata path, data I/O straight to the data pool; a daemon that does not serve direct clients falls back to the frontend rank session | Restart |
| `cephfs-fuse` | 2 | Usage error | - |
| `cephfs-fuse` | 4 | SIGTERM/SIGINT ended the client, but buffered data or file sizes were not flushed, or the session was not closed, within the termination budget (two `operation_timeout`s, 60 s by default); a `WARNING TIMEOUT cephfs-fuse termination` or buffer-flush line names the wait | - |
| `croit-flashstore-tool sed-lock` | 0 | OK: the global range is locked (`"changed": false` when it already was) | - |
| `croit-flashstore-tool sed-lock` | 1 | Mon unreachable past `flashstore_sed_unlock_wait`, protocol error (the drive does not report the range locked), I/O | Restart once the mons are reachable |
| `croit-flashstore-tool sed-lock` | 2 | Usage error (missing or non-integer `--id`) | - |
| `croit-flashstore-tool sed-lock` | 3 | Refused: the OSD is running (its admin socket answers), the feature gate is closed, the OSD dir has no marker, foreign or mismatched drive, key does not match the marker, PIN rejected, drive locked out | - |
| `croit-flashstore-tool sed-*` | 0 | OK (`sed-unlock`: also when the drive is provably not encrypted: no marker, LockingEnabled clear) | - |
| `croit-flashstore-tool sed-*` | 1 | Runtime or transient error (mon unreachable, I/O, ioctl failure). `sed-unlock` exits 1 without touching the drive when the mon stays unreachable past `flashstore_sed_unlock_wait`; `croit-flashstore-prep@` then fails with exit 1 | Restart once the mons are reachable |
| `croit-flashstore-tool sed-*` | 3 | Refused: drive not in factory state, a provisioning step failed and the drive was reverted (or the revert failed), a partly provisioned drive that needs `sed-reset`, foreign or mismatched drive, a key that does not match the OSD marker, mon custody mismatch (key not stored or read back differently), PIN rejected, drive locked out (try limit exhausted), escrow file mismatch (checksum, osd id, uuid or fsid), missing `--yes-destroy-all-data`, the controller is not on the `nvme` driver, the controller has several active namespaces and none is named, another user holds any active namespace of the controller, or `--serial` differs from the drive's serial | - |
| `croit-flashstore-tool prepare --encrypt` | 0 | OK: the store is formatted encrypted, the custody (`osd new` + lockbox read-back) was proven first | - |
| `croit-flashstore-tool prepare --encrypt` | 3 | Refused: no `--id N`, no cephx cluster (no bootstrap keyring), the mon's key does not decode to a root secret, the custody read-back returned another value or no key (the whole commit budget was waited out), `--wipe` on an OSD that carries an encryption marker, the `--wipe` pre-flight refused, or the device holds a plain store | - |
| `croit-flashstore-tool prepare --encrypt` | 1 | Runtime: a mon that never answered the read-back (re-run resumes), I/O, mkfs failure | - |
| `croit-flashstore-tool zap` | 1 | A device step failed, or the probe ranges are still not blank after the erase (the message names the first non-zero byte) | - |
| `croit-flashstore-tool zap` | 2 | Usage error: `--yes-destroy-all-data` missing (the message names the flag) | - |
| `croit-flashstore-tool zap` | 3 | Refused: the device is held by a running OSD or another tool, or the drive reports Opal locking enabled (`sed-reset`/`sed-psid-revert` own the Opal state; `zap` never touches it) | - |
| `croit-flashstore-osd run` (store encryption) | 1 | The store key could not be fetched (mon unreachable past `flashstore_sed_unlock_wait`, no `dm-crypt/osd/<uuid>/luks`, or the lockbox credential rejected) — the OSD stays down and never mounts unencrypted | Restart once the mon and the key are back |
| `croit-flashstore-osd run` (store encryption) | 3 | The mon's `dm-crypt/osd/<uuid>/luks` does not decode to a root secret (base64, at least 32 bytes), or the store mount refuses the key (`wrong key: the root secret derives key id X but the store was made with key id Y`), or the device refuses an access (`sct 2 sc 0x86` access denied: a locked range / a key that was not unlocked) | Do not restart |
| `croit-flashstore-tool sed-key-check` (store encryption) | 3 | Refused: the key check value differs from the OSD marker, the store's key id differs from the key's derivation, or the store is not encrypted | - |

## Systemd

The unit sets `RestartPreventExitStatus=2 3 65 78` and `Restart=on-failure`. A refusal (3), permanent store damage (65) and a store-format gate (78) stay failed and do not loop. Crashes restart, subject to a start limit of 3 in 30 minutes.

## Containers

Container mode of `croit-flashstore-osd@N` keeps the unit's policy above: the container's exit code is the daemon's. The container runner exits 3 before podman starts when its configuration is incomplete or a second runner of the OSD id is possible (no `IMAGE`, image not pulled, no store device, legacy `croit-flashstore-ctr@N` active or enabled); see [how-to/run-in-containers.md](../how-to/run-in-containers.md#when-the-start-fails).

Without systemd, `--restart unless-stopped` loops on 0 and 3. Set `FLASHSTORE_HOLD_EXIT="0 2 3 65 78"` (runner variable `HOLD`) so the entry parks the container instead of exiting. Stop it with `docker stop`; a stop request never parks.

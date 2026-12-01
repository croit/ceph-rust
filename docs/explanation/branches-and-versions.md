# Explanation: branches and versions

This snapshot targets Ceph v21.2.0 (Umbrella). Run `ceph versions` to see the release of each daemon. Use this snapshot with a cluster running the pinned release.

## How to confirm the release of a build

The release a build targets is compiled in. Two checks show it:

- `croit-flashstore-osd --version` prints a line with the Ceph version and codename it was built for, for example `croit-flashstore-osd 21.2.0 umbrella (build ...)`.
- The file `services/osd/osd/src/version.rs` on the branch sets `CEPH_VERSION_SHORT` and `CEPH_RELEASE`.

Related: [reference/exit-codes.md](../reference/exit-codes.md), [explanation/network-tiers.md](network-tiers.md).

#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-3.0-only
# SPDX-FileCopyrightText: 2026 croit GmbH
# SPDX-FileContributor: Martin Verges, croit GmbH
# Root conf snapshot of container mode (adr 0760): container.conf's first ExecStartPre ("+", root, on the host) runs
#   croit-flashstore-conf-snapshot ID
# and copies /etc/ceph/$CLUSTER.conf to /run/croit-flashstore-ID/ceph.conf with mode 0640 (never world-readable), the file
# the runner mounts read-only at /etc/ceph/$CLUSTER.conf (the source may be unreadable for the daemon: on Proxmox it is a
# symlink into /etc/pve, root:www-data 0640). Owner and group are the daemon's run identity as the runner resolves it
# (`croit-flashstore-container identity ID`, the same code path as its --user/FLASHSTORE_RUN_AS); this helper defines no
# identity rule of its own, and an identity the runner refuses (exit 3) fails the start before anything is installed.
set -euo pipefail
die() { echo "croit-flashstore-conf-snapshot: $*" >&2; exit 3; }
id=${1:-}
case $id in '' | *[!0-9]*) die "usage: croit-flashstore-conf-snapshot OSD_ID (got: ${id:-no id})" ;; esac
CLUSTER=${CLUSTER:-ceph}
export CLUSTER
# The runner is installed next to this helper (/usr/libexec/croit-flashstore-osd/, scripts/package.sh), so it is the sibling
# of this script; the tests lay both out the same way in a temp dir.
runner=$(dirname "$0")/croit-flashstore-container
[ -x "$runner" ] || die "no runner $runner (both are installed in /usr/libexec/croit-flashstore-osd/)"
identity=$("$runner" identity "$id") || exit $?
case $identity in ?*:?*) ;; *) die "identity '$identity' is not uid:gid" ;; esac
uid=${identity%%:*}
gid=${identity##*:}
install -m 0640 -o "$uid" -g "$gid" "/etc/ceph/$CLUSTER.conf" "/run/croit-flashstore-$id/ceph.conf"

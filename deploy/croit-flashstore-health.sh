#!/usr/bin/env bash
# SPDX-License-Identifier: LGPL-3.0-only
# SPDX-FileCopyrightText: 2026 croit GmbH
# SPDX-FileContributor: Martin Verges, croit GmbH
# croit-flashstore-health MODE ARGS: the only command the croit-flashstore-osd user (ceph) may run as root
# (/etc/sudoers.d/croit-flashstore-smartctl, adr 0056 am. 2). It validates every argument itself, so the sudoers rule
# carries no argument patterns (sudo-rs, Ubuntu 26.04, rejects wildcards inside an argument) and runs the classic SMART
# probe for the daemon:
#   smartctl DEV                  -> /usr/sbin/smartctl -x --json=o DEV
#   nvme-smart-log-add VENDOR DEV -> /usr/sbin/nvme VENDOR smart-log-add --json DEV
# DEV is a kernel block or char device (/dev/nvme<C>[n<N>] or /dev/sd<a..>) that exists as such; VENDOR is the udev
# vendor word of the drive as the daemon derives it (lowercase alphanumerics, the spelling of the nvme-cli plugins).
# Anything else is refused with exit 2; the tools run without an inherited environment and their exit status is passed on.
set -euo pipefail
dev_re='^/dev/(nvme[0-9]+(n[0-9]+)?|sd[a-z]+)$'
# nvme-cli vendor plugins that provide smart-log-add; anything else is refused (a free word could name a builtin
# subcommand such as format). Exact words only: a root helper accepts exactly its contract.
usage() { echo "croit-flashstore-health: usage: smartctl DEV | nvme-smart-log-add VENDOR DEV (got: $*)" >&2; exit 2; }
# DEV must be an existing block or char device: nothing else is opened as root here
is_device() { [ -b "$1" ] || [ -c "$1" ]; }
[ $# -ge 1 ] || usage "no mode"
mode=$1
shift
case $mode in
  smartctl)
    [ $# -eq 1 ] || usage "smartctl needs 1 argument, got $#"
    dev=$1 ;;
  nvme-smart-log-add)
    [ $# -eq 2 ] || usage "nvme-smart-log-add needs 2 arguments, got $#"
    vendor=$1
    dev=$2
    case $vendor in
      intel|solidigm|micron|memblaze|sfx|ymtc|shannon|dera|wdc|seagate|toshiba) ;;
      *) usage "VENDOR '$vendor' is not a known nvme-cli smart-log-add plugin" ;;
    esac ;;
  *) usage "unknown mode '$mode'" ;;
esac
[[ $dev =~ $dev_re ]] || usage "DEV '$dev' is not /dev/nvme<C>[n<N>] or /dev/sd<a..>"
is_device "$dev" || usage "DEV '$dev' is not a block or char device"
if [ "$mode" = smartctl ]; then
  exec env -i PATH=/usr/sbin:/usr/bin /usr/sbin/smartctl -x --json=o "$dev"
fi
exec env -i PATH=/usr/sbin:/usr/bin /usr/sbin/nvme "$vendor" smart-log-add --json "$dev"

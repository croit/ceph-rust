// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! Network: physical NICs, RSS, IRQ placement, offloads, VF hygiene.
use crate::action::{Action, Cmp, Step};
use crate::fs::{Fs, fmt_cpulist, parse_cpulist};
use crate::{Check, Facts, Section, Status};
use std::time::Duration;

// ethtool offload get commands (`<linux/ethtool.h>`; the libc crate does not export them).
const GRXCSUM: u32 = 0x14;
const GTXCSUM: u32 = 0x16;
const GTSO: u32 = 0x1e;
const GGRO: u32 = 0x2b;

/// Spacing of the two `rx_discards_phy` samples in the `hwcheck` command (adr 0166 am. 2): a counter that grows between
/// them is dropping now, not only at some point in the interface's lifetime. Every interface of the host is sampled once
/// before and once after this one interval, so a report waits it once, not once per port.
pub(crate) const DROP_SAMPLE_INTERVAL: Duration = Duration::from_secs(3);

/// Lifetime `rx_discards_phy / rx_packets` ratio above which the OSD startup warns: 1/10 000 = 0.01 %. A dropped packet
/// costs a TCP retransmit timeout, so a small share is already costly at incast rates.
const DROP_RATIO_DEN: u64 = 10_000;

/// Longest minimum TCP retransmit timeout the host may have (`net.ipv4.tcp_rto_min_us`, microseconds, kernel >= 6.11).
/// A longer one turns a single dropped packet under incast into a long client stall.
const TCP_RTO_MIN_US: u64 = 5000;

/// Smallest MTU the cluster network should carry: jumbo frames move the same bytes in fewer packets (every tier).
const JUMBO_MTU: u32 = 9000;

/// One `SIOCETHTOOL` ioctl on `ifname` with `buf` as the ethtool command block (first u32 = command). True = success.
#[cfg(target_os = "linux")]
fn ethtool_ioctl(ifname: &str, buf: &mut [u32]) -> bool {
    const SIOCETHTOOL: u64 = 0x8946;
    #[repr(C)]
    struct Ifreq {
        name: [u8; 16],
        data: [u8; 24],
    }
    // SAFETY: plain datagram socket for SIOCETHTOOL get ioctls; fd closed below; ifreq and `buf` outlive the call, and
    // every caller sizes `buf` for the command's reply (the kernel writes at most the counts the caller put in it).
    unsafe {
        let fd = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        if fd < 0 {
            return false;
        }
        let mut r = Ifreq {
            name: [0; 16],
            data: [0; 24],
        };
        let n = ifname.len().min(15);
        r.name[..n].copy_from_slice(&ifname.as_bytes()[..n]);
        let p = buf.as_mut_ptr() as usize;
        r.data[..size_of::<usize>()].copy_from_slice(&p.to_ne_bytes());
        let rc = libc::ioctl(fd, SIOCETHTOOL as _, &mut r as *mut Ifreq);
        libc::close(fd);
        rc == 0
    }
}

#[cfg(target_os = "linux")]
fn ethtool_get(ifname: &str, cmd: u32) -> Option<bool> {
    let mut v = [cmd, 0];
    ethtool_ioctl(ifname, &mut v).then_some(v[1] != 0)
}

/// Active state of the netdev feature `name` (e.g. `rx-gro-hw`): ETHTOOL_GSSET_INFO + ETHTOOL_GSTRINGS (ETH_SS_FEATURES)
/// give its bit, ETHTOOL_GFEATURES the active word (the legacy per-offload gets have no command for it).
#[cfg(target_os = "linux")]
fn ethtool_feature(ifname: &str, name: &str) -> Option<bool> {
    const SSET_INFO: u32 = 0x37;
    const GSTRINGS: u32 = 0x1b;
    const GFEATURES: u32 = 0x3a;
    const SS_FEATURES: u32 = 4;
    // ethtool_sset_info: cmd, reserved, u64 sset_mask, data[1]
    let mut si = [SSET_INFO, 0, 0, 0, 0];
    let mask = (1u64 << SS_FEATURES).to_ne_bytes();
    si[2] = u32::from_ne_bytes(mask[..4].try_into().ok()?);
    si[3] = u32::from_ne_bytes(mask[4..].try_into().ok()?);
    if !ethtool_ioctl(ifname, &mut si) || (si[2] | si[3]) == 0 {
        return None;
    }
    let n = si[4] as usize;
    // ethtool_gstrings: cmd, string_set, len, then len x 32-byte names
    let mut gs = vec![0u32; 3 + n * 8];
    gs[..3].copy_from_slice(&[GSTRINGS, SS_FEATURES, n as u32]);
    if !ethtool_ioctl(ifname, &mut gs) {
        return None;
    }
    let names: Vec<u8> = gs[3..].iter().flat_map(|w| w.to_ne_bytes()).collect();
    let bit = names
        .chunks(32)
        .position(|s| s.split(|&b| b == 0).next() == Some(name.as_bytes()))?;
    // ethtool_gfeatures: cmd, size, size x {available, requested, active, never_changed}
    let blocks = n.div_ceil(32);
    let mut gf = vec![0u32; 2 + 4 * blocks];
    gf[..2].copy_from_slice(&[GFEATURES, blocks as u32]);
    if !ethtool_ioctl(ifname, &mut gf) {
        return None;
    }
    Some((gf[2 + 4 * (bit / 32) + 2] >> (bit % 32)) & 1 != 0)
}

/// ETHTOOL_GRINGPARAM: `(rx max, rx pending, tx max, tx pending)`.
#[cfg(target_os = "linux")]
fn ethtool_rings(ifname: &str) -> Option<(u32, u32, u32, u32)> {
    const RINGPARAM: u32 = 0x10;
    // ethtool_ringparam: cmd, rx_max, rx_mini_max, rx_jumbo_max, tx_max, rx, rx_mini, rx_jumbo, tx
    let mut v = [RINGPARAM, 0, 0, 0, 0, 0, 0, 0, 0];
    ethtool_ioctl(ifname, &mut v).then_some((v[1], v[5], v[4], v[8]))
}

/// Ring verdict from `(rx max, rx cur, tx max, tx cur)`: None = not reported (no max), Some(true) = both rings at max.
fn rings_at_max((rx_max, rx, tx_max, tx): (u32, u32, u32, u32)) -> Option<bool> {
    if rx_max == 0 && tx_max == 0 {
        return None;
    }
    Some(rx >= rx_max && tx >= tx_max)
}

/// Per-driver NIC statistics of `ifname`: `(names, values)`, parallel and in kernel order (ETHTOOL_GSSET_INFO
/// ETH_SS_STATS -> ETHTOOL_GSTRINGS -> ETHTOOL_GSTATS). None = the NIC reports no string-set statistics.
#[cfg(target_os = "linux")]
fn ethtool_stats(ifname: &str) -> Option<(Vec<String>, Vec<u64>)> {
    const SSET_INFO: u32 = 0x37;
    const GSTRINGS: u32 = 0x1b;
    const GSTATS: u32 = 0x1d;
    // ETH_SS_STATS is 1; 0 is ETH_SS_TEST (4 self-test names), which made the buffers below 40 bytes while GSTATS wrote every counter
    const SS_STATS: u32 = 1;
    // ethtool_sset_info: cmd, reserved, u64 sset_mask, data[1]
    let mut si = [SSET_INFO, 0, 0, 0, 0];
    let mask = (1u64 << SS_STATS).to_ne_bytes();
    si[2] = u32::from_ne_bytes(mask[..4].try_into().ok()?);
    si[3] = u32::from_ne_bytes(mask[4..].try_into().ok()?);
    if !ethtool_ioctl(ifname, &mut si) || (si[2] | si[3]) == 0 {
        return None;
    }
    let n = si[4] as usize;
    // ethtool_gstrings: cmd, string_set, len, then len x 32-byte names
    let mut gs = vec![0u32; 3 + n * 8];
    gs[..3].copy_from_slice(&[GSTRINGS, SS_STATS, n as u32]);
    if !ethtool_ioctl(ifname, &mut gs) {
        return None;
    }
    let raw: Vec<u8> = gs[3..].iter().flat_map(|w| w.to_ne_bytes()).collect();
    let names: Vec<String> = raw
        .chunks(32)
        .map(|s| String::from_utf8_lossy(s.split(|&b| b == 0).next().unwrap_or(&[])).into_owned())
        .collect();
    // ethtool_stats: cmd, n_stats, then n u64 counters (8-byte header, so 2 + 2n u32 words)
    let mut st = vec![0u32; 2 + 2 * n];
    st[..2].copy_from_slice(&[GSTATS, n as u32]);
    if !ethtool_ioctl(ifname, &mut st) {
        return None;
    }
    let values = (0..n).map(|i| word_u64(&st[2..], i)).collect();
    Some((names, values))
}

/// The `i`-th u64 of a word buffer the kernel filled with native-order u64s.
#[cfg(target_os = "linux")]
fn word_u64(v: &[u32], i: usize) -> u64 {
    let (a, b) = (v[2 * i].to_ne_bytes(), v[2 * i + 1].to_ne_bytes());
    u64::from_ne_bytes([a[0], a[1], a[2], a[3], b[0], b[1], b[2], b[3]])
}

/// Value of the statistic `name` in parallel `names`/`values` (ETHTOOL_GSTATS layout).
fn stat_value(names: &[String], values: &[u64], name: &str) -> Option<u64> {
    let i = names.iter().position(|s| s == name)?;
    values.get(i).copied()
}

/// NIC counters behind the drop and pause checks (adr 0166 am. 2); None per field = not reported (another driver's
/// counter names, or a NIC without string-set statistics).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct NicCounters {
    /// `rx_discards_phy` (mlx5): packets dropped in the receive path.
    discards: Option<u64>,
    /// `rx_pause_ctrl_phy` (mlx5): 802.3x pause frames received from the link partner.
    rx_pause: Option<u64>,
    /// `tx_pause_ctrl_phy` (mlx5): pause frames sent to the link partner.
    tx_pause: Option<u64>,
    /// Per-priority PFC pause `(rx, tx)` of priorities 0..7 (`rx_prio<N>_pause`, mlx5); None = that priority is not reported.
    pfc: [Option<(u64, u64)>; 8],
}

/// [`NicCounters`] of `ifname`.
fn nic_counters(ifname: &str) -> NicCounters {
    let Some((names, values)) = ethtool_stats(ifname) else {
        return NicCounters::default();
    };
    NicCounters {
        discards: stat_value(&names, &values, "rx_discards_phy"),
        rx_pause: stat_value(&names, &values, "rx_pause_ctrl_phy"),
        tx_pause: stat_value(&names, &values, "tx_pause_ctrl_phy"),
        pfc: pfc_pause(&names, &values),
    }
}

/// Which `rx_discards_phy` read a report takes (adr 0166 am. 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum SampleMode {
    /// Two samples [`DROP_SAMPLE_INTERVAL`] apart, the interfaces of the host sampled together (`hwcheck` command): a
    /// growing counter warns.
    Growth,
    /// One sample per interface, no wait (OSD startup, a caller inside a barrier window): the lifetime ratio warns.
    Lifetime,
}

/// The `rx_discards_phy` sample a drop verdict is based on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DropSample {
    /// Second of two samples [`DROP_SAMPLE_INTERVAL`] apart (one interval for all interfaces of the host), with the first one.
    Growth { prev: Option<u64> },
    /// Single sample with the interface's `rx_packets`.
    Lifetime { rx_packets: Option<u64> },
}

/// Drop verdict: `Some(true)` = WARN, `Some(false)` = OK, `None` = cannot judge (counter unreadable).
pub(crate) fn drops_verdict(cur: u64, sample: DropSample) -> Option<bool> {
    if cur == 0 {
        return Some(false);
    }
    match sample {
        DropSample::Growth { prev } => Some(cur > prev?),
        DropSample::Lifetime { rx_packets } => {
            Some(u128::from(cur) * u128::from(DROP_RATIO_DEN) > u128::from(rx_packets?))
        }
    }
}

/// Pause verdict: the NIC sends pause frames but the link partner never sends any -> flow control is one-sided.
fn pause_asym(tx: u64, rx: u64) -> bool {
    tx > 0 && rx == 0
}

/// The fix hint both checks share (a switch config change, not mechanical: no `act()`).
fn flow_control_fix(n: &str, detail: &str) -> String {
    format!(
        "{n}: {detail} -> enable flow control (802.3x pause) or PFC/ECN on the switch ports; check `ethtool -a {n}` and the switch config; the OSD never changes it"
    )
}

/// `<n> NIC RX drops (incast)` (adr 0166 am. 2): `rx_discards_phy` counts packets the NIC dropped for lack of a receive
/// buffer. N/A when the NIC does not report the counter.
pub(crate) fn drops_check(n: &str, discards: Option<u64>, sample: DropSample) -> Check {
    let c = Check::new(
        format!("net.{n}.nic_drops"),
        format!("{n} NIC RX drops (incast)"),
    )
    .why(format!(
        "{n} rx_discards_phy: packet drops under incast -> TCP retransmit timeouts, 200 ms - 1 s client latency spikes"
    ))
    .w(6);
    let Some(cur) = discards else {
        return c
            .val("rx_discards_phy not reported (NIC without per-driver statistics)")
            .na();
    };
    let detail = match sample {
        DropSample::Growth { prev: Some(p) } => format!(
            "rx_discards_phy {p} -> {cur} (+{} in {} s)",
            cur.saturating_sub(p),
            DROP_SAMPLE_INTERVAL.as_secs()
        ),
        DropSample::Growth { prev: None } => {
            format!("rx_discards_phy {cur} (first sample not readable)")
        }
        DropSample::Lifetime {
            rx_packets: Some(p),
        } => format!(
            "rx_discards_phy {cur}, {:.4} % of {p} rx_packets",
            cur as f64 * 100.0 / p.max(1) as f64
        ),
        DropSample::Lifetime { rx_packets: None } => {
            format!("rx_discards_phy {cur}, rx_packets not readable")
        }
    };
    let chk = c.val(detail.clone());
    match drops_verdict(cur, sample) {
        Some(true) => chk.warn().fix(flow_control_fix(n, &detail)),
        Some(false) => chk.ok(),
        None => chk.na(),
    }
}

/// `<n> pause frames (802.3x)` (adr 0166 am. 2): the interface sends pause frames but receives none, so the link
/// partner ignores flow control and incast still drops. N/A when the counters are not reported.
pub(crate) fn pause_check(n: &str, c: NicCounters) -> Check {
    let ck = Check::new(
        format!("net.{n}.pause_asym"),
        format!("{n} pause frames (802.3x)"),
    )
    .why(format!(
        "{n} tx_pause_ctrl_phy without rx_pause_ctrl_phy: flow control is not effective; packet drops under incast -> TCP retransmit timeouts, 200 ms - 1 s client latency spikes"
    ))
    .w(5);
    let (Some(tx), Some(rx)) = (c.tx_pause, c.rx_pause) else {
        return ck
            .val("pause counters not reported (NIC without per-driver statistics)")
            .na();
    };
    let detail = format!("tx_pause_ctrl_phy {tx}, rx_pause_ctrl_phy {rx}");
    let chk = ck.val(detail.clone());
    if pause_asym(tx, rx) {
        chk.warn().fix(flow_control_fix(
            n,
            &format!("{detail} (the link partner never sends pause)"),
        ))
    } else {
        chk.ok()
    }
}

/// ECN counters `(InCEPkts, InECT0Pkts, InECT1Pkts)` of the `IpExt` section of `/proc/net/netstat`; None = absent.
fn ip_ext_ecn(text: &str) -> Option<(u64, u64, u64)> {
    let mut it = text.split("IpExt:").skip(1).map(str::split_whitespace);
    let h: Vec<&str> = it.next()?.collect();
    let v: Vec<u64> = it.next()?.map(|s| s.parse().ok()).collect::<Option<_>>()?;
    let i = |n: &str| v.get(h.iter().position(|s| *s == n)?).copied();
    Some((i("InCEPkts")?, i("InECT0Pkts")?, i("InECT1Pkts")?))
}

/// `InCEPkts` (CE marks received) of the host; None = not readable.
fn ecn_ce(fs: &Fs) -> Option<u64> {
    ip_ext_ecn(&fs.read("proc/net/netstat")?).map(|(ce, _, _)| ce)
}

/// `net.ecn` (host level, info): `net.ipv4.tcp_ecn` (0 off, 1 on, 2 on for incoming only) and the ECN counters.
fn ecn_check(fs: &Fs) -> Check {
    let c = Check::new("net.ecn", "host TCP ECN").w(1).why("ECN marks congestion instead of dropping; tcp_ecn 0 = off, 1 = on, 2 = on for incoming only; CE marks feed the flow-control verdict");
    let n = fs.read("proc/net/netstat").and_then(|t| ip_ext_ecn(&t));
    let (Some(m), Some((ce, a, b))) = (fs.read("proc/sys/net/ipv4/tcp_ecn"), n) else {
        return c.val("tcp_ecn / IpExt ECN counters not readable").na();
    };
    c.val(format!(
        "tcp_ecn {m}, InCEPkts {ce}, InECT0Pkts {a}, InECT1Pkts {b}"
    ))
    .ok()
}

/// `net.tcp_rto_min` (host level, adr 0166 am. 3): `net.ipv4.tcp_rto_min_us` above [`TCP_RTO_MIN_US`] WARNs, at or
/// below it is OK. The fix is the plain sysctl step (persisted by `--emit-persist`); the OSD never changes it. An absent
/// knob (a kernel without it) emits no check, like the other optional sysctls.
pub(crate) fn rto_min_check(fs: &Fs) -> Option<Check> {
    let us = fs.num("proc/sys/net/ipv4/tcp_rto_min_us")?;
    let c = Check::new("net.tcp_rto_min", "host TCP minimum RTO (tcp_rto_min_us)")
        .why("can reduce tail latency under packet loss")
        .w(5);
    Some(if us > TCP_RTO_MIN_US {
        c.val(format!("{us} (want <= {TCP_RTO_MIN_US})"))
            .warn()
            .act(
                Action::new(vec![Step::Sysctl {
                    key: "net.ipv4.tcp_rto_min_us".into(),
                    want: TCP_RTO_MIN_US.to_string(),
                    cmp: Cmp::AtMost,
                }])
                .note("persist: croit-flashstore-tool host-tune --emit-persist"),
            )
    } else {
        c.val(us.to_string()).ok()
    })
}

/// Per-priority PFC pause `(rx, tx)` of priorities 0..7 (`rx_prio<N>_pause`/`tx_prio<N>_pause`, mlx5); None = not reported.
fn pfc_pause(names: &[String], values: &[u64]) -> [Option<(u64, u64)>; 8] {
    std::array::from_fn(|p| {
        let rx = stat_value(names, values, &format!("rx_prio{p}_pause"));
        let tx = stat_value(names, values, &format!("tx_prio{p}_pause"));
        (rx.is_some() || tx.is_some()).then(|| (rx.unwrap_or(0), tx.unwrap_or(0)))
    })
}

/// `Some(true)` = WARN, `Some(false)` = OK, `None` = unjudgeable (pause/CE unreadable: unknown, never evidence).
fn flow_verdict(drops: bool, pause: Option<u64>, pfc: bool, ce: Option<u64>) -> Option<bool> {
    if !drops {
        return Some(false);
    }
    Some(pause? == 0 && !pfc && ce? == 0)
}

/// `<n> flow control (inferred from host counters)` (adr 0166 am. 2): drop + pause + ECN summary, never a switch reading.
fn flow_control_check(n: &str, drops: &Check, c: NicCounters, ce: Option<u64>) -> Check {
    let (mut rx_pfc, mut seen) = (false, Vec::new());
    for (p, x) in c.pfc.iter().enumerate() {
        if let Some((rx, tx)) = *x {
            rx_pfc |= rx > 0;
            if rx > 0 || tx > 0 {
                seen.push(format!("prio {p}: rx {rx} tx {tx}"));
            }
        }
    }
    let pfc = match (c.pfc.iter().any(Option::is_some), seen.is_empty()) {
        (true, false) => seen.join(", "),
        (true, true) => "0 (prio none)".into(),
        (false, _) => "not reported".into(),
    };
    let u = |v: Option<u64>| v.map_or("unknown".to_string(), |x| x.to_string());
    let (d, rp, ces) = (&drops.value, u(c.rx_pause), u(ce));
    let val = format!("{d}; rx_pause {rp}; rx PFC {pfc}; CE {ces}");
    let ck = Check::new(
        format!("net.{n}.flow_control"),
        format!("{n} flow control (inferred from host counters)"),
    )
    .val(val)
    .why("flow-control signals the host sees: RX drops, received pause frames and CE marks")
    .w(5);
    let warn = "switch flow control appears inactive: RX drops under incast with no pause frames received and no ECN marks; this is an inference from host counters, not a switch reading";
    let fix = format!(
        "enable flow control receive (802.3x) or PFC on the switch ports of {n}, or ECN marking on the switch; verify on the switch - the host can only infer it"
    );
    match flow_verdict(drops.status == Status::Warn, c.rx_pause, rx_pfc, ce) {
        Some(true) => ck.why(warn).warn().fix(fix),
        Some(false) => ck.ok(),
        None => ck.na(),
    }
}

#[cfg(not(target_os = "linux"))]
fn ethtool_get(_ifname: &str, _cmd: u32) -> Option<bool> {
    None
}

/// ETHTOOL_GCHANNELS: the most combined queues the NIC offers (`ethtool -l`, "Pre-set maximums"); None = unknown or a
/// NIC with separate rx/tx channels only.
pub(crate) fn max_combined(ifname: &str) -> Option<usize> {
    #[cfg(target_os = "linux")]
    {
        const GCHANNELS: u32 = 0x3c;
        // ethtool_channels: cmd, max_rx, max_tx, max_other, max_combined, rx/tx/other/combined counts
        let mut v = [GCHANNELS, 0, 0, 0, 0, 0, 0, 0, 0];
        (ethtool_ioctl(ifname, &mut v) && v[4] > 0).then_some(v[4] as usize)
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = ifname;
        None
    }
}

/// ETHTOOL_GPAUSEPARAM: global (802.3x) pause `(rx, tx)`.
pub(crate) fn pause(ifname: &str) -> Option<(bool, bool)> {
    #[cfg(target_os = "linux")]
    {
        const PAUSEPARAM: u32 = 0x12;
        // ethtool_pauseparam: cmd, autoneg, rx_pause, tx_pause
        let mut v = [PAUSEPARAM, 0, 0, 0];
        ethtool_ioctl(ifname, &mut v).then_some((v[2] != 0, v[3] != 0))
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = ifname;
        None
    }
}

#[cfg(not(target_os = "linux"))]
fn ethtool_rings(_ifname: &str) -> Option<(u32, u32, u32, u32)> {
    None
}

#[cfg(not(target_os = "linux"))]
fn ethtool_feature(_ifname: &str, _name: &str) -> Option<bool> {
    None
}

#[cfg(not(target_os = "linux"))]
fn ethtool_stats(_ifname: &str) -> Option<(Vec<String>, Vec<u64>)> {
    None
}

/// Why the per-NIC checks of the data NICs cannot run at all (`None` = they run): no data NIC behind the OSD's
/// interfaces, or (live host) the ethtool get ioctls are refused, so offloads, rings and NIC statistics stay unreadable.
pub(crate) fn nic_checks_skip(fs: &Fs, nics: &[String]) -> Option<&'static str> {
    if nics.is_empty() {
        return Some("no data NIC behind the OSD's interfaces");
    }
    (fs.live() && nics.iter().all(|n| ethtool_get(n, GTSO).is_none()))
        .then_some("ethtool not permitted")
}

/// MTU of NIC `n` (`sys/class/net/<n>/mtu`); None = not readable.
pub(crate) fn mtu(fs: &Fs, n: &str) -> Option<u32> {
    fs.num(&format!("sys/class/net/{n}/mtu"))?.try_into().ok()
}

/// `net.<n>.mtu` (advisory: the OSD never changes an MTU): below [`JUMBO_MTU`] WARNs with the `ip link` fix, at or above
/// it is OK. The whole finding is the title, so the startup line reads `<n> MTU <mtu> (<why>); fix: <command>`; N/A when
/// the value is not readable.
pub(crate) fn mtu_check(fs: &Fs, n: &str) -> Check {
    let Some(m) = mtu(fs, n) else {
        return Check::new(format!("net.{n}.mtu"), format!("{n} MTU"))
            .val("not readable")
            .na();
    };
    let c = Check::new(
        format!("net.{n}.mtu"),
        format!(
            "{n} MTU {m} (jumbo frames {JUMBO_MTU} recommended for the cluster network: fewer packets per byte)"
        ),
    )
    .why("jumbo frames carry the same bytes in fewer packets on every tier")
    .w(3);
    if m < JUMBO_MTU {
        c.warn().fix(format!(
            "ip link set dev {n} mtu {JUMBO_MTU} (all hosts and switch ports of that network must allow it)"
        ))
    } else {
        c.ok()
    }
}

/// One interface of the report: every check that needs no NIC statistics sample, held until the samples of the whole host
/// are taken (growth mode), so the interface's sample checks can follow its static ones in the output.
struct NicPlan {
    name: String,
    drv: String,
    checks: Vec<Check>,
}

/// The Network section. `mode` = the two `rx_discards_phy` samples of the `hwcheck` command (all interfaces of the host
/// in one interval, `wait` = the injected sleep) or one sample per interface with no wait (adr 0166 am. 2).
pub fn section(fs: &Fs, facts: &mut Facts, mode: SampleMode, wait: impl FnOnce()) -> Section {
    let mut v = Vec::new();
    let nics: Vec<String> = fs
        .list("sys/class/net")
        .into_iter()
        .filter(|n| n != "lo" && fs.exists(&format!("sys/class/net/{n}/device")))
        .collect();
    facts.nic_total = nics.len();
    if nics.is_empty() {
        v.push(
            Check::new("net.present", "physical NICs")
                .val("none found (no /sys/class/net/*/device)")
                .why("the OSD needs a NIC for the cluster/public network; none visible (container without host sysfs, macOS, or no sysfs)")
                .na(),
        );
        v.extend(rto_min_check(fs));
        return Section {
            name: "Network",
            checks: v,
        };
    }
    v.push(ecn_check(fs));
    let irqs = fs.read("proc/interrupts").unwrap_or_default();
    let mut plans: Vec<NicPlan> = Vec::new();
    for n in &nics {
        let b = format!("sys/class/net/{n}");
        let id = |s: &str| format!("net.{n}.{s}");
        let drv = fs
            .link_name(&format!("{b}/device/driver"))
            .unwrap_or_else(|| "?".into());
        let pci = fs.link_name(&format!("{b}/device")).unwrap_or_default();
        let is_vf = fs.exists(&format!("{b}/device/physfn"));
        let speed = fs
            .read(&format!("{b}/speed"))
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(-1);
        let mtu_text = mtu(fs, n).map_or_else(|| "?".to_string(), |m| m.to_string());
        let state = fs.read(&format!("{b}/operstate")).unwrap_or_default();
        let node = fs
            .read(&format!("{b}/device/numa_node"))
            .unwrap_or_default();
        let c = Check::new(id("link"), format!("{n} link"))
            .val(format!(
                "driver {drv}, pci {pci}{}, {}, mtu {mtu_text}, {state}, numa {}",
                if is_vf { " (VF)" } else { "" },
                if speed > 0 { format!("{} Gbit/s", speed as f64 / 1000.0) } else { "speed unknown".to_string() },
                if node.is_empty() { "?" } else { &node }
            ))
            .why("perf targets are 40 and 100 Gbit/s per OSD; a slower or down port caps the network tier")
            .w(6);
        let link = if speed > 0 && speed < 25_000 {
            c.warn().fix("use a >= 25 Gbit/s port (40/100 GbE for the perf targets); check cable/optics/autoneg")
        } else if state == "down" {
            c.warn().fix("bring the link up / check cable")
        } else {
            c.ok()
        };
        // queues
        let queues = fs.list(&format!("{b}/queues"));
        let count = |p: &str| queues.iter().filter(|q| q.starts_with(p)).count();
        let (rx, tx) = (count("rx-"), count("tx-"));
        let c = Check::new(id("rss"), format!("{n} RSS queues")).val(format!("{rx} rx / {tx} tx queues")).why("RSS spreads flows over queues = cores (thread-per-core scaling); one queue = one core for all traffic").w(6);
        let rss = if rx == 0 {
            c.val("not available").na()
        } else if rx < 2 {
            c.warn().fix(format!(
                "ethtool -L {n} combined <cores per OSD> (RSS across the OSD cores)"
            ))
        } else {
            c.ok()
        };
        let mut checks = vec![link, mtu_check(fs, n), rss];
        // VF hygiene
        if is_vf {
            let fl = fs
                .read(&format!("{b}/flags"))
                .and_then(|s| u32::from_str_radix(s.trim_start_matches("0x"), 16).ok())
                .unwrap_or(0);
            let bad = fl & 0x300 != 0;
            let c = Check::new(id("vfhygiene"), format!("{n} VF hygiene (adr 0030)")).val(format!("flags {fl:#x}: promisc={} allmulti={}", fl & 0x100 != 0, fl & 0x200 != 0)).why("a VF in promisc/allmulti mode can disrupt the PF/other VFs (a lab incident); VFs must stay plain access ports");
            checks.push(if bad {
                c.fail()
                    .act(Action::new(vec![Step::LinkFlagsOff { iface: n.clone() }]))
            } else {
                c.ok()
            });
        }
        let max = fs.live().then(|| max_combined(n)).flatten();
        checks.push(irq_check(fs, &irqs, n, &pci, max));
        if fs.live() {
            match mode {
                SampleMode::Lifetime => checks.extend(live_checks(fs, n, &drv)),
                SampleMode::Growth => checks.extend(live_head(n, &drv)),
            }
        }
        plans.push(NicPlan {
            name: n.clone(),
            drv,
            checks,
        });
    }
    if fs.live() && mode == SampleMode::Growth {
        // one interval for the whole host (adr 0166 am. 2): the first sample of every interface, one wait, the second
        // sample of every interface; the CE marks bracket the same window for every flow-control summary
        let ce0 = ecn_ce(fs);
        let (first, second) = sample_twice(&plans, |p| nic_counters(&p.name), wait);
        let ce = ce0.and_then(|a| ecn_ce(fs).map(|b| b.saturating_sub(a)));
        for (p, (first, cur)) in plans.iter_mut().zip(first.iter().zip(second)) {
            let prev = first.discards;
            let sample = DropSample::Growth { prev };
            p.checks.extend(live_tail(&p.name, &p.drv, cur, sample, ce));
        }
    }
    for p in plans {
        v.extend(p.checks);
    }
    // host-wide: right after the per-NIC drop/pause checks, whose retransmit-timeout consequence it names
    v.extend(rto_min_check(fs));
    Section {
        name: "Network",
        checks: v,
    }
}

/// Queue IRQs of NIC `n` (count) and the CPUs the kernel delivers them to. `irqs` = `/proc/interrupts`. effective =
/// the CPU the kernel delivers to (a wide smp_affinity mask still lands on one CPU); kernels without
/// CONFIG_GENERIC_IRQ_EFFECTIVE_AFF_MASK only have the requested mask.
pub(crate) fn nic_irqs(fs: &Fs, irqs: &str, n: &str, pci: &str) -> (usize, Vec<u32>) {
    let l = nic_irq_list(fs, irqs, n, pci);
    (l.len(), irq_cpus(&l))
}

/// Sorted distinct CPUs of `list`.
fn irq_cpus(list: &[(u32, Vec<u32>)]) -> Vec<u32> {
    let mut cpus: Vec<u32> = list.iter().flat_map(|(_, c)| c.iter().copied()).collect();
    cpus.sort_unstable();
    cpus.dedup();
    cpus
}

/// True when `tok` names netdev `n` at a token boundary: `eth1`, `eth1-TxRx-0` and `i40e-eth1-TxRx-0` match `eth1`,
/// `eth10-TxRx-0` does not (a longer name is another NIC).
fn names_netdev(tok: &str, n: &str) -> bool {
    // a name character: inside a name, so `eth1` in `eth10`/`veth1` is not this netdev (but `-`/`.` end a name)
    let name_char = |c: char| c.is_alphanumeric() || c == '_';
    tok.match_indices(n).any(|(i, _)| {
        let before = tok[..i].chars().next_back();
        let after = tok[i + n.len()..].chars().next();
        before.is_none_or(|c| !name_char(c)) && after.is_none_or(|c| !name_char(c))
    })
}

/// Like [`nic_irqs`] per queue IRQ: `(IRQ number, CPUs it is delivered to)`.
fn nic_irq_list(fs: &Fs, irqs: &str, n: &str, pci: &str) -> Vec<(u32, Vec<u32>)> {
    let mut out = Vec::new();
    for l in irqs.lines() {
        let Some((irq, rest)) = l.split_once(':') else {
            continue;
        };
        let Ok(irq) = irq.trim().parse::<u32>() else {
            continue;
        };
        // the action column names the source: the netdev as a whole token, or the controller's PCI address
        let named = rest
            .split_whitespace()
            .any(|t| names_netdev(t, n) || (!pci.is_empty() && t.contains(pci)));
        if named {
            let cpus = fs
                .read(&format!("proc/irq/{irq}/effective_affinity_list"))
                .or_else(|| fs.read(&format!("proc/irq/{irq}/smp_affinity_list")))
                .map(|a| parse_cpulist(&a).unwrap_or_default())
                .unwrap_or_default();
            out.push((irq, cpus));
        }
    }
    out
}

/// NIC-local CPUs of NIC `n`: its NUMA node's CPUs (all online CPUs when the node is unknown).
fn nic_local_cpus(fs: &Fs, n: &str) -> Vec<u32> {
    let node = fs
        .read(&format!("sys/class/net/{n}/device/numa_node"))
        .and_then(|s| s.parse::<i64>().ok())
        .filter(|&x| x >= 0);
    let list = node
        .and_then(|x| fs.read(&format!("sys/devices/system/node/node{x}/cpulist")))
        .or_else(|| fs.read("sys/devices/system/cpu/online"))
        .unwrap_or_default();
    parse_cpulist(&list).unwrap_or_default()
}

/// Queue IRQ layout (adr 0063 am. 2): the recommended layout is one queue IRQ per NIC-local CPU, OSD cores included.
/// Warns when the IRQs are concentrated: fewer queues than NIC-local CPUs, or fewer IRQ CPUs than queues (several
/// IRQs share a CPU while another NIC-local CPU has none). An IRQ on an OSD core is never a warning. `max` = the most
/// combined queues the NIC offers (live hosts): a NIC at its maximum with fewer queues than NIC-local CPUs is fine
/// when its IRQs sit on distinct CPUs (OSD placement does not depend on the IRQ cpus, adr 0063 am. 3), and the
/// `ethtool -L` hint never asks for more queues than the NIC has.
pub(crate) fn irq_check(fs: &Fs, irqs: &str, n: &str, pci: &str, max: Option<usize>) -> Check {
    let list = nic_irq_list(fs, irqs, n, pci);
    let (nirq, cpus) = (list.len(), irq_cpus(&list));
    let c = Check::new(format!("net.{n}.irq"), format!("{n} IRQ placement")).why("kernel tier: one queue IRQ per NIC-local cpu, OSD cores included, beats a few dedicated IRQ cpus, which cap the NIC (adr 0063 am. 2); concentrated IRQs or fewer queues than NIC-local cpus leave NIC cpus idle").w(4);
    let local = nic_local_cpus(fs, n);
    if nirq == 0 {
        return c
            .val("no IRQs matched (driver names vectors differently, or device is userspace-bound)")
            .na();
    }
    // queues wanted: one per NIC-local cpu, at most what the NIC offers
    let want = max.map_or(local.len(), |m| m.min(local.len()));
    let capped = if want < local.len() {
        format!(
            " (NIC maximum {want} queues for {} NIC-local cpus)",
            local.len()
        )
    } else {
        String::new()
    };
    let covered = local.iter().filter(|c| cpus.contains(c)).count();
    if local.is_empty() || (nirq >= want && covered >= want) {
        return c
            .val(format!(
                "{nirq} IRQs over cpus {}{capped}",
                fmt_cpulist(&cpus)
            ))
            .ok();
    }
    let few_queues = nirq < want;
    let hint = format!("ethtool -L {n} combined {want} (one queue per NIC-local cpu{capped})");
    let pairs: Vec<(u32, u32)> = list
        .iter()
        .enumerate()
        .map(|(i, (irq, cur))| (*irq, local[i % local.len()], cur))
        .filter(|(_, to, cur)| cur.as_slice() != [*to])
        .map(|(irq, to, _)| (irq, to))
        .collect();
    let c = c
        .val(format!(
            "{nirq} IRQs over cpus {}, concentrated (NIC-local cpus {})",
            fmt_cpulist(&cpus),
            fmt_cpulist(&local)
        ))
        .warn();
    match (pairs.is_empty(), few_queues) {
        (true, _) => c.fix(hint),
        (false, true) => c.act(
            Action::new(vec![Step::IrqAffinity {
                iface: n.to_string(),
                pairs,
            }])
            .note(&hint),
        ),
        (false, false) => c.act(Action::new(vec![Step::IrqAffinity {
            iface: n.to_string(),
            pairs,
        }])),
    }
}

/// Measured optimum of `rx-gro-hw` per driver: `(driver, wanted state, why)`. A driver without an entry is reported
/// without a verdict. bnxt_en (zen4 kstall A/B, 100G VFs, kernel 6.12): on = 3048-3069 MB/s, off = 2263-2470 MB/s with
/// RX ring discards (receiver CPU-bound). The 450-520k retransmits with on are fabric loss between the VFs
/// (sum tx - sum rx packets = retransmits, D-SACK ~0, no NIC / kernel drop), not GRO: off only lowers the load.
const GRO_HW_WANT: &[(&str, bool, &str)] = &[(
    "bnxt_en",
    true,
    "hardware GRO: +30 % MB/s (3060 vs 2340 MB/s, zen4); off makes the receiver CPU-bound (ring discards)",
)];

/// `rx-gro-hw` of `drv` being `state` against `table`: `(wanted "on"|"off", why)`; None = no verdict or as wanted.
fn gro_hw_verdict(
    table: &[(&'static str, bool, &'static str)],
    drv: &str,
    state: Option<bool>,
) -> Option<(&'static str, &'static str)> {
    let (_, want, why) = table.iter().find(|e| e.0 == drv)?;
    (state? != *want).then_some((if *want { "on" } else { "off" }, why))
}

/// Offload and ring checks of NIC `n` (ethtool ioctls: live host only): everything of the live checks that needs no NIC
/// statistics sample, so a report can take the samples of all interfaces together (adr 0166 am. 2).
pub(crate) fn live_head(n: &str, drv: &str) -> Vec<Check> {
    let g = |cmd| ethtool_get(n, cmd);
    let (rxc, txc, tso, gro) = (g(GRXCSUM), g(GTXCSUM), g(GTSO), g(GGRO));
    // info only: hardware GRO (bnxt TPA, mlx5 SHAMPO) charges a whole receive page per aggregated fragment, so skb truesize
    // per payload byte swings 2-3.6x and the TCP receive window estimate with it (doc/perf/kernel-stall-20261017.md)
    let gro_hw = ethtool_feature(n, "rx-gro-hw");
    let offload = offload_check(n, drv, [rxc, txc, tso, gro], gro_hw);
    let rings = rings_check(n, ethtool_rings(n));
    vec![offload, rings]
}

/// Drop, pause and (growth only) flow-control checks of NIC `n` from its NIC statistics samples, followed by the NIC half
/// of zcrx (informational). `sample` = the verdict base, `cur` = the last sample; `ce` = the ECN CE-mark delta of the
/// same window (growth mode: one window for every interface of the host).
fn live_tail(
    n: &str,
    drv: &str,
    cur: NicCounters,
    sample: DropSample,
    ce: Option<u64>,
) -> Vec<Check> {
    let drops = drops_check(n, cur.discards, sample);
    let pause = pause_check(n, cur);
    // drop + pause + ECN summary: `hwcheck` only (startup keeps its set)
    let growth = matches!(sample, DropSample::Growth { .. });
    let flow = growth.then(|| flow_control_check(n, &drops, cur, ce));
    let mut v = vec![drops, pause];
    v.extend(flow);
    v.extend(zcrx_checks(n, drv));
    v
}

/// The NIC half of zcrx (adr 0464) as a check list: empty when the build has no knet tier.
fn zcrx_checks(n: &str, drv: &str) -> Vec<Check> {
    #[cfg(all(feature = "knet", target_os = "linux"))]
    {
        vec![zcrx_ready(n, drv)]
    }
    #[cfg(not(all(feature = "knet", target_os = "linux")))]
    {
        let _ = (n, drv);
        Vec::new()
    }
}

/// All live checks of NIC `n` with one NIC statistics sample and no wait (OSD startup, and any caller that must not be
/// delayed): offloads, rings, the drop verdict from the lifetime `rx_discards_phy / rx_packets` ratio, pause, zcrx
/// (adr 0166 am. 2).
pub(crate) fn live_checks(fs: &Fs, n: &str, drv: &str) -> Vec<Check> {
    let mut v = live_head(n, drv);
    let sample = DropSample::Lifetime {
        rx_packets: fs.num(&format!("sys/class/net/{n}/statistics/rx_packets")),
    };
    v.extend(live_tail(n, drv, nic_counters(n), sample, None));
    v
}

/// Two NIC statistics samples of every item (adr 0166 am. 2): the first sample of all of them, exactly one `wait`, then
/// the second sample of all of them. The `hwcheck` command covers the whole host in one [`DROP_SAMPLE_INTERVAL`] instead
/// of one interval per port (7 ports would otherwise block 21 s).
fn sample_twice<T, S, W>(
    items: &[T],
    mut sample: S,
    wait: W,
) -> (Vec<NicCounters>, Vec<NicCounters>)
where
    S: FnMut(&T) -> NicCounters,
    W: FnOnce(),
{
    let first: Vec<NicCounters> = items.iter().map(&mut sample).collect();
    wait();
    let second: Vec<NicCounters> = items.iter().map(&mut sample).collect();
    (first, second)
}

/// NIC half of zcrx (adr 0464): header/data split and steering rules. Informational (`na` when not ready): the copy
/// receive is the default; the OSD's startup line decides per public port, the registration decides the queue API.
#[cfg(all(feature = "knet", target_os = "linux"))]
fn zcrx_ready(n: &str, drv: &str) -> Check {
    use rt::knet::zcrx::{Reason, nic};
    let ck = Check::new(format!("net.{n}.zcrx_ready"), format!("{n} zcrx readiness"))
        .why("io_uring zero-copy receive needs header/data split and queues steered to the OSD's public port only (adr 0464)")
        .w(1);
    let vf = if nic::is_vf(n) {
        " (SR-IOV VF: usually no queue API)"
    } else {
        ""
    };
    let Some(ix) = nic::ifindex(n) else {
        return ck.val("no ifindex").na();
    };
    let rings = match nic::rings(ix) {
        Ok(r) => r,
        Err(e) => return ck.val(format!("ethtool netlink: {e}")).na(),
    };
    let rules = nic::steering(n).map_or_else(
        |e| format!("steering: {e}"),
        |s| {
            format!(
                "{} steering rules, default RSS over {} queues",
                s.rules.len(),
                {
                    let mut q = s.rss.clone();
                    q.sort_unstable();
                    q.dedup();
                    q.len()
                }
            )
        },
    );
    let val = format!(
        "driver {drv}{vf}; tcp-data-split {} hds-thresh {}; {rules}",
        rings.hds.map_or("?", |h| if h { "on" } else { "off" }),
        rings.hds_thresh.map_or("?".into(), |t| t.to_string())
    );
    if rings.hds == Some(true) && rings.hds_thresh.unwrap_or(0) == 0 {
        ck.val(val).ok()
    } else {
        // optional feature, not a defect: the command goes into `why` (a `fix` is only for WARN/FAIL)
        ck.val(val)
            .why(format!(
                "io_uring zero-copy receive needs header/data split and queues steered to the OSD's public port only (adr 0464); {}",
                Reason::NoHds.fix(n, 0)
            ))
            .na()
    }
}

/// Offload verdict of NIC `n` from the probed states `[rx-csum, tx-csum, tso, gro]` and `rx-gro-hw`.
pub(crate) fn offload_check(
    n: &str,
    drv: &str,
    st: [Option<bool>; 4],
    gro_hw: Option<bool>,
) -> Check {
    let f = |o: Option<bool>| match o {
        Some(true) => "on",
        Some(false) => "off",
        None => "?",
    };
    let [rxc, txc, tso, gro] = st;
    let c = Check::new(format!("net.{n}.offload"), format!("{n} offloads")).val(format!("rx-csum {} tx-csum {} tso {} gro {} gro-hw {}", f(rxc), f(txc), f(tso), f(gro), f(gro_hw))).why("checksum and segmentation offloads save cycles/byte on every tier (the kernel tier relies on all four)").w(5);
    let feat = |v: &[(&str, bool)]| Step::Features {
        iface: n.to_string(),
        want: v.iter().map(|(f, b)| (f.to_string(), *b)).collect(),
    };
    let hw = gro_hw_verdict(GRO_HW_WANT, drv, gro_hw);
    if st.iter().all(Option::is_none) {
        c.val("not readable (ethtool ioctl refused)").na()
    } else if st.contains(&Some(false)) || hw.is_some() {
        // one action fixes everything wrong at once, so a single run reaches OK
        let mut want = Vec::new();
        if st.contains(&Some(false)) {
            want.extend([("rx", true), ("tx", true), ("tso", true), ("gro", true)]);
        }
        if let Some((w, _)) = hw {
            want.push(("rx-gro-hw", w == "on"));
        }
        let a = Action::new(vec![feat(&want)]);
        c.warn().act(match hw {
            Some((_, why)) => a.note(format!("{drv}: {why}")),
            None => a,
        })
    } else {
        c.ok()
    }
}

/// Ring verdict of NIC `n` from `(rx max, rx cur, tx max, tx cur)`.
pub(crate) fn rings_check(n: &str, rings: Option<(u32, u32, u32, u32)>) -> Check {
    let c = Check::new(format!("net.{n}.rings"), format!("{n} NIC rings")).why("kernel TCP tier: default HW rings (e.g. bnxt 511) overflow under OSD incast (rx_discards -> peer retransmits); rings at the NIC maximum remove the loss").w(6);
    match (rings, rings.and_then(rings_at_max)) {
        (Some((rm, r, tm, t)), Some(false)) => {
            c.val(format!("rx {r}/{rm} tx {t}/{tm}")).warn().act(
                Action::new(vec![Step::Rings {
                    iface: n.to_string(),
                    rx: rm,
                    tx: tm,
                }])
                .note("default rings overflow under OSD incast -> peer retransmits"),
            )
        }
        (Some((rm, r, tm, t)), Some(true)) => c.val(format!("rx {r}/{rm} tx {t}/{tm}")).ok(),
        _ => c.val("not readable (ethtool ring params unsupported)").na(),
    }
}

#[cfg(test)]
mod tests {
    use super::{
        DropSample, NicCounters, drops_check, flow_control_check, flow_verdict, gro_hw_verdict,
        ip_ext_ecn, irq_check, nic_irqs, pause_check, pfc_pause, rings_at_max, rto_min_check,
        sample_twice, stat_value,
    };
    use crate::Fs;
    use crate::action::Step;
    use std::cell::RefCell;

    /// The two-sample drop check covers all interfaces in one interval (adr 0166 am. 2): the first sample of every
    /// interface, exactly one wait, then the second sample of every interface — never one wait per interface.
    #[test]
    fn two_samples_cover_all_interfaces_in_one_interval() {
        let nics = ["eth0", "eth1", "eth2", "eth3", "eth4", "eth5", "eth6"];
        let log = RefCell::new(Vec::<String>::new());
        let sample = |n: &&str| {
            log.borrow_mut().push(format!("sample {n}"));
            NicCounters::default()
        };
        let wait = || log.borrow_mut().push("wait".to_string());
        let (first, second) = sample_twice(&nics, sample, wait);
        let mut want: Vec<String> = nics.iter().map(|n| format!("sample {n}")).collect();
        want.push("wait".into());
        want.extend(nics.iter().map(|n| format!("sample {n}")));
        let logged = log.borrow().clone();
        assert_eq!(logged, want);
        assert_eq!(
            logged.iter().filter(|k| k.as_str() == "wait").count(),
            1,
            "one interval, not one per interface"
        );
        assert_eq!((first.len(), second.len()), (nics.len(), nics.len()));
    }

    #[test]
    fn gro_hw_judgment() {
        let t = [("drvx", false, "reason")];
        assert_eq!(
            gro_hw_verdict(&t, "drvx", Some(true)),
            Some(("off", "reason"))
        );
        assert_eq!(gro_hw_verdict(&t, "drvx", Some(false)), None);
        assert_eq!(gro_hw_verdict(&t, "drvx", None), None);
        assert_eq!(gro_hw_verdict(&t, "other", Some(true)), None);
        let t = [("drvy", true, "r")];
        assert_eq!(gro_hw_verdict(&t, "drvy", Some(false)), Some(("on", "r")));
    }

    #[test]
    fn rings_verdict() {
        assert_eq!(rings_at_max((8191, 8191, 2047, 2047)), Some(true));
        assert_eq!(rings_at_max((8191, 511, 2047, 2047)), Some(false));
        assert_eq!(rings_at_max((8191, 8191, 2047, 511)), Some(false));
        assert_eq!(rings_at_max((0, 0, 0, 0)), None);
    }

    /// `net.tcp_rto_min` (adr 0166 am. 3): no knob, no check; above 5000 us WARN with the exact one-line fix, at or
    /// below it OK.
    #[test]
    fn tcp_rto_min_threshold() {
        use crate::Status;
        let r = std::env::temp_dir().join(format!("hwcheck-rto-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&r);
        let fs = Fs::new(&r);
        assert!(rto_min_check(&fs).is_none(), "absent knob: no check");
        let p = r.join("proc/sys/net/ipv4/tcp_rto_min_us");
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, "200000\n").unwrap();
        let c = rto_min_check(&fs).unwrap();
        assert_eq!(
            (c.id.as_str(), c.title.as_str(), c.status, c.weight),
            (
                "net.tcp_rto_min",
                "host TCP minimum RTO (tcp_rto_min_us)",
                Status::Warn,
                5
            )
        );
        assert_eq!(c.value, "200000 (want <= 5000)");
        assert_eq!(c.why, "can reduce tail latency under packet loss");
        assert_eq!(
            c.fix.as_deref(),
            Some(
                "sysctl -w net.ipv4.tcp_rto_min_us=5000 (persist: croit-flashstore-tool host-tune --emit-persist)"
            )
        );
        // the fix is the plain sysctl step, persisted by --emit-persist
        assert_eq!(c.actions.len(), 1);
        assert_eq!(
            c.actions[0].steps[0],
            Step::Sysctl {
                key: "net.ipv4.tcp_rto_min_us".into(),
                want: "5000".into(),
                cmp: crate::action::Cmp::AtMost,
            }
        );
        for (v, detail) in [("5000", "5000"), ("1000", "1000")] {
            std::fs::write(&p, format!("{v}\n")).unwrap();
            let c = rto_min_check(&fs).unwrap();
            assert_eq!(
                (c.id.as_str(), c.status, c.value.as_str(), c.fix.as_deref()),
                ("net.tcp_rto_min", Status::Ok, detail, None),
                "{v}"
            );
        }
        let _ = std::fs::remove_dir_all(&r);
    }

    /// Names/values as ETHTOOL_GSTATS returns them (parallel, kernel order).
    fn stats(pairs: &[(&str, u64)]) -> (Vec<String>, Vec<u64>) {
        pairs.iter().map(|(n, v)| (n.to_string(), *v)).unzip()
    }

    #[test]
    fn stat_lookup_by_name() {
        let (names, values) = stats(&[
            ("rx_packets_phy", 1_000_000),
            ("rx_discards_phy", 7),
            ("tx_pause_ctrl_phy", 42),
        ]);
        assert_eq!(stat_value(&names, &values, "rx_discards_phy"), Some(7));
        assert_eq!(stat_value(&names, &values, "tx_pause_ctrl_phy"), Some(42));
        // another driver's name is absent, not guessed
        assert_eq!(stat_value(&names, &values, "rx_pause_ctrl_phy"), None);
        // a truncated value vector never reads out of bounds
        assert_eq!(stat_value(&names, &values[..1], "rx_discards_phy"), None);
    }

    /// `NicCounters` from `(discards, rx_pause, tx_pause)`.
    fn counters(c: (Option<u64>, Option<u64>, Option<u64>)) -> NicCounters {
        NicCounters {
            discards: c.0,
            rx_pause: c.1,
            tx_pause: c.2,
            pfc: [None; 8],
        }
    }

    #[test]
    fn flow_control_inference() {
        use crate::Status;
        // dropping, no pause frame, no PFC, no CE mark: the switch applies no flow control -> WARN
        assert_eq!(flow_verdict(true, Some(0), false, Some(0)), Some(true));
        // any one of the three present: flow control works, never a WARN
        for v in [
            flow_verdict(true, Some(9), false, Some(0)),
            flow_verdict(true, Some(0), true, Some(0)),
            flow_verdict(true, Some(0), false, Some(7)),
        ] {
            assert_eq!(v, Some(false));
        }
        // not dropping: OK, whatever the counters say
        assert_eq!(flow_verdict(false, None, false, None), Some(false));
        // an unreadable counter is unknown, never evidence: no WARN
        assert_eq!(flow_verdict(true, None, false, Some(0)), None);
        assert_eq!(flow_verdict(true, Some(0), false, None), None);
        // check level: WARN text and fix, value lists the inputs
        let d = drops_check("eth0", Some(120), DropSample::Growth { prev: Some(100) });
        let c = flow_control_check("eth0", &d, counters((Some(120), Some(0), Some(0))), Some(0));
        assert_eq!(
            (c.id.as_str(), c.title.as_str(), c.status),
            (
                "net.eth0.flow_control",
                "eth0 flow control (inferred from host counters)",
                Status::Warn
            )
        );
        assert!(
            c.value
                .starts_with("rx_discards_phy 100 -> 120 (+20 in 3 s); rx_pause 0; rx PFC"),
            "{}",
            c.value
        );
        assert!(
            c.why.contains("switch flow control appears inactive")
                && c.why.contains("inference from host counters"),
            "{}",
            c.why
        );
        let f = c.fix.unwrap();
        assert!(
            f.contains("switch ports of eth0") && f.contains("verify on the switch"),
            "{f}"
        );
        // pause frames received: OK
        let c = flow_control_check("eth0", &d, counters((Some(120), Some(5), Some(0))), Some(0));
        assert_eq!(c.status, Status::Ok);
        // CE counter unreadable: N/A, no WARN
        let c = flow_control_check("eth0", &d, counters((Some(120), Some(0), Some(0))), None);
        assert_eq!(c.status, Status::Na);
    }

    #[test]
    fn ecn_counters_parse() {
        // realistic excerpt: the TcpExt lines are a different section and must not be read as IpExt
        let t = "TcpExt: SyncookiesSent TCPLostRetransmit\nTcpExt: 0 1\n\
                 IpExt: InNoRoutes InTruncatedPkts InOctets InCEPkts InECT0Pkts InECT1Pkts InNoECTPkts\n\
                 IpExt: 0 0 123456 5 1234 2 999\n";
        assert_eq!(ip_ext_ecn(t), Some((5, 1234, 2)));
        // no IpExt section, or a header without the fields
        assert_eq!(ip_ext_ecn("TcpExt: A B\nTcpExt: 1 2\n"), None);
        assert_eq!(ip_ext_ecn("IpExt: InOctets InPkts\nIpExt: 1 2\n"), None);
        // header and value column counts differ
        assert_eq!(ip_ext_ecn("IpExt: InCEPkts InECT0Pkts\nIpExt: 5\n"), None);
    }

    #[test]
    fn pfc_priorities() {
        // detection: per priority (rx, tx); an absent priority stays None
        let (names, values) = stats(&[
            ("rx_prio0_pause", 0),
            ("tx_prio0_pause", 0),
            ("rx_prio3_pause", 9),
            ("tx_prio3_pause", 12),
        ]);
        let c = NicCounters {
            pfc: pfc_pause(&names, &values),
            ..counters((Some(0), Some(0), Some(0)))
        };
        assert_eq!(c.pfc[0], Some((0, 0)));
        assert_eq!(c.pfc[3], Some((9, 12)));
        assert_eq!(c.pfc[4], None, "priority 4 reports no counter");
        // only priorities that saw pause are listed in the flow-control value
        let d = drops_check("eth0", Some(120), DropSample::Growth { prev: Some(100) });
        let val = |c| flow_control_check("eth0", &d, c, Some(0)).value;
        assert!(val(c).contains("rx PFC prio 3: rx 9 tx 12"), "{}", val(c));
        // counters present but silent: no PFC pause, no priorities
        let (names, values) = stats(&[("rx_prio0_pause", 0), ("tx_prio0_pause", 0)]);
        let c = NicCounters {
            pfc: pfc_pause(&names, &values),
            ..c
        };
        assert!(val(c).contains("rx PFC 0 (prio none)"), "{}", val(c));
        // another driver: no per-priority counters at all
        let (names, values) = stats(&[("rx_pause_ctrl_phy", 3)]);
        let c = NicCounters {
            pfc: pfc_pause(&names, &values),
            ..c
        };
        assert!(c.pfc.iter().all(Option::is_none));
        assert!(val(c).contains("rx PFC not reported"), "{}", val(c));
    }

    #[test]
    fn drop_verdict() {
        use crate::Status;
        // startup, lifetime ratio: 0.02 % of rx_packets > 0.01 %
        let c = drops_check(
            "eth0",
            Some(200),
            DropSample::Lifetime {
                rx_packets: Some(1_000_000),
            },
        );
        assert_eq!(
            (c.id.as_str(), c.status),
            ("net.eth0.nic_drops", Status::Warn)
        );
        let f = c.fix.unwrap();
        assert!(
            f.contains("rx_discards_phy 200") && f.contains("ethtool -a eth0"),
            "{f}"
        );
        // 0.005 % is below the threshold, and exactly 0.01 % is not above it
        for d in [50, 100] {
            assert_eq!(
                drops_check(
                    "eth0",
                    Some(d),
                    DropSample::Lifetime {
                        rx_packets: Some(1_000_000)
                    }
                )
                .status,
                Status::Ok
            );
        }
        // no drops at all: healthy, whether or not rx_packets is readable
        for rx in [Some(1_000_000), None] {
            assert_eq!(
                drops_check("eth0", Some(0), DropSample::Lifetime { rx_packets: rx }).status,
                Status::Ok
            );
        }
        // command, two samples: the counter grew
        let c = drops_check("eth0", Some(120), DropSample::Growth { prev: Some(100) });
        assert_eq!(c.status, Status::Warn);
        let f = c.fix.unwrap();
        assert!(f.contains("rx_discards_phy 100 -> 120 (+20 in 3 s)"), "{f}");
        // lifetime drops without growth: nothing is dropping now
        assert_eq!(
            drops_check("eth0", Some(100), DropSample::Growth { prev: Some(100) }).status,
            Status::Ok
        );
        // counter not reported / rx_packets unreadable: N/A, no guess
        assert_eq!(
            drops_check("eth0", None, DropSample::Growth { prev: Some(0) }).status,
            Status::Na
        );
        assert_eq!(
            drops_check("eth0", Some(3), DropSample::Lifetime { rx_packets: None }).status,
            Status::Na
        );
    }

    #[test]
    fn pause_asymmetry() {
        use crate::Status;
        // pause sent, none received: the link partner ignores flow control
        let c = pause_check("eth0", counters((Some(0), Some(0), Some(42))));
        assert_eq!(
            (c.id.as_str(), c.status),
            ("net.eth0.pause_asym", Status::Warn)
        );
        let f = c.fix.unwrap();
        assert!(
            f.contains("tx_pause_ctrl_phy 42, rx_pause_ctrl_phy 0")
                && f.contains("ethtool -a eth0"),
            "{f}"
        );
        // pause in both directions: flow control works
        assert_eq!(
            pause_check("eth0", counters((Some(0), Some(5), Some(42)))).status,
            Status::Ok
        );
        // this side never sent pause: nothing to compare
        assert_eq!(
            pause_check("eth0", counters((Some(0), Some(0), Some(0)))).status,
            Status::Ok
        );
        // counters not reported
        assert_eq!(
            pause_check("eth0", counters((Some(0), None, None))).status,
            Status::Na
        );
        assert_eq!(
            pause_check("eth0", counters((Some(0), Some(5), None))).status,
            Status::Na
        );
    }

    /// 4 NIC-local cpus (node 0), `queues` IRQs 40.. delivered to `cur`; returns the check.
    fn irq_host(queues: usize, cur: &[&str]) -> crate::Check {
        irq_host_max(queues, cur, None)
    }

    /// [`irq_host`] for a NIC offering at most `max` combined queues.
    fn irq_host_max(queues: usize, cur: &[&str], max: Option<usize>) -> crate::Check {
        let r = std::env::temp_dir().join(format!("hwcheck-irq-{}-{queues}", std::process::id()));
        let _ = std::fs::remove_dir_all(&r);
        let w = |rel: &str, s: &str| {
            let p = r.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, s).unwrap();
        };
        w("sys/class/net/eth0/device/numa_node", "0");
        w("sys/devices/system/node/node0/cpulist", "0-3");
        let mut ints = String::new();
        for (q, c) in cur.iter().enumerate().take(queues) {
            ints += &format!(" {}: 1 0 PCI-MSIX eth0-TxRx-{q}\n", 40 + q);
            w(&format!("proc/irq/{}/effective_affinity_list", 40 + q), c);
        }
        let c = irq_check(&Fs::new(&r), &ints, "eth0", "", max);
        let _ = std::fs::remove_dir_all(&r);
        c
    }

    #[test]
    fn irq_spread_rule() {
        use crate::Status;
        // 4 queues one per cpu: ok
        assert_eq!(irq_host(4, &["0", "1", "2", "3"]).status, Status::Ok);
        // 4 queues on 2 cpus: warn, spread pins only the IRQs that move, no ethtool hint
        let c = irq_host(4, &["0", "0", "1", "1"]);
        assert_eq!(c.status, Status::Warn);
        let Step::IrqAffinity { pairs, .. } = &c.actions[0].steps[0] else {
            panic!("no IRQ step")
        };
        assert_eq!(pairs, &vec![(41, 1), (42, 2), (43, 3)]);
        let f = c.fix.unwrap();
        assert!(!f.contains("ethtool -L"), "{f}");
        // the fix is runnable: one concrete command per moved IRQ, no placeholders
        assert!(
            f.contains("echo 1 > /proc/irq/41/smp_affinity_list")
                && f.contains("echo 3 > /proc/irq/43/smp_affinity_list"),
            "{f}"
        );
        assert!(!f.contains("<cpu>") && !f.contains("<irq>"), "{f}");
        // 2 queues, 4 cpus, wrong cpus: spread + ethtool -L hint
        let c = irq_host(2, &["3", "3"]);
        assert_eq!(c.status, Status::Warn);
        let Step::IrqAffinity { pairs, .. } = &c.actions[0].steps[0] else {
            panic!("no IRQ step")
        };
        assert_eq!(pairs, &vec![(40, 0), (41, 1)]);
        assert!(c.fix.unwrap().contains("ethtool -L eth0 combined 4"));
        // 2 queues already on cpus 0,1: warns for the queue count, hint only, no action
        let c = irq_host(2, &["0", "1"]);
        assert_eq!(c.status, Status::Warn);
        assert!(c.actions.is_empty());
        assert!(c.fix.unwrap().contains("ethtool -L eth0 combined 4"));
        // NIC at its maximum (2 queues, 4 NIC-local cpus, as mlx5 63 for 128 cpus): one IRQ per cpu is fine
        let c = irq_host_max(2, &["0", "1"], Some(2));
        assert_eq!(c.status, Status::Ok);
        assert!(
            c.value
                .contains("NIC maximum 2 queues for 4 NIC-local cpus"),
            "{}",
            c.value
        );
        // at its maximum but both IRQs on one cpu: spread them, never ask for queues the NIC lacks
        let c = irq_host_max(2, &["3", "3"], Some(2));
        assert_eq!(c.status, Status::Warn);
        let Step::IrqAffinity { pairs, .. } = &c.actions[0].steps[0] else {
            panic!("no IRQ step")
        };
        assert_eq!(pairs, &vec![(40, 0), (41, 1)]);
        assert!(!c.fix.unwrap().contains("ethtool -L"));
        // below the maximum: the hint asks for the maximum, not for every cpu
        let c = irq_host_max(2, &["0", "1"], Some(3));
        assert!(c.fix.unwrap().contains("ethtool -L eth0 combined 3"));
    }

    /// A NIC name is matched as a whole token: `eth1` must not collect the queue IRQs of `eth10` (a foreign NIC's IRQ
    /// would be reported and re-pinned by `host-tune --apply`); driver-prefixed names still match.
    #[test]
    fn irq_names_match_the_netdev_not_a_longer_name() {
        let r = std::env::temp_dir().join(format!("hwcheck-irqname-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&r);
        let w = |rel: &str, s: &str| {
            let p = r.join(rel);
            std::fs::create_dir_all(p.parent().unwrap()).unwrap();
            std::fs::write(p, s).unwrap();
        };
        w("sys/devices/system/cpu/online", "0-3");
        let ints = " 50: 1 0 PCI-MSIX-0000:41:00.0 0-edge eth10-TxRx-0\n 51: 1 0 PCI-MSIX-0000:41:00.0 1-edge eth1-TxRx-0\n 52: 1 0 PCI-MSIX-0000:41:00.0 2-edge i40e-eth1-TxRx-1\n";
        for (irq, cpu) in [(50, "0"), (51, "1"), (52, "2")] {
            w(&format!("proc/irq/{irq}/effective_affinity_list"), cpu);
        }
        let got = nic_irqs(&Fs::new(&r), ints, "eth1", "");
        let _ = std::fs::remove_dir_all(&r);
        assert_eq!(got, (2, vec![1, 2]), "eth10 is a different NIC");
    }
}

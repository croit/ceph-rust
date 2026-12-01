// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! The one start plan of both drivers: the production kernel tier (`kprod.rs`) and the dev std::net driver (`dev.rs`).
//! Every start step both can do lives here, so one added for a driver cannot miss the other: the bind families
//! (`ms_bind_ipv4`/`ms_bind_ipv6`), both roles' addresses (`*_addr`, `*_network`, `--ip`, the route towards the mon),
//! the port search, the OSD identity, the mon session, the local config layers and the `OsdConfig` skeleton. A driver
//! keeps what only it owns (its store, its bound sockets) and passes `None` where it genuinely cannot do a step.
use crate::addr::parse_addr;
use crate::args::arg;
use osd::portsel::PortSelect;
use osd::{OsdConfig, config::LocalSources};
use rt::netaddr;
use std::net::{IpAddr, SocketAddr};

/// True/1/yes/on and false/0/no/off (`ms_bind_ipv4` and friends); anything else is fatal.
fn conf_bool(lc: &[(String, String)], k: &str, default: bool) -> Result<bool, String> {
    match osd::config::local_get(lc, k).map(|v| v.trim().to_ascii_lowercase()) {
        None => Ok(default),
        Some(v) => match v.as_str() {
            "true" | "1" | "yes" | "on" => Ok(true),
            "false" | "0" | "no" | "off" => Ok(false),
            _ => Err(format!("bad {k} {v:?} (true|false)")),
        },
    }
}

/// Families the daemon binds and their addrvec order (spec 1 / 2.4).
pub(crate) fn families(lc: &[(String, String)]) -> Result<netaddr::Families, String> {
    let f = netaddr::Families {
        v4: conf_bool(lc, "ms_bind_ipv4", true)?,
        v6: conf_bool(lc, "ms_bind_ipv6", false)?,
        prefer_v4: conf_bool(lc, "ms_bind_prefer_ipv4", false)?,
    };
    if !f.v4 && !f.v6 {
        return Err("ms_bind_ipv4=false and ms_bind_ipv6=false: enable at least one family".into());
    }
    Ok(f)
}

/// One role's addresses (one per enabled family, addrvec order) and the bound port of its listener kind.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct RoleAddrs {
    /// Listener addresses, port 0 = search.
    pub ips: Vec<SocketAddr>,
}

/// The operator's address sources of one role (public or cluster, spec 2 step 1).
struct RoleCfg<'a> {
    what: &'a str,
    flag: Option<String>,
    conf_addr: Option<&'a str>,
    networks: Option<&'a str>,
    ifaces: Option<&'a str>,
}

/// Explicit address / networks / fallback for one role (spec 2 / 2.2, and spec 8 where we differ).
fn pick_role(
    rc: &RoleCfg<'_>,
    fam: netaddr::Families,
    addrs: &[netaddr::IfAddr],
    fallback: impl FnOnce() -> Option<IpAddr>,
) -> Result<RoleAddrs, String> {
    let RoleCfg {
        what,
        flag,
        conf_addr,
        networks,
        ifaces,
    } = rc;
    let flag = flag.clone();
    let from_flag = flag.is_some();
    if ifaces.is_some_and(|i| !i.trim().is_empty()) && networks.is_none_or(|n| n.trim().is_empty())
    {
        return Err(format!(
            "{what}_network_interface needs {what}_network (spec 1)"
        ));
    }
    // one address of every enabled family, in addrvec order (spec 2.4), whatever order the sources were read in
    let ordered = |ips: Vec<(IpAddr, u16)>| -> RoleAddrs {
        let order = fam.ordered();
        let mut ips = ips;
        ips.sort_by_key(|(ip, _)| {
            order
                .iter()
                .position(|f| f.matches(*ip))
                .unwrap_or(usize::MAX)
        });
        RoleAddrs {
            ips: ips
                .into_iter()
                .map(|(ip, p)| SocketAddr::new(ip, p))
                .collect(),
        }
    };
    if let Some(explicit) = flag.or_else(|| {
        conf_addr
            .filter(|c| !c.trim().is_empty())
            .map(str::to_owned)
    }) {
        let (ip, port) = parse_addr(&explicit)?;
        // spec ip-addressing.md 1/2 step 3: an explicit address is used only for the families `ms_bind_ipv4`/
        // `ms_bind_ipv6` enable, so an address of a disabled family is an operator error, never a listener nobody
        // asked for (and never a silent one-family bind)
        let family = if ip.is_ipv4() { "IPv4" } else { "IPv6" };
        if !fam.ordered().iter().any(|f| f.matches(ip)) {
            let name = if from_flag {
                format!("--{what}-addr")
            } else {
                format!("{what}_addr")
            };
            return Err(format!(
                "{name} '{explicit}' is {family} but ms_bind_ipv{}=false",
                if ip.is_ipv4() { 4 } else { 6 }
            ));
        }
        let mut out = vec![(ip, port)];
        // spec 8: an explicit address advertises its own family only; the other enabled family comes from its network
        if let Some(n) = networks.filter(|n| !n.trim().is_empty()) {
            let nets =
                netaddr::parse_networks(n).ok_or_else(|| format!("bad {what}_network {n:?}"))?;
            for f in fam.ordered() {
                if f.matches(ip) {
                    continue;
                }
                let one = netaddr::pick_one(&nets, &filter_ifaces(addrs, *ifaces), f)
                    .map_err(|e| format!("{what}_network {n:?}: {e}"))?;
                out.push((one, port));
            }
        }
        // no partial dual-stack: an enabled family without address/network fails startup (spec 2.2 / 8)
        if out.len() != fam.ordered().len() {
            return Err(format!(
                "ms_bind_ipv4={} ms_bind_ipv6={} but {what} has one address only; add a {what}_network of the other \
                 family (or clear the family you do not want)",
                fam.v4, fam.v6
            ));
        }
        return Ok(ordered(out));
    }
    if let Some(n) = networks.filter(|n| !n.trim().is_empty()) {
        let nets = netaddr::parse_networks(n).ok_or_else(|| format!("bad {what}_network {n:?}"))?;
        let ips = netaddr::pick_families(&nets, &filter_ifaces(addrs, *ifaces), fam)
            .map_err(|e| format!("{what}_network {n:?}: {e}"))?;
        return Ok(ordered(ips.into_iter().map(|ip| (ip, 0)).collect()));
    }
    // no address, no network: classic binds wildcards and learns the address from the first peer; croit-flashstore-osd binds
    // explicit addresses only, so it needs one per enabled family (spec 8)
    let Some(ip) = fallback() else {
        return Err(format!(
            "cannot determine the {what} address (use --{what}-addr or a {what}_network)"
        ));
    };
    if fam.ordered().iter().any(|f| !f.matches(ip)) {
        return Err(format!(
            "ms_bind_ipv4={} ms_bind_ipv6={} needs one address per family; {what} fallback is {} only \
             (set {what}_network or {what}_addr)",
            fam.v4,
            fam.v6,
            if ip.is_ipv4() { "IPv4" } else { "IPv6" }
        ));
    }
    Ok(ordered(vec![(ip, 0)]))
}

/// `addrs` limited to the interfaces named in `ifaces` (`*_network_interface`, spec 2.2).
fn filter_ifaces(addrs: &[netaddr::IfAddr], ifaces: Option<&str>) -> Vec<netaddr::IfAddr> {
    let Some(list) = ifaces.map(netaddr::parse_ifaces).filter(|l| !l.is_empty()) else {
        return addrs.to_vec();
    };
    addrs
        .iter()
        .filter(|a| list.contains(&a.iface))
        .cloned()
        .collect()
}

/// Whether any cluster address source (flag, conf `cluster_addr`, `cluster_network`, `cluster_network_interface`) is set
/// (spec ip-addressing.md 2 step 1).
pub(crate) fn cluster_configured(a: &[String], lc: &[(String, String)]) -> bool {
    arg(a, "--cluster-addr").is_some()
        || osd::config::local_get(lc, "cluster_addr").is_some_and(|c| !c.trim().is_empty())
        || osd::config::local_get(lc, "cluster_network").is_some_and(|n| !n.trim().is_empty())
        || osd::config::local_get(lc, "cluster_network_interface")
            .is_some_and(|i| !i.trim().is_empty())
}

/// Public and cluster addresses, one per enabled family in addrvec order (pure given the host's addresses; tested).
pub(crate) fn resolve_addrs(
    a: &[String],
    lc: &[(String, String)],
    fam: netaddr::Families,
    addrs: &[netaddr::IfAddr],
    towards_mon: impl FnOnce() -> Option<IpAddr>,
) -> Result<(RoleAddrs, RoleAddrs), String> {
    let ip_alias = arg(a, "--ip")
        .map(|s| parse_addr(&s).map(|x| x.0))
        .transpose()?;
    let public = pick_role(
        &RoleCfg {
            what: "public",
            flag: arg(a, "--public-addr"),
            conf_addr: osd::config::local_get(lc, "public_addr"),
            networks: osd::config::local_get(lc, "public_network"),
            ifaces: osd::config::local_get(lc, "public_network_interface"),
        },
        fam,
        addrs,
        || ip_alias.or_else(towards_mon),
    )?;
    // spec 2 step 1: no cluster address and no cluster network -> the public addresses (the public network+interface)
    let cluster_given = cluster_configured(a, lc);
    let cluster = if cluster_given {
        pick_role(
            &RoleCfg {
                what: "cluster",
                flag: arg(a, "--cluster-addr"),
                conf_addr: osd::config::local_get(lc, "cluster_addr"),
                networks: osd::config::local_get(lc, "cluster_network"),
                ifaces: osd::config::local_get(lc, "cluster_network_interface"),
            },
            fam,
            addrs,
            || Some(ip_alias.unwrap_or(public.ips[0].ip())),
        )?
    } else {
        // the public addresses, but never an explicit public port: the cluster listener searches its own port
        RoleAddrs {
            ips: public
                .ips
                .iter()
                .map(|a| SocketAddr::new(a.ip(), 0))
                .collect(),
        }
    };
    Ok((public, cluster))
}

/// `1.2.3.4,[fd00::1]` for the startup line.
pub(crate) fn addrs_text(ips: &[SocketAddr]) -> String {
    ips.iter()
        .map(|a| a.ip().to_string())
        .collect::<Vec<_>>()
        .join(",")
}

/// Startup WARNING lines for a floating/VIP-chosen address of `role` (support cases CS-XXXX / CS-XXXX): one per suspicious address.
/// Pure given the host's interface list and the role's configured networks; no host state.
pub(crate) fn vip_warnings(
    what: &str,
    role: &RoleAddrs,
    addrs: &[netaddr::IfAddr],
    networks: Option<&str>,
) -> Vec<String> {
    let nets = networks
        .and_then(netaddr::parse_networks)
        .unwrap_or_default();
    let mut out = Vec::new();
    for a in &role.ips {
        let ip = a.ip();
        let iface = addrs
            .iter()
            .find(|x| x.ip == ip)
            .map(|x| x.iface.as_str())
            .unwrap_or("");
        match netaddr::vip_warning(addrs, ip, &nets) {
            Some(netaddr::AddrWarn::HostRoute) => out.push(format!(
                "WARNING {what} address {ip} on {iface} is a /32 (/128) address inside the {what}_network ({}): \
                 a floating/VIP address (keepalived/VRRP?) is advertised to the cluster and the OSD is marked down \
                 when it moves; set {what}_addr to the host's own address",
                networks.unwrap_or("")
            )),
            Some(netaddr::AddrWarn::NotFirstInNetwork) => out.push(format!(
                "WARNING {what} address {ip} is an additional address on {iface} in the {what}_network ({}): if it is \
                 a floating/VIP address the OSD is marked down when it moves; set {what}_addr to the host's own address",
                networks.unwrap_or("")
            )),
            None => {}
        }
    }
    out
}

/// Everything both drivers take from the flags, the host and the local config before they open a store or a socket.
pub(crate) struct Plan {
    /// Public listener addresses.
    pub public: RoleAddrs,
    /// Cluster listener addresses (the public ones when the command line names no cluster source).
    pub cluster: RoleAddrs,
    /// Port search of the four listeners (`ms_bind_port_min..max`, `--port-base`, the addresses' ports).
    pub psel: PortSelect,
    /// The mon session's seeds.
    pub mons: Vec<denc::types::EntityAddrVec>,
    /// Short hostname (crush `host=`, metadata).
    pub hostname: String,
    /// Unix seconds at `now == 0`.
    pub wall: u64,
    /// Entropy for ids/jitter.
    pub seed: u64,
    /// The local config layers (conf file, environment, command line; the last setting of a key wins).
    pub local_config: Vec<(String, String)>,
    /// The source level of each [`Self::local_config`] entry.
    pub local_sources: LocalSources,
}

impl Plan {
    /// The start steps every driver runs, in order: the store options from the local config, the mon session, the bind
    /// families, both roles' addresses (with the startup warnings for a fallback or a floating address), the port
    /// search and the OSD identity.
    pub fn new(
        a: &[String],
        local_config: Vec<(String, String)>,
        local_sources: LocalSources,
    ) -> Result<Self, String> {
        let mon_host = osddir::mon_host_from_args(a)?;
        let mons = monc::parse_mon_host(&mon_host).map_err(|e| format!("mon_host: {e}"))?;
        eprintln!(
            "croit-flashstore-osd: {}",
            osd::nvmestore::set_memory_target(&local_config, osd::monboot::boot())
        );
        osd::nvmestore::set_store_options(&local_config)?;
        let mon_target = mons
            .first()
            .and_then(|m| m.v2())
            .and_then(|x| x.ip().map(|ip| (ip, x.port())));
        let local = netaddr::local_addrs();
        let (public, cluster) =
            resolve_addrs(a, &local_config, families(&local_config)?, &local, || {
                mon_target.and_then(|(ip, p)| netaddr::local_ip_towards(ip, p))
            })?;
        let cluster_fallback = !cluster_configured(a, &local_config);
        if cluster_fallback {
            // spec ip-addressing.md 2 step 1: no cluster source -> the back path shares the public address (shared fate)
            eprintln!(
                "croit-flashstore-osd: WARNING no cluster_addr/cluster_network: the cluster (back) path falls back to \
                 the public (front) address {}; one NIC failure takes the data path and both heartbeat paths at once",
                addrs_text(&public.ips)
            );
        }
        // floating/VIP placement guards (CS-XXXX / CS-XXXX); skipped for the cluster role when it fell back to public
        let mut warns = vip_warnings(
            "public",
            &public,
            &local,
            osd::config::local_get(&local_config, "public_network"),
        );
        if !cluster_fallback {
            warns.extend(vip_warnings(
                "cluster",
                &cluster,
                &local,
                osd::config::local_get(&local_config, "cluster_network"),
            ));
        }
        for w in warns {
            eprintln!("croit-flashstore-osd: {w}");
        }
        let psel = PortSelect::from_config(arg(a, "--port-base").as_deref(), &local_config)
            .and_then(|p| p.with_addr_ports(public.ips[0].port(), cluster.ips[0].port()))?;
        Ok(Self {
            public,
            cluster,
            psel,
            mons,
            hostname: arg(a, "--hostname").unwrap_or_else(osd::sysinfo::short_hostname),
            wall: denc::types::Time::now_secs(),
            seed: u64::from_le_bytes(rt::os_random()[24..32].try_into().expect("8 bytes")),
            local_config,
            local_sources,
        })
    }

    /// The four listener kinds' address lists: public, cluster, heartbeat front (on public), heartbeat back (on cluster).
    pub fn kinds(&self) -> [&[SocketAddr]; 4] {
        [
            &self.public.ips,
            &self.cluster.ips,
            &self.public.ips,
            &self.cluster.ips,
        ]
    }

    /// The `OsdConfig` both drivers start with: identity, addresses, bound `ports`, the mon session, the local config
    /// layers and the metadata keys the host can provide. `place` = the OSD cores' placement text for
    /// `ceph osd metadata` (`None` = this driver does not place cores).
    pub fn config(
        self,
        ports: &[u16; 4],
        data: String,
        rdma: bool,
        placement: bool,
        source_pull: bool,
        place: Option<&str>,
    ) -> OsdConfig {
        let mut sys_metadata = osd::sysinfo::collect();
        sys_metadata.insert(
            "front_iface".into(),
            netaddr::iface_of(self.public.ips[0].ip()).unwrap_or_default(),
        );
        sys_metadata.insert(
            "back_iface".into(),
            netaddr::iface_of(self.cluster.ips[0].ip()).unwrap_or_default(),
        );
        if let Some(p) = place {
            sys_metadata.insert("flashstore_placement".into(), p.to_owned());
        }
        OsdConfig {
            hostname: self.hostname,
            public_ips: self.public.ips.iter().map(SocketAddr::ip).collect(),
            cluster_ips: self.cluster.ips.iter().map(SocketAddr::ip).collect(),
            public_port: ports[0],
            cluster_port: ports[1],
            hb_front_port: ports[2],
            hb_back_port: ports[3],
            mon_host: self.mons,
            wall_origin_unix: self.wall,
            wall_from_clock: true,
            seed: self.seed,
            nonce: osd::sysinfo::fresh_nonce(),
            sys_metadata,
            local_config: self.local_config,
            local_sources: self.local_sources,
            data_path: data,
            rdma,
            placement,
            source_pull,
            // the daemon overwrites both from its own arguments (`run`); a driver that does not place or steer reports
            // the hash default
            net_steer_cpu: false,
            net_port_steer: false,
        }
    }
}

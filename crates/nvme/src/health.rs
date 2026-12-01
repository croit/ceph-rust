// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! NVMe identity + SMART/Health for `ceph device ls`, devicehealth (`smart`) and `list_devices` (doc/spec/devicehealth.md).
//! Pure parsing/rendering (no SPDK needed, unit-testable) plus a process-wide snapshot cell: the daemon fills it
//! once at start (identity) and from a slow background thread (SMART JSON); the OSD tell/boot code only reads it.

use serde_json::{Map, Value, json};
use std::sync::Mutex;

/// Controller identity: Identify Controller strings (trimmed, for display) and the raw fixed-width model / serial fields
/// the device id is built from (doc/spec/devicehealth.md section "Device id").
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Ident {
    pub model: String,
    pub serial: String,
    pub firmware: String,
    /// Identify Controller MN field as the kernel exposes it: up to 40 bytes, space padding kept, cut at the first NUL.
    raw_model: String,
    /// Identify Controller SN field, same form (up to 20 bytes).
    raw_serial: String,
}

impl Ident {
    /// From the raw Identify Controller fields (MN 40 B, SN 20 B, FR 8 B).
    pub fn from_raw(model: &[u8], serial: &[u8], firmware: &[u8]) -> Ident {
        let cut = |b: &[u8]| {
            let n = b.iter().position(|&x| x == 0).unwrap_or(b.len());
            String::from_utf8_lossy(&b[..n]).into_owned()
        };
        let (rm, rs) = (cut(model), cut(serial));
        Ident {
            model: rm.trim().to_owned(),
            serial: rs.trim().to_owned(),
            firmware: cut(firmware).trim().to_owned(),
            raw_model: rm,
            raw_serial: rs,
        }
    }

    /// Device id exactly as classic Ceph derives it for an NVMe drive (udev `ID_MODEL`_`ID_SERIAL_SHORT` with the
    /// fixed-width padding kept, every space turned into `_`). Empty when model or serial is empty.
    pub fn device_id(&self) -> String {
        if self.raw_model.trim().is_empty() || self.raw_serial.trim().is_empty() {
            return String::new();
        }
        format!("{}_{}", self.raw_model, self.raw_serial).replace(' ', "_")
    }
}

/// Everything the boot metadata + tell commands say about the device.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DevMeta {
    /// Device name (`devices` metadata, `ceph device ls` DEV): the kernel block name (`nvme2n1`) when the kernel owns
    /// the device, else the PCI address (no kernel name exists while SPDK owns the device).
    pub name: String,
    /// PCI address (`0000:03:00.0`), empty when unknown.
    pub pci: String,
    /// The kernel owns the device (`name` is a kernel block name).
    pub kernel: bool,
    pub ident: Ident,
    pub size_bytes: u64,
    /// The namespace's indirection unit in bytes (NVMe NPWG/NPWA preferred write granularity: the QLC write unit), `0`
    /// when the device reports none (see [`crate::Geometry::iu_bytes`]).
    pub iu_bytes: u32,
    /// The namespace's optimal write size in bytes (NVMe NOWS), `0` when the device reports none.
    pub nows_bytes: u32,
}

impl DevMeta {
    /// `by-path`-like stable path (empty without a PCI address).
    pub fn path(&self) -> String {
        if self.pci.is_empty() {
            String::new()
        } else {
            format!("pci-{}-nvme-1", self.pci)
        }
    }

    /// Device node as `list_devices` / the SMART JSON name it: `/dev/<name>` (kernel) or `spdk:<pci>`.
    pub fn node(&self) -> String {
        if self.kernel {
            format!("/dev/{}", self.name)
        } else {
            format!("spdk:{}", self.name)
        }
    }
}

/// Why a SMART read failed. `Denied` (EPERM/EACCES: the kernel passthrough needs CAP_SYS_ADMIN, adr 0056) selects the
/// classic `sudo smartctl` route; `Failed` is any other error.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SmartError {
    Denied(String),
    Failed(String),
}

impl SmartError {
    /// Classify an io error: permission errors (EPERM, EACCES) are `Denied`.
    pub fn from_io(msg: String, e: &std::io::Error) -> Self {
        if e.kind() == std::io::ErrorKind::PermissionDenied {
            SmartError::Denied(msg)
        } else {
            SmartError::Failed(msg)
        }
    }
}

impl std::fmt::Display for SmartError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (SmartError::Denied(m) | SmartError::Failed(m)) = self;
        f.write_str(m)
    }
}

/// Block device name of an NVMe node: the generic char node `ng2n1` belongs to the block device `nvme2n1`; block names
/// stay as they are.
pub fn block_name(node: &str) -> String {
    match node.strip_prefix("ng") {
        Some(r) if r.starts_with(|c: char| c.is_ascii_digit()) => format!("nvme{r}"),
        _ => node.to_owned(),
    }
}

/// Namespace id of a kernel NVMe node name: the trailing instance of `nvme2n1` / `ng2n1` (1 when it does not parse, the
/// only namespace a single-namespace controller has).
pub fn namespace_id(node: &str) -> u32 {
    block_name(node)
        .rsplit_once('n')
        .and_then(|(_, n)| n.parse().ok())
        .filter(|n| *n > 0)
        .unwrap_or(1)
}

/// Parsed NVMe SMART / Health Information log (log page 0x02, 512 bytes). Counters are 128-bit on the wire; u64 is
/// plenty (saturating).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Smart {
    pub critical_warning: u8,
    /// Composite temperature in Kelvin.
    pub temperature_k: u16,
    pub available_spare: u8,
    pub available_spare_threshold: u8,
    pub percentage_used: u8,
    pub data_units_read: u64,
    pub data_units_written: u64,
    pub host_reads: u64,
    pub host_writes: u64,
    pub controller_busy_time: u64,
    pub power_cycles: u64,
    pub power_on_hours: u64,
    pub unsafe_shutdowns: u64,
    pub media_errors: u64,
    pub num_err_log_entries: u64,
    pub warning_temp_time: u32,
    pub critical_comp_time: u32,
    /// Temperature sensors 1..8 in Kelvin (0 = not implemented).
    pub temp_sensors_k: [u16; 8],
}

fn u128_at(b: &[u8], off: usize) -> u64 {
    let mut v = [0u8; 16];
    v.copy_from_slice(&b[off..off + 16]);
    u64::try_from(u128::from_le_bytes(v)).unwrap_or(u64::MAX)
}

fn u16_at(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}

fn u32_at(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

impl Smart {
    /// Parse the 512-byte log page; `None` if shorter.
    pub fn parse(b: &[u8]) -> Option<Smart> {
        if b.len() < 512 {
            return None;
        }
        let mut s = [0u16; 8];
        for (i, v) in s.iter_mut().enumerate() {
            *v = u16_at(b, 200 + 2 * i);
        }
        Some(Smart {
            critical_warning: b[0],
            temperature_k: u16_at(b, 1),
            available_spare: b[3],
            available_spare_threshold: b[4],
            percentage_used: b[5],
            data_units_read: u128_at(b, 32),
            data_units_written: u128_at(b, 48),
            host_reads: u128_at(b, 64),
            host_writes: u128_at(b, 80),
            controller_busy_time: u128_at(b, 96),
            power_cycles: u128_at(b, 112),
            power_on_hours: u128_at(b, 128),
            unsafe_shutdowns: u128_at(b, 144),
            media_errors: u128_at(b, 160),
            num_err_log_entries: u128_at(b, 176),
            warning_temp_time: u32_at(b, 192),
            critical_comp_time: u32_at(b, 196),
            temp_sensors_k: s,
        })
    }
}

/// Identify Controller fields of the smartctl-style document (NVMe Base spec Identify Controller data structure). All of
/// them are in the 4096-byte page the kernel passthrough and SPDK already hand out: no field here costs an admin command.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CtrlId {
    pub vid: u16,
    pub ssvid: u16,
    /// IEEE OUI identifier (3 bytes, little endian as the page stores it).
    pub ieee: u32,
    pub cntlid: u16,
    pub ver: u32,
    pub nn: u32,
    pub mdts: u8,
    pub frmw: u8,
    pub oacs: u16,
    pub oncs: u16,
    pub lpa: u8,
    /// Error Log Page Entries, 0's based: the Error Information log holds `elpe + 1` entries.
    pub elpe: u8,
    /// Highest power state, 0's based.
    pub npss: u8,
    /// Warning / critical composite temperature threshold, Kelvin (0 = not reported).
    pub wctemp: u16,
    pub cctemp: u16,
    /// Total / unallocated NVM capacity, bytes.
    pub tnvmcap: u64,
    pub unvmcap: u64,
    pub psd: [PowerState; 32],
}

/// One Power State Descriptor of Identify Controller (32 bytes each).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PowerState {
    pub max_power: u16,
    pub flags: u8,
    pub entry_lat: u32,
    pub exit_lat: u32,
    pub read_tput: u8,
    pub read_lat: u8,
    pub write_tput: u8,
    pub write_lat: u8,
    pub idle_power: u16,
    pub idle_scale: u8,
    pub active_power: u16,
    pub active_work_scale: u8,
}

/// One LBA Format of Identify Namespace (4 bytes each).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LbaFormat {
    /// Metadata bytes per LBA.
    pub ms: u16,
    /// log2 of the data bytes per LBA (0 = format not supported).
    pub ds: u8,
    /// Relative performance (0 = best).
    pub rp: u8,
}

impl LbaFormat {
    /// Data bytes per LBA (0 for an unsupported format).
    fn data_bytes(&self) -> u64 {
        if self.ds == 0 {
            0
        } else {
            1u64 << self.ds.min(63)
        }
    }
}

/// Identify Namespace (CNS 0) fields the smartctl-style document reports.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NsId {
    pub id: u32,
    pub nsze: u64,
    pub ncap: u64,
    pub nuse: u64,
    pub nsfeat: u8,
    /// Number of LBA formats, 0's based.
    pub nlbaf: u8,
    /// Raw FLBAS: current format index in bits 3:0, its high bits in 6:5 (NVMe 2.0).
    pub flbas: u8,
    pub eui64: [u8; 8],
    /// LBAF 0..63 (the identify page carries 0..15 in the base fields and 16..63 right after them).
    pub lbaf: [LbaFormat; 64],
}

impl Default for NsId {
    fn default() -> NsId {
        NsId {
            id: 0,
            nsze: 0,
            ncap: 0,
            nuse: 0,
            nsfeat: 0,
            nlbaf: 0,
            flbas: 0,
            eui64: [0; 8],
            lbaf: [LbaFormat::default(); 64],
        }
    }
}

impl NsId {
    /// Index of the current LBA format (NVMe 2.0: 6 bits, the high bits live in FLBAS 6:5).
    fn format_index(&self) -> usize {
        usize::from(self.flbas & 0x0f) | usize::from((self.flbas >> 5) & 0x03) << 4
    }

    /// Current LBA format.
    fn format(&self) -> LbaFormat {
        self.lbaf[self.format_index()]
    }

    fn parse(b: &[u8], id: u32) -> NsId {
        let mut lbaf = [LbaFormat::default(); 64];
        for (i, f) in lbaf.iter_mut().enumerate() {
            let o = 128 + 4 * i;
            *f = LbaFormat {
                ms: u16_at(b, o),
                ds: b[o + 2],
                rp: b[o + 3],
            };
        }
        NsId {
            id,
            nsze: u64::from_le_bytes(b[0..8].try_into().unwrap()),
            ncap: u64::from_le_bytes(b[8..16].try_into().unwrap()),
            nuse: u64::from_le_bytes(b[16..24].try_into().unwrap()),
            nsfeat: b[24],
            nlbaf: b[25],
            flbas: b[26],
            eui64: b[120..128].try_into().unwrap(),
            lbaf,
        }
    }
}

/// The two identify pages of the namespace: what the smartctl-style document reports beyond the SMART/Health log.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Identify {
    pub ident: Ident,
    pub ctrl: CtrlId,
    pub ns: NsId,
}

impl Identify {
    /// Parse the two 4096-byte Identify pages; `None` when a page is short.
    pub fn parse(ctrl: &[u8], ns: &[u8], nsid: u32) -> Option<Identify> {
        if ctrl.len() < 4096 || ns.len() < 4096 {
            return None;
        }
        Some(Identify {
            ident: Ident::from_raw(&ctrl[24..64], &ctrl[4..24], &ctrl[64..72]),
            ctrl: CtrlId::parse(ctrl),
            ns: NsId::parse(ns, nsid),
        })
    }
}

impl CtrlId {
    fn parse(b: &[u8]) -> CtrlId {
        let mut psd = [PowerState::default(); 32];
        for (i, p) in psd.iter_mut().enumerate() {
            let o = 2048 + 32 * i;
            *p = PowerState {
                max_power: u16_at(b, o),
                flags: b[o + 3],
                entry_lat: u32_at(b, o + 4),
                exit_lat: u32_at(b, o + 8),
                read_tput: b[o + 12],
                read_lat: b[o + 13],
                write_tput: b[o + 14],
                write_lat: b[o + 15],
                idle_power: u16_at(b, o + 16),
                idle_scale: b[o + 18],
                active_power: u16_at(b, o + 20),
                active_work_scale: b[o + 22],
            };
        }
        CtrlId {
            vid: u16_at(b, 0),
            ssvid: u16_at(b, 2),
            ieee: u32::from(b[73]) | u32::from(b[74]) << 8 | u32::from(b[75]) << 16,
            cntlid: u16_at(b, 78),
            ver: u32_at(b, 80),
            nn: u32_at(b, 516),
            mdts: b[77],
            frmw: b[260],
            oacs: u16_at(b, 256),
            oncs: u16_at(b, 520),
            lpa: b[261],
            elpe: b[262],
            npss: b[263],
            wctemp: u16_at(b, 266),
            cctemp: u16_at(b, 268),
            tnvmcap: u128_at(b, 280),
            unvmcap: u128_at(b, 296),
            psd,
        }
    }

    /// Entries of the Error Information log a read requests: `min(16, ELPE + 1)` (`-x` reads at most 16).
    pub fn error_log_entries(&self) -> usize {
        (usize::from(self.elpe) + 1).min(ERROR_LOG_READ)
    }

    /// Self-test support (OACS bit 4): a controller without it has no Device Self-test log (smartctl omits the section).
    pub fn self_test(&self) -> bool {
        self.oacs & 0x0010 != 0
    }
}

/// Entries of the Error Information log smartctl `-x` reads (`error_log_entries = 16`).
const ERROR_LOG_READ: usize = 16;

/// One entry of the Error Information log (page 0x01, 64 bytes).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ErrEntry {
    pub error_count: u64,
    pub sqid: u16,
    pub cmdid: u16,
    /// Status field as the controller logged it (bit 0 phase tag, 15:1 the status).
    pub status_field: u16,
    pub parm_error_location: u16,
    pub lba: u64,
    pub nsid: u32,
    pub vs: u8,
}

/// The Error Information log (page 0x01): the entries one read returned, newest first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ErrorLog {
    /// Slots the read returned; a slot without an error is an unused entry.
    pub entries: Vec<ErrEntry>,
}

impl ErrorLog {
    /// Parse a page of 64-byte entries; `None` when empty or not a whole number of entries.
    pub fn parse(b: &[u8]) -> Option<ErrorLog> {
        if b.is_empty() || !b.len().is_multiple_of(64) {
            return None;
        }
        let entries = b
            .as_chunks::<64>()
            .0
            .iter()
            .map(|e| ErrEntry {
                error_count: u64::from_le_bytes(e[0..8].try_into().unwrap()),
                sqid: u16_at(e, 8),
                cmdid: u16_at(e, 10),
                status_field: u16_at(e, 12),
                parm_error_location: u16_at(e, 14),
                lba: u64::from_le_bytes(e[16..24].try_into().unwrap()),
                nsid: u32_at(e, 24),
                vs: e[28],
            })
            .collect();
        Some(ErrorLog { entries })
    }
}

/// One result slot of the Device Self-test log (page 0x06, 28 bytes).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SelfTestResult {
    /// Self-test code in bits 7:4, self-test result in bits 3:0.
    pub status: u8,
    pub segment: u8,
    /// Valid diagnostic information: bit 0 NSID, 1 failing LBA, 2 status code type, 3 status code.
    pub valid: u8,
    pub power_on_hours: u64,
    pub nsid: u32,
    pub lba: u64,
    pub status_code_type: u8,
    pub status_code: u8,
}

impl SelfTestResult {
    /// Self-test code (1 short, 2 extended, 0xe vendor specific; 0 = unused slot).
    fn code(&self) -> u8 {
        self.status >> 4
    }

    /// Self-test result (0xf = unused slot).
    fn result(&self) -> u8 {
        self.status & 0x0f
    }
}

/// The Device Self-test log (page 0x06): the current operation plus the 20 result slots, newest first.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SelfTestLog {
    /// Current Device Self-test Operation, bits 3:0.
    pub operation: u8,
    /// Current Device Self-test Completion, percent (bits 6:0).
    pub completion: u8,
    pub results: [SelfTestResult; 20],
}

impl SelfTestLog {
    /// Size of the log page in bytes.
    pub const BYTES: usize = 564;

    /// Parse the log page; `None` when shorter.
    pub fn parse(b: &[u8]) -> Option<SelfTestLog> {
        if b.len() < Self::BYTES {
            return None;
        }
        let mut results = [SelfTestResult::default(); 20];
        for (i, r) in results.iter_mut().enumerate() {
            let o = 4 + 28 * i;
            *r = SelfTestResult {
                status: b[o],
                segment: b[o + 1],
                valid: b[o + 2],
                power_on_hours: u64::from_le_bytes(b[o + 4..o + 12].try_into().unwrap()),
                nsid: u32_at(b, o + 12),
                lba: u64::from_le_bytes(b[o + 16..o + 24].try_into().unwrap()),
                status_code_type: b[o + 24],
                status_code: b[o + 25],
            };
        }
        Some(SelfTestLog {
            operation: b[0],
            completion: b[1],
            results,
        })
    }
}

/// One direct-route refresh: everything the smartctl-style device-health document reports.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Health {
    pub identify: Identify,
    pub smart: Smart,
    /// Error Information log (page 0x01) entries of this refresh.
    pub error: ErrorLog,
    /// Device Self-test log (page 0x06); `None` when the controller has no self-test support (OACS bit 4).
    pub self_test: Option<SelfTestLog>,
}

/// smartctl's version string of an Identify Controller `VER` value (`<1.2` when it reports none).
fn nvme_version(ver: u32) -> String {
    if ver == 0 {
        return "<1.2".to_owned();
    }
    let mut s = format!("{}.{}", ver >> 16, (ver >> 8) & 0xff);
    if ver & 0xff != 0 {
        s.push_str(&format!(".{}", ver & 0xff));
    }
    s
}

/// `asctime` of smartctl's `local_time` in UTC: `Mon Nov 10 09:40:00 2026 UTC` (C locale, day padded with a space).
fn asctime_utc(t: u64) -> String {
    const WDAY: [&str; 7] = ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"];
    const MON: [&str; 12] = [
        "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
    ];
    let days = (t / 86_400) as i64;
    let secs = t % 86_400;
    let (year, mon, day) = denc::types::time::civil_from_days(days);
    let wday = denc::types::time::weekday_from_days(days);
    format!(
        "{} {} {day:2} {:02}:{:02}:{:02} {year} UTC",
        WDAY[wday as usize],
        MON[mon as usize - 1],
        secs / 3600,
        (secs / 60) % 60,
        secs % 60,
    )
}

/// `{blocks, bytes}` of an LBA count (smartctl's `lbacap_to_js`).
fn capacity(blocks: u64, lba: u64) -> Value {
    json!({"blocks": blocks, "bytes": blocks.saturating_mul(lba)})
}

/// A power value as smartctl writes it: raw value, its scale and the units per watt (absent when not reported).
fn power(power: u16, scale: u8) -> Option<Value> {
    let scale = scale & 0x03;
    if scale == 0 {
        return None;
    }
    let mut o = Map::new();
    o.insert("value".into(), json!(power));
    o.insert("scale".into(), json!(scale));
    if scale <= 2 {
        o.insert(
            "units_per_watt".into(),
            json!(if scale == 2 { 100 } else { 10_000 }),
        );
    }
    Some(Value::Object(o))
}

/// One `nvme_power_states[]` entry.
fn power_state(p: &PowerState) -> Value {
    let mut o = Map::new();
    o.insert("non_operational_state".into(), json!(p.flags & 0x02 != 0));
    o.insert("relative_read_latency".into(), json!(p.read_lat & 0x1f));
    o.insert("relative_read_throughput".into(), json!(p.read_tput & 0x1f));
    o.insert("relative_write_latency".into(), json!(p.write_lat & 0x1f));
    o.insert(
        "relative_write_throughput".into(),
        json!(p.write_tput & 0x1f),
    );
    o.insert("entry_latency_us".into(), json!(p.entry_lat));
    o.insert("exit_latency_us".into(), json!(p.exit_lat));
    // max power is always reported: flags bit 0 = 0.0001 W, else 0.01 W
    let scale = if p.flags & 0x01 != 0 { 1 } else { 2 };
    o.insert(
        "max_power".into(),
        json!({
            "value": p.max_power,
            "scale": scale,
            "units_per_watt": if scale == 2 { 100 } else { 10_000 },
        }),
    );
    if let Some(v) = power(p.active_power, p.active_work_scale) {
        o.insert("active_power".into(), v);
    }
    if let Some(v) = power(p.idle_power, p.idle_scale) {
        o.insert("idle_power".into(), v);
    }
    Value::Object(o)
}

fn power_states(c: &CtrlId) -> Value {
    let n = usize::from(c.npss.min(31));
    Value::Array(c.psd[..=n].iter().map(power_state).collect())
}

fn smart_status(cw: u8) -> Value {
    let mut nvme = Map::new();
    nvme.insert("value".into(), json!(cw));
    if cw != 0 {
        for (key, bit) in [
            ("spare_below_threshold", 0x01),
            ("temperature_above_or_below_threshold", 0x02),
            ("reliability_degraded", 0x04),
            ("media_read_only", 0x08),
            ("volatile_memory_backup_failed", 0x10),
            ("persistent_memory_region_unreliable", 0x20),
        ] {
            nvme.insert(key.into(), json!(cw & bit != 0));
        }
        nvme.insert("other".into(), json!(cw & 0xc0));
    }
    json!({"passed": cw == 0, "nvme": nvme})
}

fn smart_log(c: &CtrlId, s: &Smart) -> Value {
    let mut o = Map::new();
    // the log is read with the broadcast NSID: smartctl reports -1
    o.insert("nsid".into(), json!(-1));
    o.insert("critical_warning".into(), json!(s.critical_warning));
    if s.temperature_k != 0 {
        o.insert(
            "temperature".into(),
            json!(i32::from(s.temperature_k) - 273),
        );
    }
    o.insert("available_spare".into(), json!(s.available_spare));
    o.insert(
        "available_spare_threshold".into(),
        json!(s.available_spare_threshold),
    );
    o.insert("percentage_used".into(), json!(s.percentage_used));
    for (key, v) in [
        ("data_units_read", s.data_units_read),
        ("data_units_written", s.data_units_written),
        ("host_reads", s.host_reads),
        ("host_writes", s.host_writes),
        ("controller_busy_time", s.controller_busy_time),
        ("power_cycles", s.power_cycles),
        ("power_on_hours", s.power_on_hours),
        ("unsafe_shutdowns", s.unsafe_shutdowns),
        ("media_errors", s.media_errors),
        ("num_err_log_entries", s.num_err_log_entries),
    ] {
        o.insert(key.into(), json!(v));
    }
    // smartctl prints these when the controller reports a threshold or a counter
    if c.wctemp != 0 || s.warning_temp_time != 0 {
        o.insert("warning_temp_time".into(), json!(s.warning_temp_time));
    }
    if c.cctemp != 0 || s.critical_comp_time != 0 {
        o.insert("critical_comp_time".into(), json!(s.critical_comp_time));
    }
    let sensors: Vec<Value> = s
        .temp_sensors_k
        .iter()
        .filter(|&&k| k != 0)
        .map(|&k| json!(i32::from(k) - 273))
        .collect();
    if !sensors.is_empty() {
        o.insert("temperature_sensors".into(), Value::Array(sensors));
    }
    Value::Object(o)
}

fn namespace(n: &NsId) -> Value {
    let lba = n.format().data_bytes();
    let mut o = Map::new();
    o.insert("id".into(), json!(n.id));
    o.insert("size".into(), capacity(n.nsze, lba));
    o.insert("capacity".into(), capacity(n.ncap, lba));
    o.insert("utilization".into(), capacity(n.nuse, lba));
    o.insert("formatted_lba_size".into(), json!(lba));
    if n.eui64.iter().any(|&b| b != 0) {
        let (oui, ext) = n.eui64.split_at(3);
        o.insert(
            "eui64".into(),
            json!({
                "oui": u32::from(oui[0]) << 16 | u32::from(oui[1]) << 8 | u32::from(oui[2]),
                "ext_id": ext.iter().fold(0u64, |a, &b| a << 8 | u64::from(b)),
            }),
        );
    }
    o.insert(
        "features".into(),
        json!({
            "value": n.nsfeat,
            "thin_provisioning": n.nsfeat & 0x01 != 0,
            "na_fields": n.nsfeat & 0x02 != 0,
            "dealloc_or_unwritten_block_error": n.nsfeat & 0x04 != 0,
            "uid_reuse": n.nsfeat & 0x08 != 0,
            "np_fields": n.nsfeat & 0x10 != 0,
            "other": n.nsfeat & 0xe0,
        }),
    );
    // smartctl lists the first 16 formats of the page (indexed by LBAF id) and only when format 0 exists
    if n.lbaf[0].ds != 0 {
        let last = usize::from(n.nlbaf.min(15));
        let mut formats = Vec::with_capacity(last + 1);
        for (i, f) in n.lbaf[..=last].iter().enumerate() {
            formats.push(if f.ds == 0 {
                Value::Null
            } else {
                json!({
                    "formatted": i == n.format_index(),
                    "data_bytes": f.data_bytes(),
                    "metadata_bytes": f.ms,
                    "relative_performance": f.rp,
                })
            });
        }
        o.insert("lba_formats".into(), Value::Array(formats));
    }
    Value::Object(o)
}

/// smartctl's message for an NVMe status (`nvme_status_to_info_str`): the SCT/SC pair's name, else the status class
/// plus the raw code.
fn status_string(s: u16) -> String {
    let (sct, sc) = ((s >> 8) & 0x7, (s & 0xff) as u8);
    if let Some(name) = status_name(sct, sc) {
        return name.to_owned();
    }
    let (prefix, class) = match sct {
        0x7 => ("", "Vendor Specific Status"),
        _ => {
            let class = match sct {
                0x0 => "Generic Command Status",
                0x1 => "Command Specific Status",
                0x2 => "Media and Data Integrity Error",
                0x3 => "Path Related Status",
                _ => return format!("Unknown Status 0x{sct:x}/0x{sc:02x}"),
            };
            let prefix = if sc >= 0xc0 {
                "Vendor Specific "
            } else {
                "Unknown "
            };
            (prefix, class)
        }
    };
    format!("{prefix}{class} 0x{sc:02x}")
}

/// smartctl's names of the NVMe status codes (Base spec 3.3.3.2.1); `None` for a reserved code.
fn status_name(sct: u16, sc: u8) -> Option<&'static str> {
    let name = match (sct, sc) {
        // Generic Command Status
        (0x0, 0x00) => "Successful Completion",
        (0x0, 0x01) => "Invalid Command Opcode",
        (0x0, 0x02) => "Invalid Field in Command",
        (0x0, 0x03) => "Command ID Conflict",
        (0x0, 0x04) => "Data Transfer Error",
        (0x0, 0x05) => "Commands Aborted due to Power Loss Notification",
        (0x0, 0x06) => "Internal Error",
        (0x0, 0x07) => "Command Abort Requested",
        (0x0, 0x08) => "Command Aborted due to SQ Deletion",
        (0x0, 0x09) => "Command Aborted due to Failed Fused Command",
        (0x0, 0x0a) => "Command Aborted due to Missing Fused Command",
        (0x0, 0x0b) => "Invalid Namespace or Format",
        (0x0, 0x0c) => "Command Sequence Error",
        (0x0, 0x0d) => "Invalid SGL Segment Descriptor",
        (0x0, 0x0e) => "Invalid Number of SGL Descriptors",
        (0x0, 0x0f) => "Data SGL Length Invalid",
        (0x0, 0x10) => "Metadata SGL Length Invalid",
        (0x0, 0x11) => "SGL Descriptor Type Invalid",
        (0x0, 0x12) => "Invalid Use of Controller Memory Buffer",
        (0x0, 0x13) => "PRP Offset Invalid",
        (0x0, 0x14) => "Atomic Write Unit Exceeded",
        (0x0, 0x15) => "Operation Denied",
        (0x0, 0x16) => "SGL Offset Invalid",
        (0x0, 0x18) => "Host Identifier Inconsistent Format",
        (0x0, 0x19) => "Keep Alive Timer Expired",
        (0x0, 0x1a) => "Keep Alive Timeout Invalid",
        (0x0, 0x1b) => "Command Aborted due to Preempt and Abort",
        (0x0, 0x1c) => "Sanitize Failed",
        (0x0, 0x1d) => "Sanitize In Progress",
        (0x0, 0x1e) => "SGL Data Block Granularity Invalid",
        (0x0, 0x1f) => "Command Not Supported for Queue in CMB",
        (0x0, 0x20) => "Namespace is Write Protected",
        (0x0, 0x21) => "Command Interrupted",
        (0x0, 0x22) => "Transient Transport Error",
        (0x0, 0x23) => "Command Prohibited by Command and Feature Lockdown",
        (0x0, 0x24) => "Admin Command Media Not Ready",
        (0x0, 0x80) => "LBA Out of Range",
        (0x0, 0x81) => "Capacity Exceeded",
        (0x0, 0x82) => "Namespace Not Ready",
        (0x0, 0x83) => "Reservation Conflict",
        (0x0, 0x84) => "Format In Progress",
        (0x0, 0x85) => "Invalid Value Size",
        (0x0, 0x86) => "Invalid Key Size",
        (0x0, 0x87) => "KV Key Does Not Exist",
        (0x0, 0x88) => "Unrecovered Error",
        (0x0, 0x89) => "Key Exists",
        // Command Specific Status
        (0x1, 0x00) => "Completion Queue Invalid",
        (0x1, 0x01) => "Invalid Queue Identifier",
        (0x1, 0x02) => "Invalid Queue Size",
        (0x1, 0x03) => "Abort Command Limit Exceeded",
        (0x1, 0x04) => "Abort Command Is Missing",
        (0x1, 0x05) => "Asynchronous Event Request Limit Exceeded",
        (0x1, 0x06) => "Invalid Firmware Slot",
        (0x1, 0x07) => "Invalid Firmware Image",
        (0x1, 0x08) => "Invalid Interrupt Vector",
        (0x1, 0x09) => "Invalid Log Page",
        (0x1, 0x0a) => "Invalid Format",
        (0x1, 0x0b) => "Firmware Activation Requires Conventional Reset",
        (0x1, 0x0c) => "Invalid Queue Deletion",
        (0x1, 0x0d) => "Feature Identifier Not Saveable",
        (0x1, 0x0e) => "Feature Not Changeable",
        (0x1, 0x0f) => "Feature Not Namespace Specific",
        (0x1, 0x10) => "Firmware Activation Requires NVM Subsystem Reset",
        (0x1, 0x11) => "Firmware Activation Requires Controller Level Reset",
        (0x1, 0x12) => "Firmware Activation Requires Maximum Time Violation",
        (0x1, 0x13) => "Firmware Activation Prohibited",
        (0x1, 0x14) => "Overlapping Range",
        (0x1, 0x15) => "Namespace Insufficient Capacity",
        (0x1, 0x16) => "Namespace Identifier Unavailable",
        (0x1, 0x18) => "Namespace Already Attached",
        (0x1, 0x19) => "Namespace Is Private",
        (0x1, 0x1a) => "Namespace Not Attached",
        (0x1, 0x1b) => "Thin Provisioning Not Supported",
        (0x1, 0x1c) => "Controller List Invalid",
        (0x1, 0x1d) => "Device Self-test In Progress",
        (0x1, 0x1e) => "Boot Partition Write Prohibited",
        (0x1, 0x1f) => "Invalid Controller Identifier",
        (0x1, 0x20) => "Invalid Secondary Controller State",
        (0x1, 0x21) => "Invalid Number of Controller Resources",
        (0x1, 0x22) => "Invalid Resource Identifier",
        (0x1, 0x23) => "Sanitize Prohibited While Persistent Memory Region is Enabled",
        (0x1, 0x24) => "ANA Group Identifier Invalid",
        (0x1, 0x25) => "ANA Attach Failed",
        (0x1, 0x26) => "Insufficient Capacity",
        (0x1, 0x27) => "Namespace Attachment Limit Exceeded",
        (0x1, 0x28) => "Prohibition of Command Execution Not Supported",
        (0x1, 0x29) => "I/O Command Set Not Supported",
        (0x1, 0x2a) => "I/O Command Set Not Enabled",
        (0x1, 0x2b) => "I/O Command Set Combination Rejected",
        (0x1, 0x2c) => "Invalid I/O Command Set",
        (0x1, 0x2d) => "Identifier Unavailable",
        (0x1, 0x80) => "Conflicting Attributes",
        (0x1, 0x81) => "Invalid Protection Information",
        (0x1, 0x82) => "Attempted Write to Read Only Range",
        (0x1, 0x83) => "Command Size Limit Exceeded",
        (0x1, 0xb8) => "Zoned Boundary Error",
        (0x1, 0xb9) => "Zone Is Full",
        (0x1, 0xba) => "Zone Is Read Only",
        (0x1, 0xbb) => "Zone Is Offline",
        (0x1, 0xbc) => "Zone Invalid Write",
        (0x1, 0xbd) => "Too Many Active Zones",
        (0x1, 0xbe) => "Too Many Open Zones",
        (0x1, 0xbf) => "Invalid Zone State Transition",
        // Media and Data Integrity Errors
        (0x2, 0x80) => "Write Fault",
        (0x2, 0x81) => "Unrecovered Read Error",
        (0x2, 0x82) => "End-to-end Guard Check Error",
        (0x2, 0x83) => "End-to-end Application Tag Check Error",
        (0x2, 0x84) => "End-to-end Reference Tag Check Error",
        (0x2, 0x85) => "Compare Failure",
        (0x2, 0x86) => "Access Denied",
        (0x2, 0x87) => "Deallocated or Unwritten Logical Block",
        (0x2, 0x88) => "End-to-End Storage Tag Check Error",
        // Path Related Status
        (0x3, 0x00) => "Internal Path Error",
        (0x3, 0x01) => "Asymmetric Access Persistent Loss",
        (0x3, 0x02) => "Asymmetric Access Inaccessible",
        (0x3, 0x03) => "Asymmetric Access Transition",
        (0x3, 0x60) => "Controller Pathing Error",
        (0x3, 0x70) => "Host Pathing Error",
        (0x3, 0x71) => "Command Aborted By Host",
        _ => return None,
    };
    Some(name)
}

/// One `nvme_error_information_log.table[]` entry (the fields smartctl omits when the controller logged none).
fn error_entry(e: &ErrEntry) -> Value {
    let mut o = Map::new();
    o.insert("error_count".into(), json!(e.error_count));
    if e.sqid != 0xffff {
        o.insert("submission_queue_id".into(), json!(e.sqid));
    }
    if e.cmdid != 0xffff {
        o.insert("command_id".into(), json!(e.cmdid));
    }
    if e.status_field != 0xffff {
        let s = e.status_field >> 1;
        o.insert(
            "status_field".into(),
            json!({
                "value": s,
                "do_not_retry": s & 0x4000 != 0,
                "status_code_type": (s >> 8) & 0x7,
                "status_code": (s & 0xff) as u8,
                "string": status_string(s),
            }),
        );
        o.insert("phase_tag".into(), json!(e.status_field & 0x0001 != 0));
    }
    if e.parm_error_location != 0xffff {
        o.insert("parm_error_location".into(), json!(e.parm_error_location));
    }
    if e.lba != u64::MAX {
        o.insert("lba".into(), json!({"value": e.lba}));
    }
    if e.nsid != u32::MAX {
        o.insert("nsid".into(), json!(e.nsid));
    }
    if e.vs != 0 {
        o.insert("vendor_specific".into(), json!(e.vs));
    }
    Value::Object(o)
}

/// `nvme_error_information_log`: size (ELPE + 1), read (slots this read returned), unread and the logged entries.
fn error_information_log(c: &CtrlId, l: &ErrorLog) -> Value {
    let size = u32::from(c.elpe) + 1;
    let read = l.entries.len() as u32;
    // trailing slots without an error are unused, not logged errors
    let valid = l
        .entries
        .iter()
        .rposition(|e| e.error_count != 0)
        .map_or(0, |i| i + 1);
    let unread = if valid as u32 == read && read < size {
        size - read
    } else {
        0
    };
    let mut o = Map::new();
    o.insert("size".into(), json!(size));
    o.insert("read".into(), json!(read));
    o.insert("unread".into(), json!(unread));
    if valid != 0 {
        let table = l.entries[..valid]
            .iter()
            .map(|e| {
                if e.error_count == 0 {
                    Value::Null
                } else {
                    error_entry(e)
                }
            })
            .collect();
        o.insert("table".into(), Value::Array(table));
    }
    Value::Object(o)
}

/// smartctl's name of the Current Device Self-test Operation field.
fn self_test_operation(op: u8) -> String {
    match op {
        0x0 => "No self-test in progress".to_owned(),
        0x1 => "Short self-test in progress".to_owned(),
        0x2 => "Extended self-test in progress".to_owned(),
        0xe => "Vendor specific self-test in progress".to_owned(),
        o => format!("Unknown status (0x{o:x})"),
    }
}

/// smartctl's name of the self-test code of a result slot.
fn self_test_code(code: u8) -> String {
    match code {
        0x1 => "Short".to_owned(),
        0x2 => "Extended".to_owned(),
        0xe => "Vendor specific".to_owned(),
        c => format!("Unknown (0x{c:x})"),
    }
}

/// smartctl's name of the self-test result of a result slot.
fn self_test_result(result: u8) -> String {
    match result {
        0x0 => "Completed without error".to_owned(),
        0x1 => "Aborted: Self-test command".to_owned(),
        0x2 => "Aborted: Controller Reset".to_owned(),
        0x3 => "Aborted: Namespace removed".to_owned(),
        0x4 => "Aborted: Format NVM command".to_owned(),
        0x5 => "Fatal or unknown test error".to_owned(),
        0x6 => "Completed: unknown failed segment".to_owned(),
        0x7 => "Completed: failed segments".to_owned(),
        0x8 => "Aborted: unknown reason".to_owned(),
        0x9 => "Aborted: sanitize operation".to_owned(),
        r => format!("Unknown result (0x{r:x})"),
    }
}

/// One `nvme_self_test_log.table[]` entry; the diagnostic fields only when the slot's valid-information bits say so.
fn self_test_entry(r: &SelfTestResult) -> Value {
    let (code, result) = (r.code(), r.result());
    let mut o = Map::new();
    o.insert(
        "self_test_code".into(),
        json!({"value": code, "string": self_test_code(code)}),
    );
    o.insert(
        "self_test_result".into(),
        json!({"value": result, "string": self_test_result(result)}),
    );
    o.insert("power_on_hours".into(), json!(r.power_on_hours));
    // the segment number is only meaningful for a test that completed with failed segments
    if result == 0x07 {
        o.insert("segment".into(), json!(r.segment));
    }
    if r.valid & 0x01 != 0 {
        o.insert(
            "nsid".into(),
            json!(if r.nsid == u32::MAX {
                -1
            } else {
                i64::from(r.nsid)
            }),
        );
    }
    if r.valid & 0x02 != 0 {
        o.insert("lba".into(), json!(r.lba));
    }
    if r.valid & 0x04 != 0 {
        o.insert("status_code_type".into(), json!(r.status_code_type));
    }
    if r.valid & 0x08 != 0 {
        o.insert("status_code".into(), json!(r.status_code));
    }
    Value::Object(o)
}

/// `nvme_self_test_log`: the current operation, its completion while a test runs, and the 20 result slots.
fn self_test_log(l: &SelfTestLog) -> Value {
    let operation = l.operation & 0x0f;
    let mut o = Map::new();
    // the log is read with the broadcast NSID: smartctl reports -1
    o.insert("nsid".into(), json!(-1));
    o.insert(
        "current_self_test_operation".into(),
        json!({"value": operation, "string": self_test_operation(operation)}),
    );
    if operation != 0 {
        o.insert(
            "current_self_test_completion_percent".into(),
            json!(l.completion & 0x7f),
        );
    }
    let mut table = vec![Value::Null; l.results.len()];
    let mut used = 0;
    for (i, r) in l.results.iter().enumerate() {
        if r.code() == 0 || r.result() == 0x0f {
            continue; // unused slot
        }
        table[i] = self_test_entry(r);
        used = i + 1;
    }
    if used != 0 {
        table.truncate(used);
        o.insert("table".into(), Value::Array(table));
    }
    Value::Object(o)
}

/// Render the `smartctl -x --json` NVMe document (smartctl 7.4 schema, `json_format_version` 1.0) from the identify
/// pages, the SMART/Health log and the two device-health log pages, plus the device-health extra key `nvme_vendor`
/// (doc/spec/devicehealth.md). Absent are only smartctl's own metadata (`smartctl.argv`, `build_info`, `svn_revision`,
/// `pre_release`); the self-test section is omitted when the controller reports no self-test support (OACS bit 4), as
/// smartctl does. `now_unix` = `local_time`.
pub fn render_smartctl_json(m: &DevMeta, h: &Health, vendor: &str, now_unix: u64) -> String {
    let (id, s) = (&h.identify, &h.smart);
    let c = &id.ctrl;
    let cur = id.ns.format();
    let lba = cur.data_bytes();
    let (warn, crit) = (c.wctemp, c.cctemp);
    let mut doc = Map::new();
    doc.insert("json_format_version".into(), json!([1, 0]));
    // smartctl's schema; version, platform and exit status are the ones this daemon fills (never smartctl's own)
    doc.insert(
        "smartctl".into(),
        json!({"version": [7, 4], "platform_info": "croit-flashstore-osd", "exit_status": 0}),
    );
    doc.insert(
        "device".into(),
        json!({"name": m.node(), "info_name": m.node(), "type": "nvme", "protocol": "NVMe"}),
    );
    doc.insert("model_name".into(), json!(m.ident.model));
    doc.insert("serial_number".into(), json!(m.ident.serial));
    doc.insert("firmware_version".into(), json!(m.ident.firmware));
    doc.insert(
        "nvme_pci_vendor".into(),
        json!({"id": c.vid, "subsystem_id": c.ssvid}),
    );
    doc.insert("nvme_ieee_oui_identifier".into(), json!(c.ieee));
    // smartctl prints the NVM capacities only when the controller reports them
    if c.tnvmcap != 0 || c.unvmcap != 0 {
        doc.insert("nvme_total_capacity".into(), json!(c.tnvmcap));
        doc.insert("nvme_unallocated_capacity".into(), json!(c.unvmcap));
    }
    doc.insert("nvme_controller_id".into(), json!(c.cntlid));
    doc.insert(
        "nvme_version".into(),
        json!({"string": nvme_version(c.ver), "value": c.ver}),
    );
    doc.insert("nvme_number_of_namespaces".into(), json!(c.nn));
    doc.insert("nvme_namespaces".into(), json!([namespace(&id.ns)]));
    doc.insert("user_capacity".into(), capacity(id.ns.ncap, lba));
    doc.insert("logical_block_size".into(), json!(lba));
    doc.insert(
        "smart_support".into(),
        json!({"available": true, "enabled": true}),
    );
    doc.insert(
        "local_time".into(),
        json!({"time_t": now_unix, "asctime": asctime_utc(now_unix)}),
    );
    doc.insert(
        "nvme_firmware_update_capabilities".into(),
        json!({
            "value": c.frmw,
            "slots": (c.frmw >> 1) & 0x07,
            "first_slot_is_read_only": c.frmw & 0x01 != 0,
            // smartctl's key name (sic)
            "activiation_without_reset": c.frmw & 0x10 != 0,
            "multiple_update_detection": c.frmw & 0x20 != 0,
            "other": c.frmw & 0xc0,
        }),
    );
    doc.insert(
        "nvme_optional_admin_commands".into(),
        json!({
            "value": c.oacs,
            "security_send_receive": c.oacs & 0x0001 != 0,
            "format_nvm": c.oacs & 0x0002 != 0,
            "firmware_download": c.oacs & 0x0004 != 0,
            "namespace_management": c.oacs & 0x0008 != 0,
            "self_test": c.oacs & 0x0010 != 0,
            "directives": c.oacs & 0x0020 != 0,
            "mi_send_receive": c.oacs & 0x0040 != 0,
            "virtualization_management": c.oacs & 0x0080 != 0,
            "doorbell_buffer_config": c.oacs & 0x0100 != 0,
            "get_lba_status": c.oacs & 0x0200 != 0,
            "command_and_feature_lockdown": c.oacs & 0x0400 != 0,
            "other": c.oacs & 0xf800,
        }),
    );
    doc.insert(
        "nvme_optional_nvm_commands".into(),
        json!({
            "value": c.oncs,
            "compare": c.oncs & 0x0001 != 0,
            "write_uncorrectable": c.oncs & 0x0002 != 0,
            "dataset_management": c.oncs & 0x0004 != 0,
            "write_zeroes": c.oncs & 0x0008 != 0,
            "save_select_feature_nonzero": c.oncs & 0x0010 != 0,
            "reservations": c.oncs & 0x0020 != 0,
            "timestamp": c.oncs & 0x0040 != 0,
            "verify": c.oncs & 0x0080 != 0,
            "copy": c.oncs & 0x0100 != 0,
            "other": c.oncs & 0xfe00,
        }),
    );
    doc.insert(
        "nvme_log_page_attributes".into(),
        json!({
            "value": c.lpa,
            "smart_health_per_namespace": c.lpa & 0x01 != 0,
            "commands_effects_log": c.lpa & 0x02 != 0,
            "extended_get_log_page_cmd": c.lpa & 0x04 != 0,
            "telemetry_log": c.lpa & 0x08 != 0,
            "persistent_event_log": c.lpa & 0x10 != 0,
            "supported_log_pages_log": c.lpa & 0x20 != 0,
            "telemetry_data_area_4": c.lpa & 0x40 != 0,
            "other": c.lpa & 0x80,
        }),
    );
    if c.mdts != 0 {
        doc.insert(
            "nvme_maximum_data_transfer_pages".into(),
            json!(1u32 << c.mdts.min(31)),
        );
    }
    let mut thresholds = Map::new();
    if warn != 0 {
        thresholds.insert("warning".into(), json!(i32::from(warn) - 273));
    }
    if crit != 0 {
        thresholds.insert("critical".into(), json!(i32::from(crit) - 273));
    }
    if !thresholds.is_empty() {
        doc.insert(
            "nvme_composite_temperature_threshold".into(),
            Value::Object(thresholds),
        );
    }
    doc.insert("nvme_power_states".into(), power_states(c));
    doc.insert("smart_status".into(), smart_status(s.critical_warning));
    doc.insert("nvme_smart_health_information_log".into(), smart_log(c, s));
    doc.insert(
        "spare_available".into(),
        json!({
            "current_percent": s.available_spare,
            "threshold_percent": s.available_spare_threshold,
        }),
    );
    doc.insert(
        "endurance_used".into(),
        json!({"current_percent": s.percentage_used}),
    );
    doc.insert("power_cycle_count".into(), json!(s.power_cycles));
    doc.insert("power_on_time".into(), json!({"hours": s.power_on_hours}));
    let mut temperature = Map::new();
    if s.temperature_k != 0 {
        temperature.insert("current".into(), json!(i32::from(s.temperature_k) - 273));
    }
    if warn != 0 {
        temperature.insert("op_limit_max".into(), json!(i32::from(warn) - 273));
    }
    if crit != 0 {
        temperature.insert("critical_limit_max".into(), json!(i32::from(crit) - 273));
    }
    if !temperature.is_empty() {
        doc.insert("temperature".into(), Value::Object(temperature));
    }
    doc.insert(
        "nvme_error_information_log".into(),
        error_information_log(c, &h.error),
    );
    if let Some(l) = &h.self_test {
        doc.insert("nvme_self_test_log".into(), self_test_log(l));
    }
    // the extra key of the device-health document (both routes): the vendor `nvme <vendor> smart-log-add` would use
    // ("unknown" when no udev/sysfs vendor exists, as the classic route reports it)
    doc.insert(
        "nvme_vendor".into(),
        json!(if vendor.is_empty() { "unknown" } else { vendor }),
    );
    Value::Object(doc).to_string()
}

static META: Mutex<Option<DevMeta>> = Mutex::new(None);
static SMART: Mutex<Option<String>> = Mutex::new(None);

/// Daemon start: publish the device identity (boot metadata, `list_devices`, `smart`).
pub fn set_device(m: DevMeta) {
    if let Ok(mut cell) = META.lock() {
        *cell = Some(m);
    }
}

/// Background refresh: latest smartctl-style JSON.
pub fn set_smart_json(j: String) {
    if let Ok(mut cell) = SMART.lock() {
        *cell = Some(j);
    }
}

pub fn device() -> Option<DevMeta> {
    META.lock().ok().and_then(|cell| cell.clone())
}

pub fn smart_json() -> Option<String> {
    SMART.lock().ok().and_then(|cell| cell.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page() -> Vec<u8> {
        let mut b = vec![0u8; 512];
        b[0] = 0;
        b[1..3].copy_from_slice(&313u16.to_le_bytes()); // 40 C
        b[3] = 100;
        b[4] = 10;
        b[5] = 7;
        b[32..40].copy_from_slice(&1234u64.to_le_bytes());
        b[48..56].copy_from_slice(&99u64.to_le_bytes());
        b[128..136].copy_from_slice(&4321u64.to_le_bytes());
        b[160..168].copy_from_slice(&2u64.to_le_bytes());
        b[200..202].copy_from_slice(&300u16.to_le_bytes());
        b
    }

    #[test]
    fn parse_fields() {
        let s = Smart::parse(&page()).unwrap();
        assert_eq!(s.temperature_k, 313);
        assert_eq!(s.percentage_used, 7);
        assert_eq!(s.data_units_read, 1234);
        assert_eq!(s.data_units_written, 99);
        assert_eq!(s.power_on_hours, 4321);
        assert_eq!(s.media_errors, 2);
        assert_eq!(s.temp_sensors_k[0], 300);
        assert!(Smart::parse(&[0; 100]).is_none());
    }

    #[test]
    fn id_form() {
        // classic form: raw fixed-width fields (MN 40 B, SN 20 B, space padded), spaces -> `_`
        let mut mn = [b' '; 40];
        mn[..26].copy_from_slice(b"SAMSUNG MZQL27T6HBLA-00A07");
        let mut sn = [b' '; 20];
        sn[..14].copy_from_slice(b"S6CKNS0X903238");
        let i = Ident::from_raw(&mn, &sn, b"1.0     ");
        assert_eq!(
            i.device_id(),
            "SAMSUNG_MZQL27T6HBLA-00A07_______________S6CKNS0X903238______"
        );
        assert_eq!(
            (i.model.as_str(), i.serial.as_str(), i.firmware.as_str()),
            ("SAMSUNG MZQL27T6HBLA-00A07", "S6CKNS0X903238", "1.0")
        );
        // NUL padded fields end at the first NUL
        let j = Ident::from_raw(b"Dell Ent\0\0\0", b"S7ABC\0\0", b"1.0");
        assert_eq!(j.device_id(), "Dell_Ent_S7ABC");
        assert_eq!(Ident::default().device_id(), "");
        assert_eq!(Ident::from_raw(b"M", b"    ", b"").device_id(), "");
    }

    #[test]
    fn kernel_block_names() {
        assert_eq!(block_name("ng2n1"), "nvme2n1");
        assert_eq!(block_name("nvme2n1"), "nvme2n1");
        assert_eq!(block_name("ngfoo"), "ngfoo");
        let k = DevMeta {
            name: "nvme2n1".into(),
            pci: "0000:01:00.0".into(),
            kernel: true,
            ..Default::default()
        };
        assert_eq!(k.node(), "/dev/nvme2n1");
        assert_eq!(k.path(), "pci-0000:01:00.0-nvme-1");
        let s = DevMeta {
            name: "0000:01:00.0".into(),
            pci: "0000:01:00.0".into(),
            ..Default::default()
        };
        assert_eq!(s.node(), "spdk:0000:01:00.0");
    }

    #[test]
    fn smart_error_classifies_permission() {
        let e = std::io::Error::from_raw_os_error(1); // EPERM
        assert!(matches!(
            SmartError::from_io("x".into(), &e),
            SmartError::Denied(_)
        ));
        let e = std::io::Error::from_raw_os_error(13); // EACCES
        assert!(matches!(
            SmartError::from_io("x".into(), &e),
            SmartError::Denied(_)
        ));
        let e = std::io::Error::from_raw_os_error(5); // EIO
        assert!(matches!(
            SmartError::from_io("x".into(), &e),
            SmartError::Failed(_)
        ));
    }

    /// Identify Controller + Namespace pages of a 7.68 TB drive with 512/4096 B formats, 5 power states.
    fn pages() -> (Vec<u8>, Vec<u8>) {
        let mut c = vec![0u8; 4096];
        let mut n = vec![0u8; 4096];
        c[0..2].copy_from_slice(&0x144d_u16.to_le_bytes());
        c[2..4].copy_from_slice(&0x144d_u16.to_le_bytes());
        c[4..18].copy_from_slice(b"S6CKNS0X903238");
        c[24..50].copy_from_slice(b"SAMSUNG MZQL27T6HBLA-00A07");
        c[64..72].copy_from_slice(b"GDC59C2Q");
        c[73..76].copy_from_slice(&[0x38, 0x25, 0x00]); // IEEE OUI 0x002538, little endian
        c[77] = 7; // MDTS: 128 pages
        c[78..80].copy_from_slice(&1u16.to_le_bytes());
        c[80..84].copy_from_slice(&0x0001_0400u32.to_le_bytes()); // NVMe 1.4
        c[256..258].copy_from_slice(&0x001f_u16.to_le_bytes());
        c[260] = 0x06;
        c[261] = 0x06;
        c[262] = 63; // 64 error log entries
        c[263] = 4; // 5 power states
        c[266..268].copy_from_slice(&358u16.to_le_bytes()); // 85 C
        c[268..270].copy_from_slice(&363u16.to_le_bytes()); // 90 C
        c[280..296].copy_from_slice(&7_681_501_126_656u128.to_le_bytes());
        c[516..520].copy_from_slice(&1u32.to_le_bytes());
        c[520..522].copy_from_slice(&0x005f_u16.to_le_bytes());
        for (i, power) in [830u16, 450, 300, 220, 150].into_iter().enumerate() {
            let o = 2048 + 32 * i;
            c[o..o + 2].copy_from_slice(&power.to_le_bytes());
            c[o + 4..o + 8].copy_from_slice(&(i as u32 * 500).to_le_bytes());
            c[o + 8..o + 12].copy_from_slice(&(i as u32 * 5000).to_le_bytes());
        }
        let blocks = 15_002_825_728u64;
        for off in [0, 8, 16] {
            n[off..off + 8].copy_from_slice(&blocks.to_le_bytes());
        }
        n[25] = 1; // two LBA formats
        n[120..128].copy_from_slice(&[0x00, 0x25, 0x38, 0x91, 0x31, 0x40, 0x66, 0x07]);
        n[130] = 9; // format 0: 512 B
        n[134] = 12; // format 1: 4096 B
        (c, n)
    }

    fn identify() -> Identify {
        let (c, n) = pages();
        Identify::parse(&c, &n, 1).unwrap()
    }

    /// Error Information log: one entry with every optional field, one sparse entry, 14 unused slots.
    fn error_page() -> Vec<u8> {
        let mut b = vec![0u8; 16 * 64];
        b[0..8].copy_from_slice(&7u64.to_le_bytes()); // error_count
        b[8..10].copy_from_slice(&3u16.to_le_bytes()); // SQ id
        b[10..12].copy_from_slice(&0x1234u16.to_le_bytes()); // command id
        // DNR, SCT 2 (media), SC 0x81 (unrecovered read error), phase tag 1
        b[12..14].copy_from_slice(&0x8503u16.to_le_bytes());
        b[14..16].copy_from_slice(&0x0102u16.to_le_bytes()); // parameter error location
        b[16..24].copy_from_slice(&123_456_789u64.to_le_bytes()); // LBA
        b[24..28].copy_from_slice(&1u32.to_le_bytes()); // NSID
        b[28] = 0x42; // vendor specific
        let e = &mut b[64..128];
        e[0..8].copy_from_slice(&3u64.to_le_bytes());
        // SQ id, command id and status field stay 0xffff: smartctl omits them
        e[8..10].copy_from_slice(&0xffffu16.to_le_bytes());
        e[10..12].copy_from_slice(&0xffffu16.to_le_bytes());
        e[12..14].copy_from_slice(&0xffffu16.to_le_bytes());
        e[14..16].copy_from_slice(&0xffffu16.to_le_bytes());
        e[16..24].copy_from_slice(&u64::MAX.to_le_bytes());
        e[24..28].copy_from_slice(&2u32.to_le_bytes());
        b
    }

    /// Device Self-test log: no test running, one clean short test, one extended test with a failed segment.
    fn self_test_page() -> Vec<u8> {
        let mut b = vec![0u8; SelfTestLog::BYTES];
        b[0] = 0; // no self-test in progress
        b[1] = 0;
        b[4] = 0x10; // slot 0: short test, completed without error
        b[8..16].copy_from_slice(&3100u64.to_le_bytes());
        let e = 4 + 28; // slot 1
        b[e] = 0x27; // extended test, completed with failed segments
        b[e + 1] = 2; // segment 2
        b[e + 2] = 0x0f; // NSID, LBA, status code type and status code are valid
        b[e + 4..e + 12].copy_from_slice(&2000u64.to_le_bytes());
        b[e + 12..e + 16].copy_from_slice(&1u32.to_le_bytes());
        b[e + 16..e + 24].copy_from_slice(&123_456u64.to_le_bytes());
        b[e + 24] = 4;
        b[e + 25] = 3;
        b
    }

    fn health() -> Health {
        Health {
            identify: identify(),
            smart: Smart::parse(&page()).unwrap(),
            error: ErrorLog::parse(&error_page()).unwrap(),
            self_test: Some(SelfTestLog::parse(&self_test_page()).unwrap()),
        }
    }

    #[test]
    fn identify_pages_parse() {
        let id = identify();
        assert_eq!(
            (
                id.ident.model.as_str(),
                id.ident.serial.as_str(),
                id.ident.firmware.as_str()
            ),
            ("SAMSUNG MZQL27T6HBLA-00A07", "S6CKNS0X903238", "GDC59C2Q")
        );
        assert_eq!(
            (id.ctrl.vid, id.ctrl.ieee, id.ctrl.ver),
            (0x144d, 9528, 66560)
        );
        assert_eq!(id.ctrl.mdts, 7);
        assert_eq!((id.ctrl.wctemp, id.ctrl.cctemp), (358, 363));
        assert_eq!(id.ctrl.tnvmcap, 7_681_501_126_656);
        assert_eq!(id.ctrl.npss, 4);
        assert_eq!(id.ctrl.elpe, 63);
        assert_eq!(id.ctrl.error_log_entries(), 16);
        assert!(id.ctrl.self_test());
        assert_eq!(id.ctrl.psd[4].max_power, 150);
        assert_eq!(
            (id.ctrl.psd[4].entry_lat, id.ctrl.psd[4].exit_lat),
            (2000, 20000)
        );
        assert_eq!(id.ns.id, 1);
        assert_eq!(id.ns.nsze, 15_002_825_728);
        assert_eq!(id.ns.nlbaf, 1);
        assert_eq!((id.ns.format().ds, id.ns.format().ms), (9, 0));
        assert_eq!(id.ns.format_index(), 0);
        assert_eq!(id.ns.lbaf[1].ds, 12);
        assert_eq!(id.ns.eui64[0..3], [0x00, 0x25, 0x38]);
        // NVMe 2.0 FLBAS bit 5 carries the high format index bit
        let mut b = pages().1;
        b[26] = 0x20 | 1;
        assert_eq!(NsId::parse(&b, 1).format_index(), 17);
        // a short page is not a device
        assert!(Identify::parse(&[0u8; 100], &[0u8; 4096], 1).is_none());
    }

    #[test]
    fn nvme_versions_and_asctime() {
        assert_eq!(nvme_version(0), "<1.2");
        assert_eq!(nvme_version(0x0001_0400), "1.4");
        assert_eq!(nvme_version(0x0001_0402), "1.4.2");
        assert_eq!(asctime_utc(0), "Thu Jan  1 00:00:00 1970 UTC");
        assert_eq!(asctime_utc(1_700_000_000), "Tue Nov 14 22:13:20 2023 UTC");
        assert_eq!(asctime_utc(1_794_303_600), "Tue Nov 10 09:40:00 2026 UTC");
    }

    #[test]
    fn smartctl_json_is_valid_and_has_devicehealth_keys() {
        let m = DevMeta {
            name: "0000:03:00.0".into(),
            pci: "0000:03:00.0".into(),
            kernel: false,
            ident: Ident::from_raw(b"M \"q\"", b"S1", b"F"),
            size_bytes: 4096 * 1000,
            iu_bytes: 16 << 10,
            nows_bytes: 128 << 10,
        };
        let j = render_smartctl_json(&m, &health(), "samsung", 1_700_000_000);
        let v: Value = serde_json::from_str(&j).expect("valid json");
        assert_eq!(v["model_name"], "M \"q\"");
        assert_eq!(v["device"]["name"], "spdk:0000:03:00.0");
        assert_eq!(v["logical_block_size"], 512);
        assert_eq!(v["user_capacity"]["blocks"], 15_002_825_728u64);
        assert_eq!(v["user_capacity"]["bytes"], 15_002_825_728u64 * 512);
        assert_eq!(v["nvme_smart_health_information_log"]["percentage_used"], 7);
        assert_eq!(v["nvme_smart_health_information_log"]["temperature"], 40);
        assert_eq!(v["smart_status"]["passed"], true);
        assert_eq!(v["temperature"]["current"], 40);
        assert_eq!(v["temperature"]["op_limit_max"], 85);
        assert_eq!(v["nvme_vendor"], "samsung");
        assert_eq!(v["nvme_power_states"].as_array().unwrap().len(), 5);
        assert_eq!(
            v["nvme_namespaces"][0]["lba_formats"][1]["data_bytes"],
            4096
        );
        // the two device-health logs: sizes from ELPE, entries as smartctl renders them
        let e = &v["nvme_error_information_log"];
        assert_eq!(
            (e["size"].as_u64(), e["read"].as_u64()),
            (Some(64), Some(16))
        );
        assert_eq!(e["unread"], 0);
        let t = &e["table"][0];
        assert_eq!(t["error_count"], 7);
        assert_eq!(t["submission_queue_id"], 3);
        assert_eq!(t["command_id"], 0x1234);
        assert_eq!(t["status_field"]["value"], 0x4281);
        assert_eq!(t["status_field"]["do_not_retry"], true);
        assert_eq!(t["status_field"]["status_code_type"], 2);
        assert_eq!(t["status_field"]["status_code"], 0x81);
        assert_eq!(t["status_field"]["string"], "Unrecovered Read Error");
        assert_eq!(t["phase_tag"], true);
        assert_eq!(t["parm_error_location"], 0x0102);
        assert_eq!(t["lba"]["value"], 123_456_789u64);
        assert_eq!(t["nsid"], 1);
        assert_eq!(t["vendor_specific"], 0x42);
        // fields the controller logged as 0xffff are absent, as smartctl omits them
        let u = &e["table"][1];
        assert_eq!(u["error_count"], 3);
        assert!(u.get("submission_queue_id").is_none(), "{u}");
        assert!(u.get("command_id").is_none(), "{u}");
        assert!(u.get("status_field").is_none(), "{u}");
        assert!(u.get("parm_error_location").is_none(), "{u}");
        assert!(u.get("lba").is_none(), "{u}");
        assert_eq!(u["nsid"], 2);
        let st = &v["nvme_self_test_log"];
        assert_eq!(st["nsid"], -1);
        assert_eq!(
            st["current_self_test_operation"]["string"],
            "No self-test in progress"
        );
        assert!(st.get("current_self_test_completion_percent").is_none());
        assert_eq!(st["table"].as_array().unwrap().len(), 2);
        assert_eq!(st["table"][0]["self_test_code"]["string"], "Short");
        assert_eq!(
            st["table"][0]["self_test_result"]["string"],
            "Completed without error"
        );
        assert_eq!(st["table"][0]["power_on_hours"], 3100);
        assert!(st["table"][0].get("segment").is_none());
        assert_eq!(st["table"][1]["self_test_code"]["value"], 2);
        assert_eq!(
            st["table"][1]["self_test_result"]["string"],
            "Completed: failed segments"
        );
        assert_eq!(st["table"][1]["segment"], 2);
        assert_eq!(st["table"][1]["nsid"], 1);
        assert_eq!(st["table"][1]["lba"], 123_456);
        assert_eq!(st["table"][1]["status_code_type"], 4);
        assert_eq!(st["table"][1]["status_code"], 3);
    }

    /// smartctl leaves the self-test section out when the controller reports no self-test support (OACS bit 4).
    #[test]
    fn smartctl_json_omits_an_unsupported_self_test_log() {
        let m = DevMeta::default();
        let mut h = health();
        h.identify.ctrl.oacs &= !0x0010;
        h.self_test = None;
        let v: Value =
            serde_json::from_str(&render_smartctl_json(&m, &h, "unknown", 1_700_000_000)).unwrap();
        assert!(v.get("nvme_self_test_log").is_none(), "{v}");
        assert!(v.get("nvme_error_information_log").is_some());
    }

    /// A running test reports its completion; unused result slots stay out of the table.
    #[test]
    fn self_test_log_reports_the_running_operation() {
        let mut b = self_test_page();
        b[0] = 0x02; // extended self-test in progress
        b[1] = 55;
        let l = SelfTestLog::parse(&b).unwrap();
        let v = self_test_log(&l);
        assert_eq!(v["current_self_test_operation"]["value"], 2);
        assert_eq!(
            v["current_self_test_operation"]["string"],
            "Extended self-test in progress"
        );
        assert_eq!(v["current_self_test_completion_percent"], 55);
        assert!(SelfTestLog::parse(&b[..100]).is_none());
        // an all-zero log has no table
        let empty = SelfTestLog::parse(&vec![0u8; SelfTestLog::BYTES]).unwrap();
        assert!(self_test_log(&empty).get("table").is_none());
    }

    /// `size` is ELPE + 1 and `unread` counts the slots a read of a full log leaves behind, as smartctl reports them.
    #[test]
    fn error_log_size_read_unread() {
        let id = identify();
        let mut b = vec![0u8; 16 * 64];
        for (i, e) in b.as_chunks_mut::<64>().0.iter_mut().enumerate() {
            e[0..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
        }
        let full = ErrorLog::parse(&b).unwrap();
        let v = error_information_log(&id.ctrl, &full);
        assert_eq!(
            (v["size"].as_u64(), v["read"].as_u64(), v["unread"].as_u64()),
            (Some(64), Some(16), Some(48))
        );
        // fewer logged errors than slots read: nothing is unread
        let v = error_information_log(&id.ctrl, &ErrorLog::parse(&error_page()).unwrap());
        assert_eq!(v["unread"], 0);
        assert_eq!(v["table"].as_array().unwrap().len(), 2);
        // ELPE 0: one entry, no unread
        let mut c = id.ctrl.clone();
        c.elpe = 0;
        assert_eq!(c.error_log_entries(), 1);
        assert_eq!(error_information_log(&c, &ErrorLog::default())["size"], 1);
        assert!(ErrorLog::parse(&[]).is_none());
        assert!(ErrorLog::parse(&[0u8; 100]).is_none());
    }

    /// smartctl's status names: the table's message, else the status class and the raw code.
    #[test]
    fn status_strings() {
        assert_eq!(status_string(0), "Successful Completion");
        assert_eq!(status_string(0x0281), "Unrecovered Read Error");
        assert_eq!(status_string(0x011d), "Device Self-test In Progress");
        assert_eq!(status_string(0x0082), "Namespace Not Ready");
        assert_eq!(
            status_string(0x01c0),
            "Vendor Specific Command Specific Status 0xc0"
        );
        assert_eq!(status_string(0x0380), "Unknown Path Related Status 0x80");
        assert_eq!(status_string(0x0580), "Unknown Status 0x5/0x80");
        assert_eq!(status_string(0x0780), "Vendor Specific Status 0x80");
    }

    #[test]
    fn smartctl_json_omits_an_unavailable_temperature_sensor() {
        let m = DevMeta {
            name: "nvme0n1".into(),
            kernel: true,
            ..Default::default()
        };
        // a controller without a temperature sensor reports 0 K: smartctl leaves the keys out, never -273 C
        let s = Smart::parse(&vec![0u8; 512]).unwrap();
        let id = Identify::default();
        let h = Health {
            identify: id,
            smart: s,
            ..Default::default()
        };
        let j = render_smartctl_json(&m, &h, "unknown", 1_700_000_000);
        let v: Value = serde_json::from_str(&j).expect("valid json");
        assert!(!j.contains("-273"), "{j}");
        assert!(v.get("temperature").is_none(), "{j}");
        assert!(
            v["nvme_smart_health_information_log"]
                .get("temperature")
                .is_none(),
            "{j}"
        );
        assert!(
            v["nvme_smart_health_information_log"]
                .get("temperature_sensors")
                .is_none(),
            "{j}"
        );
    }

    /// A power state that reports active/idle power carries them as `{value, scale, units_per_watt}` (smartctl's
    /// `format_power`); a zero scale means "not reported" and leaves the key out.
    #[test]
    fn power_state_power_values() {
        let p = PowerState {
            max_power: 830,
            flags: 0,
            active_power: 450,
            active_work_scale: 2,
            idle_power: 20,
            idle_scale: 0,
            ..Default::default()
        };
        let v = power_state(&p);
        assert_eq!(v["max_power"]["value"], 830);
        assert_eq!(v["max_power"]["scale"], 2);
        assert_eq!(v["max_power"]["units_per_watt"], 100);
        assert_eq!(v["active_power"]["value"], 450);
        assert_eq!(v["active_power"]["units_per_watt"], 100);
        assert!(v.get("idle_power").is_none());
        // flags bit 0: 0.0001 W units
        let q = power_state(&PowerState {
            flags: 1,
            max_power: 42,
            ..Default::default()
        });
        assert_eq!(q["max_power"]["scale"], 1);
        assert_eq!(q["max_power"]["units_per_watt"], 10_000);
    }
}

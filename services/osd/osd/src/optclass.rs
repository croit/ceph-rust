// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! What this daemon does with each option of the pinned Ceph schema (adr 0021 am. 85): `implemented` (a consumer reads
//! the value), `not_applicable` (the concept does not exist in this OSD; a fixed behaviour, the value is not read) or
//! `missing` (accepted and shown, no effect). Every accepted option has exactly one class and one reason, so a setting
//! the daemon does not use is loud (`config show`, `status`, the startup warning, the mon config report, the reply of a
//! runtime `config set`) instead of silently ignored.
//!
//! The audited table is the data file `data/ceph-config-classes.txt` (`scripts/gen-ceph-config-classes.sh`): one row per
//! audited option, class and reason in the audit's own words. The remaining schema options are classified here: options
//! of another Ceph daemon or module ([`FOREIGN`]) and the few schema options no audit row covers ([`UNAUDITED`]). A
//! schema option that neither table covers fails the `every_schema_option_has_exactly_one_class` test, so there is no
//! silent default bucket.
use crate::config::{ConfigDb, Level, norm};
use crate::schema;
use std::collections::BTreeMap;
use std::sync::OnceLock;

/// What the daemon does with an option's value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Class {
    /// A consumer reads the value.
    Implemented,
    /// The concept does not exist in this OSD (a fixed behaviour, the value is not read).
    NotApplicable,
    /// Accepted and shown, no effect.
    Missing,
}

impl Class {
    /// The name `config show`, `status` and the startup warning print.
    pub fn name(self) -> &'static str {
        match self {
            Class::Implemented => "implemented",
            Class::NotApplicable => "not_applicable",
            Class::Missing => "missing",
        }
    }

    /// The data table's spelling of the class, `None` for anything else (a corrupt table row).
    fn parse(s: &str) -> Option<Class> {
        Some(match s {
            "implemented" => Class::Implemented,
            "not_applicable" => Class::NotApplicable,
            "missing" => Class::Missing,
            _ => return None,
        })
    }

    /// The daemon does not read the value: a non-default setting is reported at startup, because a setting the daemon
    /// does not honour must be as loud as one without a consumer.
    pub fn unused(self) -> bool {
        matches!(self, Class::NotApplicable | Class::Missing)
    }
}

/// Class and reason of one option.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub class: Class,
    pub reason: &'static str,
}

/// Data table: `name TAB class TAB reason`, `#` header lines first.
const CLASSES: &str = include_str!("../data/ceph-config-classes.txt");

/// The audited options (one row per option of the v21.2.0 config audit).
fn audited() -> &'static BTreeMap<&'static str, Entry> {
    static T: OnceLock<BTreeMap<&'static str, Entry>> = OnceLock::new();
    T.get_or_init(|| {
        CLASSES
            .lines()
            .filter(|l| !l.starts_with('#'))
            .filter_map(|l| {
                let (name, rest) = l.split_once('\t')?;
                let (class, reason) = rest.split_once('\t')?;
                Some((
                    name,
                    Entry {
                        class: Class::parse(class)?,
                        reason,
                    },
                ))
            })
            .collect()
    })
}

/// Options of another Ceph daemon or module: this OSD never reads them. The first matching prefix wins, so a longer
/// prefix precedes a shorter one (`rgwlc` before `rgw`); the coverage test enforces that order.
const FOREIGN: &[(&str, &str)] = &[
    (
        "rgwlc",
        "option of the RGW lifecycle module, not an OSD option",
    ),
    ("rgw", "option of RGW, not an OSD option"),
    ("mds", "option of MDS, not an OSD option"),
    (
        "cephfs_mirror",
        "option of the CephFS mirror daemon, not an OSD option",
    ),
    ("cephfs", "option of CephFS, not an OSD option"),
    (
        "cephsqlite",
        "option of the cephsqlite tool, not an OSD option",
    ),
    ("client", "option of the CephFS client, not an OSD option"),
    ("mon_", "option of the mon, not an OSD option"),
    ("mgr", "option of the mgr, not an OSD option"),
    ("rbd", "option of RBD, not an OSD option"),
    ("fuse", "option of ceph-fuse, not an OSD option"),
    (
        "immutable",
        "option of the immutable object cache, not an OSD option",
    ),
    ("paxos", "option of the mon's paxos, not an OSD option"),
    ("exporter", "option of ceph-exporter, not an OSD option"),
    ("motr", "option of the motr backend, not an OSD option"),
    ("rados", "option of librados, not an OSD option"),
    (
        "compressor",
        "option of the compressor plugins, not an OSD option",
    ),
    ("qat", "option of the QAT compressor, not an OSD option"),
    ("uadk", "option of the UADK compressor, not an OSD option"),
    ("nvmeof", "option of NVMe-oF, not an OSD option"),
    ("journaler", "option of the journaler, not an OSD option"),
    ("restapi", "option of the REST API, not an OSD option"),
    ("jaeger", "option of the jaeger tracer, not an OSD option"),
    ("gss", "option of GSSAPI authentication, not an OSD option"),
    ("filer", "option of the CephFS filer, not an OSD option"),
    (
        "threadpool",
        "option of the classic thread pool, not an OSD option",
    ),
    (
        "daos",
        "option of an external object store backend, not an OSD option",
    ),
    ("d4n", "option of the d4n filter, not an OSD option"),
    ("breakpad", "option of breakpad, not an OSD option"),
    ("cephadm", "option of cephadm, not an OSD option"),
    (
        "openssl",
        "option of the OpenSSL crypto backend, not an OSD option",
    ),
    ("librados", "option of librados, not an OSD option"),
    ("fio", "option of fio, not an OSD option"),
    (
        "container",
        "option of container image defaults, not an OSD option",
    ),
];

/// Schema options no audit row covers: classified here, the audit stays the source of truth for the rest.
const UNAUDITED: &[(&str, Class, &str)] = &[
    (
        "ceph_assert_supresssions",
        Class::NotApplicable,
        "classic assert suppression knob; this OSD has no classic assert subsystem",
    ),
    (
        "crush_location",
        Class::Implemented,
        "CRUSH location of this OSD, read once at start (crate::crushloc)",
    ),
    (
        "crush_location_hook",
        Class::Implemented,
        "external CRUSH location hook, run once at start (crate::crushloc)",
    ),
    (
        "crush_location_hook_timeout",
        Class::Implemented,
        "bound on the crush_location_hook run (crate::crushloc)",
    ),
    (
        "defer_client_eviction_on_laggy_osds",
        Class::NotApplicable,
        "read by the mon, which decides client eviction",
    ),
    (
        "device_failure_prediction_mode",
        Class::NotApplicable,
        "devicehealth decision of the mgr, not an OSD option",
    ),
    (
        "ec_extent_cache_size",
        Class::NotApplicable,
        "crimson EC read cache; this OSD serves EC without an extent cache",
    ),
    (
        "ec_pdw_write_mode",
        Class::NotApplicable,
        "crimson EC partial-write mode; not implemented here",
    ),
    (
        "event_tracing",
        Class::NotApplicable,
        "the classic event tracer is not built",
    ),
    (
        "fake_statfs_for_testing",
        Class::NotApplicable,
        "classic test knob for osd statfs; not read",
    ),
    (
        "heartbeat_file",
        Class::NotApplicable,
        "classic heartbeat-to-file debug aid; heartbeats are per peer (osd_heartbeat_*)",
    ),
    (
        "heartbeat_inject_failure",
        Class::NotApplicable,
        "classic heartbeat fault injection; not implemented",
    ),
    (
        "heartbeat_interval",
        Class::NotApplicable,
        "classic daemon heartbeat-map interval; this OSD uses osd_heartbeat_interval / osd_mon_heartbeat_interval",
    ),
    (
        "monmap",
        Class::NotApplicable,
        "client bootstrap monmap file, not an OSD option",
    ),
    (
        "no_config_file",
        Class::Missing,
        "accepted; run always reads the conf file (--conf points elsewhere)",
    ),
    (
        "pool_availability_update_interval",
        Class::NotApplicable,
        "read by the mon's pool availability tracking",
    ),
    (
        "service_unique_id",
        Class::NotApplicable,
        "cephadm service identity, not an OSD option",
    ),
    (
        "subv_metrics_window_interval",
        Class::NotApplicable,
        "mgr volumes module setting",
    ),
    (
        "target_max_misplaced_ratio",
        Class::NotApplicable,
        "read by the mon's balancer",
    ),
    (
        "thp",
        Class::Missing,
        "accepted; transparent huge pages are a host setting (hwcheck / host-tune), the option is not read",
    ),
    (
        "tmp_file_template",
        Class::NotApplicable,
        "classic temp-file naming of the file store; this store has no such layer",
    ),
];

/// The class and reason of `name` (any spelling of `_` / `-` / space), `None` for a name that is not an option of the
/// pinned schema.
pub fn get(name: &str) -> Option<Entry> {
    let k = norm(name);
    let k = k.as_ref();
    if let Some(e) = audited().get(k) {
        return Some(*e);
    }
    if let Some((_, class, reason)) = UNAUDITED.iter().find(|(n, _, _)| *n == k) {
        return Some(Entry {
            class: *class,
            reason,
        });
    }
    FOREIGN
        .iter()
        .find(|(prefix, _)| k.starts_with(prefix))
        .map(|(_, reason)| Entry {
            class: Class::NotApplicable,
            reason,
        })
}

/// Startup `WARNING CONFIG` lines (adr 0021 am. 85): one line per option whose value this daemon does not read
/// (`not_applicable` / `missing`) and that a source sets to a non-default value. Called once at start, never
/// on an op path; the daemon prints the lines to its log/stderr.
pub fn startup_warnings(conf: &ConfigDb) -> Vec<String> {
    warnings(conf, |level| level != Level::Default as u8)
}

/// The same lines for the values the mon level owns: the mon config arrives after the local start, so
/// [`startup_warnings`] cannot see them. Called when the mon config is applied (a config change, never an op path).
pub fn mon_warnings(conf: &ConfigDb) -> Vec<String> {
    warnings(conf, |level| level == Level::Mon as u8)
}

/// The one `WARNING CONFIG` line for `name` of `class` set to `value`, `None` when the daemon reads the value or
/// `value` is the schema default (nothing is silently ignored, but an honoured or a default setting is no news).
fn line(name: &str, class: Class, reason: &str, value: &str) -> Option<String> {
    if !class.unused() || is_default(name, value) {
        return None;
    }
    Some(format!(
        "WARNING CONFIG {name}={value} is {}: {reason}",
        class.name()
    ))
}

/// Whether `value` is the pinned schema's default of `name`: the table's spelling, or the text the config stores
/// (`0.15` and `0.150000` are the same setting, a float is parsed on the way in).
fn is_default(name: &str, value: &str) -> bool {
    schema::effective_default(name)
        .is_some_and(|d| d == value || crate::config::normalized(name, d).is_ok_and(|p| p == value))
}

/// Whether the daemon writes a log file at all (`obs`): `log_to_file=true` and a non-empty `log_file`. Options that
/// guard the file sink are read, but have no effect without one.
fn writes_log_file(conf: &ConfigDb) -> bool {
    conf.bool("log_to_file", false) && conf.get("log_file").is_none_or(|v| !v.trim().is_empty())
}

/// The reason a *read* option cannot take effect in this configuration (`log_stop_at_utilization` guards the file sink,
/// spec ops-observability 6.9.1), `None` when the daemon honours the value.
fn ineffective(name: &str, conf: &ConfigDb) -> Option<&'static str> {
    match name {
        "log_stop_at_utilization" if !writes_log_file(conf) => Some(
            "the daemon writes no log file (log_to_file=false or log_file empty), so no filesystem is guarded",
        ),
        _ => None,
    }
}

/// The one `WARNING CONFIG` line for an effective `value` of `name`: the unread class, or a read option that cannot
/// take effect here (a non-default value is a setting either way).
fn warn_for(conf: &ConfigDb, name: &str, value: &str) -> Option<String> {
    if let Some(w) = unknown_own(name, value) {
        return Some(w);
    }
    if let Some(reason) = ineffective(name, conf) {
        return (!is_default(name, value))
            .then(|| format!("WARNING CONFIG {name}={value} has no effect: {reason}"));
    }
    let e = get(name)?;
    line(name, e.class, e.reason, value)
}

/// The line for an own option (`flashstore_*`) no table declares: the value is stored as given (spec
/// osd-lifecycle.md 2.9) and no consumer reads it, so it is as loud as an unread Ceph option — one wrong letter in an
/// option name must never be silent (`flashstore_sed_unlock_wate`).
fn unknown_own(name: &str, value: &str) -> Option<String> {
    let k = norm(name);
    (k.starts_with("flashstore_") && !crate::optval::declared_own(&k)).then(|| {
        format!(
            "WARNING CONFIG {name}={value} is unknown: not a declared flashstore_* option (stored as given, no \
             consumer reads it)"
        )
    })
}

/// The line a runtime set (`config set`) of `name` to `value` reports: the same text [`startup_warnings`] and
/// [`mon_warnings`] print, so the operator reads one wording wherever the value came from. `None` for an option this
/// daemon honours and for the schema default.
pub fn set_warning(conf: &ConfigDb, name: &str, value: &str) -> Option<String> {
    warn_for(conf, name, value)
}

/// The unread, non-default settings whose effective source level `keep` accepts.
fn warnings(conf: &ConfigDb, keep: impl Fn(u8) -> bool) -> Vec<String> {
    let mut out = Vec::new();
    for (name, _) in conf.layers() {
        let Some((level, v)) = conf.get_with_level(name) else {
            continue;
        };
        if !keep(level) {
            continue;
        }
        if let Some(line) = warn_for(conf, name, v) {
            out.push(line);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One class and one reason per option of the pinned schema: no option is left in a silent bucket, no option is
    /// classified twice, and the audited table's per-class counts are the audit's (1053 audited options).
    #[test]
    fn every_schema_option_has_exactly_one_class() {
        let mut seen = std::collections::BTreeSet::new();
        for name in schema::names() {
            assert!(seen.insert(name), "{name} is classified twice");
            let e = get(name).unwrap_or_else(|| panic!("{name} has no class"));
            assert!(!e.reason.is_empty(), "{name} has no reason");
        }
        assert_eq!(seen.len(), 2225, "every schema option is classified");
        // the data table itself: no duplicate row, every class name parses
        assert_eq!(
            CLASSES.lines().filter(|l| !l.starts_with('#')).count(),
            audited().len(),
            "a data row does not parse"
        );
        let mut counts = BTreeMap::new();
        for e in audited().values() {
            *counts.entry(e.class.name()).or_insert(0usize) += 1;
        }
        assert_eq!(
            counts,
            BTreeMap::from([
                ("implemented", 269),
                ("not_applicable", 729),
                ("missing", 55),
            ]),
            "audited class counts"
        );
        // the hand-classified additions stay disjoint from the audit and cover every leftover
        for (name, _, reason) in UNAUDITED {
            assert!(!audited().contains_key(name), "{name} is audited too");
            assert!(!reason.is_empty(), "{name} has no reason");
            assert!(
                !FOREIGN.iter().any(|(p, _)| name.starts_with(p)),
                "{name} is also a foreign prefix"
            );
        }
    }

    /// The foreign prefixes are unambiguous: a longer prefix always precedes the shorter one it starts with, so the
    /// first match is also the most specific one.
    #[test]
    fn foreign_prefixes_are_ordered_longest_first() {
        for (i, (a, _)) in FOREIGN.iter().enumerate() {
            for (b, _) in &FOREIGN[i + 1..] {
                assert!(
                    !b.starts_with(a),
                    "prefix {b} must precede {a} (it starts with it)"
                );
            }
        }
    }

    /// A setting the daemon does not read is reported once, with class and reason; a read option, a default value and a
    /// non-schema key are not.
    #[test]
    fn startup_warnings_report_unread_non_default_settings() {
        let mut c = ConfigDb::default();
        c.set(Level::Cmdline, "rgw_thread_pool_size", "3").unwrap();
        c.set(Level::Cmdline, "log_stderr_prefix", "osd").unwrap();
        c.set(Level::Cmdline, "osd_heartbeat_grace", "30").unwrap();
        c.set(Level::Cmdline, "log_to_syslog", "true").unwrap(); // implemented (the syslog sink): no line
        c.set(Level::Cmdline, "log_to_graylog", "false").unwrap(); // the default: no line
        c.set(Level::Cmdline, "flashstore_cores", "4").unwrap(); // not a Ceph option
        assert_eq!(
            startup_warnings(&c),
            [
                "WARNING CONFIG log_stderr_prefix=osd is missing: real log behaviour: the stderr line format is \
                 fixed ([uptime] text)",
                "WARNING CONFIG rgw_thread_pool_size=3 is not_applicable: option of RGW, not an OSD option",
            ]
        );
        // a mon value is a setting too; `mon_warnings` reports it when the mon config is applied, `startup_warnings`
        // reports it whenever it is already there at start
        let mut c = ConfigDb::default();
        c.apply_mon(&BTreeMap::from([(
            "mds_cache_memory_limit".into(),
            "1".into(),
        )]));
        let want = [
            "WARNING CONFIG mds_cache_memory_limit=1 is not_applicable: option of MDS, not an OSD option",
        ];
        assert_eq!(mon_warnings(&c), want);
        assert_eq!(startup_warnings(&c), want);
        // a mon value a local source overrides is not the effective value: the local one is reported instead
        c.set(Level::File, "mds_cache_memory_limit", "2").unwrap();
        assert!(mon_warnings(&c).is_empty());
        assert_eq!(
            startup_warnings(&c),
            [
                "WARNING CONFIG mds_cache_memory_limit=2 is not_applicable: option of MDS, not an OSD option"
            ]
        );
    }

    /// An own option (`flashstore_*`) no table declares is stored as given (spec osd-lifecycle.md 2.9) and reported in
    /// the same `WARNING CONFIG` wording as an unread Ceph option: a mistyped own option is never silent, and a
    /// declared own option is never reported. The wording carries the option, so it names the typo.
    #[test]
    fn undeclared_own_options_are_reported_and_declared_ones_are_not() {
        let mut c = ConfigDb::default();
        c.set(Level::File, "flashstore_sed_unlock_wate", "30")
            .unwrap();
        let w = startup_warnings(&c);
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(
            w[0].starts_with("WARNING CONFIG flashstore_sed_unlock_wate=30 is unknown"),
            "{}",
            w[0]
        );
        assert!(w[0].contains("no consumer reads it"), "{}", w[0]);
        assert_eq!(c.get("flashstore_sed_unlock_wate"), Some("30"), "kept");
        // the same line in the reply of a runtime set (adr 0021 am. 86)
        assert_eq!(
            set_warning(&c, "flashstore_sed_unlock_wate", "30"),
            Some(w[0].clone())
        );
        // a declared own option: no line, and a `flashstore_` key of the Ceph schema does not exist
        c.set(Level::File, "flashstore_port_base", "7000").unwrap();
        assert!(
            startup_warnings(&c)
                .iter()
                .all(|l| !l.contains("flashstore_port_base"))
        );
        assert_eq!(set_warning(&c, "flashstore_port_base", "7000"), None);
    }

    /// Every fixed-behaviour option (once `mapped`: the mechanism exists, the value is not read) is as loud as an
    /// option without a consumer: a value the behaviour cannot honour reports one `WARNING CONFIG` line, the schema
    /// default (the value the behaviour implements) reports none. The table below is all 20 of them.
    #[test]
    fn not_applicable_options_report_a_value_they_do_not_honour() {
        const FIXED: &[(&str, &str)] = &[
            ("auth_debug", "true"),
            ("bdev_enable_discard", "true"),
            ("bluestore_clone_cow", "false"),
            ("bluestore_csum_type", "xxhash64"),
            ("bluestore_warn_on_spurious_read_errors", "false"),
            ("err_to_stderr", "false"),
            ("fatal_signal_handlers", "false"),
            ("log_flush_on_exit", "true"),
            ("mgr_stats_period", "6"),
            ("mgr_stats_threshold", "6"),
            ("ms_bind_before_connect", "true"),
            ("ms_bind_msgr1", "false"),
            ("ms_bind_msgr2", "false"),
            ("ms_tcp_nodelay", "false"),
            ("osd_numa_auto_affinity", "false"),
            ("osd_numa_prefer_iface", "false"),
            ("osd_peering_op_priority", "63"),
            ("osd_skip_data_digest", "true"),
            ("perf", "false"),
            ("rocksdb_delete_range_threshold", "65536"),
        ];
        for &(name, value) in FIXED {
            let e = get(name).unwrap_or_else(|| panic!("{name} has no class"));
            assert_eq!(e.class, Class::NotApplicable, "{name}: {}", e.reason);
            let mut c = ConfigDb::default();
            c.set(Level::Cmdline, name, value).unwrap();
            let stored = c.get(name).expect("set value");
            assert_eq!(
                startup_warnings(&c),
                [format!(
                    "WARNING CONFIG {name}={stored} is not_applicable: {}",
                    e.reason
                )],
                "{name}"
            );
            // the honoured value of the fixed behaviour is the schema default: no setting, no line
            let d = schema::effective_default(name).unwrap_or_else(|| panic!("{name} no default"));
            let mut c = ConfigDb::default();
            c.set(Level::Cmdline, name, d).unwrap();
            assert!(startup_warnings(&c).is_empty(), "{name}={d}");
        }
        // a read option stays silent
        let mut c = ConfigDb::default();
        c.set(Level::Cmdline, "osd_heartbeat_grace", "30").unwrap();
        assert!(startup_warnings(&c).is_empty());
    }

    /// spec scrub.md 12.1.4: `osd_deep_scrub_randomize_ratio` and `osd_scrub_max_interval` have no effect in
    /// v21.2.0: the deep-scrub randomization is the fixed `osd_deep_scrub_interval_cv` draw, this ratio is read
    /// nowhere; the max interval only feeds the mon's PG-not-scrubbed warning. Both are `not_applicable` (a fixed
    /// behaviour, the value is not read) and still report a non-default value instead of claiming support.
    #[test]
    fn deep_scrub_randomize_ratio_and_scrub_max_interval_are_unused() {
        for (name, class) in [
            ("osd_deep_scrub_randomize_ratio", Class::NotApplicable),
            ("osd_scrub_max_interval", Class::NotApplicable),
        ] {
            let e = get(name).unwrap_or_else(|| panic!("{name} has no class"));
            assert_eq!(e.class, class, "{name}: {}", e.reason);
            assert!(e.class.unused(), "{name}");
        }
        let mut c = ConfigDb::default();
        c.set(Level::Cmdline, "osd_deep_scrub_randomize_ratio", "0.9")
            .unwrap();
        c.set(Level::Cmdline, "osd_scrub_max_interval", "1")
            .unwrap();
        let w = startup_warnings(&c);
        assert_eq!(w.len(), 2, "{w:?}");
        for line in &w {
            assert!(line.starts_with("WARNING CONFIG "), "{line}");
        }
        for (name, class) in [
            ("osd_deep_scrub_randomize_ratio", "not_applicable"),
            ("osd_scrub_max_interval", "not_applicable"),
        ] {
            assert!(
                w.iter().any(|l| {
                    l.starts_with(&format!("WARNING CONFIG {name}="))
                        && l.contains(&format!(" is {class}: "))
                }),
                "{name}: {w:?}"
            );
        }
    }

    /// The decision itself is the class and the value: an unread class with a non-default value reports one line, a
    /// read class and the schema default report none (adr 0021 am. 85).
    #[test]
    fn the_line_follows_the_class_and_the_default() {
        assert_eq!(line("perf", Class::Implemented, "r", "false"), None);
        for class in [Class::NotApplicable, Class::Missing] {
            let l = line("perf", class, "r", "false").unwrap_or_else(|| panic!("{class:?}"));
            assert_eq!(
                l,
                format!("WARNING CONFIG perf=false is {}: r", class.name())
            );
        }
        // the schema default is no setting, whatever the class: the table's spelling and the text the config stores
        // (`0.15` vs `0.150000`, a float is parsed on the way in)
        assert_eq!(
            line("bluestore_csum_type", Class::NotApplicable, "r", "crc32c"),
            None
        );
        assert_eq!(
            line(
                "osd_deep_scrub_randomize_ratio",
                Class::Missing,
                "r",
                "0.150000"
            ),
            None
        );
        assert!(
            line(
                "osd_deep_scrub_randomize_ratio",
                Class::Missing,
                "r",
                "0.900000"
            )
            .is_some()
        );
    }

    /// A runtime `config set` of an unread option reports the startup warning's own text (the reply, the log and the
    /// cluster log use it); an option the daemon reads, the schema default and a name outside the schema are silent.
    #[test]
    fn runtime_set_of_unread_options_reports_the_startup_line() {
        for (name, value) in [
            ("osd_deep_scrub_randomize_ratio", "0.9"), // not_applicable, stored as `0.900000`
            ("perf", "false"),                         // not_applicable
            ("rgw_thread_pool_size", "3"),             // not_applicable
        ] {
            let mut c = ConfigDb::default();
            c.set(Level::Cmdline, name, value).unwrap();
            let stored = c.get(name).expect("set value");
            let startup = startup_warnings(&c);
            assert_eq!(
                set_warning(&c, name, stored),
                Some(startup[0].clone()),
                "{name}: one wording for start, mon config and runtime set"
            );
        }
        // the value of a fixed behaviour (the store's CRC32C) is the schema default: not reported
        assert_eq!(
            set_warning(&ConfigDb::default(), "bluestore_csum_type", "crc32c"),
            None
        );
        assert!(set_warning(&ConfigDb::default(), "bluestore_csum_type", "xxhash64").is_some());
        // a read option, the schema default of an unread one (in the text the config stores) and a non-schema key are
        // silent
        assert_eq!(
            set_warning(&ConfigDb::default(), "osd_max_backfills", "7"),
            None
        );
        assert_eq!(
            set_warning(
                &ConfigDb::default(),
                "osd_deep_scrub_randomize_ratio",
                "0.150000"
            ),
            None
        );
        assert_eq!(
            set_warning(&ConfigDb::default(), "flashstore_cores", "4"),
            None
        );
    }

    /// `log_stop_at_utilization` guards the file sink (spec ops-observability 6.9.1): with a log file it is read and
    /// silent, without one (`log_to_file=false`, this daemon's default) a set value cannot take effect and is reported
    /// with the unread options' wording - at start, from the mon config and in a runtime `config set` reply.
    #[test]
    fn log_stop_at_utilization_without_a_log_file_reports_no_effect() {
        let mut c = ConfigDb::default();
        assert!(!c.bool("log_to_file", false), "no file by default");
        c.set(Level::Cmdline, "log_stop_at_utilization", "0.5")
            .unwrap();
        let want = "WARNING CONFIG log_stop_at_utilization=0.500000 has no effect: the daemon writes no log file \
                    (log_to_file=false or log_file empty), so no filesystem is guarded";
        assert_eq!(startup_warnings(&c), [want]);
        assert_eq!(
            set_warning(&c, "log_stop_at_utilization", "0.500000"),
            Some(want.to_owned())
        );
        // the schema default is no setting
        let mut c = ConfigDb::default();
        c.set(Level::Cmdline, "log_stop_at_utilization", "0.97")
            .unwrap();
        assert!(startup_warnings(&c).is_empty());
        // a log file is guarded: the option is honoured, no line
        let mut c = ConfigDb::default();
        c.set(Level::Cmdline, "log_to_file", "true").unwrap();
        c.set(Level::Cmdline, "log_stop_at_utilization", "0.5")
            .unwrap();
        assert!(startup_warnings(&c).is_empty());
        assert_eq!(set_warning(&c, "log_stop_at_utilization", "0.500000"), None);
        // an empty `log_file` is no file either, however `log_to_file` is set
        let mut c = ConfigDb::default();
        c.set(Level::Cmdline, "log_to_file", "true").unwrap();
        c.set(Level::Cmdline, "log_file", "").unwrap();
        c.set(Level::Cmdline, "log_stop_at_utilization", "0.5")
            .unwrap();
        assert_eq!(startup_warnings(&c).len(), 1);
    }

    /// A class name is its own inverse (the table and the reports share the spelling); a word the table no longer
    /// uses (`mapped`) does not parse, so a stale row fails `every_schema_option_has_exactly_one_class`.
    #[test]
    fn class_names_round_trip() {
        for c in [Class::Implemented, Class::NotApplicable, Class::Missing] {
            assert_eq!(Class::parse(c.name()), Some(c));
        }
        assert_eq!(Class::parse("ignored"), None);
        assert_eq!(Class::parse("mapped"), None, "the class was removed");
        assert!(Class::Missing.unused() && Class::NotApplicable.unused());
        assert!(!Class::Implemented.unused());
    }
}

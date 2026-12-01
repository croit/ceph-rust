// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! host-tune engine tests against a simulated NIC (fake command runner, static dispatch).
use crate::Check;
use crate::Status;
use crate::action::{Action, Cmp, HostSys, Runner, Step};
use crate::net::{offload_check, rings_check, rto_min_check};
use crate::tune::*;
use std::path::{Path, PathBuf};

/// Simulated NIC `eth0`: rings, features, channels, RSS table, flow rules; every command is logged.
struct FakeNic {
    log: Vec<String>,
    rings: (u32, u32),
    feat: Vec<(String, bool)>,
    channels: u32,
    indir: u32,
    tds: String,
    /// `HDS thresh` of `ethtool -g`; `None` = the driver does not report it (old ethtool / no header split).
    hds: Option<u32>,
    rules: Vec<(u32, u16)>,
    fail_on: Option<String>,
    omit_rule_id: bool,
    /// `ethtool -g` prints `TX: n/a` (the driver does not report the current tx ring).
    tx_unreadable: bool,
    /// Replaces this directory with a file on the first `ethtool -G` (a state path that breaks between steps).
    sabotage: Option<PathBuf>,
}

impl FakeNic {
    fn new() -> FakeNic {
        FakeNic {
            log: vec![],
            rings: (511, 511),
            feat: [
                ("rx-checksumming", true),
                ("tx-checksumming", true),
                ("tcp-segmentation-offload", true),
                ("generic-receive-offload", false),
                ("rx-gro-hw", false),
                ("ntuple-filters", false),
            ]
            .iter()
            .map(|(a, b)| (a.to_string(), *b))
            .collect(),
            channels: 8,
            indir: 8,
            tds: "off".into(),
            hds: Some(640),
            rules: vec![],
            fail_on: None,
            omit_rule_id: false,
            tx_unreadable: false,
            sabotage: None,
        }
    }
}

impl Runner for FakeNic {
    fn run(&mut self, a: &[String]) -> Result<String, String> {
        let cmd = a.join(" ");
        self.log.push(cmd.clone());
        if cmd.starts_with("ethtool -G")
            && let Some(d) = self.sabotage.take()
        {
            std::fs::remove_dir_all(&d).unwrap();
            std::fs::write(&d, "").unwrap();
        }
        if self.fail_on.as_deref().is_some_and(|f| cmd.starts_with(f)) {
            return Err(format!("{cmd}: Operation not supported"));
        }
        let s: Vec<&str> = a.iter().map(String::as_str).collect();
        match s.as_slice() {
            ["ethtool", "-g", _] => {
                let tx = if self.tx_unreadable {
                    "n/a".to_string()
                } else {
                    self.rings.1.to_string()
                };
                Ok(format!(
                    "Ring parameters for eth0:\nPre-set maximums:\nRX:\t\t8191\nTX:\t\t2047\nCurrent hardware settings:\nRX:\t\t{}\nTX:\t\t{tx}\nTCP data split:\t{}\n{}",
                    self.rings.0,
                    self.tds,
                    self.hds
                        .map(|h| format!("HDS thresh:\t{h}\n"))
                        .unwrap_or_default()
                ))
            }
            ["ethtool", "-G", _, rest @ ..] => {
                for kv in rest.chunks(2) {
                    match kv {
                        ["tcp-data-split", v] => self.tds = v.to_string(),
                        ["hds-thresh", v] => self.hds = v.parse().ok(),
                        ["rx", v] => self.rings.0 = v.parse().unwrap(),
                        ["tx", v] => self.rings.1 = v.parse().unwrap(),
                        _ => return Err("bad -G".into()),
                    }
                }
                Ok(String::new())
            }
            ["ethtool", "-k", _] => Ok(self
                .feat
                .iter()
                .map(|(f, v)| format!("{f}: {}\n", if *v { "on" } else { "off" }))
                .collect()),
            ["ethtool", "-K", _, rest @ ..] => {
                for kv in rest.chunks(2) {
                    let name = crate::action::feature_name(kv[0]).to_string();
                    self.feat
                        .iter_mut()
                        .find(|(f, _)| *f == name)
                        .ok_or("no such feature")?
                        .1 = kv[1] == "on";
                }
                Ok(String::new())
            }
            ["ethtool", "-l", _] => Ok(format!(
                "Channel parameters for eth0:\nPre-set maximums:\nCombined:\t16\nCurrent hardware settings:\nCombined:\t{}\n",
                self.channels
            )),
            ["ethtool", "-L", _, "combined", n] => {
                self.channels = n.parse().unwrap();
                Ok(String::new())
            }
            ["ethtool", "-x", _] => Ok(format!(
                "RX flow hash indirection table for eth0 with {} RX ring(s):\n    0:      {}\nRSS hash key:\n",
                self.channels,
                (0..self.indir)
                    .map(|i| i.to_string())
                    .collect::<Vec<_>>()
                    .join(" ")
            )),
            ["ethtool", "-X", _, "equal", n] => {
                self.indir = n.parse().unwrap();
                Ok(String::new())
            }
            ["ethtool", "-X", _, "default"] => {
                self.indir = self.channels;
                Ok(String::new())
            }
            ["ethtool", "-X", _, "context", "new", ..] => Ok("New RSS context is 1\n".into()),
            ["ethtool", "-X", _, "context", "1", "delete"] => Ok(String::new()),
            [
                "ethtool",
                "-N",
                _,
                "flow-type",
                "tcp4",
                "dst-port",
                p,
                "context",
                "1",
            ] => {
                let id = self.rules.len() as u32 + 7;
                self.rules.push((id, p.parse().unwrap()));
                Ok(if self.omit_rule_id {
                    "installed\n".into()
                } else {
                    format!("Added rule with ID {id}\n")
                })
            }
            ["ethtool", "-N", _, "delete", id] => {
                self.rules.retain(|(i, _)| i.to_string() != *id);
                Ok(String::new())
            }
            ["ethtool", "-n", _] => Ok(self
                .rules
                .iter()
                .map(|(i, p)| {
                    format!("Filter: {i}\n\tRule Type: TCP over IPv4\n\tDest port: {p}\n")
                })
                .collect()),
            _ => Err(format!("unexpected command {cmd}")),
        }
    }
}

fn sys(nic: FakeNic) -> HostSys<FakeNic> {
    HostSys::new(Path::new("/nonexistent-root"), nic)
}

fn nic_checks(h: &HostSys<FakeNic>) -> Vec<Check> {
    vec![
        offload_check(
            "eth0",
            "bnxt_en",
            [Some(true), Some(true), Some(true), Some(false)],
            Some(false),
        ),
        rings_check("eth0", Some((8191, h.run.rings.0, 2047, h.run.rings.1))),
    ]
}

fn state_path(tag: &str) -> PathBuf {
    std::env::temp_dir().join(format!("hosttune-{tag}-{}.json", std::process::id()))
}

/// A revert that must find the record (a missing one is `Ok(None)`: nothing to revert).
fn rev<X: Runner>(h: &mut HostSys<X>, sf: &Path) -> RevertOutcome {
    revert(h, sf)
        .unwrap()
        .unwrap_or_else(|| panic!("no state file at {}", sf.display()))
}

#[test]
fn fix_text_comes_from_the_action() {
    let c = rings_check("eth0", Some((8191, 511, 2047, 511)));
    let a = &c.actions[0];
    assert_eq!(
        a.steps[0].commands(),
        vec!["ethtool -G eth0 rx 8191 tx 2047"]
    );
    assert!(
        c.fix
            .as_deref()
            .unwrap()
            .starts_with("ethtool -G eth0 rx 8191 tx 2047 ("),
        "{:?}",
        c.fix
    );
    assert_eq!(c.fix.as_deref().unwrap(), a.fix_text());
}

#[test]
fn dry_run_changes_nothing_apply_is_idempotent_revert_restores() {
    let mut h = sys(FakeNic::new());
    let checks = nic_checks(&h);
    let mut p = plan(&mut h, &checks, &Filter::default(), None);
    assert_eq!(p.items.len(), 2);
    assert!(
        p.items
            .iter()
            .flat_map(|i| &i.steps)
            .all(|s| s.state == StepState::Pending)
    );
    // dry run = probes only
    assert!(
        h.run
            .log
            .iter()
            .all(|c| c.starts_with("ethtool -g") || c.starts_with("ethtool -k")),
        "{:?}",
        h.run.log
    );
    let sf = state_path("a");
    let mut st = State::open(&sf).unwrap();
    // the re-run checks after the change
    let after = vec![
        offload_check("eth0", "bnxt_en", [Some(true); 4], Some(true)),
        rings_check("eth0", Some((8191, 8191, 2047, 2047))),
    ];
    apply(&mut h, &mut p, &mut st, || after).unwrap();
    assert_eq!(h.run.rings, (8191, 2047));
    assert!(
        h.run
            .feat
            .iter()
            .any(|(f, v)| f == "generic-receive-offload" && *v)
    );
    assert!(
        h.run.feat.iter().any(|(f, v)| f == "rx-gro-hw" && *v),
        "bnxt wants rx-gro-hw on, fixed in the same action"
    );
    assert!(
        p.items.iter().all(|i| i.verdict == Some("ok")),
        "{:?}",
        p.items.iter().map(|i| i.verdict).collect::<Vec<_>>()
    );
    // second run: everything already good -> skipped, no change command
    let n = h.run.log.len();
    let mut p2 = plan(
        &mut h,
        &[rings_check("eth0", Some((8191, 511, 2047, 511)))],
        &Filter::default(),
        None,
    );
    assert_eq!(
        p2.items[0].steps[0].state,
        StepState::Ok,
        "rings already at max: skipped"
    );
    let mut st2 = State::open(&state_path("b")).unwrap();
    apply(&mut h, &mut p2, &mut st2, || {
        vec![rings_check("eth0", Some((8191, 8191, 2047, 2047)))]
    })
    .unwrap();
    assert!(
        h.run.log[n..]
            .iter()
            .all(|c| !c.starts_with("ethtool -G") && !c.starts_with("ethtool -K")),
        "{:?}",
        &h.run.log[n..]
    );
    // revert restores the state read before the apply and removes the record (nothing left to revert)
    let out = rev(&mut h, &sf);
    assert!(out.rows.iter().all(|r| r.error.is_none()));
    assert_eq!(out.left, 0);
    assert_eq!(h.run.rings, (511, 511));
    assert_eq!(h.run.feat, FakeNic::new().feat);
    assert!(!sf.exists(), "the replayed record is removed");
    let _ = std::fs::remove_file(state_path("b"));
}

#[test]
fn failure_stops_the_action_and_is_reported() {
    let mut f = FakeNic::new();
    f.fail_on = Some("ethtool -G eth0 rx".into());
    let mut h = sys(f);
    let checks = vec![rings_check("eth0", Some((8191, 511, 2047, 511)))];
    let mut p = plan(&mut h, &checks, &Filter::default(), None);
    let sf = state_path("c");
    let mut st = State::open(&sf).unwrap();
    apply(&mut h, &mut p, &mut st, || checks.clone()).unwrap();
    assert!(matches!(p.items[0].steps[0].state, StepState::Failed(_)));
    assert_eq!(p.items[0].verdict, Some("failed"));
    let _ = std::fs::remove_file(sf);
}

#[test]
fn filters_by_check_and_iface_and_lists_manual() {
    let mut h = sys(FakeNic::new());
    let mut checks = nic_checks(&h);
    checks.push(rings_check("eth1", Some((8191, 511, 2047, 511))));
    checks.push(
        Check::new("cpu.isolation", "isolation")
            .warn()
            .fix("kernel cmdline isolcpus"),
    );
    let all = plan(&mut h, &checks, &Filter::default(), None);
    assert_eq!(all.items.len(), 3);
    assert_eq!(all.manual.len(), 1);
    let f = Filter {
        checks: vec!["net.eth0.rings".into()],
        iface: None,
    };
    assert_eq!(plan(&mut h, &checks, &f, None).items.len(), 1);
    let f = Filter {
        checks: vec!["net.eth0".into()],
        iface: None,
    };
    assert_eq!(
        plan(&mut h, &checks, &f, None).items.len(),
        2,
        "dotted prefix"
    );
    let f = Filter {
        checks: vec![],
        iface: Some("eth1".into()),
    };
    let p = plan(&mut h, &checks, &f, None);
    assert_eq!(p.items.len(), 1);
    assert_eq!(p.items[0].check, "net.eth1.rings");
    let f = Filter {
        checks: vec!["net.eth".into()],
        iface: None,
    };
    assert!(
        plan(&mut h, &checks, &f, None).items.is_empty(),
        "prefix needs a dot boundary"
    );
}

#[test]
fn zcrx_plan_apply_revert() {
    let mut h = sys(FakeNic::new());
    let z = Zcrx {
        queues: 2,
        host_queues: 6,
        ports: vec![6800, 6801],
    };
    let mut p = plan(&mut h, &[], &Filter::default(), Some(("eth0", &z)));
    assert_eq!(p.items.len(), 1);
    assert!(p.items[0].zcrx);
    let cmds: Vec<String> = p.items[0]
        .steps
        .iter()
        .flat_map(|s| s.step.commands())
        .collect();
    assert_eq!(cmds[0], "ethtool -G eth0 tcp-data-split on hds-thresh 0");
    assert_eq!(cmds[1], "ethtool -K eth0 ntuple on");
    assert_eq!(cmds[2], "ethtool -L eth0 combined 8");
    assert_eq!(cmds[3], "ethtool -X eth0 equal 6");
    assert_eq!(cmds[4], "ethtool -X eth0 context new start 6 equal 2");
    let sf = state_path("z");
    let mut st = State::open(&sf).unwrap();
    apply(&mut h, &mut p, &mut st, Vec::new).unwrap();
    assert_eq!(
        p.items[0].verdict,
        Some("ok"),
        "{:?}",
        p.items[0]
            .steps
            .iter()
            .map(|s| (&s.current, &s.state))
            .collect::<Vec<_>>()
    );
    assert_eq!(h.run.tds, "on");
    assert_eq!(
        h.run.hds,
        Some(0),
        "zcrx needs the header/data split threshold at 0"
    );
    assert_eq!(h.run.indir, 6);
    assert_eq!(
        h.run.rules.iter().map(|r| r.1).collect::<Vec<_>>(),
        vec![6800, 6801]
    );
    // idempotent: a new plan finds everything done
    let again = plan(&mut h, &[], &Filter::default(), Some(("eth0", &z)));
    assert!(
        again.items[0]
            .steps
            .iter()
            .all(|s| s.state == StepState::Ok)
    );
    let rows = rev(&mut h, &sf).rows;
    assert!(rows.iter().all(|r| r.error.is_none()));
    assert!(
        rows.iter()
            .any(|r| r.op == "ethtool -G eth0 hds-thresh 640"),
        "the prior HDS thresh is restored: {rows:?}"
    );
    assert_eq!(h.run.tds, "off");
    assert_eq!(h.run.hds, Some(640), "revert restored the prior HDS thresh");
    assert!(h.run.rules.is_empty());
    assert_eq!(h.run.channels, 8);
    assert_eq!(h.run.indir, 8, "default table = all channels");
    assert!(h.run.feat.iter().any(|(f, v)| f == "ntuple-filters" && !*v));
    assert!(!sf.exists(), "the replayed record is removed");
}

#[test]
fn zcrx_plan_text_carries_the_hds_thresh_command() {
    let mut h = sys(FakeNic::new());
    let z = Zcrx {
        queues: 2,
        host_queues: 6,
        ports: vec![6800],
    };
    let p = plan(&mut h, &[], &Filter::default(), Some(("eth0", &z)));
    let text = plan_plain(&p, "plan (dry run; --apply changes the host)", None);
    assert!(
        text.contains("ethtool -G eth0 tcp-data-split on hds-thresh 0"),
        "{text}"
    );
    assert!(
        text.contains("tcp-data-split off hds-thresh 640 -> tcp-data-split on hds-thresh 0"),
        "{text}"
    );
}

/// A NIC whose `ethtool -g` has no "HDS thresh" line (old ethtool/kernel or a driver without support) cannot be
/// prepared for zcrx: the step is never done and apply skips it with the cause, issuing no `-G hds-thresh` command.
#[test]
fn zcrx_without_hds_thresh_is_skipped_with_the_reason() {
    let mut nic = FakeNic::new();
    nic.hds = None;
    let mut h = sys(nic);
    let z = Zcrx {
        queues: 2,
        host_queues: 6,
        ports: vec![6800],
    };
    let mut p = plan(&mut h, &[], &Filter::default(), Some(("eth0", &z)));
    assert_eq!(
        p.items[0].steps[0].current,
        "tcp-data-split off hds-thresh ?"
    );
    assert_eq!(
        p.items[0].steps[0].state,
        StepState::Pending,
        "an unreported threshold is never a silent done"
    );
    let sf = state_path("z-nohds");
    let _ = std::fs::remove_file(&sf);
    let mut st = State::open(&sf).unwrap();
    apply(&mut h, &mut p, &mut st, Vec::new).unwrap();
    let reason = match &p.items[0].steps[0].state {
        StepState::Skipped(e) => e.clone(),
        other => panic!("want skipped, got {other:?}"),
    };
    assert!(reason.contains("HDS thresh"), "{reason}");
    assert!(reason.contains("ethtool too old"), "{reason}");
    assert!(
        h.run.log.iter().all(|c| !c.contains("hds-thresh")),
        "a skipped step issues no -G command: {:?}",
        h.run.log
    );
    assert_eq!(
        h.run.tds, "off",
        "the whole step is skipped: no partial tcp-data-split change"
    );
    assert_eq!(p.items[0].verdict, Some("not-ok"));
    let _ = std::fs::remove_file(&sf);
}

/// Split already on but threshold above 0: the probe is still pending and apply sets only the threshold, the revert
/// restores the recorded prior value.
#[test]
fn zcrx_fixes_the_threshold_of_an_already_split_nic() {
    let mut nic = FakeNic::new();
    nic.tds = "on".into();
    let mut h = sys(nic);
    let z = Zcrx {
        queues: 2,
        host_queues: 6,
        ports: vec![6800],
    };
    let mut p = plan(&mut h, &[], &Filter::default(), Some(("eth0", &z)));
    assert_eq!(
        p.items[0].steps[0].current,
        "tcp-data-split on hds-thresh 640"
    );
    assert_eq!(p.items[0].steps[0].state, StepState::Pending);
    let sf = state_path("z-hds-only");
    let _ = std::fs::remove_file(&sf);
    let mut st = State::open(&sf).unwrap();
    apply(&mut h, &mut p, &mut st, Vec::new).unwrap();
    assert_eq!(h.run.hds, Some(0));
    assert!(
        h.run
            .log
            .iter()
            .any(|c| c == "ethtool -G eth0 hds-thresh 0"),
        "{:?}",
        h.run.log
    );
    assert!(
        h.run.log.iter().all(|c| !c.contains("tcp-data-split")),
        "the split is already on: no needless command: {:?}",
        h.run.log
    );
    let rows = rev(&mut h, &sf).rows;
    assert!(
        rows.iter()
            .any(|r| r.op == "ethtool -G eth0 hds-thresh 640"),
        "{rows:?}"
    );
    assert_eq!(h.run.hds, Some(640));
    assert_eq!(h.run.tds, "on");
    assert!(!sf.exists(), "the replayed record is removed");
}

#[test]
fn persist_text() {
    let mut h = sys(FakeNic::new());
    let a = Action::new(vec![
        Step::Sysctl {
            key: "vm.x".into(),
            want: "1".into(),
            cmp: Cmp::Eq,
        },
        Step::Module {
            name: "vfio-pci".into(),
        },
        Step::Rings {
            iface: "eth0".into(),
            rx: 1,
            tx: 1,
        },
    ]);
    let p = plan_of(&mut h, &a);
    let v = persist(
        &p,
        Path::new(DEFAULT_STATE),
        &["--iface".into(), "eth0".into()],
    );
    assert_eq!(v["sysctl_d"]["lines"][0], "vm.x = 1");
    assert_eq!(v["modules_load_d"]["lines"][0], "vfio-pci");
    let u = v["boot_unit"]["text"].as_str().unwrap();
    assert!(
        u.contains("ExecStart=/usr/bin/croit-flashstore-tool host-tune --apply --state /var/lib/croit-flashstore/host-tune.json --iface eth0"),
        "{u}"
    );
}

fn plan_of(h: &mut HostSys<FakeNic>, a: &Action) -> Plan {
    let mut c = Check::new("x", "x").st(Status::Warn);
    c = c.act(a.clone());
    plan(h, &[c], &Filter::default(), None)
}

#[test]
fn partial_flow_failure_retains_successful_undo() {
    let mut nic = FakeNic::new();
    nic.fail_on = Some("ethtool -N eth0 flow-type tcp4 dst-port 6801".into());
    let mut h = sys(nic);
    let z = Zcrx {
        queues: 2,
        host_queues: 6,
        ports: vec![6800, 6801],
    };
    let mut p = plan(&mut h, &[], &Filter::default(), Some(("eth0", &z)));
    let sf = state_path("partial-flow");
    let mut st = State::open(&sf).unwrap();
    apply(&mut h, &mut p, &mut st, Vec::new).unwrap();
    assert_eq!(p.items[0].verdict, Some("failed"));
    assert_eq!(h.run.rules.len(), 1);
    let rows = rev(&mut h, &sf).rows;
    assert!(rows.iter().all(|r| r.error.is_none()));
    assert!(h.run.rules.is_empty());
    assert!(
        rows.iter()
            .any(|r| r.op == "ethtool -X eth0 context 1 delete")
    );
    assert!(!sf.exists(), "the replayed record is removed");
}

#[test]
fn successful_flow_with_unknown_id_is_explicit_recovery_error() {
    let mut nic = FakeNic::new();
    nic.omit_rule_id = true;
    let mut h = sys(nic);
    let z = Zcrx {
        queues: 2,
        host_queues: 6,
        ports: vec![6800],
    };
    let mut p = plan(&mut h, &[], &Filter::default(), Some(("eth0", &z)));
    let sf = state_path("unknown-rule");
    let mut st = State::open(&sf).unwrap();
    apply(&mut h, &mut p, &mut st, Vec::new).unwrap();
    assert!(p.items[0].steps.iter().any(|s| matches!(&s.state, StepState::Failed(e) if e.contains("recovery required") && e.contains("no rule id"))));
    assert_eq!(p.items[0].verdict, Some("failed"));
    // The known context undo is still available; unknown rule recovery is not claimed successful.
    assert!(std::fs::read_to_string(&sf).unwrap().contains("context"));
    std::fs::remove_file(sf).unwrap();
}

/// T6 sibling: a loaded `vfio-pci` is `sys/module/vfio_pci`; host-tune must see it as done (no modprobe, no undo
/// `modprobe -r` of a module it never loaded).
#[test]
fn loaded_dashed_module_probes_as_done() {
    let root = std::env::temp_dir().join(format!("hosttune-mod-{}", std::process::id()));
    std::fs::create_dir_all(root.join("sys/module/vfio_pci")).unwrap();
    let mut h = HostSys::new(&root, FakeNic::new());
    let p = Step::Module {
        name: "vfio-pci".into(),
    }
    .probe(&mut h)
    .unwrap();
    assert!(p.done, "{}", p.current);
    std::fs::remove_dir_all(&root).unwrap();
}

/// T8: an apply writes the undo record of exactly that apply and replaces the previous one (it does not append), so
/// `--revert` undoes the last apply only, and a second revert has nothing to revert. A file revert could not read is
/// refused, never overwritten.
#[test]
fn an_apply_replaces_the_record_and_revert_undoes_that_apply_only() {
    let mut h = sys(FakeNic::new());
    let sf = state_path("t8");
    let _ = std::fs::remove_file(&sf);
    let start_rings = h.run.rings;
    // run 1: rings
    let c1 = vec![rings_check(
        "eth0",
        Some((8191, h.run.rings.0, 2047, h.run.rings.1)),
    )];
    let mut p1 = plan(&mut h, &c1, &Filter::default(), None);
    let mut st = State::open(&sf).unwrap();
    apply(&mut h, &mut p1, &mut st, Vec::new).unwrap();
    assert_ne!(h.run.rings, start_rings);
    let rings_after_run1 = h.run.rings;
    // run 2 (e.g. the boot unit again, or another check): offloads; its record replaces run 1's
    let c2 = vec![offload_check(
        "eth0",
        "bnxt_en",
        [Some(true), Some(true), Some(true), Some(false)],
        Some(false),
    )];
    let feat_before = h.run.feat.clone();
    let mut p2 = plan(&mut h, &c2, &Filter::default(), None);
    let mut st = State::open(&sf).unwrap();
    apply(&mut h, &mut p2, &mut st, Vec::new).unwrap();
    assert_ne!(h.run.feat, feat_before);
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&sf).unwrap()).unwrap();
    let entries = doc["entries"].as_array().unwrap();
    assert!(!entries.is_empty(), "run 2 recorded nothing: {doc}");
    assert!(
        entries.iter().all(|e| e["check"] != "net.eth0.rings"),
        "run 1's undo entries survived run 2: {doc}"
    );
    // revert undoes run 2 (the last apply), not run 1
    let out = rev(&mut h, &sf);
    assert!(out.rows.iter().all(|r| r.error.is_none()));
    assert_eq!(out.left, 0);
    let mut f = h.run.feat.clone();
    let mut want = feat_before.clone();
    f.sort();
    want.sort();
    assert_eq!(f, want);
    assert_eq!(
        h.run.rings, rings_after_run1,
        "run 1 stays applied: --revert undoes the last apply only"
    );
    assert!(!sf.exists(), "the replayed record is removed");
    assert!(
        revert(&mut h, &sf).unwrap().is_none(),
        "a second revert finds no record: nothing to revert"
    );
    std::fs::write(&sf, "not json").unwrap();
    assert!(State::open(&sf).is_err());
    let _ = std::fs::remove_file(sf);
}

/// T8b: an apply whose every step already matches writes the empty record of that apply, so the `--revert` after it
/// is a no-op instead of undoing the apply before it (`--revert` undoes the last apply only).
#[test]
fn a_noop_apply_replaces_the_undo_record_with_an_empty_one() {
    let mut h = sys(FakeNic::new());
    let sf = state_path("t8-noop");
    let _ = std::fs::remove_file(&sf);
    let c = vec![rings_check(
        "eth0",
        Some((8191, h.run.rings.0, 2047, h.run.rings.1)),
    )];
    // run 1: the rings move and their prior values are recorded
    let mut p1 = plan(&mut h, &c, &Filter::default(), None);
    let mut st = State::open(&sf).unwrap();
    apply(&mut h, &mut p1, &mut st, Vec::new).unwrap();
    let rings_after_run1 = h.run.rings;
    assert_ne!(rings_after_run1, (511, 511));
    // run 2: every step already matches, so it runs no command and writes the empty record of a no-op apply
    let n = h.run.log.len();
    let mut p2 = plan(&mut h, &c, &Filter::default(), None);
    assert_eq!(p2.items[0].steps[0].state, StepState::Ok);
    let mut st2 = State::open(&sf).unwrap();
    apply(&mut h, &mut p2, &mut st2, Vec::new).unwrap();
    assert!(
        h.run.log[n..].iter().all(|c| !c.starts_with("ethtool -G")),
        "{:?}",
        &h.run.log[n..]
    );
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&sf).unwrap()).unwrap();
    assert_eq!(doc["entries"].as_array().map(Vec::len), Some(0), "{doc}");
    // reverting run 2 restores nothing (it changed nothing) and removes its record
    let out = rev(&mut h, &sf);
    assert!(out.rows.is_empty(), "{:?}", out.rows);
    assert_eq!(out.left, 0);
    assert_eq!(
        h.run.rings, rings_after_run1,
        "run 1 stays applied: --revert undoes the last apply only"
    );
    assert!(!sf.exists());
}

/// T9: a state file another user can change is never loaded or executed as root, and a written one is 0600.
#[test]
fn state_file_must_be_private_and_owned() {
    use std::os::unix::fs::PermissionsExt;
    let sf = state_path("t-trust");
    let _ = std::fs::remove_file(&sf);
    let doc = serde_json::json!({
        "schema": STATE_SCHEMA, "created": 0,
        "entries": [{"check": "x", "command": "c", "prior": "",
                     "revert": [{"exec": ["unexpected-exec"]}]}]
    })
    .to_string();
    std::fs::write(&sf, &doc).unwrap();
    std::fs::set_permissions(&sf, std::fs::Permissions::from_mode(0o664)).unwrap();
    let mut h = sys(FakeNic::new());
    assert!(
        State::open(&sf).is_err(),
        "group/other-writable state file loaded"
    );
    let link = state_path("t-trust-link");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(&sf, &link).unwrap();
    assert!(State::open(&link).is_err(), "symlinked state file loaded");
    let _ = std::fs::remove_file(&link);
    let e = revert(&mut h, &sf).unwrap_err();
    assert!(e.contains("group/other-writable"), "{e}");
    assert!(h.run.log.is_empty(), "foreign-writable state file executed");
    // the same layout in a private file is loaded and reverted
    std::fs::set_permissions(&sf, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(State::open(&sf).is_ok());
    let rows = rev(&mut h, &sf);
    assert_eq!(rows.rows.len(), 1);
    assert!(
        h.run.log.iter().any(|c| c.contains("unexpected-exec")),
        "{:?}",
        h.run.log
    );
    assert_eq!(
        rows.left, 1,
        "a failed operation keeps its entry (no undo data lost)"
    );
    assert!(sf.exists(), "the failed record stays for a later revert");
    let _ = std::fs::remove_file(&sf);

    // a written state file is 0600
    let sf = state_path("t-mode");
    let _ = std::fs::remove_file(&sf);
    let c = vec![rings_check(
        "eth0",
        Some((8191, h.run.rings.0, 2047, h.run.rings.1)),
    )];
    let mut p = plan(&mut h, &c, &Filter::default(), None);
    let mut st = State::open(&sf).unwrap();
    apply(&mut h, &mut p, &mut st, Vec::new).unwrap();
    assert_eq!(
        std::fs::metadata(&sf).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let _ = std::fs::remove_file(sf);
}

/// NT-hostsafety-01: a state path that cannot be written refuses the apply before any step changes the host.
#[test]
fn an_unwritable_state_path_applies_nothing() {
    let root = std::env::temp_dir().join(format!("hosttune-statefail-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let blocker = root.join("state");
    std::fs::write(&blocker, "").unwrap(); // a file where the state directory would be
    let sf = blocker.join("s.json");
    let mut h = sys(FakeNic::new());
    let before = h.run.rings;
    let mut st = State::open(&sf).unwrap();
    let c1 = vec![rings_check(
        "eth0",
        Some((8191, h.run.rings.0, 2047, h.run.rings.1)),
    )];
    let mut p1 = plan(&mut h, &c1, &Filter::default(), None);
    let e = apply(&mut h, &mut p1, &mut st, Vec::new).unwrap_err();
    assert!(e.contains("state"), "{e}");
    assert!(!sf.exists());
    assert_eq!(h.run.rings, before, "nothing applied");
    assert!(
        h.run.log.iter().all(|c| !c.starts_with("ethtool -G")),
        "no change command ran: {:?}",
        h.run.log
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// The probe treats `>=` the target as done, so apply must raise only a dimension below the target: shrinking the larger
/// ring is never needed and a ring resize resets the link.
#[test]
fn rings_apply_raises_only_the_dimension_below_the_target() {
    let mut nic = FakeNic::new();
    nic.rings = (8192, 512);
    let mut h = sys(nic);
    let a = Action::new(vec![Step::Rings {
        iface: "eth0".into(),
        rx: 4096,
        tx: 4096,
    }]);
    let mut p = plan_of(&mut h, &a);
    let sf = state_path("rings-raise");
    let mut st = State::open(&sf).unwrap();
    apply(&mut h, &mut p, &mut st, Vec::new).unwrap();
    assert_eq!(h.run.rings, (8192, 4096));
    let set: Vec<&str> = h
        .run
        .log
        .iter()
        .map(String::as_str)
        .filter(|c| c.starts_with("ethtool -G"))
        .collect();
    assert_eq!(set, ["ethtool -G eth0 tx 4096"]);
    let _ = std::fs::remove_file(&sf);
}

/// A save that fails after the preflight (the path breaks between steps) must not swallow the step that already
/// changed the host: the error carries the undo operations, and the failed entry is not kept.
#[test]
fn a_failed_state_save_after_a_step_is_loud_and_keeps_no_entry() {
    let root = std::env::temp_dir().join(format!("hosttune-statefail2-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).unwrap();
    let dir = root.join("state");
    std::fs::create_dir_all(&dir).unwrap();
    let sf = dir.join("s.json");
    let mut nic = FakeNic::new();
    nic.sabotage = Some(dir.clone());
    let mut h = sys(nic);
    let mut st = State::open(&sf).unwrap();
    let c1 = vec![rings_check(
        "eth0",
        Some((8191, h.run.rings.0, 2047, h.run.rings.1)),
    )];
    let mut p1 = plan(&mut h, &c1, &Filter::default(), None);
    let e = apply(&mut h, &mut p1, &mut st, Vec::new).unwrap_err();
    assert!(e.contains("by hand") && e.contains("ethtool"), "{e}");
    assert_eq!(h.run.rings, (8191, 2047), "the step itself ran");
    assert!(sf.metadata().is_err(), "no state file");
    let _ = std::fs::remove_dir_all(&root);
}

/// NT-hostsafety-03: the boot unit records into the operator's `--state` file (default: a persistent path, never
/// tmpfs), so `--revert` finds what the boot run changed.
#[test]
fn boot_unit_uses_the_state_file_revert_reads() {
    let mut h = sys(FakeNic::new());
    let a = Action::new(vec![Step::Rings {
        iface: "eth0".into(),
        rx: 1,
        tx: 1,
    }]);
    let p = plan_of(&mut h, &a);
    let text = |st: &str| {
        persist(&p, Path::new(st), &[])["boot_unit"]["text"]
            .as_str()
            .unwrap()
            .to_string()
    };
    assert!(text("/root/ht.json").contains("--apply --state /root/ht.json "));
    assert!(!DEFAULT_STATE.starts_with("/run/") && !DEFAULT_STATE.starts_with("/tmp/"));
}

/// `ethtool -g` prints `TX: n/a`: only the readable dimension may be raised, and its undo must be recorded so
/// `--revert` restores the prior rx; a dimension with an unknown prior is never mutated.
#[test]
fn rings_with_unreadable_tx_raises_rx_and_records_its_undo() {
    let mut nic = FakeNic::new();
    nic.rings = (511, 511);
    nic.tx_unreadable = true;
    let mut h = sys(nic);
    let a = Action::new(vec![Step::Rings {
        iface: "eth0".into(),
        rx: 4096,
        tx: 4096,
    }]);
    let mut p = plan_of(&mut h, &a);
    let sf = state_path("rings-tx-unreadable");
    let mut st = State::open(&sf).unwrap();
    apply(&mut h, &mut p, &mut st, Vec::new).unwrap();
    let set: Vec<&str> = h
        .run
        .log
        .iter()
        .map(String::as_str)
        .filter(|c| c.starts_with("ethtool -G"))
        .collect();
    assert_eq!(set, ["ethtool -G eth0 rx 4096"]);
    assert_eq!(
        h.run.rings,
        (4096, 511),
        "tx with an unknown prior is not mutated"
    );
    let entries = std::fs::read_to_string(&sf).unwrap();
    assert!(
        entries.contains("\"rx\""),
        "no undo recorded for rx: {entries}"
    );
    assert!(
        !entries.contains("\"tx\""),
        "undo for an unknown tx: {entries}"
    );
    assert_eq!(
        p.items[0].steps[0].state,
        StepState::Applied,
        "the applied dimension is reported as applied"
    );
    let rows = rev(&mut h, &sf).rows;
    assert!(rows.iter().all(|r| r.error.is_none()), "{rows:?}");
    assert!(
        rows.iter().any(|r| r.op == "ethtool -G eth0 rx 511"),
        "no revert operation for rx: {rows:?}"
    );
    assert!(
        rows.iter().all(|r| !r.op.contains(" tx ")),
        "revert operation for an unknown tx: {rows:?}"
    );
    assert_eq!(h.run.rings.0, 511, "revert restored the prior rx");
    assert!(!sf.exists(), "the replayed record is removed");
}

/// A step whose prior value (its undo) cannot be read must not run: the step is skipped and reported, no undo entry
/// is written and the check stays not-ok.
#[test]
fn a_step_with_unreadable_prior_is_skipped_and_not_applied() {
    let mut h = sys(FakeNic::new());
    let a = Action::new(vec![Step::Sysctl {
        key: "vm.absent".into(),
        want: "1".into(),
        cmp: Cmp::Eq,
    }]);
    let mut p = plan_of(&mut h, &a);
    let sf = state_path("sysctl-unreadable");
    let mut st = State::open(&sf).unwrap();
    apply(&mut h, &mut p, &mut st, Vec::new).unwrap();
    let state = format!("{:?}", p.items[0].steps[0].state);
    assert!(state.starts_with("Skipped"), "not skipped: {state}");
    assert!(state.contains("unreadable"), "reason: {state}");
    assert!(
        h.run.log.iter().all(|c| !c.starts_with("sysctl")),
        "mutated without undo: {:?}",
        h.run.log
    );
    let entries = std::fs::read_to_string(&sf).unwrap();
    assert!(
        entries.contains("\"entries\":[]"),
        "an undo entry was written: {entries}"
    );
    assert_eq!(
        p.items[0].verdict,
        Some("not-ok"),
        "a skip is not a failure"
    );
    let _ = std::fs::remove_file(&sf);
}

/// Simulated host sysctl: `sysctl -w k=v` writes the fixture's procfs file, every command is logged.
struct FakeSysctl {
    root: PathBuf,
    log: Vec<String>,
}

impl Runner for FakeSysctl {
    fn run(&mut self, a: &[String]) -> Result<String, String> {
        let cmd = a.join(" ");
        self.log.push(cmd.clone());
        let s: Vec<&str> = a.iter().map(String::as_str).collect();
        match s.as_slice() {
            ["sysctl", "-w", kv] => {
                let (k, v) = kv.split_once('=').ok_or_else(|| format!("bad {cmd}"))?;
                std::fs::write(self.root.join("proc/sys").join(k.replace('.', "/")), v)
                    .map_err(|e| e.to_string())?;
                Ok(String::new())
            }
            _ => Err(format!("unexpected command {cmd}")),
        }
    }
}

/// Fixture root with `net.ipv4.tcp_rto_min_us = us`.
fn rto_root(tag: &str, us: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!("hosttune-rto-{}-{tag}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    let p = root.join("proc/sys/net/ipv4/tcp_rto_min_us");
    std::fs::create_dir_all(p.parent().unwrap()).unwrap();
    std::fs::write(p, format!("{us}\n")).unwrap();
    root
}

fn rto_host(root: &Path) -> HostSys<FakeSysctl> {
    HostSys::new(
        root,
        FakeSysctl {
            root: root.to_path_buf(),
            log: vec![],
        },
    )
}

/// `net.tcp_rto_min` dry run (adr 0166 am. 3): the exact plan text of the plain sysctl step, and nothing changed.
#[test]
fn tcp_rto_min_dry_run_plan_is_exact_and_changes_nothing() {
    let root = rto_root("plan", "200000");
    let mut h = rto_host(&root);
    let checks = vec![rto_min_check(&h.fs).unwrap()];
    let p = plan(&mut h, &checks, &Filter::default(), None);
    assert_eq!(p.items.len(), 1);
    assert_eq!(
        plan_plain(&p, "plan (dry run; --apply changes the host)", None),
        "host-tune plan (dry run; --apply changes the host)\n[applicable] net.tcp_rto_min: host TCP minimum RTO (tcp_rto_min_us) (WARN)\n  pending  200000 -> <= 5000\n           sysctl -w net.ipv4.tcp_rto_min_us=5000\n  note: persist: croit-flashstore-tool host-tune --emit-persist\n"
    );
    assert!(
        h.run.log.is_empty(),
        "dry run runs no command: {:?}",
        h.run.log
    );
    assert_eq!(
        std::fs::read_to_string(root.join("proc/sys/net/ipv4/tcp_rto_min_us")).unwrap(),
        "200000\n",
        "dry run writes no sysctl"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// The item is a plain sysctl step: `--apply` records the prior value, `--revert` sets it back. The persistence is the
/// `--emit-persist` sysctl.d line, not a file of its own.
#[test]
fn tcp_rto_min_apply_and_revert_restore_the_value() {
    let root = rto_root("apply", "200000");
    let mut h = rto_host(&root);
    let checks = vec![rto_min_check(&h.fs).unwrap()];
    let mut p = plan(&mut h, &checks, &Filter::default(), None);
    let sf = state_path("rto-apply");
    let _ = std::fs::remove_file(&sf);
    let mut st = State::open(&sf).unwrap();
    apply(&mut h, &mut p, &mut st, Vec::new).unwrap();
    assert_eq!(h.run.log, ["sysctl -w net.ipv4.tcp_rto_min_us=5000"]);
    assert_eq!(
        std::fs::read_to_string(root.join("proc/sys/net/ipv4/tcp_rto_min_us")).unwrap(),
        "5000"
    );
    assert_eq!(p.items[0].steps[0].state, StepState::Applied);
    assert_eq!(p.items[0].verdict, Some("ok"));
    assert!(
        std::fs::read_to_string(&sf)
            .unwrap()
            .contains("\"prior\":\"200000\""),
        "the prior value is recorded"
    );
    assert!(p.items[0].steps[0].step.probe(&mut h).unwrap().done);
    let rows = rev(&mut h, &sf).rows;
    assert!(rows.iter().all(|r| r.error.is_none()), "{rows:?}");
    assert_eq!(
        h.run.log.last().map(String::as_str),
        Some("sysctl -w net.ipv4.tcp_rto_min_us=200000")
    );
    assert_eq!(
        std::fs::read_to_string(root.join("proc/sys/net/ipv4/tcp_rto_min_us")).unwrap(),
        "200000"
    );
    assert!(
        revert(&mut h, &sf).unwrap().is_none(),
        "the record is consumed by the revert: a second revert has nothing to revert"
    );
    let _ = std::fs::remove_dir_all(&root);
}

/// `--emit-persist` persists the item like every other sysctl: a `net.ipv4.tcp_rto_min_us = 5000` line in
/// `/etc/sysctl.d/90-croit-flashstore-osd.conf` (`Step::persist()` from the plan), no own file and no boot unit.
#[test]
fn tcp_rto_min_emit_persist_lists_the_sysctl_line() {
    let root = rto_root("persist", "200000");
    let mut h = rto_host(&root);
    let checks = vec![rto_min_check(&h.fs).unwrap()];
    let p = plan(&mut h, &checks, &Filter::default(), None);
    let v = persist(&p, Path::new(DEFAULT_STATE), &[]);
    assert_eq!(
        v["sysctl_d"]["file"],
        "/etc/sysctl.d/90-croit-flashstore-osd.conf"
    );
    assert_eq!(v["sysctl_d"]["lines"][0], "net.ipv4.tcp_rto_min_us = 5000");
    assert_eq!(v["sysctl_d"]["lines"].as_array().unwrap().len(), 1);
    assert!(v["boot_unit"]["text"].is_null(), "{v}");
    let _ = std::fs::remove_dir_all(&root);
}

/// A revert that cannot replay an entry keeps it, with its undo data, and the entries that did run are dropped: a
/// second revert replays only the kept one and maps to exit 1. A state file that is not there at all is "nothing to
/// revert" and exits 0 (same code path as a second `--revert` after a complete one).
#[test]
fn revert_keeps_what_it_could_not_replay_and_consumes_the_rest() {
    use std::os::unix::fs::PermissionsExt;
    let mut h = sys(FakeNic::new());
    let sf = state_path("keep");
    let _ = std::fs::remove_file(&sf);
    let doc = serde_json::json!({
        "schema": STATE_SCHEMA, "created": 0,
        "entries": [
            {"check": "a", "command": "restore the rings", "prior": "511 511",
             "revert": [{"exec": ["ethtool", "-G", "eth0", "rx", "511", "tx", "511"]}]},
            {"check": "b", "command": "fails", "prior": "",
             "revert": [{"exec": ["unknown-command"]}]}
        ]
    })
    .to_string();
    std::fs::write(&sf, &doc).unwrap();
    std::fs::set_permissions(&sf, std::fs::Permissions::from_mode(0o600)).unwrap();
    let out = rev(&mut h, &sf);
    assert_eq!(out.rows.len(), 2);
    assert!(
        out.rows[0].error.is_some(),
        "the failing entry is reported: {:?}",
        out.rows[0].op
    );
    assert!(out.rows[1].error.is_none());
    assert_eq!(out.left, 1, "the failed entry keeps its undo data");
    assert_eq!(h.run.rings, (511, 511), "the replayable entry ran");
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&sf).unwrap()).unwrap();
    let entries = doc["entries"].as_array().unwrap();
    assert_eq!(entries.len(), 1, "only the failed entry stays: {doc}");
    assert_eq!(entries[0]["check"], "b");
    // the kept entry fails again: the CLI exits 1 (failed revert), never 0
    let root = std::env::temp_dir().join(format!("hosttune-keep-{}", std::process::id()));
    let args = [
        "--revert",
        sf.to_str().unwrap(),
        "--root",
        root.to_str().unwrap(),
    ];
    assert_eq!(
        cli_with(&args.map(String::from), FakeNic::new()),
        EXIT_FAILED
    );
    // nothing to revert (no state file): exit 0
    std::fs::remove_file(&sf).unwrap();
    assert_eq!(cli_with(&args.map(String::from), FakeNic::new()), EXIT_OK);
}

/// An entry with several operations keeps exactly the ones that did not run: the operation that ran is dropped, so a
/// second --revert never replays it over a value the operator set later (B is refused here, never written).
#[test]
fn a_partial_entry_keeps_only_the_operations_that_did_not_run() {
    use std::os::unix::fs::PermissionsExt;
    let mut h = sys(FakeNic::new());
    let sf = state_path("partial-entry");
    let _ = std::fs::remove_file(&sf);
    let doc = serde_json::json!({
        "schema": STATE_SCHEMA, "created": 0,
        "entries": [{"check": "a", "command": "two operations", "prior": "",
            "revert": [
                {"exec": ["ethtool", "-G", "eth0", "rx", "511", "tx", "511"]},
                {"write": "proc/irq/40/smp_affinity_list", "value": "0-1"}
            ]}]
    })
    .to_string();
    std::fs::write(&sf, &doc).unwrap();
    std::fs::set_permissions(&sf, std::fs::Permissions::from_mode(0o600)).unwrap();
    let out = rev(&mut h, &sf);
    assert_eq!(out.rows.len(), 2);
    assert!(
        out.rows[0].error.is_none(),
        "the first operation ran: {:?}",
        out.rows[0].op
    );
    assert!(
        matches!(&out.rows[1].error, Some(RevertError::Refused(_))),
        "want a refusal, got {:?}",
        out.rows[1].error
    );
    assert_eq!(out.left, 1, "the entry is kept for its refused operation");
    assert!(
        h.run
            .log
            .iter()
            .any(|c| c == "ethtool -G eth0 rx 511 tx 511"),
        "{:?}",
        h.run.log
    );
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&sf).unwrap()).unwrap();
    let ops = doc["entries"][0]["revert"].as_array().unwrap();
    assert_eq!(ops.len(), 1, "the operation that ran is not kept: {doc}");
    assert_eq!(ops[0]["write"], "proc/irq/40/smp_affinity_list");
    // a second revert tries only the refused operation: the one that already ran is never replayed
    let n = h.run.log.len();
    let again = rev(&mut h, &sf);
    assert_eq!(again.rows.len(), 1);
    assert!(
        matches!(&again.rows[0].error, Some(RevertError::Refused(_))),
        "{:?}",
        again.rows[0].error
    );
    assert_eq!(again.left, 1);
    assert_eq!(
        h.run.log.len(),
        n,
        "nothing ran on the second revert: {:?}",
        &h.run.log[n..]
    );
}

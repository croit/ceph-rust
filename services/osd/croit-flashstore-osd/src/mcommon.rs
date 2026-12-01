// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! What the kernel-tier launcher (`kprod.rs`) shares across its cores: building the OSD of one core (core 0 = control
//! plane reading identity / superblock, workers wait for them) on its slice of the store shards, for either store this
//! process booted ([`DevBoot`] / [`LabBoot`]).
use nvme::any::AnyDev;
use osd::nvmestore::{mount_dev_core, open_nvme, open_nvme_pgs};
use osd::{CoreSpec, Identity, Osd, OsdConfig};
use osddir::OsdDir;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

/// The backend of a device-backed OSD.
pub(crate) type Be = osd::Nvme<AnyDev, store::dev::MonoClock>;

/// What one core's build returns: its OSD and the observation sink core 0 owns.
pub(crate) type BuiltOsd<B> = (Osd<B>, Option<crate::obs::Obs>);

/// How the OSD of one core is built from what this process booted: the `--dev` store (queues of its shards) or the
/// legacy lab directory store (`--data DIR`, one unsharded store). Every core of the OSD, whatever the core count, is
/// built by one implementation of this trait, so the launcher has one run path.
pub(crate) trait CoreBoot {
    type B: osd::Backend;
    /// The store handles core `core` of `cores` mounts (empty for a store without shards).
    fn queues(&self, shards: u32, core: usize, cores: usize) -> Result<Vec<AnyDev>, String>;
    /// The root secret every core of this boot mounts with (adr 0763 point 9); `None` = a plain store, nothing is
    /// decorated. The launcher takes it before the cores exist ([`Boot`]), because [`CoreBoot::build`] is an associated
    /// function without access to the boot value.
    fn root_secret(&self) -> Option<Arc<store::encrypt::RootSecret>> {
        None
    }
    /// SPDK's store DMA budget (adr 0175 am. 4); a store without DMA needs none.
    #[cfg(feature = "spdk")]
    fn dma_budget(&self, _shards: u32, _cores: usize) -> Result<(), String> {
        Ok(())
    }
    /// Build core `id` from `queues` (the store handles opened for its shards; empty for a store without shards);
    /// `stop` ends a worker that waits for core 0. `Err` = (exit code, message): a typed code survives to the process
    /// exit ([`core_end`]), so a store mount that found permanent damage exits 65 instead of restarting (adr 0786).
    fn build(
        b: &Boot,
        id: usize,
        queues: Vec<AnyDev>,
        stop: &AtomicBool,
    ) -> Result<BuiltOsd<Self::B>, (i32, String)>;
}

/// The `--dev` store: its controller opens every core's queue handles.
pub(crate) struct DevBoot(pub nvme::any::AnyCtrl);

/// The backend of an XTS-encrypted device store (adr 0763 point 9): every queue is wrapped in the store's encryption
/// decorator, which is why the type differs from [`Be`] and the launcher picks it per start.
pub(crate) type EncBe = osd::Nvme<store::dev::EncryptedDev<AnyDev>, store::dev::MonoClock>;

/// The `--dev` store of an encrypted OSD (adr 0763 points 9 and 13): the same queues as [`DevBoot`], mounted through the
/// decorator with the root secret the daemon fetched from the mon before the cores started. The store is never mounted
/// without the key (no fallback to an unencrypted mount).
pub(crate) struct EncBoot {
    pub ctrl: nvme::any::AnyCtrl,
    pub key: std::sync::Arc<store::encrypt::RootSecret>,
}

/// Process-wide facts of a multi-core OSD.
pub(crate) struct Boot {
    pub ocfg: OsdConfig,
    pub cores: usize,
    /// The OSD data dir this start serves (`None` for a direct start without one): core 0 records this build in it after
    /// the store is mounted writable (adr 0788).
    pub data_dir: Option<std::path::PathBuf>,
    /// Actual selected service CPU IDs, shared by both transport launchers.
    pub cpus: Vec<usize>,
    /// Cores with a network endpoint (NIC queue / io_uring).
    pub nets: usize,
    pub shards: u32,
    /// The store root secret when this process booted an encrypted store (adr 0763 point 13): every core mounts through
    /// the encryption decorator with a copy of it, and no core runs without it.
    pub enc: Option<Arc<store::encrypt::RootSecret>>,
    pub ingress: osd::IngressCredits,
    /// Identity + superblock of core 0 (workers are built from them) or the reason core 0 failed.
    pub boot: BootFacts,
    pub t0: Instant,
}

pub(crate) fn say(core: usize, s: &str) {
    println!("[core {core}] {s}");
}

/// The store root secret of an encrypted OSD (adr 0763 points 10 and 13), fetched once before the cores start and held
/// for the process lifetime; absent = the store is not encrypted and nothing was fetched.
static STORE_KEY: OnceLock<Arc<store::encrypt::RootSecret>> = OnceLock::new();

/// The store key the start fetched (`None`: a plain store, or no OSD dir).
pub(crate) fn store_key() -> Option<Arc<store::encrypt::RootSecret>> {
    STORE_KEY.get().cloned()
}

/// How long the start's key fetch waits for the mon (`flashstore_sed_unlock_wait`, the boot mon budget: after a
/// full-site power outage the mons can come up later than the OSD hosts). A value that does not parse is a start error,
/// never a silent default.
fn key_wait(local: &[(String, String)]) -> Result<Duration, (i32, String)> {
    let secs = match osd::config::local_get(local, "flashstore_sed_unlock_wait") {
        Some(v) => v.trim().parse::<u64>().map_err(|_| {
            (
                2,
                format!("bad flashstore_sed_unlock_wait {v:?} (whole seconds)"),
            )
        })?,
        None => 600,
    };
    Ok(Duration::from_secs(secs))
}

/// Fetch the store key of an encrypted OSD before any core mounts the store (adr 0763 point 13): the rootfs marker's
/// `encrypted` field decides (`opal` alone fetches nothing, `xts`/`opal+xts` fetch), the key comes from the mon as the
/// OSD's lockbox entity ([`osd::lockbox::fetch_store_root_secret`], the call `sed-unlock` uses), and the fetched bytes are
/// the store's root secret. `Err` = (exit code, message): the OSD stays down, it never falls back to an unencrypted
/// mount. A plain OSD start is unchanged (no mon call, no wait).
pub(crate) fn fetch_store_key(
    a: &[String],
    dir: &std::path::Path,
    local: &[(String, String)],
    od: &OsdDir,
) -> Result<(), (i32, String)> {
    let Some(encrypted) = osd::lockbox::marker_encryption(dir).map_err(|e| (3, e))? else {
        return Ok(());
    };
    if !osd::lockbox::names_xts(&encrypted) {
        return Ok(());
    }
    let Some(mon_host) = crate::args::arg(a, "--mon-host") else {
        return Err((
            2,
            "no mon_host: the store of this OSD is encrypted and its key comes from the mon".into(),
        ));
    };
    let fsid = denc::types::Uuid::parse(&od.cluster_fsid)
        .map_err(|e| (3, format!("cluster fsid {:?}: {e}", od.cluster_fsid)))?;
    let wait = key_wait(local)?;
    let ctx = format!("osd.{}", od.whoami);
    let key = osd::lockbox::fetch_store_root_secret(
        dir,
        &mon_host,
        fsid,
        &od.osd_uuid,
        wait,
        &ctx,
    )
    .map_err(|e| {
        let id = od.whoami;
        (
            e.exit_code(),
            format!(
                "store key: {e}: the store of osd.{id} is encrypted (marker encrypted={encrypted}) and is never mounted \
                 without its key, so the OSD stays down. A purged or lost mon key is restored from the escrow file with \
                 `croit-flashstore-tool sed-key-import --id {id} --in FILE`; without the key the data is lost"
            ),
        )
    })?;
    let _ = STORE_KEY.set(Arc::new(key));
    Ok(())
}

pub(crate) fn fail(m: impl std::fmt::Display) -> i32 {
    eprintln!("croit-flashstore-osd: {m}");
    1
}

/// Identity admission before any core mounts the store writable (adr 0034 am. 13): the store behind the opened device must
/// be the OSD the prepared directory describes. Compared are the OSD UUID always and the OSD id / cluster fsid once the
/// store carries them (provisioning labels keep -1 / a zero cluster fsid) — [`OsdDir::store_mismatch`], the same rule
/// `activate` and the offline tools use. A mismatch (or a store whose superblock cannot be read) is refused with
/// [`osd::release::EXIT_REFUSED`], before a mount could persist feature bits or heal superblock copies.
pub(crate) fn admit_identity(ctrl: &nvme::any::AnyCtrl, dir: &OsdDir) -> Result<(), (i32, String)> {
    let here = "a dir of another OSD, or its `dev` names another OSD's device: `croit-flashstore-tool inspect --dev SPEC` shows both";
    let mut q = ctrl.open_queue().map_err(|e| {
        (
            osd::release::EXIT_REFUSED,
            format!("store identity: cannot open a device queue: {e}"),
        )
    })?;
    let sb = store::layout::read_super_only(&mut q, &mut store::dev::MonoClock::default())
        .map_err(|e| {
            (
                osd::release::EXIT_REFUSED,
                format!(
                    "store identity: osd.{}: cannot read the store superblock: {e}",
                    dir.whoami
                ),
            )
        })?;
    dir.store_mismatch(&osddir::StoreIdentity {
        osd_uuid: sb.osd_fsid,
        osd_id: i64::from(sb.osd_id),
        cluster_fsid: sb.cluster_fsid,
    })
    .map_or(Ok(()), |m| {
        Err((
            osd::release::EXIT_REFUSED,
            format!(
                "refusing to mount: {m}; the OSD directory does not belong to this store ({here})"
            ),
        ))
    })
}

/// Identity + superblock of core 0, or the reason it failed ([`Boot::boot`]).
type BootFacts = OnceLock<Result<(Identity, messages::OsdSuperblock), String>>;

/// Core `id` ended with `r` (its run, or the error that ended its startup); returns its exit code. No core runs without
/// the others (adr 0031), so any core that ends ends the OSD: `sig` makes core 0 shut down like on SIGTERM (mon
/// mark-down), `stop` ends the workers (also one still in [`wait_boot`]) and every core is woken. A failed startup of
/// core 0 also answers the workers waiting for its identity. `Err` carries the boot's own exit code: a store mount that
/// found permanent damage (65, adr 0786) prints its one-line `FATAL STORE DAMAGED (permanent):` message and the
/// process exits 65, so the unit does not restart it; every other failure exits 1.
pub(crate) fn core_end(
    id: usize,
    r: Result<i32, (i32, String)>,
    boot: &BootFacts,
    sig: &AtomicBool,
    stop: &AtomicBool,
    wakes: Option<&[Arc<rt::wake::Wake>]>,
) -> i32 {
    let code = match r {
        Ok(c) => c,
        Err((code, e)) => {
            if code == osd::nvmestore::EXIT_DAMAGED {
                // the damage line is the operator message in its required form: nothing is prefixed in front of it
                eprintln!("{e}");
                crate::sdnotify::notify("STATUS=store damaged (permanent), the OSD stays down");
            } else {
                eprintln!("croit-flashstore-osd: core {id}: FATAL: {e}");
            }
            if id == 0 {
                let _ = boot.set(Err(e));
            }
            code
        }
    };
    sig.store(true, Ordering::SeqCst);
    stop.store(true, Ordering::SeqCst);
    for w in wakes.into_iter().flatten() {
        w.ring();
    }
    code
}

/// Process exit code of the cores' codes: the most specific failure wins, independent of core order
/// ([`osd::nvmestore::EXIT_DAMAGED`] 65 > [`osd::release::EXIT_REFUSED`] 3 > any other non-zero code > 1 > 0), so a worker
/// cut short by another core's stop cannot hide the cause. An empty slice is a failure (1). A failed worker fails the OSD
/// even when core 0 then shut down cleanly.
pub(crate) fn exit_code(codes: &[i32]) -> i32 {
    if codes.is_empty() {
        return 1;
    }
    let has = |c: i32| codes.contains(&c);
    if has(osd::nvmestore::EXIT_DAMAGED) {
        return osd::nvmestore::EXIT_DAMAGED;
    }
    if has(osd::release::EXIT_REFUSED) {
        return osd::release::EXIT_REFUSED;
    }
    if let Some(&c) = codes.iter().find(|&&c| c != 0 && c != 1) {
        return c;
    }
    if has(1) {
        return 1;
    }
    0
}

impl CoreBoot for DevBoot {
    type B = Be;

    fn queues(&self, shards: u32, core: usize, cores: usize) -> Result<Vec<AnyDev>, String> {
        osd::nvmestore::core_queues(&self.0, shards, core, cores)
    }
    #[cfg(feature = "spdk")]
    fn dma_budget(&self, shards: u32, cores: usize) -> Result<(), String> {
        if self.0.is_spdk() {
            crate::kprod::store_dma_budget(&self.0, shards, cores)
        } else {
            Ok(())
        }
    }

    /// Mount core `id`'s shards and build its OSD. Core 0 also sets up logging / admin socket (the returned guard lives
    /// until the core is done).
    fn build(
        b: &Boot,
        id: usize,
        queues: Vec<AnyDev>,
        stop: &AtomicBool,
    ) -> Result<BuiltOsd<Be>, (i32, String)> {
        let spec = CoreSpec::new(id, b.cores, b.nets, b.shards).map_err(|e| (1, e))?;
        let t_mount = Instant::now();
        let (store, rs) = mount_dev_core(queues, id, &b.cpus, b.shards)?;
        say_mounted(id, &rs, t_mount);
        record_build(b, id);
        build_core(b, id, store, spec, stop).map_err(|e| (1, e))
    }
}

impl CoreBoot for EncBoot {
    type B = EncBe;

    fn queues(&self, shards: u32, core: usize, cores: usize) -> Result<Vec<AnyDev>, String> {
        osd::nvmestore::core_queues(&self.ctrl, shards, core, cores)
    }

    fn root_secret(&self) -> Option<Arc<store::encrypt::RootSecret>> {
        Some(self.key.clone())
    }

    #[cfg(feature = "spdk")]
    fn dma_budget(&self, shards: u32, cores: usize) -> Result<(), String> {
        if self.ctrl.is_spdk() {
            crate::kprod::store_dma_budget(&self.ctrl, shards, cores)
        } else {
            Ok(())
        }
    }

    /// As [`DevBoot::build`], on the encryption decorator (adr 0763 point 9): every queue decrypts with the key the
    /// daemon fetched before the cores started (adr 0763 point 13). A key the store refuses (wrong key id) fails the
    /// core here, never mounts the raw device.
    fn build(
        b: &Boot,
        id: usize,
        queues: Vec<AnyDev>,
        stop: &AtomicBool,
    ) -> Result<BuiltOsd<EncBe>, (i32, String)> {
        let spec = CoreSpec::new(id, b.cores, b.nets, b.shards).map_err(|e| (1, e))?;
        let t_mount = Instant::now();
        let key = core_key(b.enc.as_ref()).map_err(|e| (osd::release::EXIT_REFUSED, e))?;
        let (store, rs) =
            osd::nvmestore::mount_dev_core_encrypted(queues, id, &b.cpus, b.shards, key)?;
        say_mounted(id, &rs, t_mount);
        record_build(b, id);
        build_core(b, id, store, spec, stop).map_err(|e| (1, e))
    }
}

/// The root secret one core mounts with: a copy of the key the start fetched, wiped when the core's device is dropped.
/// A boot that names no key is an error, never a mount of the raw device (adr 0763 point 13).
fn core_key(
    enc: Option<&Arc<store::encrypt::RootSecret>>,
) -> Result<store::encrypt::RootSecret, String> {
    enc.map(|k| store::encrypt::RootSecret::new(k.bytes().to_vec())).ok_or_else(|| {
        "store key: the encrypted store boot carries no key: the store is never mounted without it".to_owned()
    })
}

/// The replay line of a mounted core (adr 0034 am. 1).
fn say_mounted(id: usize, rs: &[store::wal::ReplayStats], t_mount: Instant) {
    // one line per core: the replay cost a clean shutdown (final checkpoint) could save
    println!(
        "croit-flashstore-osd: core {id}: store mounted, replayed {} txns / {} units / {} wal blocks in {} ms",
        rs.iter().map(|s| s.txns).sum::<u64>(),
        rs.iter().map(|s| s.units).sum::<u64>(),
        rs.iter().map(|s| s.wal_blocks_read).sum::<u64>(),
        t_mount.elapsed().as_millis()
    );
}

/// Record this build in the OSD data dir's `flashstore_build` (adr 0788), from the core that mounted the store writable
/// first (core 0): the last build that wrote the store is what the offline tools compare. A start without an OSD dir, a
/// read-only core and a failed mount never write it. A write that fails is loud but not fatal: the store is mounted and
/// served, and the tools then see the older record (or none).
fn record_build(b: &Boot, id: usize) {
    if id != 0 {
        return;
    }
    let Some(dir) = b.data_dir.as_ref() else {
        return;
    };
    if let Err(e) = osddir::write_build(dir, store::layout::BUILD_ID) {
        eprintln!(
            "croit-flashstore-osd: core 0: WARNING {e}: the store build record ({}) is not updated",
            osddir::BUILD_FILE
        );
    }
}

/// Build core `id`'s OSD from its mounted store: core 0 is the control plane (identity, superblock, logging, admin
/// socket, whose guard lives until the core is done), every other core waits for its facts. One implementation for the
/// plain and the encrypted store, which differ only in the device type inside the store.
fn build_core<D: store::dev::BlockDev>(
    b: &Boot,
    id: usize,
    store: store::obj::Store<D, store::dev::MonoClock>,
    spec: CoreSpec,
    stop: &AtomicBool,
) -> Result<BuiltOsd<osd::Nvme<D, store::dev::MonoClock>>, String> {
    type B<D> = osd::Nvme<D, store::dev::MonoClock>;
    if id == 0 {
        let parts = open_nvme(store).map_err(|e| e.to_string())?;
        let mut o = Osd::<B<D>>::control(b.ocfg.clone(), parts.meta, parts.pgs, spec)?;
        o.set_ingress_credits(b.ingress.clone());
        o.set_liveness(&osd::liveness::LIVENESS);
        let obs = crate::obs::setup(&mut o);
        let _ = b
            .boot
            .set(Ok((o.identity().clone(), o.superblock().clone())));
        Ok((o, Some(obs)))
    } else {
        let (ident, sb) = wait_boot(b, stop)?;
        let pg = open_nvme_pgs(store).map_err(|e| e.to_string())?;
        let mut o = Osd::<B<D>>::worker(b.ocfg.clone(), ident, sb, pg, spec)?;
        o.set_ingress_credits(b.ingress.clone());
        o.set_liveness(&osd::liveness::LIVENESS);
        Ok((o, None))
    }
}

/// The legacy lab directory store (`--data DIR`: [`FileMetaStore`](osd::FileMetaStore) + in-memory PGs, DEV/LAB only).
#[cfg(feature = "lab")]
pub(crate) struct LabBoot;

#[cfg(feature = "lab")]
impl CoreBoot for LabBoot {
    type B = osd::LabDir;

    fn queues(&self, _shards: u32, _core: usize, _cores: usize) -> Result<Vec<AnyDev>, String> {
        Ok(Vec::new())
    }

    fn build(
        b: &Boot,
        id: usize,
        _queues: Vec<AnyDev>,
        _stop: &AtomicBool,
    ) -> Result<BuiltOsd<osd::LabDir>, (i32, String)> {
        if id != 0 {
            return Err((
                1,
                "the lab --data store has one shard: it runs on one core".into(),
            ));
        }
        let store = osd::FileMetaStore::open(&b.ocfg.data_path, osd::FileMetaStore::DEFAULT_SIZE)
            .map_err(|e| (1, e.to_string()))?;
        let mut o = Osd::<osd::LabDir>::new(b.ocfg.clone(), store).map_err(|e| (1, e))?;
        o.set_ingress_credits(b.ingress.clone());
        o.set_liveness(&osd::liveness::LIVENESS);
        let obs = crate::obs::setup(&mut o);
        record_build(b, id);
        println!(
            "croit-flashstore-osd: core 0: lab store {} (FileMetaStore + DevMemStore)",
            b.ocfg.data_path
        );
        Ok((o, Some(obs)))
    }
}

/// Workers wait for core 0's identity / superblock (it reads them from the meta store on shard 0). Core 0's failure is
/// not repeated as a worker's own message: its `FATAL` line already named the reason, and a worker that copied it would
/// print it once more (and a permanent damage line would lose its required form).
fn wait_boot(b: &Boot, stop: &AtomicBool) -> Result<(Identity, messages::OsdSuperblock), String> {
    let end = Instant::now() + Duration::from_secs(120);
    loop {
        if let Some(r) = b.boot.get() {
            return match r {
                Ok(v) => Ok(v.clone()),
                Err(_) => Err("core 0 did not come up (its FATAL line names the reason)".into()),
            };
        }
        if stop.load(Ordering::Relaxed) || Instant::now() > end {
            if !stop.load(Ordering::Relaxed) {
                eprintln!(
                    "WARNING TIMEOUT worker boot wait exceeded 120s (core 0 did not come up)"
                );
            }
            return Err("core 0 did not come up".into());
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// NT-rt-04: a worker whose startup fails before its event loop stops core 0 and the other workers (no stranded
    /// launcher) and the process exits nonzero although core 0 then shuts down cleanly.
    #[test]
    fn a_failed_worker_startup_ends_every_core_and_fails_the_process() {
        let boot = Arc::new(BootFacts::new());
        let sig = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let wakes: Arc<[Arc<rt::wake::Wake>]> =
            (0..3).map(|_| rt::wake::Wake::new().unwrap()).collect();
        let cores: Vec<_> = (0..3)
            .map(|id| {
                let (boot, sig, stop, wakes) = (boot.clone(), sig.clone(), stop.clone(), wakes.clone());
                std::thread::spawn(move || {
                    let r = if id == 1 {
                        Err((1, "mount: injected failure".to_owned()))
                    } else {
                        // core 0 runs until `sig`, the other worker until `stop` (the event loops' stop flags)
                        let flag = if id == 0 { &sig } else { &stop };
                        let end = Instant::now() + Duration::from_secs(5);
                        loop {
                            if flag.load(Ordering::SeqCst) {
                                break Ok(0);
                            }
                            if Instant::now() > end {
                                eprintln!("WARNING TIMEOUT core {id} stop wait exceeded 5s (worker failure not propagated)");
                                break Ok(0);
                            }
                            std::thread::sleep(Duration::from_millis(1));
                        }
                    };
                    let code = core_end(id, r, &boot, &sig, &stop, Some(&wakes));
                    (code, sig.load(Ordering::SeqCst) && stop.load(Ordering::SeqCst))
                })
            })
            .collect();
        let ends: Vec<_> = cores.into_iter().map(|h| h.join().unwrap()).collect();
        let codes: Vec<i32> = ends.iter().map(|e| e.0).collect();
        assert_eq!(codes, [0, 1, 0]);
        assert!(
            ends[0].1 && ends[2].1,
            "core 0 and worker 2 ended on the stop flags, not a timeout"
        );
        assert_eq!(exit_code(&codes), 1, "a failed worker fails the process");
        assert!(
            boot.get().is_none(),
            "a worker failure does not pose as core 0's boot result"
        );
    }

    #[test]
    fn exit_code_ranks_core_failures() {
        assert_eq!(exit_code(&[0, 0, 0]), 0);
        assert_eq!(exit_code(&[0, 3, 1]), 3);
        assert_eq!(exit_code(&[2, 1]), 2);
        // adr 0786: damage outranks a worker stopped by it, whatever the core order
        assert_eq!(exit_code(&[0, osd::nvmestore::EXIT_DAMAGED, 1]), 65);
        assert_eq!(exit_code(&[0, 1, 65]), 65);
        assert_eq!(exit_code(&[1, 3]), 3);
        assert_eq!(exit_code(&[0, 1]), 1);
        assert_eq!(exit_code(&[0, 0]), 0);
        assert_eq!(exit_code(&[]), 1);
    }

    /// adr 0786: `core_end` keeps the typed exit code of the core (damage 65 is not flattened to 1), still ends
    /// every other core and answers the waiting workers with core 0's failure.
    #[test]
    fn core_end_keeps_the_typed_exit_code() {
        let boot = Arc::new(BootFacts::new());
        let sig = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let line = "FATAL STORE DAMAGED (permanent): corrupt on-disk metadata".to_owned();
        let code = core_end(
            0,
            Err((osd::nvmestore::EXIT_DAMAGED, line.clone())),
            &boot,
            &sig,
            &stop,
            None,
        );
        assert_eq!(code, osd::nvmestore::EXIT_DAMAGED);
        assert!(sig.load(Ordering::SeqCst) && stop.load(Ordering::SeqCst));
        assert!(
            matches!(boot.get(), Some(Err(m)) if *m == line),
            "core 0's failure is what the waiting workers read"
        );
        // every other failure stays 1 (restart)
        let boot = BootFacts::new();
        let (sig, stop) = (AtomicBool::new(false), AtomicBool::new(false));
        assert_eq!(
            core_end(
                2,
                Err((1, "mount: injected".to_owned())),
                &boot,
                &sig,
                &stop,
                None
            ),
            1
        );
    }

    /// adr 0763 point 13: a core of an encrypted boot takes a copy of the key the start fetched, and a boot that names
    /// no key refuses instead of mounting the raw device. The key reaches the core through [`Boot::enc`], the only path
    /// left to it once the launcher's boot value is gone.
    #[test]
    fn an_encrypted_core_mounts_with_the_fetched_key_and_refuses_without_one() {
        let e = core_key(None).expect_err("a boot without a key must refuse, never mount plain");
        assert!(e.contains("carries no key"), "{e}");
        let bytes = vec![0x5au8; 128];
        let fetched = Arc::new(store::encrypt::RootSecret::new(bytes.clone()));
        let k = core_key(Some(&fetched)).expect("the fetched key reaches the core");
        assert_eq!(k.bytes(), bytes.as_slice());
        assert_eq!(
            fetched.bytes(),
            bytes.as_slice(),
            "the copy leaves the boot's key untouched"
        );
        assert_eq!(
            format!("{:?}", k),
            "RootSecret(<128 bytes>)",
            "the key never prints its bytes"
        );
    }
}

#[cfg(all(test, feature = "lab"))]
mod identity_tests {
    use nvme::any::{AnyCtrl, DevSpec};
    use osddir::OsdDir;
    use std::path::{Path, PathBuf};
    use store::dev::MonoClock;
    use store::layout::MkfsParams;

    /// A `file:` store of `osd_id` / `uuid` / `cluster`, 64 MiB.
    fn store(
        tag: &str,
        root: &Path,
        osd_id: i32,
        uuid: [u8; 16],
        cluster: [u8; 16],
    ) -> (AnyCtrl, PathBuf) {
        let img = root.join(format!("{tag}.img"));
        std::fs::File::create(&img)
            .unwrap()
            .set_len(64 << 20)
            .unwrap();
        let ctrl = AnyCtrl::open(
            &DevSpec::parse(&format!("file:{}", img.display())).unwrap(),
            false,
        )
        .unwrap();
        let mut q = ctrl.open_queue().unwrap();
        store::layout::mkfs(
            &mut q,
            &mut MonoClock::default(),
            &MkfsParams {
                shards: 1,
                wal_blocks: 1024,
                align_blocks: 1,
                meta_pct: 4,
                osd_fsid: uuid,
                cluster_fsid: cluster,
                osd_id,
                mkfs_time: 1_760_000_000,
                allow_volatile_cache: true,
                ..Default::default()
            },
        )
        .unwrap();
        (ctrl, img)
    }

    fn dir(root: &Path, whoami: i64, uuid: [u8; 16], cluster: [u8; 16], img: &Path) -> OsdDir {
        let at = root.join(format!("ceph-{whoami}"));
        let d = OsdDir {
            whoami,
            osd_uuid: denc::types::Uuid(uuid).to_string(),
            cluster_fsid: denc::types::Uuid(cluster).to_string(),
            dev: format!("file:{}", img.display()),
            crush_device_class: "nvme".into(),
            keyring: String::new(),
        };
        d.write(&at).unwrap();
        d
    }

    /// A directory of another OSD, or one whose device carries another store, is refused before the writable mount with the
    /// refused exit code, naming both identities; the store's own directory is admitted.
    #[test]
    fn a_dir_of_another_osd_is_refused_before_the_mount() {
        let root = std::env::temp_dir().join(format!("admit-identity-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let (ctrl, img) = store("foreign", &root, 6, [6; 16], [2; 16]);
        let foreign = dir(&root, 5, [5; 16], [1; 16], &img);
        let (code, m) = super::admit_identity(&ctrl, &foreign).unwrap_err();
        assert_eq!(code, 3, "{m}");
        assert!(m.contains("refusing to mount"), "{m}");
        assert!(m.contains("osd.6") && m.contains("osd.5"), "{m}");
        assert!(
            m.contains(&foreign.osd_uuid) && m.contains("cluster"),
            "{m}"
        );
        // the store's own directory
        let own = dir(&root, 6, [6; 16], [2; 16], &img);
        super::admit_identity(&ctrl, &own).unwrap();
        // a freshly formatted store (provisioning label: id -1, zero cluster fsid) under the directory of its OSD uuid
        let (ctrl, img) = store("fresh", &root, -1, [7; 16], [0; 16]);
        super::admit_identity(&ctrl, &dir(&root, 9, [7; 16], [3; 16], &img)).unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }
}

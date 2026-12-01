// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! PG placement and migration between the cores of one OSD (adr 0031 am. 1, 2, 4, 5).
//!
//! * Placement: a PG lives on the store shard its collection was created in (where it was placed when it arrived, else
//!   the hash; split children inherit the parent's shard; migrated PGs sit where they were moved). The core of a PG is
//!   `shard % cores`. Every core keeps the table of off-hash placements (`PgSet::place`); it is rebuilt at boot from
//!   where the collections are.
//! * Balanced arrival (adr 0639): with each map the control core places the PGs that map to this OSD for the first
//!   time on the least loaded core (`peering::place`), as *placement moves* of the same round: no data travels (an
//!   arriving PG has no copy here; one that has stays where it is), what waits for the PG on its hash core moves with
//!   it. A PG that is here never moves for balance.
//! * Merge across cores: a merge source must sit on the core of its target. When a map lowers `pg_num` /
//!   `pg_num_pending`, every core first runs a *round*. The control core alone decides it (single source of truth: the
//!   moves, computed from its placement table when the map reaches the head of its queue, go to the workers in
//!   [`XMsg::Gate`], one per map, empty = no round). The cores holding sources that are not co-located export the PG
//!   (objects, attrs, omap, pgmeta last) to the target's core over the mesh with a credit window, the target core
//!   imports every instance of the PG and acknowledges them once the last one is durable. The source
//!   deletes its copies after the acknowledgements, hands over the recovery ACK state and reports [`XMsg::MigDone`]
//!   to the control core. When all have reported, the control core sends [`XMsg::Release`]. Each core switches the
//!   placements, starts adopting incoming PGs at their handoff, then applies the held map.
//! * Messages of a moving PG (adr 0031 am. 8): the rings keep order per lane and pair only, and lanes are not ordered
//!   against each other. What one client sends for one (connection, PG) travels on one data lane and keeps its send
//!   order: its ops, the ACK of a BLOCK and the release that follows it. So do the pieces and the op of one frame and
//!   the peer messages of one PG; every other lane is its own FIFO. From the start of a round until its Release every
//!   core holds what it routes itself for the round's PGs
//!   and sends each source core [`XMsg::MigHold`], an ordered barrier behind everything it routed before. A source
//!   starts its moves once every other core's barrier is in. What waits for a detached PG (its PG set queues, parked
//!   client ops, whatever still reaches it) is handed to the destination together with the placement switch and
//!   closed by [`XMsg::MigHandoff`]; the destination runs the hand-off first, then what the other cores send it after
//!   their Release, and only once it switched itself. Nothing is answered by a core that no longer hosts the PG, nothing
//!   is dropped, no message of one sender overtakes an earlier one.
//! * Headroom (adr 0031 am. 4, 5): before a source detaches, the destination core reserves the copy's exact size
//!   (from the stored collection, [`PgStoreOps::mig_size`]) on its store shard ([`XMsg::MigReserve`]). No room = the
//!   move is *deferred*: the PG keeps serving on its old core (the merge waits: source and target on different cores
//!   are never reported ready to merge), the control core raises `FLASHSTORE_PG_MOVE_DEFERRED` and retries
//!   ([`XMsg::MigRetry`]) once the destination reports room. An import that still finds no room is undone
//!   ([`XMsg::MigAbort`]: the destination deletes what it imported, the source serves its untouched copy again) and
//!   deferred the same way: capacity never stops the store or the OSD.
//! * Strand (adr 0031 am. 5): the mon completes a merge on the reports of the primaries; on a non-primary member the
//!   source may still sit on another core then. The merged PG is created without it: incomplete (`last_backfill` MIN,
//!   classic semantics), so it never serves or peers as authoritative, its peers backfill it. The stranded copy is
//!   NEVER moved or absorbed later (that would overwrite newer data); it stays unloaded and is deleted once the PG
//!   covering it is loaded and complete on this OSD ([`XMsg::MigObsolete`]) or its pool is deleted.
//! * Boot: core 0 collects every core's PG list ([`BootPg`]), asks their cores to decode duplicate candidates
//!   ([`XMsg::BootValidate`]), and waits for every confirmation before allowing deletion. Decoded states are retained
//!   for activation; failed candidates are excluded, with every copy preserved if none validates. Among validated
//!   copies, the core holding more instances wins, then the newer epoch, then the higher migration generation
//!   (`storeadapt::migrate`). Core 0 rebuilds the placement table. A merge source not on its target's core is a deferral (moved by a
//!   runtime retry), or stranded when the maps completed its merge. Boot never moves data.
//! * No blocking store call (adr 0756 step 7, 13): the headroom scan and the export are form R reads (a step refused
//!   with [`MigError::Later`] runs again once [`PgStoreOps::progress`] moved, from `poll_store`), the import is queued
//!   (its outcomes arrive through [`PgStoreOps::mig_poll`]), and the held-instance listing of a move is a form R read
//!   too (`PgStoreOps::mig_pgs`, batches under one lease each): the step that needs it keeps its state in
//!   [`MigState::scans`] and runs once the listing is complete. A batch's credit goes back once it is durable, so the
//!   last batch's `Ok` establishes durability before the destination acknowledges the copy.

use crate::backend::Backend;
use crate::osd::Osd;
use crate::xcore::XMsg;
use denc::types::{PgT, ShardId, SpgT};
use opwire::MOSDOp;
use osdmap::OsdMap;
use peering::place;
use peering::store::{
    ExportCursor, MigError, MigImportError, MigOp, PgListCursor, SizeCursor, StoreProgress,
};
use peering::{Body, PgStoreOps, UnloadedPushAcks};
use replwire::ReplMsg;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::Arc;
use std::time::Duration;

/// Batches in flight per exported PG.
const WINDOW: u32 = 3;
/// Payload bytes per batch.
const BUDGET: usize = 1 << 20;
/// Omap bytes per step of a headroom scan ([`PgStoreOps::mig_size`]).
const SIZE_BUDGET: usize = 1 << 20;
/// PG collections per batch of a held-instance listing ([`PgStoreOps::mig_pgs`]): one residency lease per batch of the
/// store covers the pages it reads (adr 0756 step 13).
const PG_LIST_BATCH: usize = 256;
/// A held-instance listing made no progress (its cursor did not move) for this long: the bound of a store that keeps
/// refusing one batch. A listing that progresses is never bound: its refused batches confirm their collections one by
/// one, and a store whose reads land keeps a listing progressing.
const MIG_LISTING_STUCK: Duration = Duration::from_secs(30);

/// Every PG instance (`pgid` + shard: an EC OSD may hold several shards of one PG) of `pgid` in `held`.
fn instances(held: &BTreeSet<SpgT>, pgid: PgT) -> impl Iterator<Item = SpgT> + '_ {
    let lo = SpgT {
        pgid,
        shard: ShardId(i8::MIN),
    };
    let hi = SpgT {
        pgid,
        shard: ShardId(i8::MAX),
    };
    held.range(lo..=hi).copied()
}

/// The one PG a message routed to its PG's core addresses (`None`: not such a message, or a peer message for several
/// PGs, which every owning core gets).
fn item_pgid(m: &XMsg) -> Option<PgT> {
    match m {
        XMsg::Op { op, .. } | XMsg::CallExec { op, .. } => Some(op.pgid.pgid),
        XMsg::DedupCall { pgid, .. } => Some(*pgid),
        XMsg::BackoffAck { b, .. } => Some(b.pgid.pgid),
        XMsg::PrePiece { spg, .. } => Some(spg.pgid),
        XMsg::Pg { body, .. } => match *peering::body_spgs(body) {
            [s] => Some(s.pgid),
            _ => None,
        },
        _ => None,
    }
}

/// A metadata-complete PG instance found at boot; its log must be validated before duplicate deletion.
#[derive(Debug, Clone)]
pub struct BootPg {
    pub spg: SpgT,
    /// Store shard of its collection.
    pub shard: u32,
    pub generation: u64,
    /// Epoch the instance was persisted at.
    pub epoch: u32,
}

/// A move that did not run: no headroom for the PG at its destination (adr 0031 am. 4), or a stranded merge source
/// (am. 5: the merge completed without it; never moved, deleted once obsolete).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Deferred {
    pub pgid: PgT,
    pub to: usize,
    pub shard: u32,
    pub bytes: u64,
    pub stranded: bool,
}

/// Core 0's answer to the boot reports.
#[derive(Debug, Default)]
pub struct BootInfo {
    pub maps: Vec<Arc<OsdMap>>,
    /// Off-hash placements of every PG of the OSD.
    pub placement: Vec<(PgT, u32)>,
    /// Copies this core must delete (the PG's copy on another core wins).
    pub drop: Vec<SpgT>,
    /// Stranded merge sources this core holds: kept in the store, never loaded.
    pub strand: Vec<SpgT>,
    /// Every deferred move of the OSD.
    pub deferred: Vec<Deferred>,
    /// Pools of the PGs stored on ANY core: never declined (adr 0039 am. 1 point 7).
    pub held_pools: Vec<u64>,
}

#[derive(Debug)]
struct Job {
    spg: SpgT,
    dst: usize,
    shard: u32,
    /// Move attempt (the destination drops batches of an attempt it undid).
    seq: u64,
    /// Headroom reserved for the whole PG.
    bytes: u64,
    cur: ExportCursor,
    in_flight: u32,
    exported: bool,
    /// The last step was refused ([`MigError::Later`]): the store progress it waits for (`None`: runs at the next poll).
    waits: Option<StoreProgress>,
}

/// Source: the headroom scan of a move, one instance after the other, before its [`XMsg::MigReserve`].
#[derive(Debug)]
struct Sizing {
    mv: Move,
    spgs: Vec<SpgT>,
    /// Instance being scanned, its cursor, the bytes of the instances before it.
    idx: usize,
    cur: SizeCursor,
    bytes: u64,
    /// As [`Job::waits`].
    waits: Option<StoreProgress>,
}

/// Destination: an import batch queued in the store, until its outcome ([`PgStoreOps::mig_poll`]).
#[derive(Debug)]
struct Importing {
    from: usize,
    spg: SpgT,
    seq: u64,
    last: bool,
    /// Payload bytes.
    size: u64,
}

/// Destination: a PG moving in.
#[derive(Debug)]
struct Incoming {
    from: usize,
    seq: u64,
    /// Instances the source moves.
    n: usize,
    /// Instances complete and durable here (acknowledged together when all are).
    done: Vec<SpgT>,
    /// The placement before the move (restored when the import is undone).
    old_shard: u32,
    /// Payload bytes imported so far.
    imported: u64,
    aborted: bool,
}

/// Source: a migration step's held-instance listing in flight (adr 0756 step 13, form R). The step keeps its state
/// here; the listing runs in batches of the store's PG collections, one residency lease per batch, and the step runs
/// once the listing is complete. A batch that a store read refuses resumes at its first unconfirmed collection
/// ([`PgListCursor`]); a listing that makes no progress (its cursor never moves) for [`MIG_LISTING_STUCK`] runs out
/// its bound: one WARN, its residency pins dropped once at the bound, its progress kept.
#[derive(Debug)]
struct HeldScan {
    /// The step that needed the listing.
    then: HeldThen,
    /// Where the listing is in the store and which instances it found.
    cur: PgListCursor,
    found: BTreeSet<SpgT>,
    /// Store progress the refused batch waits for (`None`: runs at the next poll; as [`Sizing::waits`]).
    waits: Option<StoreProgress>,
    /// The listing's no-progress episode: the time of its first refusal without the cursor moving, and whether the
    /// episode's WARN already fired ([`MIG_LISTING_STUCK`]; one WARN per episode - the next needs progress first).
    /// `None`: the listing last made progress.
    stuck: Option<(Duration, bool)>,
}

/// What a completed held-instance listing runs.
#[derive(Debug)]
enum HeldThen {
    /// This core's moves of the round start ([`Osd::start_moves`]).
    Moves(Vec<Move>),
    /// The destination granted the move: export every instance of the PG ([`Osd::on_mig_grant`]).
    Grant {
        pgid: PgT,
        mv: Move,
        bytes: u64,
        seq: u64,
    },
    /// A stranded merge source's copy goes unloaded ([`Osd::strand`]).
    Strand { pgid: PgT },
}

/// Destination: messages for a PG moving in, run once the source handed it over ([`XMsg::MigHandoff`]) and this core
/// switched its placement (its Release). The source's hand-off (`first`) runs before what other cores send directly.
#[derive(Debug)]
struct Arrival {
    from: usize,
    handed: bool,
    switched: bool,
    first: Vec<XMsg>,
    later: Vec<XMsg>,
}

#[derive(Debug)]
struct Held {
    prev_map: Option<Arc<OsdMap>>,
    new: Arc<OsdMap>,
    /// Every epoch the update brought (decoded once by the control core, shared), oldest first.
    chain: Vec<Arc<OsdMap>>,
    checked: bool,
}

#[derive(Debug)]
pub(crate) struct Round {
    /// Rounds started on this core so far (every core runs the same rounds in the same order).
    id: u64,
    epoch: u32,
    moves: Vec<Move>,
    /// This core's own moves started (every other core's [`XMsg::MigHold`] is in).
    started: bool,
    done_sent: bool,
    /// Control: cores done (bit per core, own included).
    mask: u64,
    /// Moves that did not run for lack of headroom (own; control: every core's).
    deferred: Vec<Deferred>,
    /// Placements of arriving PGs that found an instance on their source core: they stay (own; control: every
    /// core's).
    stay: Vec<PgT>,
    /// The map applied after the round.
    next: Arc<OsdMap>,
    /// When this core opened the round (tick time), for the stuck report.
    since: Duration,
    /// Tick time of the round's last stuck report (None: none yet).
    warned: Option<Duration>,
}

/// A PG changes core: a merge source that does not sit on its target's core, or (`place`) a PG that arrives on this
/// OSD and goes to the least loaded core (adr 0639). The unit is the PG (placement is per PG): the source core moves
/// EVERY instance of `pgid` its store holds (replicated: `NO_SHARD`; EC: each shard it holds), never a guessed one. A
/// placement never carries data: a source that holds an instance of an arriving PG keeps it (the round's `stay`).
#[derive(Debug, Clone, Copy)]
pub struct Move {
    pub pgid: PgT,
    pub from: usize,
    pub to: usize,
    /// Store shard of the destination.
    pub shard: u32,
    /// Placement of an arriving PG (no data; a source with an instance keeps the PG).
    pub place: bool,
}

/// A per-PG operator request of a scrub / force-recovery command.
#[derive(Debug, Clone, Copy)]
pub(crate) enum PgCmd {
    Scrub { deep: bool, repair: bool },
    Force { options: u8 },
}

/// One PG's boot arbitration among its copies on several cores ([`boot_arbitrate`]).
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Arbitration {
    /// Core and shard of the copy that serves the PG; none = no copy validated.
    pub winner: Option<(usize, u32)>,
    /// Instances (core, instance) the validated winner holds as well: safe to delete.
    pub drop: Vec<(usize, SpgT)>,
    /// The copies that cannot be resolved (all when nothing validated, else what the winner lacks): non-empty means the
    /// PG is unresolved, so the boot deletes nothing and fail-stops (adr 0780).
    pub keep: Vec<(usize, SpgT)>,
}

/// Choose the serving copy of a PG held on several cores and decide each other instance. The winner is a core all of
/// whose instances decoded (`valid`), preferring the one with more instances, then the newer epoch, then the higher
/// migration generation (a complete copy whose source was not deleted yet), then the lower core. Deletion is per
/// instance, never "the losing core": an instance is dropped only when the winner holds the same instance (shard),
/// because a crash after a partial source deletion or import leaves the only copy of a shard on the losing core.
pub(crate) fn boot_arbitrate(
    cores: &BTreeMap<usize, Vec<&BootPg>>,
    valid: impl Fn(usize, &SpgT) -> bool,
) -> Arbitration {
    let key = |c: &usize, v: &Vec<&BootPg>| {
        (
            v.len(),
            v.iter().map(|p| p.epoch).max(),
            v.iter().map(|p| p.generation).max(),
            std::cmp::Reverse(*c),
        )
    };
    let best = cores
        .iter()
        .filter(|(c, v)| cores.len() == 1 || v.iter().all(|p| valid(**c, &p.spg)))
        .max_by_key(|(c, v)| key(c, v));
    let mut out = Arbitration::default();
    let Some((core, inst)) = best else {
        for (c, v) in cores {
            out.keep.extend(v.iter().map(|p| (*c, p.spg)));
        }
        return out;
    };
    out.winner = Some((*core, inst[0].shard));
    for (c, v) in cores.iter().filter(|(c, _)| *c != core) {
        for p in v {
            if inst.iter().any(|w| w.spg == p.spg) {
                out.drop.push((*c, p.spg));
            } else {
                out.keep.push((*c, p.spg));
            }
        }
    }
    out
}

/// A core's boot inventory: oldest PG epoch, metadata-complete PG instances.
type BootReport = (u32, Vec<BootPg>);

/// Per-core migration state.
#[derive(Debug)]
pub(crate) struct MigState {
    jobs: Vec<Job>,
    held: VecDeque<Held>,
    pub(crate) round: Option<Round>,
    /// Worker: the control core's decision per map epoch (moves, empty = no round), until the map is at the head.
    gates: BTreeMap<u32, Vec<Move>>,
    /// Rounds started on this core (the id of the running one).
    rounds: u64,
    /// PGs of the running round: what this core routes for them waits in `hold_q` (in order) until its Release. Held
    /// client ops and peer messages keep their input reservation (`IngressCredits`): the input windows bound them, a
    /// full window makes the links wait.
    hold: BTreeSet<PgT>,
    pub(crate) hold_q: Vec<XMsg>,
    /// Source: [`XMsg::MigHold`] barriers received, by round id (the cores that sent them).
    holds_in: BTreeMap<u64, BTreeSet<usize>>,
    /// Source: messages for a PG leaving this core (what waited for it at the detach, what reached it since), handed to
    /// the destination with the placement switch.
    handoff: BTreeMap<PgT, Vec<XMsg>>,
    /// Destination: messages for a PG moving in.
    arriving: BTreeMap<PgT, Arrival>,
    /// Destination: scrub / force-recovery requests for PGs moving in (`MOSDScrub2` / `MOSDForceRecovery` name PGs
    /// that are in no core's set during a move): applied when the PG arrives.
    pending_cmds: Vec<(PgT, PgCmd)>,
    /// Boot: migration messages and osdmap updates that arrived before this core's boot answer (cross-ring order); they
    /// run in arrival order once the answer is applied.
    pub(crate) boot_early: Vec<(usize, XMsg)>,
    /// Boot: when this core started waiting for the boot barrier (the control core's reports / answer), for the stuck
    /// report.
    boot_since: Option<Duration>,
    /// Tick time of the boot barrier's last stuck report (None: none yet).
    boot_warned: Option<Duration>,
    /// The map the PG set has been advanced to (None until the boot answer was applied).
    applied: Option<Arc<OsdMap>>,
    /// Source: moves whose headroom is being scanned, then waiting for the destination's answer, with the bytes asked
    /// for and the attempt.
    sizing: Vec<Sizing>,
    /// Source: the held-instance listings the steps above wait for, oldest first (adr 0756 step 13).
    scans: VecDeque<HeldScan>,
    reserving: BTreeMap<PgT, (Move, u64, u64)>,
    /// Source: last move attempt number.
    seq: u64,
    /// Destination: PGs moving in, their import batches queued in the store by token, the last token.
    incoming: BTreeMap<PgT, Incoming>,
    importing: BTreeMap<u64, Importing>,
    import_tok: u64,
    /// Worker: a retry round `(held maps to apply first, epoch, moves)`.
    retry: Option<(usize, u32, Vec<Move>)>,
    /// Destination: deferred moves into this core `(store shard, bytes)` by PG: the store borrows room for them
    /// (elastic pool) until they move or the control core drops them.
    wants: BTreeMap<PgT, (u32, u64)>,
    /// Store shards whose want is set (to clear them).
    want_shards: BTreeSet<u32>,
    /// Deferred moves of the OSD by source PG (control: the truth; workers: its last broadcast).
    pub(crate) deferred: BTreeMap<PgT, Deferred>,
    /// Control: moves deferred so far (counter).
    pub(crate) deferrals: u64,
    /// Stranded merge source instances this core holds (unloaded, deleted once obsolete).
    pub(crate) strands: BTreeSet<SpgT>,
    /// Stranded sources this core reported obsolete (until the control core's answer).
    obsolete_sent: BTreeSet<PgT>,
    /// Control: boot reports by core.
    boot_in: Vec<Option<BootReport>>,
    /// Control: decoded duplicate instances confirmed by each core (None = still loading).
    boot_valid: Vec<Option<BTreeSet<SpgT>>>,
    /// Control: the decode error of each duplicate instance that failed on a core (the refusal line names it).
    boot_err: Vec<BTreeMap<SpgT, String>>,
    /// Control: the cores that installed their boot answer. MOSDBoot waits for all of them (adr 0780).
    boot_installed: BTreeSet<usize>,
    /// Duplicate candidates decoded here, consumed at activation (including failed loads).
    pub(crate) boot_loaded: BTreeMap<SpgT, Option<peering::PersistedPg>>,
    /// Control: the PGs that map to this OSD in the newest map a gate was decided for (adr 0639).
    mine: Option<peering::place::Mine>,
    /// PG instances whose destination placement was set by an import, until adoption or abort.
    placed: BTreeSet<SpgT>,
    /// Finished moves (diagnostics).
    pub moved: u64,
}

impl MigState {
    pub(crate) fn new(n: usize) -> MigState {
        MigState {
            jobs: Vec::new(),
            held: VecDeque::new(),
            round: None,
            gates: BTreeMap::new(),
            rounds: 0,
            hold: BTreeSet::new(),
            hold_q: Vec::new(),
            holds_in: BTreeMap::new(),
            handoff: BTreeMap::new(),
            arriving: BTreeMap::new(),
            pending_cmds: Vec::new(),
            boot_early: Vec::new(),
            boot_since: None,
            boot_warned: None,
            applied: None,
            sizing: Vec::new(),
            scans: VecDeque::new(),
            reserving: BTreeMap::new(),
            seq: 0,
            incoming: BTreeMap::new(),
            importing: BTreeMap::new(),
            import_tok: 0,
            retry: None,
            wants: BTreeMap::new(),
            want_shards: BTreeSet::new(),
            deferred: BTreeMap::new(),
            deferrals: 0,
            strands: BTreeSet::new(),
            obsolete_sent: BTreeSet::new(),
            boot_in: (0..n).map(|_| None).collect(),
            boot_valid: (0..n).map(|_| None).collect(),
            boot_err: (0..n).map(|_| BTreeMap::new()).collect(),
            boot_installed: BTreeSet::new(),
            boot_loaded: BTreeMap::new(),
            mine: None,
            placed: BTreeSet::new(),
            moved: 0,
        }
    }

    /// The phase of the running round this core waits in, and the cores not at its barrier yet: the cores whose
    /// [`XMsg::MigHold`] is missing (this core's moves start only behind all of them), the destinations that have not
    /// granted or acknowledged this core's own moves, the cores whose [`XMsg::MigDone`] the control core waits for, or
    /// core 0's [`XMsg::Release`].
    fn round_barrier(&self, me: usize, n: usize) -> (&'static str, Vec<usize>) {
        let Some(r) = self.round.as_ref() else {
            return ("idle", Vec::new());
        };
        if !r.started {
            let held = self.holds_in.get(&r.id);
            let missing = (0..n)
                .filter(|c| *c != me && held.is_none_or(|h| !h.contains(c)))
                .collect();
            return ("holds", missing);
        }
        if !r.done_sent {
            let mut dst: BTreeSet<usize> = self.jobs.iter().map(|j| j.dst).collect();
            dst.extend(self.sizing.iter().map(|z| z.mv.to));
            dst.extend(self.reserving.values().map(|(m, _, _)| m.to));
            for s in &self.scans {
                match &s.then {
                    HeldThen::Moves(moves) => dst.extend(moves.iter().map(|m| m.to)),
                    HeldThen::Grant { mv, .. } => {
                        dst.insert(mv.to);
                    }
                    HeldThen::Strand { .. } => {}
                }
            }
            return ("moves", dst.into_iter().collect());
        }
        if me != 0 {
            return ("release", vec![0]);
        }
        (
            "reports",
            (0..n.min(64))
                .filter(|c| r.mask & (1u64 << c) == 0)
                .collect(),
        )
    }

    /// Boot: the cores this core waits for (worker: the control core's answer; control: the cores' PG reports).
    fn boot_barrier(&self, me: usize, n: usize) -> (&'static str, Vec<usize>) {
        if me != 0 {
            return ("answer", vec![0]);
        }
        if self.boot_in.iter().all(Option::is_some) {
            return (
                "validation",
                (0..n).filter(|c| self.boot_valid[*c].is_none()).collect(),
            );
        }
        (
            "reports",
            (0..n).filter(|c| self.boot_in[*c].is_none()).collect(),
        )
    }
}

/// Is the periodic stuck report of a barrier due? `since`: when the barrier opened, `last`: its previous report.
fn stuck_due(since: Duration, last: Option<Duration>, now: Duration, period: Duration) -> bool {
    now.saturating_sub(since) >= period && last.is_none_or(|l| now.saturating_sub(l) >= period)
}

/// The loud line of a barrier that waits on the other cores: `what` names it (round id, boot), `state` the phase this
/// core is in, `missing` the cores not at it, `hold_q` the client ops held behind it, `note` what this core's own
/// step at the barrier is stuck on (empty: none of its own - it waits for the others).
fn stuck_line(
    what: &str,
    state: &str,
    missing: &[usize],
    hold_q: usize,
    limit: Duration,
    note: &str,
) -> String {
    let cores: Vec<String> = missing.iter().map(usize::to_string).collect();
    format!(
        "WARNING TIMEOUT {what} exceeded {}s (state {state}, cores [{}] not at the barrier, hold_q {hold_q} op(s){note})",
        limit.as_secs_f64(),
        cores.join(", ")
    )
}

/// Seed of the PG that holds the objects of seed `s` when the pool has `n` PGs.
fn covering(s: u32, n: u32) -> u32 {
    if s < n {
        s
    } else {
        pgwire::pgmath::merge_target(s, n)
    }
}

impl<B: Backend> Osd<B> {
    // ------------------------------------------------------------ map gate

    /// New osdmap epochs for the PG set. Single core: straight through. Several cores: queued behind PG moves a merge
    /// needs, applied in order.
    pub(crate) fn pg_maps(&mut self, prev_map: Option<Arc<OsdMap>>, chain: Vec<Arc<OsdMap>>) {
        self.drain_map_check();
        self.pg_peer_sweep();
        if !self.multi() {
            self.pg_on_maps(chain);
            return;
        }
        let Some(new) = self.map.clone() else { return };
        self.cl.mig.held.push_back(Held {
            prev_map,
            new,
            chain,
            checked: false,
        });
        self.drain_held();
    }

    fn drain_held(&mut self) {
        // the boot barrier: no map before the boot answer loaded this core's PGs (adr 0780)
        if self.cl.boot_wait {
            return;
        }
        loop {
            // Release can arrive before the source's handoff. A held map can need these PGs for a merge.
            if self.cl.mig.round.is_some() || !self.cl.mig.placed.is_empty() {
                return;
            }
            // (not before the boot answer: the PG set has no map yet)
            if self.cl.mig.retry.as_ref().is_some_and(|r| r.0 == 0)
                && let Some(cur) = self.cl.mig.applied.clone()
                && let Some((_, epoch, moves)) = self.cl.mig.retry.take()
            {
                self.start_round(epoch, moves, cur);
                continue;
            }
            let Some(h) = self.cl.mig.held.front() else {
                return;
            };
            let (epoch, next) = (h.new.epoch, h.new.clone());
            if !h.checked {
                let applied = self.cl.mig.applied.clone();
                // a map the PG set is already at (boot loaded newer ones) needs no decision
                let moves = if applied.as_ref().is_some_and(|a| a.epoch >= epoch) {
                    Vec::new()
                } else if self.is_control() {
                    let new = h.new.clone();
                    let old = applied.or_else(|| h.prev_map.clone());
                    let moves = old.map_or_else(Vec::new, |o| {
                        let mut v = self.place_moves(&o, &new);
                        v.extend(self.cross_moves(&o, &new));
                        v
                    });
                    self.xbcast(|| XMsg::Gate {
                        epoch,
                        moves: moves.clone(),
                    });
                    moves
                } else {
                    match self.cl.mig.gates.remove(&epoch) {
                        Some(m) => m,
                        None => return, // the control core has not decided yet
                    }
                };
                if let Some(h) = self.cl.mig.held.front_mut() {
                    h.checked = true;
                }
                if !moves.is_empty() {
                    self.start_round(epoch, moves, next);
                    continue;
                }
            }
            let Some(h) = self.cl.mig.held.pop_front() else {
                return;
            };
            if let Some(r) = self.cl.mig.retry.as_mut() {
                r.0 = r.0.saturating_sub(1);
            }
            self.cl.mig.gates = self.cl.mig.gates.split_off(&(epoch + 1));
            self.cl.mig.applied = Some(h.new.clone());
            self.pg_on_maps(h.chain);
        }
    }

    /// Worker: the control core's decision for map `epoch`.
    pub(crate) fn on_mig_gate(&mut self, epoch: u32, moves: Vec<Move>) {
        self.cl.mig.gates.insert(epoch, moves);
        self.drain_held();
    }

    /// Worker: the control core retries deferred moves; the round runs once the maps received before it are applied
    /// (the control core had applied them when it decided).
    pub(crate) fn on_mig_retry(&mut self, epoch: u32, moves: Vec<Move>) {
        self.cl.mig.retry = Some((self.cl.mig.held.len(), epoch, moves));
        self.drain_held();
    }

    /// Control: retry the deferred moves whose destination reports room now. Deferrals of merges that were cancelled
    /// or are settled otherwise are dropped. Stranded sources are never retried (their merge completed without them).
    pub(crate) fn mig_retry_check(&mut self) {
        if !self.is_control() || !self.multi() {
            return;
        }
        let m = &self.cl.mig;
        if m.deferred.is_empty() || m.round.is_some() || !m.held.is_empty() || !m.placed.is_empty()
        {
            return;
        }
        let Some(cur) = m.applied.clone() else {
            return;
        };
        let mut keep = BTreeMap::new();
        let mut moves = Vec::new();
        let mut room: BTreeMap<u32, u64> = BTreeMap::new();
        let before = self.cl.mig.deferred.len();
        for (pg, d) in std::mem::take(&mut self.cl.mig.deferred) {
            let Some(pool) = cur.pools.get(&(pg.pool as i64)) else {
                continue; // pool deleted (a stranded copy goes with it)
            };
            if d.stranded {
                keep.insert(pg, d);
                continue;
            }
            let lo = place::pool_lo(pool);
            if pg.seed < lo {
                continue; // merge cancelled
            }
            let t = PgT::new(pg.pool, pgwire::pgmath::merge_target(pg.seed, lo));
            // (the copy is where it is stored: a merge that completed meanwhile routes the seed to its target)
            let (from, to) = (self.pg.set.stored_core(pg), self.pg.set.core_of(t));
            if from == to {
                continue;
            }
            keep.insert(pg, d);
            let shard = self.pg.set.pg_shard(t);
            let r = room
                .entry(shard)
                .or_insert_with(|| self.mig_room_of(to, shard));
            if *r >= d.bytes {
                *r -= d.bytes;
                moves.push(Move {
                    pgid: pg,
                    from,
                    to,
                    shard,
                    place: false,
                });
            }
        }
        let pruned = keep.len() != before;
        self.cl.mig.deferred = keep;
        if pruned {
            self.mig_bcast_deferred();
        }
        if moves.is_empty() {
            return;
        }
        let epoch = cur.epoch;
        self.log(format!(
            "retrying {} deferred PG move(s): room at their destinations",
            moves.len()
        ));
        self.xbcast(|| XMsg::MigRetry {
            epoch,
            moves: moves.clone(),
        });
        self.start_round(epoch, moves, cur);
    }

    /// Control: the deferred moves changed outside a round: every core learns the list.
    fn mig_bcast_deferred(&mut self) {
        let list: Vec<Deferred> = self.cl.mig.deferred.values().copied().collect();
        self.xbcast(|| XMsg::MigDeferred { list: list.clone() });
        self.on_mig_deferred(list);
    }

    /// Headroom core `core` last reported for store shard `shard` (own: live).
    fn mig_room_of(&self, core: usize, shard: u32) -> u64 {
        let rooms = if core == self.core_id() {
            self.pg.store.mig_rooms()
        } else {
            self.cl
                .stats
                .get(core)
                .and_then(Option::as_ref)
                .map_or_else(Vec::new, |s| s.mig_rooms.clone())
        };
        rooms.iter().find(|r| r.0 == shard).map_or(0, |r| r.1)
    }

    /// The PGs that map to this OSD with `new` and did not with `old` go to the least loaded cores (control core, adr
    /// 0639): a placement move per PG whose core changes. They are not here yet (or a stray copy is: the source keeps
    /// it, the round's `stay`), so what waits for them moves with the round and nothing is copied.
    fn place_moves(&mut self, old: &Arc<OsdMap>, new: &Arc<OsdMap>) -> Vec<Move> {
        let me = self.id.whoami;
        let (n, shards) = (self.cl.spec.n, self.cl.spec.shards);
        let prev = match self.cl.mig.mine.take() {
            Some(m) if m.epoch == old.epoch => m,
            _ => place::Mine::scan(old, me, self.pg.set.served_pools(old)),
        };
        let next = prev.next(old, new, me, self.pg.set.served_pools(new));
        let set = &self.pg.set;
        let (places, bal) =
            place::arrivals(&prev, &next, old, new, n, shards, |pg| set.pg_shard(pg));
        let moves: Vec<Move> = places
            .into_iter()
            .map(|p| Move {
                pgid: p.pgid,
                from: set.core_of(p.pgid),
                to: p.shard as usize % n,
                shard: p.shard,
                place: true,
            })
            .collect();
        self.cl.mig.mine = Some(next);
        if !moves.is_empty() {
            self.log(format!(
                "map {}: {} arriving PG(s) placed on the least loaded cores; primaries per core {:?}, PG instances per core {:?}",
                new.epoch,
                moves.len(),
                bal.primaries_per_core(None),
                bal.per_core(None)
            ));
        }
        moves
    }

    /// Merge sources of `old -> new` that sit on another core than their targets (control core).
    fn cross_moves(&self, old: &OsdMap, new: &OsdMap) -> Vec<Move> {
        let mut v = Vec::new();
        for (id, np) in &new.pools {
            let Some(op) = old.pools.get(id) else {
                continue;
            };
            let (lo, hi) = (place::pool_lo(np), op.pg_num.max(np.pg_num));
            for s in lo..hi {
                let t = pgwire::pgmath::merge_target(s, lo);
                let (sp, tp) = (PgT::new(*id as u64, s), PgT::new(*id as u64, t));
                let (from, to) = (self.pg.set.core_of(sp), self.pg.set.core_of(tp));
                if from != to {
                    v.push(Move {
                        pgid: sp,
                        from,
                        to,
                        shard: self.pg.set.pg_shard(tp),
                        place: false,
                    });
                }
            }
        }
        v
    }

    /// Start a round: from now on this core holds what it routes for the round's PGs and tells every source core so
    /// ([`XMsg::MigHold`]). A source starts its moves once every other core did ([`Self::mig_hold_check`]).
    fn start_round(&mut self, epoch: u32, moves: Vec<Move>, next: Arc<OsdMap>) {
        let me = self.cl.spec.id;
        let m = &mut self.cl.mig;
        m.rounds += 1;
        let id = m.rounds;
        m.hold = moves.iter().map(|mv| mv.pgid).collect();
        for mv in moves.iter().filter(|mv| mv.to == me) {
            m.arriving.insert(
                mv.pgid,
                Arrival {
                    from: mv.from,
                    handed: false,
                    switched: false,
                    first: Vec::new(),
                    later: Vec::new(),
                },
            );
        }
        let sources: BTreeSet<usize> = moves
            .iter()
            .map(|mv| mv.from)
            .filter(|&f| f != me)
            .collect();
        m.round = Some(Round {
            id,
            epoch,
            moves,
            started: false,
            done_sent: false,
            mask: 0,
            deferred: Vec::new(),
            stay: Vec::new(),
            next,
            since: self.now,
            warned: None,
        });
        for s in sources {
            self.xsend(s, XMsg::MigHold { round: id });
        }
        self.mig_hold_check();
    }

    /// Source: another core holds what it routes for the PGs of round `round`; everything it routed before is here.
    pub(crate) fn on_mig_hold(&mut self, from: usize, round: u64) {
        self.cl.mig.holds_in.entry(round).or_default().insert(from);
        self.mig_hold_check();
    }

    /// Start this core's moves of the running round once every other core's [`XMsg::MigHold`] is in: nothing routed
    /// by an old placement table is on its way to the PGs any more.
    fn mig_hold_check(&mut self) {
        let (me, others) = (self.cl.spec.id, self.cl.spec.n - 1);
        let m = &mut self.cl.mig;
        let Some(r) = m.round.as_mut() else {
            return;
        };
        let mine: Vec<Move> = r.moves.iter().filter(|mv| mv.from == me).copied().collect();
        let holds = m.holds_in.get(&r.id).map_or(0, BTreeSet::len);
        if r.started || (!mine.is_empty() && holds < others) {
            return;
        }
        r.started = true;
        m.holds_in.remove(&r.id);
        self.start_moves(mine);
        self.round_check();
    }

    /// Source: each move first scans the copy's headroom (non-blocking steps, [`Self::size_pump`]) and asks its
    /// destination for it ([`XMsg::MigReserve`]); the PG detaches only once that is held. A PG with no instance here has
    /// nothing to copy: only what waits for it moves. The instance listing is a form R read
    /// ([`Self::held_need`]): the moves wait for it as state.
    fn start_moves(&mut self, mine: Vec<Move>) {
        if mine.is_empty() {
            return;
        }
        self.held_need(HeldThen::Moves(mine));
    }

    /// [`Self::start_moves`] on the held-instance listing.
    fn start_moves_held(&mut self, mine: Vec<Move>, held: &BTreeSet<SpgT>) {
        for m in mine {
            let spgs: Vec<SpgT> = instances(held, m.pgid).collect();
            if spgs.is_empty() {
                let items = self.mig_take_items(m.pgid);
                self.cl.mig.handoff.insert(m.pgid, items);
                self.mig_hand_over(m.pgid, m.to, m.shard);
                continue;
            }
            if m.place {
                // an arriving PG with a (stray) copy here stays: a placement never carries data
                if let Some(r) = self.cl.mig.round.as_mut() {
                    r.stay.push(m.pgid);
                }
                continue;
            }
            self.cl.mig.sizing.push(Sizing {
                mv: m,
                spgs,
                idx: 0,
                cur: SizeCursor::default(),
                bytes: 0,
                waits: None,
            });
        }
        self.size_pump();
    }

    /// Source: one step of every headroom scan that may run (not refused, or the store moved since); a finished scan
    /// asks its destination for the room. True = a step ran.
    fn size_pump(&mut self) -> bool {
        if self.cl.mig.sizing.is_empty() {
            return false;
        }
        let p = self.pg.store.progress();
        let mut ran = false;
        let mut i = 0;
        while i < self.cl.mig.sizing.len() {
            let z = &mut self.cl.mig.sizing[i];
            if z.waits.is_some_and(|w| w == p) {
                i += 1;
                continue;
            }
            ran = true;
            let spg = z.spgs[z.idx];
            match self.pg.store.mig_size(spg, &mut z.cur, SIZE_BUDGET) {
                Ok(None) => z.waits = None,
                Ok(Some(b)) => {
                    z.bytes += b;
                    z.idx += 1;
                    z.cur = SizeCursor::default();
                    z.waits = None;
                }
                Err(MigError::Later) => {
                    z.waits = (!self.pg.store.io_quiet()).then(|| self.pg.store.progress());
                }
                Err(MigError::Failed(e)) => {
                    self.store_failed(&e);
                    return true;
                }
            }
            let z = &self.cl.mig.sizing[i];
            if z.idx < z.spgs.len() {
                i += 1;
                continue;
            }
            let z = self.cl.mig.sizing.remove(i);
            let (m, bytes, n) = (z.mv, z.bytes, z.spgs.len());
            self.cl.mig.seq += 1;
            let seq = self.cl.mig.seq;
            self.cl.mig.reserving.insert(m.pgid, (m, bytes, seq));
            self.xsend(
                m.to,
                XMsg::MigReserve {
                    pgid: m.pgid,
                    shard: m.shard,
                    bytes,
                    seq,
                    n,
                },
            );
        }
        ran
    }

    /// A held-instance listing, a headroom scan or an export step may run now (the driver keeps polling the store,
    /// `store_quiet`).
    pub(crate) fn mig_runnable(&self) -> bool {
        let m = &self.cl.mig;
        if m.sizing.is_empty() && m.jobs.is_empty() && m.scans.is_empty() {
            return false;
        }
        let p = self.pg.store.progress();
        m.sizing.iter().any(|z| z.waits != Some(p))
            || m.jobs
                .iter()
                .any(|j| !j.exported && j.in_flight < WINDOW && j.waits != Some(p))
            || m.scans.front().is_some_and(|s| s.waits != Some(p))
    }

    /// Store poll hook (adr 0756 step 7): the outcomes of this core's import batches, then the held-instance listings,
    /// headroom scans and export steps the store moved for. True = something happened; a bare refusal moved nothing -
    /// a store a listing keeps refusing without the cursor moving reports no work, so its clock (and the driver) can
    /// run.
    pub(crate) fn mig_store_poll(&mut self, now: Duration) -> bool {
        let mut out = Vec::new();
        self.pg.store.mig_poll(&mut out);
        if out.is_empty() && !self.mig_runnable() {
            return false;
        }
        self.set_now(now);
        let mut ran = !out.is_empty();
        if !out.is_empty() {
            self.mig_imported(out);
        }
        if !self.pg.dead {
            ran |= self.held_pump();
        }
        if !self.pg.dead && self.mig_runnable() {
            ran |= self.size_pump();
            let spgs: Vec<SpgT> = self.cl.mig.jobs.iter().map(|j| j.spg).collect();
            for spg in spgs {
                self.export_pump(spg);
            }
        }
        if !self.pg.dead {
            self.round_check();
            self.pump();
        }
        ran
    }

    /// Every held-instance listing of a dead core gives up its residency leases (adr 0756 step 13 am. 22: no state of
    /// a fail-stop keeps store pages resident); their cursors go with the core - nothing lists them again.
    pub(crate) fn held_release_all(&mut self) {
        for s in self.cl.mig.scans.iter_mut() {
            self.pg.store.mig_pgs_release(&mut s.cur);
        }
    }

    /// Destination: hold the headroom for a PG moving in, or refuse (the source defers the move).
    pub(crate) fn on_mig_reserve(
        &mut self,
        from: usize,
        pgid: PgT,
        shard: u32,
        bytes: u64,
        seq: u64,
        n: usize,
    ) {
        if self.cl.boot_wait {
            let m = XMsg::MigReserve {
                pgid,
                shard,
                bytes,
                seq,
                n,
            };
            self.cl.mig.boot_early.push((from, m));
            return;
        }
        let ok = self.pg.store.mig_reserve(pgid, shard, bytes);
        if ok {
            self.cl.mig.wants.remove(&pgid);
            let old_shard = self.pg.set.stored_shard(pgid);
            self.cl.mig.incoming.insert(
                pgid,
                Incoming {
                    from,
                    seq,
                    n,
                    done: Vec::new(),
                    old_shard,
                    imported: 0,
                    aborted: false,
                },
            );
        } else {
            self.log(format!(
                "pg {pgid}: no room for a {bytes} B copy on store shard {shard}: move deferred"
            ));
            self.cl.mig.wants.insert(pgid, (shard, bytes));
        }
        self.mig_apply_wants();
        self.xsend(from, XMsg::MigGrant { pgid, ok });
    }

    /// Tick: deferred moves into this core keep their store shards asking the pool (a denied shard asks again after
    /// its retry delay); a barrier that waits on the other cores says so; stranded sources whose covering PG is
    /// complete here are reported obsolete.
    pub(crate) fn mig_tick(&mut self) {
        if !self.cl.mig.wants.is_empty() {
            self.mig_apply_wants();
        }
        self.mig_stuck_check();
        self.mig_strand_watch();
    }

    /// Tick: a round or boot barrier that waits on the other cores longer than the liveness period prints round id,
    /// phase, the cores not at the barrier and the `hold_q` depth, once per period while it stays open, and this
    /// core's own step the barrier is stuck on when it is a held-instance listing that made no progress (its
    /// collection, how long, the store's refusal reasons). Diagnostics only: no deadline, no abort, the wait
    /// itself is unchanged.
    fn mig_stuck_check(&mut self) {
        if !self.multi() {
            return;
        }
        let now = self.now;
        let period = self.live.unwrap_or(&crate::liveness::LIVENESS).timeout();
        let (me, n) = (self.cl.spec.id, self.cl.spec.n);
        let m = &self.cl.mig;
        // a round can open before the boot answer: it is the barrier this core waits in then
        let barrier = match m.round.as_ref() {
            Some(r) => Some((r.since, r.warned)),
            None => m.boot_since.map(|s| (s, m.boot_warned)),
        };
        let Some((since, warned)) = barrier else {
            return;
        };
        if !stuck_due(since, warned, now, period) {
            return;
        }
        let reasons = self.pg.store.refusal_reasons();
        let note = m.scans.front().filter(|s| s.stuck.is_some()).map(|s| {
            let since = s.stuck.map_or(now, |(t, _)| t);
            let coll = s
                .cur
                .colls
                .get(s.cur.at)
                .map(|c| c.to_string())
                .unwrap_or_else(|| "none yet".into());
            let reasons = if reasons.is_empty() {
                "none recorded".to_owned()
            } else {
                reasons
                    .iter()
                    .map(|(i, r)| format!("s{i}='{r}'"))
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            let secs = now.saturating_sub(since).as_secs_f64();
            format!("; this core's held-instance listing at {coll} made no progress for {secs:.0}s, the store refuses: {reasons}")
        });
        let (what, (state, missing)) = match m.round.as_ref() {
            Some(r) => (format!("migration round {}", r.id), m.round_barrier(me, n)),
            None => ("boot barrier".to_owned(), m.boot_barrier(me, n)),
        };
        let line = stuck_line(
            &what,
            state,
            &missing,
            m.hold_q.len(),
            period,
            note.as_deref().unwrap_or(""),
        );
        self.log(line);
        match self.cl.mig.round.as_mut() {
            Some(r) => r.warned = Some(now),
            None => self.cl.mig.boot_warned = Some(now),
        }
    }

    /// A stranded copy is obsolete once all loaded instances of the covering PG have activated and recovered in
    /// its post-merge interval. The owning core reports it to the control core.
    fn mig_strand_watch(&mut self) {
        let m = &self.cl.mig;
        if m.round.is_some() || !m.deferred.values().any(|d| d.stranded) {
            return;
        }
        let Some(cur) = m.applied.clone() else {
            return; // not booted yet
        };
        let me = self.core_id();
        let mut obsolete = Vec::new();
        for d in m.deferred.values() {
            if !d.stranded || m.obsolete_sent.contains(&d.pgid) {
                continue;
            }
            let s = d.pgid.seed;
            let Some(pool) = cur.pools.get(&(d.pgid.pool as i64)) else {
                continue; // the control core drops it
            };
            let c = PgT::new(d.pgid.pool, covering(s, pool.pg_num));
            if self.pg.set.core_of(c) != me || !self.pg.set.holds(c) {
                continue;
            }
            // The pool only records its latest merge. For older merges the covering PG's interval
            // is the bound: acquiring the source's range starts a new peering interval.
            let merge = &pool.last_pg_merge_meta;
            let merge_epoch = if merge.source_pgid == d.pgid {
                merge.ready_epoch
            } else {
                0
            };
            let done = self
                .pg
                .set
                .pgs()
                .filter(|(k, _)| k.pgid == c)
                .all(|(_, p)| {
                    let info = p.info();
                    // The merge resets peering. Replicas learn the clean epoch from their primary after
                    // recovery commits. A fresh collection can already carry a MAX backfill marker.
                    let since = p.last_peering_reset().max(merge_epoch);
                    p.map_epoch() == cur.epoch
                        && p.is_active()
                        && !p.is_deleting()
                        && (!p.is_primary() || p.is_clean())
                        && info.last_epoch_started >= since
                        && info.history.last_epoch_clean >= since
                        && !info.is_incomplete()
                        && p.missing().is_empty()
                });
            if done {
                obsolete.push(d.pgid);
            }
        }
        for pgid in obsolete {
            self.cl.mig.obsolete_sent.insert(pgid);
            if self.is_control() {
                self.on_mig_obsolete(pgid);
            } else {
                self.xsend(0, XMsg::MigObsolete { pgid });
            }
        }
    }

    /// Control: stranded source `pgid` is obsolete: drop it from the deferrals (its holder deletes the copy).
    pub(crate) fn on_mig_obsolete(&mut self, pgid: PgT) {
        if !self.cl.mig.deferred.get(&pgid).is_some_and(|d| d.stranded) {
            return;
        }
        self.log(format!(
            "pg {pgid}: stranded merge source obsolete (the merged PG is complete here): deleting the copy"
        ));
        self.cl.mig.deferred.remove(&pgid);
        self.mig_bcast_deferred();
    }

    /// Hand the deferred moves' needs to the store, per shard (cleared where none is left).
    fn mig_apply_wants(&mut self) {
        let mut per: BTreeMap<u32, u64> = BTreeMap::new();
        for &(shard, bytes) in self.cl.mig.wants.values() {
            *per.entry(shard).or_default() += bytes;
        }
        for shard in std::mem::take(&mut self.cl.mig.want_shards) {
            per.entry(shard).or_insert(0);
        }
        for (&shard, &bytes) in &per {
            self.pg.store.mig_want(shard, bytes);
        }
        self.cl.mig.want_shards = per.into_iter().filter(|p| p.1 > 0).map(|p| p.0).collect();
    }

    /// The deferred moves of the OSD now: destinations borrow room for exactly theirs (stranded ones never move),
    /// holders delete the stranded copies that left the list (obsolete or pool deleted).
    pub(crate) fn on_mig_deferred(&mut self, list: Vec<Deferred>) {
        let me = self.core_id();
        let m = &mut self.cl.mig;
        m.deferred = list.iter().map(|d| (d.pgid, *d)).collect();
        m.obsolete_sent
            .retain(|pg| list.iter().any(|d| d.pgid == *pg));
        // refusals of the running round reach the list only at its end
        let in_round: BTreeSet<PgT> = m
            .round
            .as_ref()
            .map(|r| r.moves.iter().map(|mv| mv.pgid).collect())
            .unwrap_or_default();
        m.wants.retain(|pg, _| in_round.contains(pg));
        for d in list.iter().filter(|d| d.to == me && !d.stranded) {
            m.wants.insert(d.pgid, (d.shard, d.bytes));
        }
        self.mig_apply_wants();
        if self.cl.mig.round.is_some() {
            return;
        }
        let gone: Vec<SpgT> = self
            .cl
            .mig
            .strands
            .iter()
            .filter(|s| !list.iter().any(|d| d.pgid == s.pgid && d.stranded))
            .copied()
            .collect();
        for spg in gone {
            self.cl.mig.strands.remove(&spg);
            if let Err(e) = self.pg.store.mig_remove(spg) {
                return self.store_failed(&format!("remove stranded pg {spg}: {e}"));
            }
            self.pg.set.removed_unloaded(spg, &self.pg.store);
            self.log(format!("pg {spg}: stranded merge source deleted"));
        }
    }

    /// Source: the destination answered: move every instance of `pgid`, or keep serving it here (deferred).
    pub(crate) fn on_mig_grant(&mut self, pgid: PgT, ok: bool) {
        let Some((m, bytes, seq)) = self.cl.mig.reserving.remove(&pgid) else {
            return;
        };
        if ok {
            self.held_need(HeldThen::Grant {
                pgid,
                mv: m,
                bytes,
                seq,
            });
        } else {
            self.mig_defer(m.pgid, m.to, m.shard, bytes);
        }
        self.round_check();
    }

    /// [`Self::on_mig_grant`] of a granted move, on the held-instance listing: every instance of the PG travels.
    fn mig_grant_held(&mut self, pgid: PgT, mv: Move, bytes: u64, seq: u64, held: &BTreeSet<SpgT>) {
        let spgs: Vec<SpgT> = instances(held, pgid).collect();
        for spg in spgs {
            self.start_export(spg, mv.to, mv.shard, seq, bytes);
        }
        // what waits here for the PG goes with it (and what reaches this core until the placement switch)
        let items = self.mig_take_items(pgid);
        self.cl.mig.handoff.insert(pgid, items);
        self.round_check();
    }

    /// Source: the move of `pgid` did not run (no headroom). The PG keeps living here; when the round's map completes
    /// its merge, it is stranded instead.
    fn mig_defer(&mut self, pgid: PgT, to: usize, shard: u32, bytes: u64) {
        let Some(r) = self.cl.mig.round.as_mut() else {
            return;
        };
        let stranded = Self::merged_away(&r.next, pgid);
        r.deferred.push(Deferred {
            pgid,
            to,
            shard,
            bytes,
            stranded,
        });
        if stranded {
            self.strand(pgid);
        }
    }

    /// Does map `m` complete the merge of source `pgid` (the PG no longer exists in it)?
    fn merged_away(m: &OsdMap, pgid: PgT) -> bool {
        m.pools
            .get(&(pgid.pool as i64))
            .is_some_and(|p| pgid.seed >= p.pg_num)
    }

    /// A merge source the map completes while it cannot reach its target's core: stop hosting it here, keep its data
    /// unloaded. The target merges without it (incomplete, backfilled by its peers); this copy is never absorbed
    /// (it would overwrite newer data) and is deleted once obsolete. Hosting it here would make this core create a
    /// second instance of the target.
    fn strand(&mut self, pgid: PgT) {
        self.held_need(HeldThen::Strand { pgid });
    }

    /// [`Self::strand`] on the held-instance listing.
    fn strand_held(&mut self, pgid: PgT, held: &BTreeSet<SpgT>) {
        for spg in instances(held, pgid) {
            self.log(format!(
                "pg {spg}: merge completes before it can move: stranded (unloaded, the merged PG is backfilled by its peers)"
            ));
            if self.pg.set.pg(spg).is_some() {
                let now = self.pg_mono();
                let acts = self.pg.set.detach(now, spg, &self.pg.store);
                self.pg_exec(acts);
            } else {
                self.pg.set.keep_unloaded(spg, &self.pg.store);
            }
            self.cl.mig.strands.insert(spg);
        }
    }

    /// A migration step needs the instances this core holds: the listing is a form R read
    /// ([`PgStoreOps::mig_pgs`], adr 0756 step 13), so `then` waits as state here and runs once it is complete
    /// ([`Self::held_pump`]).
    fn held_need(&mut self, then: HeldThen) {
        self.cl.mig.scans.push_back(HeldScan {
            then,
            cur: PgListCursor::default(),
            found: BTreeSet::new(),
            waits: None,
            stuck: None,
        });
        self.held_pump();
    }

    /// PG instances this core holds: the loaded ones and every complete collection of its store (the store is the
    /// truth for data: an instance that is not loaded still has to travel with its PG).
    fn held_all(&self, found: &BTreeSet<SpgT>) -> BTreeSet<SpgT> {
        let mut held: BTreeSet<SpgT> = self.pg.set.pgs().map(|(s, _)| *s).collect();
        held.extend(found.iter().copied());
        held
    }

    /// Run the oldest held-instance listing that may run: its batches (one residency lease each) until the listing is
    /// complete or a batch is refused, then the step that needed it, in the order the steps needed it. A refused batch
    /// runs again once the store moved (never on a timer); it resumes at its first unconfirmed collection, so a store
    /// that keeps refusing it without the cursor moving runs the listing out of its no-progress bound
    /// ([`MIG_LISTING_STUCK`]): one WARN, its residency pins dropped once at the bound, its progress kept. True = a
    /// batch or a step ran.
    fn held_pump(&mut self) -> bool {
        let mut ran = false;
        loop {
            if self.pg.dead {
                return ran;
            }
            let p = self.pg.store.progress();
            let Some(scan) = self.cl.mig.scans.front_mut() else {
                return ran;
            };
            if scan.waits.is_some_and(|w| w == p) {
                return ran; // what the refused batch waits for has not moved
            }
            scan.waits = None;
            let at = scan.cur.at;
            let r = self.pg.store.mig_pgs(&mut scan.cur, PG_LIST_BATCH);
            match r {
                Ok((chunk, done)) => {
                    let Some(scan) = self.cl.mig.scans.front_mut() else {
                        return ran;
                    };
                    scan.found.extend(chunk);
                    scan.stuck = None;
                    ran = true;
                    if !done {
                        continue;
                    }
                }
                Err(MigError::Later) => {
                    // the cursor's move is the listing's progress: a batch that confirmed collections before its
                    // refusal resumes at the one it was refused on, so no move means no collection was confirmed
                    let (moved, bound) = {
                        let Some(scan) = self.cl.mig.scans.front_mut() else {
                            return ran;
                        };
                        if scan.cur.at != at {
                            scan.stuck = None;
                            (true, false)
                        } else {
                            let (since, warned) = scan.stuck.unwrap_or((self.now, false));
                            scan.stuck = Some((since, warned));
                            (false, !warned && self.now.saturating_sub(since) >= MIG_LISTING_STUCK)
                        }
                    };
                    if bound {
                        self.held_stuck_report();
                        ran = true;
                    }
                    let Some(scan) = self.cl.mig.scans.front_mut() else {
                        return ran;
                    };
                    scan.waits = (!self.pg.store.io_quiet()).then(|| self.pg.store.progress());
                    return moved || ran;
                }
                Err(MigError::Failed(e)) => {
                    self.store_failed(&e);
                    return true;
                }
            }
            let Some(scan) = self.cl.mig.scans.pop_front() else {
                return ran;
            };
            let held = self.held_all(&scan.found);
            match scan.then {
                HeldThen::Moves(mine) => self.start_moves_held(mine, &held),
                HeldThen::Grant {
                    pgid,
                    mv,
                    bytes,
                    seq,
                } => self.mig_grant_held(pgid, mv, bytes, seq, &held),
                HeldThen::Strand { pgid } => self.strand_held(pgid, &held),
            }
        }
    }

    /// A held-instance listing ran out of its no-progress bound ([`MIG_LISTING_STUCK`]): one WARN that names the
    /// refusing step - this core, the collection the listing is stuck at, the store's refusal reasons, how long it
    /// made no progress - then the listing's residency pins are dropped once ([`PgStoreOps::mig_pgs_release`]: the
    /// episode's next refused batch re-takes them, its working set must stay pinned to converge); its
    /// cursor and its results stay (the listing is NOT re-opened: it resumes at its first unconfirmed collection), and
    /// the round goes on. One WARN per episode: the next WARN needs the listing to progress first.
    fn held_stuck_report(&mut self) {
        let Some((at, since)) = self.cl.mig.scans.front().map(|s| {
            let (since, _) = s.stuck.unwrap_or((self.now, false));
            (s.cur.at, since)
        }) else {
            return;
        };
        let coll = self
            .cl
            .mig
            .scans
            .front()
            .and_then(|s| s.cur.colls.get(at))
            .map(|s| s.to_string())
            .unwrap_or_else(|| "none yet (the listing's snapshot is not taken)".into());
        let reasons = self.pg.store.refusal_reasons();
        let reasons = if reasons.is_empty() {
            "none recorded".to_owned()
        } else {
            reasons
                .iter()
                .map(|(i, r)| format!("s{i}='{r}'"))
                .collect::<Vec<_>>()
                .join(", ")
        };
        let (me, secs) = (
            self.core_id(),
            self.now.saturating_sub(since).as_secs_f64(),
        );
        self.log(format!(
            "WARNING TIMEOUT held-instance listing made no progress (core {me}, collection {coll}, the store refuses: {reasons}, no progress for {secs:.0}s; its residency pins are dropped once at the bound, its progress kept)"
        ));
        let Some(scan) = self.cl.mig.scans.front_mut() else {
            return;
        };
        self.pg.store.mig_pgs_release(&mut scan.cur);
        scan.stuck = scan.stuck.map(|(t, _)| (t, true));
    }

    fn round_check(&mut self) {
        let m = &self.cl.mig;
        let mine_done = m.sizing.is_empty()
            && m.reserving.is_empty()
            && m.jobs.is_empty()
            && m.scans.is_empty();
        let ctl = self.is_control();
        let n = self.cl.spec.n;
        let Some(r) = self.cl.mig.round.as_mut() else {
            return;
        };
        if !r.done_sent && r.started && mine_done {
            r.done_sent = true;
            if ctl {
                r.mask |= 1;
            } else {
                let (epoch, deferred, stay) = (r.epoch, r.deferred.clone(), r.stay.clone());
                self.xsend(
                    0,
                    XMsg::MigDone {
                        epoch,
                        deferred,
                        stay,
                    },
                );
            }
        }
        let Some(r) = self.cl.mig.round.as_ref() else {
            return;
        };
        let all = if n >= 64 { u64::MAX } else { (1u64 << n) - 1 };
        if ctl && r.done_sent && r.mask == all {
            let e = r.epoch;
            let deferred = r.deferred.clone();
            let stay = r.stay.clone();
            let moved: Vec<PgT> = r.moves.iter().map(|m| m.pgid).collect();
            if !stay.is_empty() {
                self.log(format!(
                    "map {e}: {} arriving PG(s) kept on their cores (a copy is there already)",
                    stay.len()
                ));
            }
            let m = &mut self.cl.mig;
            for pg in moved {
                m.deferred.remove(&pg);
            }
            for d in &deferred {
                m.deferred.insert(d.pgid, *d);
                m.deferrals += 1;
            }
            // every deferred move, not only this round's: the destinations keep borrowing for exactly these
            let list: Vec<Deferred> = m.deferred.values().copied().collect();
            self.xbcast(|| XMsg::Release {
                epoch: e,
                deferred: list.clone(),
                stay: stay.clone(),
            });
            self.finish_round(list, stay);
        }
    }

    /// Control: a core finished its part of the round (`deferred` = its moves that found no headroom, `stay` = its
    /// placements that found an instance).
    pub(crate) fn on_mig_done(
        &mut self,
        from: usize,
        epoch: u32,
        deferred: Vec<Deferred>,
        stay: Vec<PgT>,
    ) {
        match self.cl.mig.round.as_mut() {
            Some(r) if r.epoch == epoch => {
                r.mask |= 1 << from;
                r.deferred.extend(deferred);
                r.stay.extend(stay);
            }
            _ => {
                self.log(format!(
                    "core {from}: stray migration report for epoch {epoch}"
                ));
                return;
            }
        }
        self.round_check();
    }

    /// Worker: every core finished the round.
    pub(crate) fn on_mig_release(&mut self, epoch: u32, deferred: Vec<Deferred>, stay: Vec<PgT>) {
        if self.cl.mig.round.as_ref().is_some_and(|r| r.epoch == epoch) {
            self.finish_round(deferred, stay);
        }
    }

    /// The round is over everywhere: the moved PGs live on their new cores for everybody (the `deferred` ones, every
    /// deferred move of the OSD, and the `stay` ones stay), headroom left over is given back. A PG that moved in runs
    /// the source's hand-off first, then what this core held during the round goes on (in order), then the held map.
    fn finish_round(&mut self, deferred: Vec<Deferred>, stay: Vec<PgT>) {
        let Some(r) = self.cl.mig.round.take() else {
            return;
        };
        let stay: BTreeSet<PgT> = stay.into_iter().collect();
        let me = self.cl.spec.id;
        let mut stray = Vec::new();
        let mut arrived = Vec::new();
        for m in &r.moves {
            if deferred.iter().any(|d| d.pgid == m.pgid) || stay.contains(&m.pgid) {
                // stays where it is: whatever reached this core for it goes there
                if let Some(a) = self.cl.mig.arriving.remove(&m.pgid) {
                    stray.extend(a.first.into_iter().chain(a.later));
                }
                continue;
            }
            self.set_input_placement(m.pgid, m.shard);
            if m.from == me {
                self.pg.set.moved_unloaded(m.pgid, &self.pg.store);
            }
            if m.to == me {
                arrived.push(m.pgid);
            }
            // a link of this core whose messages reached the source may have state on the destination now (handed
            // over): its close is told there too
            for l in self.links.values_mut() {
                if l.fwd & (1 << m.from) != 0 {
                    l.fwd |= 1 << m.to;
                }
            }
        }
        self.pg.store.mig_release_all();
        self.on_mig_deferred(deferred);
        self.cl.mig.hold.clear();
        let held = std::mem::take(&mut self.cl.mig.hold_q);
        for m in stray.into_iter().chain(held) {
            // (a client link of this core that closed meanwhile has nobody to answer)
            if let XMsg::Op { conn, .. } | XMsg::BackoffAck { conn, .. } = &m
                && self.link_is_local(*conn)
                && !self.links.contains_key(conn)
            {
                continue;
            }
            self.pg_item(None, m);
        }
        for pgid in arrived {
            if let Some(a) = self.cl.mig.arriving.get_mut(&pgid) {
                a.switched = true;
            }
            self.mig_arrived(pgid);
        }
        self.drain_held();
    }

    // ------------------------------------------------------------ PG messages during a move

    /// Route PG message `m` (client op, backoff ack, copy read, pre-write pieces, peer PG message): `origin` = the core
    /// it came from, `None` = this core routes it by its own placement table. Held while its PG is in a round, queued
    /// while its PG leaves (source) or arrives (destination), else to the owner core.
    pub(crate) fn pg_item(&mut self, origin: Option<usize>, m: XMsg) {
        let Some(pgid) = item_pgid(&m).filter(|_| self.multi()) else {
            return self.pg_item_here(m);
        };
        let mig = &mut self.cl.mig;
        if origin.is_none() && mig.hold.contains(&pgid) {
            mig.hold_q.push(m);
            return;
        }
        if let Some(q) = mig.handoff.get_mut(&pgid) {
            q.push(m);
            return;
        }
        if let Some(a) = mig.arriving.get_mut(&pgid) {
            if origin == Some(a.from) && !a.handed {
                a.first.push(m);
            } else {
                a.later.push(m);
            }
            return;
        }
        let owner = self.pg.set.core_of(pgid);
        if owner == self.cl.spec.id {
            self.pg_item_here(m);
        } else {
            self.pg_item_send(owner, m);
        }
    }

    pub(crate) fn mig_rounds(&self) -> u64 {
        self.cl.mig.rounds
    }

    /// Is PG `pgid` part of a move (held, handed over by this core or arriving): its messages take [`Self::pg_item`].
    pub(crate) fn mig_busy(&self, pgid: PgT) -> bool {
        let m = &self.cl.mig;
        (!m.hold.is_empty() && m.hold.contains(&pgid))
            || (!m.handoff.is_empty() && m.handoff.contains_key(&pgid))
            || (!m.arriving.is_empty() && m.arriving.contains_key(&pgid))
    }

    /// Send PG message `m` to core `dst`; a client link of this core learns that `dst` may hold state of it (the
    /// link's close is told there).
    fn pg_item_send(&mut self, dst: usize, m: XMsg) {
        match &m {
            XMsg::Op { conn, .. } | XMsg::BackoffAck { conn, .. } => {
                if let Some(l) = self.links.get_mut(conn) {
                    l.fwd |= 1 << dst;
                }
                if matches!(m, XMsg::Op { .. }) {
                    self.cl.fwd_ops += 1;
                }
            }
            XMsg::Pg { .. } => self.cl.fwd_pg += 1,
            _ => {}
        }
        self.xsend(dst, m);
    }

    /// PG message `m` for a PG of this core.
    fn pg_item_here(&mut self, m: XMsg) {
        match m {
            XMsg::Op {
                conn,
                tid,
                info,
                op,
            } => {
                if !self.link_is_local(conn) {
                    self.cl.remote.entry(conn).or_insert(info);
                }
                self.pg_client_op(conn, tid, op);
            }
            XMsg::CallExec { conn, op } => self.call_exec(conn, *op),
            XMsg::DedupCall {
                link, tid, call, ..
            } => self.dedup_call_start(link, tid, *call),
            XMsg::BackoffAck { conn, b } => self.pg_backoff_ack(conn, *b),
            XMsg::PrePiece {
                spg,
                watch,
                pieces,
                at,
                ..
            } => {
                self.pre_lag(at);
                self.pre_pieces(spg, watch, pieces);
            }
            XMsg::Pg {
                ingress,
                link,
                from,
                tid,
                prio,
                body,
            } => self.pg_deliver_body_with_ingress(link, from, tid, prio, body, ingress),
            // (only the PG messages above are routed here)
            other => debug_assert!(false, "{other:?} is no PG message"),
        }
    }

    /// Source: what waits on this core for PG `pgid` (its PG set queues, its parked client ops), oldest first.
    fn mig_take_items(&mut self, pgid: PgT) -> Vec<XMsg> {
        let mut items: Vec<XMsg> = self
            .pg
            .set
            .take_waiting(pgid)
            .into_iter()
            .map(|m| XMsg::Pg {
                ingress: m.ingress,
                link: 0,
                from: m.from,
                tid: m.tid,
                prio: m.prio,
                body: m.body,
            })
            .collect();
        for (conn, tid, op) in self.pg_take_parked(pgid) {
            let info = if self.link_is_local(conn) {
                self.links.get(&conn).and_then(|l| l.info.clone())
            } else {
                self.cl.remote.get(&conn).cloned()
            };
            match info {
                Some(info) => items.push(XMsg::Op {
                    conn,
                    tid,
                    info,
                    op: Box::new(op),
                }),
                None => self.pg_drop_op(opexec::DropReason::ConnectionGone, conn, tid, &op),
            }
        }
        items
    }

    /// Source: PG `pgid` lives on core `to` (store shard `shard`) from now on for this core: switch the placement (the
    /// lane its messages take, too), send what waited here for it, close the hand-off.
    fn mig_hand_over(&mut self, pgid: PgT, to: usize, shard: u32) {
        let items = self.cl.mig.handoff.remove(&pgid).unwrap_or_default();
        self.set_input_placement(pgid, shard);
        for m in items {
            self.pg_item_send(to, m);
        }
        let fenced = self
            .pg
            .drain_fenced
            .iter()
            .filter(|s| s.pgid == pgid)
            .copied()
            .collect();
        let push_acks = self.pg.set.take_unloaded_push_acks(pgid);
        self.xsend(
            to,
            XMsg::MigHandoff {
                pgid,
                fenced,
                push_acks,
            },
        );
    }

    /// Destination: the source handed PG `pgid` over.
    pub(crate) fn on_mig_handoff(&mut self, pgid: PgT, push_acks: Vec<(SpgT, UnloadedPushAcks)>) {
        let Some(a) = self.cl.mig.arriving.get_mut(&pgid) else {
            return;
        };
        a.handed = true;
        self.pg.set.restore_unloaded_push_acks(push_acks);
        if a.switched {
            self.mig_arrived(pgid);
            self.drain_held();
        }
    }

    /// Keep the scrub requests of a command for the PGs of it that are between cores right now: no set holds them, so
    /// no core applies the command to them; the destination does when it adopts the PG ([`Self::mig_arrived`]).
    pub(crate) fn mig_note_scrub(&mut self, m: &replwire::MOSDScrub2) {
        let cmd = PgCmd::Scrub {
            deep: m.deep,
            repair: m.repair,
        };
        if m.scrub_pgs.is_empty() {
            // no PG listed = every primary PG: a moving-in PG may be one, so it takes the request too
            for pgid in self.cl.mig.arriving.keys().copied().collect::<Vec<_>>() {
                self.mig_note_cmd(pgid, cmd);
            }
        } else {
            for spg in &m.scrub_pgs {
                self.mig_note_cmd(spg.pgid, cmd);
            }
        }
    }

    /// [`Self::mig_note_scrub`] for a force-recovery command.
    pub(crate) fn mig_note_force(&mut self, m: &replwire::MOSDForceRecovery) {
        let cmd = PgCmd::Force { options: m.options };
        for spg in &m.forced_pgs {
            self.mig_note_cmd(spg.pgid, cmd);
        }
    }

    /// PG `pgid` is moving in and in no core's set: keep `cmd` for its arrival.
    fn mig_note_cmd(&mut self, pgid: PgT, cmd: PgCmd) {
        if !self.multi()
            || !self.cl.mig.arriving.contains_key(&pgid)
            || self.pg.set.pgs().any(|(s, _)| s.pgid == pgid)
        {
            return;
        }
        self.cl.mig.pending_cmds.push((pgid, cmd));
    }

    /// Destination: apply the requests kept for PG `pgid` to the instances this core holds now.
    fn mig_apply_cmds(&mut self, pgid: PgT) {
        if self.cl.mig.pending_cmds.is_empty() {
            return;
        }
        let (here, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.cl.mig.pending_cmds)
            .into_iter()
            .partition(|(p, _)| *p == pgid);
        self.cl.mig.pending_cmds = rest;
        for (_, cmd) in here {
            self.pg_cmd_apply(pgid, cmd);
        }
    }

    /// Destination: adopt the imported instances and replay their input once the handoff and placement switch are in.
    fn mig_arrived(&mut self, pgid: PgT) {
        if !self
            .cl
            .mig
            .arriving
            .get(&pgid)
            .is_some_and(|a| a.handed && a.switched)
        {
            return;
        }
        let Some(a) = self.cl.mig.arriving.remove(&pgid) else {
            return;
        };
        let mut queues = [a.first, a.later];
        let spgs: Vec<_> = instances(&self.cl.mig.placed, pgid).collect();
        if !spgs.is_empty() {
            // Drain queued push replies against the transferred FIFO before any instance restarts recovery.
            for q in &mut queues {
                for m in q.extract_if(.., |m| {
                    matches!(m, XMsg::Pg { body, .. } if matches!(&**body, Body::Repl(ReplMsg::PushReply(_))))
                }) {
                    self.pg_item_here(m);
                }
            }
            let now = self.pg_mono();
            for spg in spgs {
                self.cl.mig.placed.remove(&spg);
                let acts = self.pg.set.adopt(now, spg, &self.pg.store);
                self.pg_exec(acts);
            }
        }
        for m in queues.into_iter().flatten() {
            self.pg_item_here(m);
        }
        self.mig_apply_cmds(pgid);
    }

    /// A waiting client op goes on: here when this core hosts its PG (a source keeps running what waited for the PG
    /// until it hands it over), else routed again (a move between cores took the PG away while the op waited).
    pub(crate) fn reroute_op(&mut self, conn: u64, tid: u64, op: MOSDOp) {
        if self.pg.set.core_of(op.pgid.pgid) == self.cl.spec.id {
            self.pg_client_op(conn, tid, Box::new(op));
        } else if self.link_is_local(conn) {
            self.route_client_op(conn, tid, op);
        } else if let Some(info) = self.cl.remote.get(&conn).cloned() {
            self.pg_item(
                None,
                XMsg::Op {
                    conn,
                    tid,
                    info,
                    op: Box::new(op),
                },
            );
        }
    }

    // ------------------------------------------------------------ export (source core)

    fn start_export(&mut self, spg: SpgT, dst: usize, shard: u32, seq: u64, bytes: u64) {
        if self.pg.set.pg(spg).is_some() {
            let now = self.pg_mono();
            let acts = self.pg.set.detach(now, spg, &self.pg.store);
            self.pg_exec(acts);
        } else {
            self.pg.set.keep_unloaded(spg, &self.pg.store);
        }
        // no sync: the export's reads wait for the PG's txns still parked and for unacked data (form R), and a txn
        // the PG layer has not queued yet makes the export wait (`MigError::Later`)
        self.log(format!("pg {spg}: moving to core {dst} (shard {shard})"));
        self.cl.mig.jobs.push(Job {
            spg,
            dst,
            shard,
            seq,
            bytes,
            cur: ExportCursor::default(),
            in_flight: 0,
            exported: false,
            waits: None,
        });
        self.export_pump(spg);
    }

    fn export_pump(&mut self, spg: SpgT) {
        loop {
            let Some(i) = self.cl.mig.jobs.iter().position(|j| j.spg == spg) else {
                return;
            };
            let j = &mut self.cl.mig.jobs[i];
            if j.exported || j.in_flight >= WINDOW {
                return;
            }
            // a refused step runs again only once the store moved (no busy loop; what it waits for moves it)
            if j.waits.is_some_and(|w| w == self.pg.store.progress()) {
                return;
            }
            match self.pg.store.mig_export(spg, &mut j.cur, BUDGET) {
                Ok((ops, last)) => {
                    j.waits = None;
                    j.in_flight += 1;
                    j.exported = last;
                    let (dst, shard, seq) = (j.dst, j.shard, j.seq);
                    self.xsend(
                        dst,
                        XMsg::MigData {
                            spg,
                            shard,
                            ops,
                            last,
                            seq,
                        },
                    );
                }
                Err(MigError::Later) => {
                    j.waits = (!self.pg.store.io_quiet()).then(|| self.pg.store.progress());
                    return;
                }
                Err(MigError::Failed(e)) => return self.store_failed(&e),
            }
        }
    }

    pub(crate) fn on_mig_credit(&mut self, spg: SpgT) {
        if let Some(j) = self.cl.mig.jobs.iter_mut().find(|j| j.spg == spg) {
            j.in_flight = j.in_flight.saturating_sub(1);
        }
        self.export_pump(spg);
    }

    /// The destination holds the PG durably (every instance: it acknowledges them together): delete ours; after the
    /// last instance the PG is handed over.
    pub(crate) fn on_mig_ack(&mut self, spg: SpgT) {
        let Some(i) = self.cl.mig.jobs.iter().position(|j| j.spg == spg) else {
            return;
        };
        let j = self.cl.mig.jobs.remove(i);
        if let Err(e) = self.pg.store.mig_remove(spg) {
            return self.store_failed(&format!("remove of moved pg {spg}: {e}"));
        }
        self.cl.mig.moved += 1;
        self.log(format!("pg {spg}: moved to core {}", j.dst));
        if !self.cl.mig.jobs.iter().any(|k| k.spg.pgid == spg.pgid) {
            self.mig_hand_over(spg.pgid, j.dst, j.shard);
        }
        self.round_check();
    }

    /// Source: the destination undid the import of `pgid` (no room after all; it imported `imported` payload bytes):
    /// serve the untouched copy here again (or strand it when the round's map completes its merge) and defer the move,
    /// asking for more room next time.
    pub(crate) fn on_mig_abort(&mut self, pgid: PgT, imported: u64) {
        let Some(j) = self.cl.mig.jobs.iter().find(|j| j.spg.pgid == pgid) else {
            return;
        };
        let (to, shard, bytes) = (j.dst, j.shard, j.bytes);
        let gone: Vec<Job> = self
            .cl
            .mig
            .jobs
            .extract_if(.., |j| j.spg.pgid == pgid)
            .collect();
        let mut spgs = Vec::new();
        for j in gone {
            // a refused export step holds its loads under a residency lease
            if j.cur.lease != 0 {
                self.pg.store.lease_release(j.cur.lease);
            }
            spgs.push(j.spg);
        }
        self.log(format!(
            "pg {pgid}: no room at core {to} after {imported} B imported: move undone, deferred"
        ));
        self.mig_defer(pgid, to, shard, bytes + imported);
        if !self.cl.mig.strands.iter().any(|s| s.pgid == pgid) {
            let now = self.pg_mono();
            for spg in spgs {
                let acts = self.pg.set.adopt(now, spg, &self.pg.store);
                self.pg_exec(acts);
            }
        }
        // what waited for the PG during the copy runs here again, in order
        for m in self.cl.mig.handoff.remove(&pgid).unwrap_or_default() {
            self.pg_item_here(m);
        }
        self.round_check();
    }

    // ------------------------------------------------------------ import (destination core)

    pub(crate) fn on_mig_data(
        &mut self,
        from: usize,
        spg: SpgT,
        shard: u32,
        ops: Vec<MigOp>,
        last: bool,
        seq: u64,
    ) {
        if self.cl.boot_wait {
            // our boot answer (drops, placements) is still on its way from the control core
            let m = XMsg::MigData {
                spg,
                shard,
                ops,
                last,
                seq,
            };
            self.cl.mig.boot_early.push((from, m));
            return;
        }
        let pgid = spg.pgid;
        if !self
            .cl
            .mig
            .incoming
            .get(&pgid)
            .is_some_and(|i| i.seq == seq && !i.aborted)
        {
            return; // a batch of an undone attempt that was in flight
        }
        if self.cl.mig.placed.insert(spg) {
            self.set_input_placement(pgid, shard);
            self.pg.set.keep_unloaded(spg, &self.pg.store);
        }
        let size: u64 = ops.iter().map(|o| o.bytes() as u64).sum();
        self.cl.mig.import_tok += 1;
        let tok = self.cl.mig.import_tok;
        match self.pg.store.mig_import(spg, ops, tok) {
            Ok(()) => {}
            Err(MigImportError::NoSpace) => return self.mig_undo_import(pgid),
            Err(MigImportError::Failed(e)) => {
                return self.store_failed(&format!("import of pg {spg}: {e}"));
            }
        }
        self.cl.mig.importing.insert(
            tok,
            Importing {
                from,
                spg,
                seq,
                last,
                size,
            },
        );
    }

    /// Destination: outcomes of queued import batches, in completion order. A durable batch gives its credit back; the
    /// last batch of an instance makes its whole copy durable (the batches of an instance apply in order, one at a
    /// time); once every instance is, the PG is acknowledged. Adoption waits for the handoff and placement switch.
    /// A batch without room undoes the import.
    fn mig_imported(&mut self, out: Vec<(SpgT, u64, Result<(), MigImportError>)>) {
        for (spg, tok, r) in out {
            let Some(b) = self.cl.mig.importing.remove(&tok) else {
                continue; // a batch of an undone import
            };
            let pgid = spg.pgid;
            if !self
                .cl
                .mig
                .incoming
                .get(&pgid)
                .is_some_and(|i| i.seq == b.seq && !i.aborted)
            {
                continue;
            }
            match r {
                Ok(()) => {}
                Err(MigImportError::NoSpace) => {
                    self.mig_undo_import(pgid);
                    continue;
                }
                Err(MigImportError::Failed(e)) => {
                    return self.store_failed(&format!("import of pg {spg}: {e}"));
                }
            }
            self.xsend(b.from, XMsg::MigCredit { spg });
            let Some(inc) = self.cl.mig.incoming.get_mut(&pgid) else {
                continue;
            };
            inc.imported += b.size;
            if !b.last {
                continue;
            }
            inc.done.push(b.spg);
            if inc.done.len() < inc.n {
                continue; // acknowledge the PG as a whole
            }
            let Some(inc) = self.cl.mig.incoming.remove(&pgid) else {
                continue;
            };
            for s in inc.done {
                self.xsend(inc.from, XMsg::MigAck { spg: s });
            }
        }
    }

    /// Destination: the store has no room for the copy of `pgid` after all: delete what was imported (nothing of it
    /// was adopted), restore the placement, tell the source.
    fn mig_undo_import(&mut self, pgid: PgT) {
        let Some(inc) = self.cl.mig.incoming.get_mut(&pgid) else {
            return;
        };
        inc.aborted = true;
        let (from, old_shard, imported) = (inc.from, inc.old_shard, inc.imported);
        let mut spgs: BTreeSet<SpgT> = inc.done.drain(..).collect();
        spgs.extend(instances(&self.cl.mig.placed, pgid));
        // the batches still queued are dropped with the instances (`mig_remove`): their outcomes are not awaited
        self.cl.mig.importing.retain(|_, b| b.spg.pgid != pgid);
        self.log(format!(
            "pg {pgid}: no room for the copy after {imported} B: import undone"
        ));
        for spg in spgs {
            self.cl.mig.placed.remove(&spg);
            if let Err(e) = self.pg.store.mig_remove(spg) {
                return self.store_failed(&format!("remove of undone import {spg}: {e}"));
            }
            self.pg.set.removed_unloaded(spg, &self.pg.store);
        }
        self.set_input_placement(pgid, old_shard);
        self.xsend(from, XMsg::MigAbort { pgid, imported });
    }

    // ------------------------------------------------------------ boot

    /// Are all cores past the boot barrier (their boot answer installed)? MOSDBoot waits for that: the mon must not
    /// mark this OSD up while a core still holds its PG input (adr 0780).
    pub(crate) fn boot_input_ready(&self) -> bool {
        let me = self.cl.spec.id;
        !self.cl.boot_wait
            && (0..self.cl.spec.n).all(|c| c == me || self.cl.mig.boot_installed.contains(&c))
    }

    /// Worker: this core installed its boot answer and loaded its stored PGs (see [`Self::boot_input_ready`]).
    pub(crate) fn boot_installed(&mut self, from: usize) {
        self.cl.mig.boot_installed.insert(from);
    }

    /// Every core holds its PG input from its stored-PG inventory on until the boot answer loaded its PGs (adr 0780).
    pub(crate) fn mig_boot_wait(&mut self) {
        self.cl.boot_wait = true;
        self.cl.mig.boot_since = Some(self.now);
    }

    /// A core reported its stored PGs (control core; also its own).
    pub(crate) fn boot_note(&mut self, from: usize, lo: u32, pgs: Vec<BootPg>) {
        self.cl.mig.boot_in[from] = Some((lo, pgs));
        // the control core waits for the other cores' reports from its own report on
        if self.cl.mig.boot_since.is_none() {
            self.cl.mig.boot_since = Some(self.now);
        }
        if self.cl.mig.boot_in.iter().all(Option::is_some) {
            let mut cores: BTreeMap<PgT, BTreeSet<usize>> = BTreeMap::new();
            for (c, report) in self.cl.mig.boot_in.iter().enumerate() {
                for p in &report.as_ref().unwrap().1 {
                    cores.entry(p.spg.pgid).or_default().insert(c);
                }
            }
            let candidates: Vec<Vec<SpgT>> = self
                .cl
                .mig
                .boot_in
                .iter()
                .map(|report| {
                    report
                        .as_ref()
                        .unwrap()
                        .1
                        .iter()
                        .filter(|p| cores[&p.spg.pgid].len() > 1)
                        .map(|p| p.spg)
                        .collect()
                })
                .collect();
            for (c, spgs) in candidates.iter().enumerate().skip(1) {
                self.xsend(c, XMsg::BootValidate(spgs.clone()));
            }
            self.boot_validate(candidates[0].clone());
        }
    }

    /// Decode on the owning core, retaining the state until the boot decision arrives.
    /// A corrupt duplicate is a candidate failure, not a failure of the healthy fallback's store.
    pub(crate) fn boot_validate(&mut self, spgs: Vec<SpgT>) {
        let mut valid = Vec::new();
        let mut failed = Vec::new();
        for spg in spgs {
            let loaded = match self.pg.store.boot_load_pg(spg) {
                Ok(Some(p)) => {
                    valid.push(spg);
                    Some(p)
                }
                result => {
                    let why = match result {
                        Err(e) => e,
                        _ => "complete PG state missing".into(),
                    };
                    self.log(format!(
                        "ERROR pg {spg}: boot duplicate validation failed on core {}: {why}",
                        self.cl.spec.id
                    ));
                    failed.push((spg, why));
                    None
                }
            };
            self.cl.mig.boot_loaded.insert(spg, loaded);
        }
        if self.is_control() {
            self.boot_validated(0, valid, failed);
        } else {
            self.xsend(0, XMsg::BootValidated { valid, failed });
        }
    }

    /// The confirmation follows a full log decode on `from`, never just a metadata probe; the failures carry the decode
    /// error into the control core's refusal line (adr 0780).
    pub(crate) fn boot_validated(
        &mut self,
        from: usize,
        spgs: Vec<SpgT>,
        failed: Vec<(SpgT, String)>,
    ) {
        self.cl.mig.boot_err[from] = failed.into_iter().collect();
        self.cl.mig.boot_valid[from] = Some(spgs.into_iter().collect());
        if self.cl.mig.boot_valid.iter().all(Option::is_some) {
            self.boot_resolve();
        }
    }

    /// Control: copies on two cores, placement table, deferred and stranded merge sources; then every core gets its
    /// [`BootInfo`].
    fn boot_resolve(&mut self) {
        let reports: Vec<BootReport> = self
            .cl
            .mig
            .boot_in
            .iter_mut()
            .map(|r| r.take().unwrap_or((u32::MAX, Vec::new())))
            .collect();
        let cur = self.epoch();
        let lo = reports.iter().map(|r| r.0).min().unwrap_or(cur).min(cur);
        if cur == 0 {
            return self.boot_resolve_with(reports, Vec::new());
        }
        // a form R load: the core serves everything else until the stored maps are in, map events wait for it
        self.map_load(lo, cur, true, move |o, maps| {
            o.boot_resolve_with(reports, maps.into_iter().map(Arc::new).collect())
        });
    }

    /// [`Self::boot_resolve`] on the rebuilt maps.
    fn boot_resolve_with(&mut self, reports: Vec<BootReport>, maps: Vec<Arc<OsdMap>>) {
        let n = self.cl.spec.n;
        // the instances of each PG by core: an interrupted move leaves the PG on two cores
        let mut of_pg: BTreeMap<PgT, BTreeMap<usize, Vec<&BootPg>>> = BTreeMap::new();
        for (core, (_, pgs)) in reports.iter().enumerate() {
            for p in pgs {
                of_pg
                    .entry(p.spg.pgid)
                    .or_default()
                    .entry(core)
                    .or_default()
                    .push(p);
            }
        }
        let mut infos: Vec<BootInfo> = (0..n).map(|_| BootInfo::default()).collect();
        // winner among fully validated candidates: the core with every instance (the destination acknowledges only all of them, the source deletes
        // only after that), then the newer epoch (a stranded copy against a later split child), then the higher
        // migration generation (a complete copy whose source was not deleted yet), then the lower core
        let mut winner: BTreeMap<PgT, (usize, u32)> = BTreeMap::new();
        // PGs whose copies nothing can resolve: the boot deletes nothing and refuses to start (adr 0780)
        let mut unresolved = 0u32;
        let boot_valid = self.cl.mig.boot_valid.clone();
        let who = self.id.whoami;
        for (pg, cores) in &of_pg {
            let valid =
                |c: usize, spg: &SpgT| boot_valid[c].as_ref().is_some_and(|s| s.contains(spg));
            let arb = boot_arbitrate(cores, valid);
            // a validated copy that holds every other instance decides; everything else needs the operator
            let Some((core, shard)) = arb.winner.filter(|_| arb.keep.is_empty()) else {
                // Every copy of the PG, so the operator sees the whole picture; a copy may be retired only when a
                // validated copy of the SAME instance exists elsewhere, and an instance without one is preserved
                // (a retire command on it would delete the only copy, adr 0780).
                let mut copies: Vec<String> = Vec::new();
                for (c, v) in cores {
                    for p in v {
                        let spg = p.spg;
                        let (sh, generation, epoch) = (p.shard, p.generation, p.epoch);
                        let covered = cores.iter().any(|(o, w)| {
                            o != c && w.iter().any(|q| q.spg == spg && valid(*o, &q.spg))
                        });
                        let how = match self.cl.mig.boot_err[*c].get(&spg) {
                            Some(err) if covered => format!(
                                "{err} (retire: croit-flashstore-tool objectstore --id {who} --op remove --pgid \
                                 {spg} --store-shard {sh} --force)"
                            ),
                            Some(err) => {
                                format!("{err}, ONLY COPY of {spg}: preserve, recover/export it")
                            }
                            None if covered => "decodes".to_string(),
                            None => {
                                format!("decodes, ONLY COPY of {spg}: preserve, recover/export it")
                            }
                        };
                        copies.push(format!(
                            "core {c} store shard {sh} spg {spg} generation {generation} epoch {epoch}: {how}"
                        ));
                    }
                }
                self.log(format!(
                    "ERROR pg {pg}: unresolved duplicate copies: {}",
                    copies.join("; ")
                ));
                unresolved += 1;
                continue;
            };
            if cores.len() > 1
                && cores
                    .iter()
                    .any(|(c, v)| v.iter().any(|p| !valid(*c, &p.spg)))
            {
                self.log(format!("ERROR pg {pg}: boot duplicate validation failed; using validated copy on core {core}"));
            }
            for (c, spg) in arb.drop {
                infos[c].drop.push(spg);
            }
            winner.insert(*pg, (core, shard));
        }
        if unresolved > 0 {
            // nothing was decided and no `XMsg::Boot` left this core: the copies stay exactly as they are on disk
            return self.fail_stop_refused(&format!(
                "{unresolved} PG(s) with unresolved duplicate copies: no copy decodes on every core, or a copy holds \
                 an instance the validated copy lacks (adr 0780)"
            ));
        }
        let owner = self.cl.spec.owner();
        let dflt = |p: PgT| owner.map_or(0, |o| o.default_shard(p.pool, p.seed));
        let placement: Vec<(PgT, u32)> = winner
            .iter()
            .filter(|(pg, w)| w.1 != dflt(**pg))
            .map(|(pg, w)| (*pg, w.1))
            .collect();
        // merge sources not on their target's core: moved by a runtime retry (headroom reserved like any move), or
        // stranded when the maps completed the merge (the target merges without them)
        let mut deferred = Vec::new();
        if let Some(last) = maps.last() {
            for (pg, &(core, _)) in &winner {
                let Some(pool) = last.pools.get(&(pg.pool as i64)) else {
                    continue;
                };
                let lo_n = place::pool_lo(pool);
                if pg.seed < lo_n {
                    continue;
                }
                let t = PgT::new(pg.pool, pgwire::pgmath::merge_target(pg.seed, lo_n));
                let tshard = winner.get(&t).map_or_else(|| dflt(t), |w| w.1);
                let to = tshard as usize % n;
                if to == core {
                    continue;
                }
                let stranded = pg.seed >= pool.pg_num;
                if stranded {
                    infos[core]
                        .strand
                        .extend(of_pg[pg][&core].iter().map(|p| p.spg));
                }
                self.log(format!(
                    "pg {pg}: merge source on core {core}, target on core {to}: {}",
                    if stranded {
                        "merge completed, stranded"
                    } else {
                        "move deferred to a runtime retry"
                    }
                ));
                deferred.push(Deferred {
                    pgid: *pg,
                    to,
                    shard: tshard,
                    bytes: 0,
                    stranded,
                });
            }
        }
        self.cl.mig.deferrals += deferred.len() as u64;
        let held: BTreeSet<u64> = of_pg.keys().map(|pg| pg.pool).collect();
        for info in infos.iter_mut() {
            info.held_pools = held.iter().copied().collect();
            info.maps = maps.clone();
            info.placement = placement.clone();
            info.deferred = deferred.clone();
        }
        let own = infos.remove(0);
        for (i, info) in infos.into_iter().enumerate() {
            self.xsend(i + 1, XMsg::Boot(Box::new(info)));
        }
        self.worker_boot(own);
    }

    /// The boot answer follows every candidate core's full load confirmation: drop the losing copies,
    /// learn placements and deferrals, keep stranded sources unloaded, activate retained PG states.
    pub(crate) fn worker_boot(&mut self, info: BootInfo) {
        self.cl.boot_wait = false;
        self.cl.mig.boot_since = None;
        self.cl.mig.boot_warned = None;
        if let Some(last) = info.maps.last()
            && self.epoch() < last.epoch
        {
            self.map = Some(last.clone());
        }
        self.pg.set.note_held_pools(info.held_pools.iter().copied());
        for &spg in &info.drop {
            self.pg.set.keep_unloaded(spg, &self.pg.store);
            self.log(format!(
                "pg {spg}: copy of a PG that lives on another core, deleting"
            ));
            if let Err(e) = self.pg.store.mig_remove(spg) {
                return self.store_failed(&format!("remove duplicate pg {spg}: {e}"));
            }
        }
        for (pg, sh) in &info.placement {
            self.set_input_placement(*pg, *sh);
        }
        for &spg in &info.strand {
            self.log(format!(
                "pg {spg}: stranded merge source: not loaded, deleted once the merged PG is complete here"
            ));
            self.pg.set.keep_unloaded(spg, &self.pg.store);
            self.cl.mig.strands.insert(spg);
        }
        self.on_mig_deferred(info.deferred);
        self.cl.mig.applied = info.maps.last().cloned();
        self.pg_boot_with(info.maps);
        for (from, m) in std::mem::take(&mut self.cl.mig.boot_early) {
            match m {
                XMsg::MigReserve {
                    pgid,
                    shard,
                    bytes,
                    seq,
                    n,
                } => self.on_mig_reserve(from, pgid, shard, bytes, seq, n),
                XMsg::MigData {
                    spg,
                    shard,
                    ops,
                    last,
                    seq,
                } => self.on_mig_data(from, spg, shard, ops, last, seq),
                // an osdmap the control core published while this core was at the barrier
                XMsg::Map(u) => self.worker_map(u),
                _ => {}
            }
        }
        // the barrier ends here: the PG set holds this core's stored PGs, so the maps that waited for it apply now
        self.release_held_maps();
        self.drain_held();
        // PG input that arrived during the barrier runs through the normal handlers now; its replies may leave before
        // MOSDBoot when the mon or a peer still sees this OSD up from before the restart (the usual restarted-OSD case)
        self.boot_replay();
        if !self.is_control() {
            self.xsend(0, XMsg::BootInstalled);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn inst(shard: i8, gen_: u64, epoch: u32) -> BootPg {
        BootPg {
            spg: SpgT {
                pgid: PgT::new(4, 7),
                shard: denc::types::ShardId(shard),
            },
            shard: 0,
            generation: gen_,
            epoch,
        }
    }

    fn spg(shard: i8) -> SpgT {
        inst(shard, 0, 0).spg
    }

    fn arbitrate(src: &[BootPg], dst: &[BootPg], valid: &[(usize, i8)]) -> Arbitration {
        let cores: BTreeMap<usize, Vec<&BootPg>> =
            [(0, src.iter().collect()), (1, dst.iter().collect())].into();
        boot_arbitrate(&cores, |c, s| valid.contains(&(c, s.shard.0)))
    }

    /// Complete move interrupted before the source deletion: the validated destination serves, the source's
    /// instances are all covered and go.
    #[test]
    fn arbitration_deletes_only_instances_the_winner_holds() {
        let src = [inst(0, 0, 5), inst(1, 0, 5)];
        let dst = [inst(0, 1, 5), inst(1, 1, 5)];
        let a = arbitrate(&src, &dst, &[(0, 0), (0, 1), (1, 0), (1, 1)]);
        assert_eq!(a.winner.map(|w| w.0), Some(1));
        assert_eq!(a.drop, vec![(0, spg(0)), (0, spg(1))]);
        assert!(a.keep.is_empty());
    }

    /// Source instance B was deleted durably before the crash; destination A is corrupt, destination B is the only
    /// copy of B. The source (A) wins, destination A goes, destination B is kept: the PG is unresolved (adr 0780), the
    /// boot keeps every copy on disk and refuses to start until an operator retires one.
    #[test]
    fn arbitration_keeps_the_only_copy_of_an_instance_the_winner_lacks() {
        let src = [inst(0, 0, 5)];
        let dst = [inst(0, 1, 5), inst(1, 1, 5)];
        let a = arbitrate(&src, &dst, &[(0, 0), (1, 1)]);
        assert_eq!(a.winner.map(|w| w.0), Some(0));
        assert_eq!(a.drop, vec![(1, spg(0))]);
        assert_eq!(a.keep, vec![(1, spg(1))]);
    }

    /// Partial source deletion with a fully valid destination: the destination wins and the source's remaining
    /// instance is covered; a valid but smaller winner never deletes the larger copy's extra instance.
    #[test]
    fn arbitration_partial_source_with_valid_destination_and_the_reverse() {
        let src = [inst(0, 0, 5)];
        let dst = [inst(0, 1, 5), inst(1, 1, 5)];
        let a = arbitrate(&src, &dst, &[(0, 0), (1, 0), (1, 1)]);
        assert_eq!(a.winner.map(|w| w.0), Some(1));
        assert_eq!(a.drop, vec![(0, spg(0))]);
        assert!(a.keep.is_empty());
        // the larger copy on the lower core wins the same way
        let a = arbitrate(&dst, &src, &[(0, 0), (0, 1), (1, 0)]);
        assert_eq!(a.winner.map(|w| w.0), Some(0));
        assert_eq!(a.drop, vec![(1, spg(0))]);
    }

    /// No core validated completely: nothing is deleted, every instance is kept.
    #[test]
    fn arbitration_without_a_validated_copy_deletes_nothing() {
        let src = [inst(0, 0, 5), inst(1, 0, 5)];
        let dst = [inst(0, 1, 5), inst(1, 1, 5)];
        let a = arbitrate(&src, &dst, &[(0, 0), (1, 1)]);
        assert_eq!(a.winner, None);
        assert!(a.drop.is_empty());
        assert_eq!(a.keep.len(), 4);
    }

    /// Adr 0780: a non-empty `keep` is the unresolved case — the boot deletes nothing and fail-stops. Both shapes count:
    /// no validated copy at all, and a validated copy that lacks an instance another copy holds (the only copy of it).
    /// A resolved PG keeps nothing, so the boot proceeds.
    #[test]
    fn arbitration_is_unresolved_exactly_when_a_copy_is_kept() {
        let unresolved = |a: &Arbitration| !a.keep.is_empty();
        let a = arbitrate(
            &[inst(0, 0, 5), inst(1, 0, 5)],
            &[inst(0, 1, 5), inst(1, 1, 5)],
            &[(0, 0), (1, 1)],
        );
        assert!(unresolved(&a), "no validated copy");
        let a = arbitrate(
            &[inst(0, 0, 5)],
            &[inst(0, 1, 5), inst(1, 1, 5)],
            &[(0, 0), (1, 1)],
        );
        assert!(unresolved(&a), "the winner lacks instance 1");
        let a = arbitrate(
            &[inst(0, 0, 5), inst(1, 0, 5)],
            &[inst(0, 1, 5), inst(1, 1, 5)],
            &[(0, 0), (0, 1), (1, 0), (1, 1)],
        );
        assert!(!unresolved(&a), "resolved copies are deleted, not kept");
        assert_eq!(a.drop.len(), 2);
    }

    /// OSD-16: a barrier that waits on the other cores names itself once per liveness period (round id, state, the
    /// cores not at the barrier, the `hold_q` depth), and this core's own step the barrier is stuck on when it is a
    /// listing that made no progress; below the period and between two periods it stays silent. The times are
    /// injected: no wall clock, no sleep.
    #[test]
    fn stuck_barrier_reports_once_per_liveness_period() {
        let period = Duration::from_secs(15);
        let open = Duration::from_secs(100);
        assert!(!stuck_due(
            open,
            None,
            open + Duration::from_secs(14),
            period
        ));
        let now = open + period;
        assert!(stuck_due(open, None, now, period));
        assert_eq!(
            stuck_line("migration round 7", "holds", &[1, 3], 42, period, ""),
            "WARNING TIMEOUT migration round 7 exceeded 15s (state holds, cores [1, 3] not at the barrier, hold_q 42 op(s))"
        );
        // one line per period while the barrier stays open, not one per tick
        assert!(!stuck_due(
            open,
            Some(now),
            now + Duration::from_secs(1),
            period
        ));
        assert!(stuck_due(open, Some(now), now + period, period));
        assert_eq!(
            stuck_line("boot barrier", "reports", &[2], 0, period, ""),
            "WARNING TIMEOUT boot barrier exceeded 15s (state reports, cores [2] not at the barrier, hold_q 0 op(s))"
        );
        // this core's own listing that made no progress is named: collection, how long, the store's refusal reasons
        assert_eq!(
            stuck_line(
                "migration round 7",
                "moves",
                &[2],
                0,
                period,
                "; this core's held-instance listing at 4.37 made no progress for 31s, the store refuses: s0='run miss'"
            ),
            "WARNING TIMEOUT migration round 7 exceeded 15s (state moves, cores [2] not at the barrier, hold_q 0 op(s); this core's held-instance listing at 4.37 made no progress for 31s, the store refuses: s0='run miss')"
        );
    }
}

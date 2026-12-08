//! Resident sampler for `netledger collect`.
//!
//! The loop is single-threaded. One [`CollectSession`] owns the health record and the
//! slot table. Ledger writes stay inside `sample_once`. `collect-health.json` is a
//! separate file and does not advance ledger `seq`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};

use crate::caps::{self, LinuxCaps};
use crate::cgroup::{
    self, CGROUP_MOUNT, CgroupError, CgroupRollup, CgroupTree, UnitSlot, flush_then_reset,
    rollup_units,
};
use crate::clock::Clock;
use crate::config::Config;
use crate::ledger::{self, LedgerError, LedgerStore};
use crate::sampler::{SamplePurpose, sample_once_with};
use crate::source::{CounterSource, ProcNetDevSource, RawCounterSample};

pub const FLUSH_INTERVAL: Duration = Duration::from_secs(60);
pub const RESCAN_INTERVAL: Duration = Duration::from_secs(5);
pub const HEALTH_FILE_NAME: &str = "collect-health.json";
pub const HEALTH_SCHEMA_VERSION: u32 = 1;

const IN_NONBLOCK: i32 = 0x800;
const IN_CLOEXEC: i32 = 0x80000;
const IN_CREATE: u32 = 0x0000_0100;
const IN_DELETE: u32 = 0x0000_0200;
const IN_DELETE_SELF: u32 = 0x0000_0400;
const IN_MOVED_FROM: u32 = 0x0000_0040;
const IN_MOVED_TO: u32 = 0x0000_0080;
const IN_Q_OVERFLOW: u32 = 0x0000_4000;
const IN_IGNORED: u32 = 0x0000_8000;
const WATCH_MASK: u32 = IN_CREATE | IN_DELETE | IN_DELETE_SELF | IN_MOVED_FROM | IN_MOVED_TO;

const POLLIN: i16 = 0x1;
const SIGINT: i32 = 2;
const SIGTERM: i32 = 15;
const SHUTDOWN_SIGNALS: [i32; 2] = [SIGTERM, SIGINT];
const SIG_BLOCK: i32 = 0;
const SFD_CLOEXEC: i32 = 0x80000;
const SFD_NONBLOCK: i32 = 0x800;
const AT_FDCWD: i32 = -100;
#[cfg(all(
    any(test, feature = "ebpf"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const MEMBARRIER_CMD_GLOBAL: std::ffi::c_long = 1;
#[cfg(all(
    any(test, feature = "ebpf"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const EINVAL_ERRNO: i32 = 22;
#[cfg(all(
    any(test, feature = "ebpf"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
const ENOSYS_ERRNO: i32 = 38;
#[cfg(all(any(test, feature = "ebpf"), target_arch = "x86_64"))]
const SYS_MEMBARRIER: std::ffi::c_long = 324;
#[cfg(all(any(test, feature = "ebpf"), target_arch = "aarch64"))]
const SYS_MEMBARRIER: std::ffi::c_long = 283;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CollectError {
    pub message: String,
}

impl CollectError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl std::fmt::Display for CollectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CollectError {}

impl From<CgroupError> for CollectError {
    fn from(err: CgroupError) -> Self {
        Self::new(err.to_string())
    }
}

impl From<LedgerError> for CollectError {
    fn from(err: LedgerError) -> Self {
        Self::new(err.to_string())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum BpfHealth {
    Off,
    Degraded,
    Ok,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CollectHealth {
    pub schema_version: u32,
    pub bpf: BpfHealth,
    pub reason: String,
    pub updated_at: String,
}

impl CollectHealth {
    pub fn new(bpf: BpfHealth, reason: impl Into<String>, updated_at: impl Into<String>) -> Self {
        Self {
            schema_version: HEALTH_SCHEMA_VERSION,
            bpf,
            reason: reason.into(),
            updated_at: updated_at.into(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CgroupLayout {
    UnifiedV2,
    NotUnified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EgressHook {
    Clsact,
    Tcx,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttachDecision {
    Attach { ifindex: u32 },
    Degrade { reason: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CollectWake {
    Tick,
    Rescan,
    Sigterm,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tracked {
    pub slot: u32,
    pub state: UnitSlot,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    pub flush: bool,
    pub service_samples: Vec<RawCounterSample>,
    pub next_tracked: Vec<Tracked>,
    pub zero_slots: Vec<u32>,
}

pub fn kernel_at_least(release: &str, major: u64, minor: u64) -> bool {
    let head = release.split('-').next().unwrap_or(release);
    let mut parts = head.split('.');
    let parsed_major = parts.next().unwrap_or("0").parse::<u64>().unwrap_or(0);
    let parsed_minor = parts.next().unwrap_or("0").parse::<u64>().unwrap_or(0);
    (parsed_major, parsed_minor) >= (major, minor)
}

pub fn classify_cgroup(self_cgroup: &str, controllers_present: bool) -> CgroupLayout {
    if !controllers_present {
        return CgroupLayout::NotUnified;
    }
    let mut saw_line = false;
    for line in self_cgroup.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        saw_line = true;
        if !line.starts_with("0::") {
            return CgroupLayout::NotUnified;
        }
    }
    if saw_line {
        CgroupLayout::UnifiedV2
    } else {
        CgroupLayout::NotUnified
    }
}

pub fn select_egress(prefer_tcx: bool, release: &str) -> EgressHook {
    if prefer_tcx && kernel_at_least(release, 6, 6) {
        EgressHook::Tcx
    } else {
        EgressHook::Clsact
    }
}

pub fn decide_attach(
    ebpf_compiled: bool,
    kernel_release: &str,
    layout: CgroupLayout,
    ifindex: u32,
) -> AttachDecision {
    if !ebpf_compiled {
        return AttachDecision::Degrade {
            reason: "ebpf feature not compiled".to_string(),
        };
    }
    if !kernel_at_least(kernel_release, 5, 10) {
        return AttachDecision::Degrade {
            reason: format!("kernel {kernel_release} is below 5.10"),
        };
    }
    if layout != CgroupLayout::UnifiedV2 {
        return AttachDecision::Degrade {
            reason: "cgroup v2 unified hierarchy is not mounted".to_string(),
        };
    }
    if ifindex == 0 {
        return AttachDecision::Degrade {
            reason: "primary interface ifindex is unreadable".to_string(),
        };
    }
    AttachDecision::Attach { ifindex }
}

/// Join `err` with each [`std::error::Error::source`] using `": "`.
///
/// An empty source, or one whose text is already a suffix of the message so
/// far, is not appended. `Display` on an `aya` syscall error omits the OS
/// errno, which is only available from `source()`.
#[cfg(any(test, feature = "ebpf"))]
pub(crate) fn format_error_chain(err: &dyn std::error::Error) -> String {
    let mut message = err.to_string();
    let mut current = err.source();
    while let Some(source) = current {
        let next = source.to_string();
        if !next.is_empty() && !message.ends_with(next.as_str()) {
            message.push_str(": ");
            message.push_str(&next);
        }
        current = source.source();
    }
    message
}

pub fn plan(
    attached: bool,
    tracked: &[Tracked],
    wake: CollectWake,
    observed: &[Tracked],
) -> Result<Step, CollectError> {
    let changed = generations_changed(tracked, observed);
    let flush = match wake {
        CollectWake::Tick | CollectWake::Sigterm => true,
        CollectWake::Rescan => attached && changed,
    };
    if !flush {
        return Ok(Step {
            flush: false,
            service_samples: Vec::new(),
            next_tracked: tracked.to_vec(),
            zero_slots: Vec::new(),
        });
    }

    let flushed = if attached {
        service_flush(tracked, observed)?
    } else {
        ServiceFlush {
            samples: Vec::new(),
            tracked: tracked.to_vec(),
            zero_slots: Vec::new(),
        }
    };

    Ok(Step {
        flush: true,
        service_samples: flushed.samples,
        next_tracked: flushed.tracked,
        zero_slots: flushed.zero_slots,
    })
}

fn generations_changed(tracked: &[Tracked], observed: &[Tracked]) -> bool {
    if tracked.len() != observed.len() {
        return true;
    }
    tracked.iter().any(|prev| {
        observed
            .iter()
            .find(|next| next.state.unit == prev.state.unit)
            .is_none_or(|next| next.state.generation_id != prev.state.generation_id)
    })
}

struct ServiceFlush {
    samples: Vec<RawCounterSample>,
    tracked: Vec<Tracked>,
    zero_slots: Vec<u32>,
}

fn apply_slot_totals(tracked: &mut [Tracked], totals: &[netledger_bpf_abi::SlotCounters]) {
    for item in tracked {
        let Ok(index) = usize::try_from(item.slot) else {
            continue;
        };
        let Some(total) = totals.get(index) else {
            continue;
        };
        item.state.rx_bytes = total.rx;
        item.state.tx_bytes = total.tx;
    }
}

fn admit_ids(rollup: &CgroupRollup, cap: usize) -> Vec<(u64, u32)> {
    let mut out = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    for unit in &rollup.units {
        if out.len() >= cap {
            break;
        }
        let Some(id) = unit.cgroup_ids.first().copied() else {
            continue;
        };
        if seen.insert(id) {
            out.push((id, u32::from(unit.slot)));
        }
    }
    for unit in &rollup.units {
        for id in unit.cgroup_ids.iter().copied().skip(1) {
            if out.len() >= cap {
                return out;
            }
            if seen.insert(id) {
                out.push((id, u32::from(unit.slot)));
            }
        }
    }
    out
}

const RESCAN_MASK: u32 = WATCH_MASK | IN_Q_OVERFLOW;

const _: () = assert!(IN_IGNORED & RESCAN_MASK == 0);

fn inotify_wants_rescan(mask: u32) -> bool {
    mask & RESCAN_MASK != 0
}

fn service_flush(tracked: &[Tracked], observed: &[Tracked]) -> Result<ServiceFlush, CollectError> {
    let previous: Vec<UnitSlot> = tracked.iter().map(|item| item.state.clone()).collect();
    let current: Vec<UnitSlot> = observed.iter().map(|item| item.state.clone()).collect();
    let planned = flush_then_reset(&previous, &current)?;
    let mut zero_slots = Vec::new();
    for prev in tracked {
        let next = planned
            .slots
            .iter()
            .find(|slot| slot.unit == prev.state.unit);
        let changed = match next {
            None => true,
            Some(slot) => slot.generation_id != prev.state.generation_id,
        };
        if changed {
            zero_slots.push(prev.slot);
        }
    }
    let mut next_tracked = Vec::with_capacity(planned.slots.len());
    for slot in planned.slots {
        let index = observed
            .iter()
            .find(|item| item.state.unit == slot.unit)
            .map(|item| item.slot)
            .or_else(|| {
                tracked
                    .iter()
                    .find(|item| item.state.unit == slot.unit)
                    .map(|item| item.slot)
            });
        let Some(slot_index) = index else {
            continue;
        };
        next_tracked.push(Tracked {
            slot: slot_index,
            state: slot,
        });
    }
    Ok(ServiceFlush {
        samples: planned.samples,
        tracked: next_tracked,
        zero_slots,
    })
}

pub fn health_path(data_dir: &Path) -> PathBuf {
    data_dir.join(HEALTH_FILE_NAME)
}

pub fn write_health(data_dir: &Path, health: &CollectHealth) -> Result<(), CollectError> {
    fs::create_dir_all(data_dir).map_err(|err| {
        CollectError::new(format!("failed to create '{}': {err}", data_dir.display()))
    })?;
    if health.schema_version != HEALTH_SCHEMA_VERSION {
        return Err(CollectError::new(format!(
            "unsupported collect-health schema_version {}",
            health.schema_version
        )));
    }
    ledger::atomic_write_json(&health_path(data_dir), health)?;
    Ok(())
}

pub fn read_health(data_dir: &Path) -> Result<CollectHealth, CollectError> {
    let path = health_path(data_dir);
    let text = fs::read_to_string(&path)
        .map_err(|err| CollectError::new(format!("failed to read '{}': {err}", path.display())))?;
    let health: CollectHealth = serde_json::from_str(&text)
        .map_err(|err| CollectError::new(format!("invalid collect-health.json: {err}")))?;
    if health.schema_version != HEALTH_SCHEMA_VERSION {
        return Err(CollectError::new(format!(
            "unsupported collect-health schema_version {}",
            health.schema_version
        )));
    }
    Ok(health)
}

pub fn run(config: &Config, clock: &dyn Clock, quiet: bool) -> Result<(), CollectError> {
    let mut caps = LinuxCaps;
    caps::apply_capability_policy(config.services.enabled, &mut caps)
        .map_err(|err| CollectError::new(err.to_string()))?;

    let signal = SignalFd::install()?;
    let mut watches = if config.services.enabled {
        CgroupWatch::open().ok()
    } else {
        None
    };

    let store = LedgerStore::new(&config.general.data_dir);
    let ifaces: Vec<String> = config
        .interfaces
        .iter()
        .map(|iface| iface.name.clone())
        .collect();
    let nic = ProcNetDevSource::new(ifaces);
    let env = FlushEnv {
        config,
        clock,
        nic: &nic,
        store: &store,
        quiet,
    };

    let mut link = Link::empty();
    let mut tracked = Vec::new();
    let mut pending_zero_slots = BTreeSet::new();
    let mut baseline = false;
    let startup = load_service_rollup(config, &FsCgroupTree);
    if let Some(watch) = watches.as_mut() {
        sync_watches(watch, &startup);
    }
    let mut health = if config.services.enabled {
        match open_enabled(config, &startup) {
            Opened::Ready {
                link: opened,
                search_limited,
            } => {
                link = opened;
                baseline = true;
                let reason = search_limited_reason(&search_limited);
                if !reason.is_empty() {
                    let _ = writeln!(io::stderr(), "warning: {reason}");
                }
                fresh_health(clock, BpfHealth::Ok, &reason)?
            }
            Opened::Degraded(reason) => fresh_health(clock, BpfHealth::Degraded, &reason)?,
        }
    } else {
        fresh_health(clock, BpfHealth::Off, "services disabled")?
    };
    persist_health(&config.general.data_dir, &health);
    if baseline {
        log_attached_rollup_error(&link, &startup);
        flush_with(
            &env,
            &FsCgroupTree,
            &mut link,
            &mut tracked,
            &mut pending_zero_slots,
            &mut health,
            CollectWake::Tick,
            RollupInput::Prepared(&startup),
        )?;
        baseline = false;
    }

    let mut next_tick = Instant::now() + FLUSH_INTERVAL;
    let mut next_rescan = Instant::now() + RESCAN_INTERVAL;

    loop {
        let timeout = wait_timeout(config.services.enabled, next_tick, next_rescan);
        let event = signal.wait(watches.as_mut(), timeout)?;
        if event.signal {
            flush_best_effort(
                &env,
                &mut link,
                &mut tracked,
                &mut pending_zero_slots,
                &mut health,
                CollectWake::Sigterm,
            )?;
            link.shutdown();
            return Ok(());
        }

        let now = Instant::now();
        let tick_due = now >= next_tick;
        let rescan_due = config.services.enabled && (now >= next_rescan || event.inotify);
        if !tick_due && !rescan_due && !event.overflow {
            continue;
        }
        let prepared = load_service_rollup(config, &FsCgroupTree);
        if let Some(watch) = watches.as_mut() {
            sync_watches(watch, &prepared);
        }
        log_attached_rollup_error(&link, &prepared);

        if tick_due && let Some(bound) = link.bound_ifindex() {
            let current = read_ifindex(&config.primary_interface().name);
            if current != bound {
                flush_with(
                    &env,
                    &FsCgroupTree,
                    &mut link,
                    &mut tracked,
                    &mut pending_zero_slots,
                    &mut health,
                    CollectWake::Tick,
                    RollupInput::Prepared(&prepared),
                )?;
                link.shutdown();
                tracked.clear();
                pending_zero_slots.clear();
                health = fresh_health(clock, BpfHealth::Degraded, "primary interface changed")?;
                persist_health(&config.general.data_dir, &health);
            }
        }

        if config.services.enabled && !link.is_live() && (tick_due || event.overflow) {
            match open_enabled(config, &prepared) {
                Opened::Ready {
                    link: opened,
                    search_limited,
                } => {
                    link = opened;
                    tracked.clear();
                    pending_zero_slots.clear();
                    baseline = true;
                    let reason = search_limited_reason(&search_limited);
                    if !reason.is_empty() {
                        let _ = writeln!(io::stderr(), "warning: {reason}");
                    }
                    health = fresh_health(clock, BpfHealth::Ok, &reason)?;
                    persist_health(&config.general.data_dir, &health);
                }
                Opened::Degraded(reason) => {
                    baseline = false;
                    if health.bpf != BpfHealth::Degraded || health.reason != reason {
                        health = fresh_health(clock, BpfHealth::Degraded, &reason)?;
                        persist_health(&config.general.data_dir, &health);
                    }
                }
            }
        }

        let wake = if tick_due || baseline {
            CollectWake::Tick
        } else {
            CollectWake::Rescan
        };
        baseline = false;
        flush_with(
            &env,
            &FsCgroupTree,
            &mut link,
            &mut tracked,
            &mut pending_zero_slots,
            &mut health,
            wake,
            RollupInput::Prepared(&prepared),
        )?;
        if tick_due {
            next_tick = Instant::now() + FLUSH_INTERVAL;
            next_rescan = Instant::now() + RESCAN_INTERVAL;
        } else if rescan_due {
            next_rescan = Instant::now() + RESCAN_INTERVAL;
        }
    }
}

struct ObservedSnapshot {
    observed: Vec<Tracked>,
    sums: Option<[netledger_bpf_abi::SlotCounters; 32]>,
    admitted_ids: Vec<(u64, u32)>,
    search_limited: Vec<String>,
    preserved_slots: Vec<u32>,
    pending_candidates: Vec<(u32, String, u64)>,
}

impl ObservedSnapshot {
    fn empty() -> Self {
        Self {
            observed: Vec::new(),
            sums: None,
            admitted_ids: Vec::new(),
            search_limited: Vec::new(),
            preserved_slots: Vec::new(),
            pending_candidates: Vec::new(),
        }
    }
}

fn search_limited_reason(units: &[String]) -> String {
    if units.is_empty() {
        String::new()
    } else {
        format!("cgroup search limit reached for: {}", units.join(", "))
    }
}

trait SlotOps {
    fn is_live(&self) -> bool;
    fn sums(&self) -> Result<Option<[netledger_bpf_abi::SlotCounters; 32]>, String>;
    fn remove_stale_ids(
        &mut self,
        active_ids: &[(u64, u32)],
        reset_slots: &[u32],
        preserve_slots: &[u32],
    ) -> Result<(), String>;
    fn wait_rcu_grace_period(&mut self) -> Result<(), String>;
    fn zero_slot(&mut self, slot: u32) -> Result<(), String>;
    fn insert_ids(&mut self, active_ids: &[(u64, u32)]) -> Result<(), String>;
}

fn flush_best_effort(
    env: &FlushEnv<'_>,
    link: &mut Link,
    tracked: &mut Vec<Tracked>,
    pending_zero_slots: &mut BTreeSet<u32>,
    health: &mut CollectHealth,
    wake: CollectWake,
) -> Result<(), CollectError> {
    flush_best_effort_with(
        env,
        &FsCgroupTree,
        link,
        tracked,
        pending_zero_slots,
        health,
        wake,
    )
}

fn flush_best_effort_with(
    env: &FlushEnv<'_>,
    tree: &dyn CgroupTree,
    link: &mut dyn SlotOps,
    tracked: &mut Vec<Tracked>,
    pending_zero_slots: &mut BTreeSet<u32>,
    health: &mut CollectHealth,
    wake: CollectWake,
) -> Result<(), CollectError> {
    flush_with(
        env,
        tree,
        link,
        tracked,
        pending_zero_slots,
        health,
        wake,
        RollupInput::Resolve,
    )
}

enum ServiceRollup {
    Off,
    Ready(CgroupRollup),
    Failed(CollectError),
}

enum RollupInput<'a> {
    /// Walk the cgroup tree while observing. Used when no rollup was prepared.
    Resolve,
    /// Use a rollup already loaded for this iteration. `Off` does not walk.
    Prepared(&'a ServiceRollup),
}

fn load_service_rollup(config: &Config, tree: &dyn CgroupTree) -> ServiceRollup {
    if !config.services.enabled {
        return ServiceRollup::Off;
    }
    match service_rollup(config, tree) {
        Ok(rollup) => ServiceRollup::Ready(rollup),
        Err(err) => ServiceRollup::Failed(err),
    }
}

fn service_rollup(config: &Config, tree: &dyn CgroupTree) -> Result<CgroupRollup, CollectError> {
    let units = config
        .services
        .units
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    Ok(rollup_units(tree, &units)?)
}

fn log_attached_rollup_error(link: &impl SlotOps, rollup: &ServiceRollup) {
    if let ServiceRollup::Failed(err) = rollup
        && link.is_live()
    {
        let _ = writeln!(io::stderr(), "error: {err}");
    }
}

fn cgroup_watch_paths(rollup: Option<&CgroupRollup>) -> BTreeMap<PathBuf, Option<u64>> {
    let mut paths = BTreeMap::new();
    // `system.slice` has no unit generation. `None` stays stable across rescans.
    paths.insert(Path::new(CGROUP_MOUNT).join("system.slice"), None);
    if let Some(rollup) = rollup {
        for unit in &rollup.units {
            if let Some(rel) = &unit.rel_path {
                paths.insert(Path::new(CGROUP_MOUNT).join(rel), unit.generation_id);
            }
        }
    }
    paths
}

/// Paths to drop and paths to add.
///
/// A path whose `generation_id` changed is in both lists: the old watch is on the
/// deleted inode, and the recreated directory needs a new watch. `IN_Q_OVERFLOW` can
/// drop the `IN_IGNORED` that would have cleared the stale descriptor. An unchanged
/// path and generation produces an empty diff.
fn watch_diff(
    current: &BTreeMap<PathBuf, Option<u64>>,
    desired: &BTreeMap<PathBuf, Option<u64>>,
) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let mut remove = Vec::new();
    let mut add = Vec::new();
    for (path, generation) in current {
        match desired.get(path) {
            Some(next) if next == generation => {}
            Some(_) => {
                remove.push(path.clone());
                add.push(path.clone());
            }
            None => remove.push(path.clone()),
        }
    }
    for path in desired.keys() {
        if !current.contains_key(path) {
            add.push(path.clone());
        }
    }
    remove.sort();
    add.sort();
    (remove, add)
}

fn sync_watches(watch: &mut CgroupWatch, rollup: &ServiceRollup) {
    let paths = match rollup {
        ServiceRollup::Ready(rollup) => cgroup_watch_paths(Some(rollup)),
        ServiceRollup::Off | ServiceRollup::Failed(_) => cgroup_watch_paths(None),
    };
    watch.sync(&paths);
}

#[allow(clippy::too_many_arguments)]
fn flush_with(
    env: &FlushEnv<'_>,
    tree: &dyn CgroupTree,
    link: &mut dyn SlotOps,
    tracked: &mut Vec<Tracked>,
    pending_zero_slots: &mut BTreeSet<u32>,
    health: &mut CollectHealth,
    wake: CollectWake,
    rollup: RollupInput<'_>,
) -> Result<(), CollectError> {
    let (snapshot, nic_only) = match rollup {
        RollupInput::Resolve => {
            match observe_with(env.config, tree, link, tracked, pending_zero_slots) {
                Ok(snapshot) => (snapshot, false),
                Err(err) => {
                    let _ = writeln!(io::stderr(), "error: {err}");
                    (ObservedSnapshot::empty(), true)
                }
            }
        }
        RollupInput::Prepared(ServiceRollup::Off) => (ObservedSnapshot::empty(), false),
        RollupInput::Prepared(ServiceRollup::Ready(rollup)) => {
            if !link.is_live() {
                (ObservedSnapshot::empty(), false)
            } else {
                match snapshot_from_rollup(rollup, link, tracked, pending_zero_slots) {
                    Ok(snapshot) => (snapshot, false),
                    Err(err) => {
                        let _ = writeln!(io::stderr(), "error: {err}");
                        (ObservedSnapshot::empty(), true)
                    }
                }
            }
        }
        RollupInput::Prepared(ServiceRollup::Failed(_)) => {
            let nic_only = env.config.services.enabled && link.is_live();
            (ObservedSnapshot::empty(), nic_only)
        }
    };
    finish_flush(
        env,
        link,
        tracked,
        pending_zero_slots,
        health,
        wake,
        &snapshot,
        nic_only,
    )
}

fn fresh_health(
    clock: &dyn Clock,
    bpf: BpfHealth,
    reason: &str,
) -> Result<CollectHealth, CollectError> {
    let snap = clock
        .now()
        .map_err(|err| CollectError::new(err.to_string()))?;
    Ok(CollectHealth::new(bpf, reason, snap.wall_time.to_string()))
}

fn persist_health(data_dir: &Path, health: &CollectHealth) {
    if let Err(err) = write_health(data_dir, health) {
        let _ = writeln!(io::stderr(), "error: {err}");
    }
}

/// Milliseconds to pass to `poll`.
///
/// `Duration::as_millis` truncates, so a positive remainder below 1 ms becomes 0 and
/// `poll(..., 0)` returns immediately. Clamp that remainder to 1 ms. A true zero
/// (deadline already reached) stays 0 so the collector does not sleep past a due tick.
fn poll_timeout_millis(remaining: Duration) -> i32 {
    if remaining.is_zero() {
        return 0;
    }
    let millis = remaining.as_millis().max(1);
    i32::try_from(millis).unwrap_or(i32::MAX)
}

fn wait_timeout(enabled: bool, next_tick: Instant, next_rescan: Instant) -> i32 {
    let mut deadline = next_tick;
    if enabled && next_rescan < deadline {
        deadline = next_rescan;
    }
    let now = Instant::now();
    if deadline <= now {
        return 0;
    }
    poll_timeout_millis(deadline.saturating_duration_since(now))
}

struct FlushEnv<'a> {
    config: &'a Config,
    clock: &'a dyn Clock,
    nic: &'a dyn CounterSource,
    store: &'a LedgerStore,
    quiet: bool,
}

struct LiveSource<'a> {
    nic: &'a dyn CounterSource,
    services: &'a [RawCounterSample],
}

impl CounterSource for LiveSource<'_> {
    fn read_counters(&self) -> Result<Vec<RawCounterSample>, crate::source::SourceError> {
        let mut samples = self.nic.read_counters()?;
        samples.extend(self.services.iter().cloned());
        Ok(samples)
    }
}

#[allow(clippy::too_many_arguments)]
fn finish_flush(
    env: &FlushEnv<'_>,
    link: &mut dyn SlotOps,
    tracked: &mut Vec<Tracked>,
    pending_zero_slots: &mut BTreeSet<u32>,
    health: &mut CollectHealth,
    wake: CollectWake,
    snapshot: &ObservedSnapshot,
    nic_only: bool,
) -> Result<(), CollectError> {
    let attached = link.is_live() && !nic_only;
    let mut health_dirty = false;
    if attached && health.bpf == BpfHealth::Ok {
        let next_reason = search_limited_reason(&snapshot.search_limited);
        if health.reason != next_reason {
            if !next_reason.is_empty() {
                let _ = writeln!(io::stderr(), "warning: {next_reason}");
            }
            health.reason = next_reason;
            health_dirty = true;
        }
    }
    if attached && let Some(totals) = snapshot.sums.as_ref() {
        apply_slot_totals(tracked, totals);
    }
    let step = match plan(attached, tracked, wake, &snapshot.observed) {
        Ok(step) => step,
        Err(err) => {
            let _ = writeln!(io::stderr(), "error: {err}");
            return Ok(());
        }
    };
    if !step.flush {
        if attached && !pending_zero_slots.is_empty() {
            let before_pending = pending_zero_slots.clone();
            let reset_slots: Vec<u32> = pending_zero_slots.iter().copied().collect();
            if quiesce_reset_slots(
                link,
                &snapshot.admitted_ids,
                &reset_slots,
                &snapshot.preserved_slots,
            ) {
                zero_and_insert_slots(
                    link,
                    &snapshot.admitted_ids,
                    &reset_slots,
                    pending_zero_slots,
                );
                admit_recovered_tracked(
                    tracked,
                    &before_pending,
                    pending_zero_slots,
                    &snapshot.pending_candidates,
                );
            }
        }
        if health_dirty {
            persist_health(&env.config.general.data_dir, health);
        }
        return Ok(());
    }

    let mut reset_slots: Vec<u32> = pending_zero_slots
        .iter()
        .copied()
        .chain(step.zero_slots.iter().copied())
        .collect();
    reset_slots.sort_unstable();
    reset_slots.dedup();

    let mut step_samples = step.service_samples;
    let mut pre_quiesced = false;
    let mut quiesce_failed = false;
    if attached && !step.zero_slots.is_empty() {
        if quiesce_reset_slots(
            link,
            &snapshot.admitted_ids,
            &reset_slots,
            &snapshot.preserved_slots,
        ) {
            pre_quiesced = true;
            match link.sums() {
                Ok(Some(final_totals)) => {
                    refresh_reset_samples(
                        &mut step_samples,
                        tracked,
                        &step.zero_slots,
                        &final_totals,
                    );
                }
                Ok(None) => {}
                Err(err) => {
                    let _ = writeln!(io::stderr(), "error: {err}");
                }
            }
        } else {
            quiesce_failed = true;
        }
    }

    let live = LiveSource {
        nic: env.nic,
        services: &step_samples,
    };
    match sample_once_with(
        env.config,
        &live,
        env.clock,
        env.store,
        SamplePurpose::Collect,
    ) {
        Ok(outcome) => {
            let before_pending = pending_zero_slots.clone();
            if attached {
                if quiesce_failed {
                    pending_zero_slots.extend(&reset_slots);
                } else if pre_quiesced
                    || quiesce_reset_slots(
                        link,
                        &snapshot.admitted_ids,
                        &reset_slots,
                        &snapshot.preserved_slots,
                    )
                {
                    zero_and_insert_slots(
                        link,
                        &snapshot.admitted_ids,
                        &reset_slots,
                        pending_zero_slots,
                    );
                } else {
                    pending_zero_slots.extend(&reset_slots);
                }
            }
            *tracked = step
                .next_tracked
                .into_iter()
                .filter(|item| !pending_zero_slots.contains(&item.slot))
                .collect();
            admit_recovered_tracked(
                tracked,
                &before_pending,
                pending_zero_slots,
                &snapshot.pending_candidates,
            );
            let snap = outcome.sampled_at.to_string();
            health.updated_at = snap.clone();
            persist_health(&env.config.general.data_dir, health);
            if !env.quiet {
                let _ = writeln!(io::stdout(), "collected {snap}");
            }
        }
        Err(err) => {
            let _ = writeln!(io::stderr(), "error: {err}");
            if health_dirty {
                persist_health(&env.config.general.data_dir, health);
            }
        }
    }
    Ok(())
}

/// Remove stale/reset cgroup IDs and drain in-flight eBPF RCU readers before reading final
/// quiescent counters or zeroing slots.
fn quiesce_reset_slots(
    link: &mut dyn SlotOps,
    admitted_ids: &[(u64, u32)],
    reset_slots: &[u32],
    preserve_slots: &[u32],
) -> bool {
    if let Err(err) = link.remove_stale_ids(admitted_ids, reset_slots, preserve_slots) {
        let _ = writeln!(io::stderr(), "error: {err}");
        return false;
    }
    if !reset_slots.is_empty()
        && let Err(err) = link.wait_rcu_grace_period()
    {
        let _ = writeln!(io::stderr(), "error: {err}");
        return false;
    }
    true
}

/// Zero all quiesced reset slots, track any failed resets in `pending_zero_slots`, and admit
/// active IDs only for slots not blocked on a pending reset.
fn zero_and_insert_slots(
    link: &mut dyn SlotOps,
    admitted_ids: &[(u64, u32)],
    reset_slots: &[u32],
    pending_zero_slots: &mut BTreeSet<u32>,
) {
    for &slot in reset_slots {
        match link.zero_slot(slot) {
            Ok(()) => {
                pending_zero_slots.remove(&slot);
            }
            Err(err) => {
                let _ = writeln!(io::stderr(), "error: {err}");
                pending_zero_slots.insert(slot);
            }
        }
    }
    let safe_ids: Vec<(u64, u32)> = admitted_ids
        .iter()
        .copied()
        .filter(|(_, slot)| !pending_zero_slots.contains(slot))
        .collect();
    if let Err(err) = link.insert_ids(&safe_ids) {
        let _ = writeln!(io::stderr(), "error: {err}");
    }
}

fn refresh_reset_samples(
    samples: &mut [RawCounterSample],
    tracked: &[Tracked],
    reset_slots: &[u32],
    final_totals: &[netledger_bpf_abi::SlotCounters],
) {
    for prev in tracked {
        if !reset_slots.contains(&prev.slot) {
            continue;
        }
        let Ok(index) = usize::try_from(prev.slot) else {
            continue;
        };
        let Some(total) = final_totals.get(index) else {
            continue;
        };
        for sample in samples.iter_mut() {
            if matches!(&sample.entity, crate::source::EntityKey::Service(u) if u == &prev.state.unit)
                && sample.generation_id == prev.state.generation_id
            {
                sample.rx_bytes = total.rx;
                sample.tx_bytes = total.tx;
            }
        }
    }
}

fn admit_recovered_tracked(
    tracked: &mut Vec<Tracked>,
    before_pending: &BTreeSet<u32>,
    after_pending: &BTreeSet<u32>,
    candidates: &[(u32, String, u64)],
) {
    for (slot, unit, generation_id) in candidates {
        if before_pending.contains(slot)
            && !after_pending.contains(slot)
            && !tracked.iter().any(|item| item.slot == *slot)
        {
            tracked.push(Tracked {
                slot: *slot,
                state: UnitSlot {
                    unit: unit.clone(),
                    generation_id: *generation_id,
                    rx_bytes: 0,
                    tx_bytes: 0,
                },
            });
        }
    }
}

#[cfg(test)]
struct SliceSource(Vec<RawCounterSample>);

#[cfg(test)]
impl CounterSource for SliceSource {
    fn read_counters(&self) -> Result<Vec<RawCounterSample>, crate::source::SourceError> {
        Ok(self.0.clone())
    }
}

fn observe_with(
    config: &Config,
    tree: &dyn CgroupTree,
    link: &dyn SlotOps,
    tracked: &[Tracked],
    pending_zero_slots: &BTreeSet<u32>,
) -> Result<ObservedSnapshot, CollectError> {
    if !config.services.enabled || !link.is_live() {
        return Ok(ObservedSnapshot::empty());
    }
    let rollup = service_rollup(config, tree)?;
    snapshot_from_rollup(&rollup, link, tracked, pending_zero_slots)
}

fn snapshot_from_rollup(
    rollup: &CgroupRollup,
    link: &dyn SlotOps,
    tracked: &[Tracked],
    pending_zero_slots: &BTreeSet<u32>,
) -> Result<ObservedSnapshot, CollectError> {
    let sums = link.sums().map_err(CollectError::new)?;
    let Some(sums) = sums else {
        return Ok(ObservedSnapshot::empty());
    };
    let admitted_ids = admit_ids(rollup, netledger_bpf_abi::CGROUP_MAP_CAP as usize);
    let search_limited = rollup.search_limited.clone();
    let mut observed = Vec::new();
    let mut preserved_slots = Vec::new();
    let mut pending_candidates = Vec::new();
    for unit in &rollup.units {
        let slot = u32::from(unit.slot);
        let index = usize::from(unit.slot);
        let counters = sums.get(index).copied().unwrap_or_default();
        if pending_zero_slots.contains(&slot) {
            if let Some(generation_id) = unit.generation_id {
                pending_candidates.push((slot, unit.unit.clone(), generation_id));
            }
            continue;
        }
        if let Some(generation_id) = unit.generation_id {
            observed.push(Tracked {
                slot,
                state: UnitSlot {
                    unit: unit.unit.clone(),
                    generation_id,
                    rx_bytes: counters.rx,
                    tx_bytes: counters.tx,
                },
            });
            continue;
        }
        // When fallback search hit the node budget, the unit may still be running. Keep any
        // already-tracked generation and its CGROUP_SLOTS intact so counters are not reset.
        if search_limited.iter().any(|limited| limited == &unit.unit)
            && let Some(prev) = tracked.iter().find(|item| item.state.unit == unit.unit)
        {
            preserved_slots.push(slot);
            observed.push(Tracked {
                slot,
                state: UnitSlot {
                    unit: unit.unit.clone(),
                    generation_id: prev.state.generation_id,
                    rx_bytes: counters.rx,
                    tx_bytes: counters.tx,
                },
            });
        }
    }
    Ok(ObservedSnapshot {
        observed,
        sums: Some(sums),
        admitted_ids,
        search_limited,
        preserved_slots,
        pending_candidates,
    })
}

enum Opened {
    Ready {
        link: Link,
        search_limited: Vec<String>,
    },
    Degraded(String),
}

fn open_enabled(config: &Config, rollup: &ServiceRollup) -> Opened {
    match rollup {
        ServiceRollup::Ready(rollup) => open_attached(config, Ok(rollup)),
        ServiceRollup::Failed(err) => open_attached(config, Err(err)),
        ServiceRollup::Off => Opened::Degraded("services disabled".to_string()),
    }
}

fn open_attached(config: &Config, rollup: Result<&CgroupRollup, &CollectError>) -> Opened {
    let release = read_text("/proc/sys/kernel/osrelease").unwrap_or_default();
    let self_cgroup = read_text("/proc/self/cgroup").unwrap_or_default();
    let controllers = Path::new(CGROUP_MOUNT).join("cgroup.controllers").is_file();
    let layout = classify_cgroup(&self_cgroup, controllers);
    let ifindex = read_ifindex(&config.primary_interface().name);
    match decide_attach(cfg!(feature = "ebpf"), release.trim(), layout, ifindex) {
        AttachDecision::Degrade { reason } => Opened::Degraded(reason),
        AttachDecision::Attach { ifindex } => {
            let rollup = match rollup {
                Ok(rollup) => rollup,
                Err(err) => return Opened::Degraded(format!("attach failed: {err}")),
            };
            match load_attached(ifindex, release.trim(), rollup) {
                Ok((link, search_limited)) => Opened::Ready {
                    link,
                    search_limited,
                },
                Err(err) => Opened::Degraded(format!("attach failed: {err}")),
            }
        }
    }
}

fn read_text(path: &str) -> io::Result<String> {
    fs::read_to_string(path)
}

fn read_ifindex(name: &str) -> u32 {
    let path = Path::new("/sys/class/net").join(name).join("ifindex");
    fs::read_to_string(path)
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(0)
}

struct FsCgroupTree;

impl CgroupTree for FsCgroupTree {
    fn cgroup_id(&self, rel_path: &str) -> Option<u64> {
        let path = if rel_path.is_empty() {
            PathBuf::from(CGROUP_MOUNT)
        } else {
            Path::new(CGROUP_MOUNT).join(rel_path)
        };
        read_kernfs_id(&path)
    }

    fn child_names(&self, rel_path: &str) -> Vec<String> {
        let path = if rel_path.is_empty() {
            PathBuf::from(CGROUP_MOUNT)
        } else {
            Path::new(CGROUP_MOUNT).join(rel_path)
        };
        let mut names = Vec::new();
        let Ok(entries) = fs::read_dir(path) else {
            return names;
        };
        for entry in entries.flatten() {
            let Ok(file_type) = entry.file_type() else {
                continue;
            };
            if !file_type.is_dir() {
                continue;
            }
            if let Some(name) = entry.file_name().to_str() {
                names.push(name.to_string());
            }
        }
        names.sort();
        names
    }
}

#[repr(C)]
struct FileHandle {
    handle_bytes: u32,
    handle_type: i32,
    f_handle: [u8; 8],
}

const _: () = assert!(std::mem::size_of::<FileHandle>() == 16);
const _: () = assert!(std::mem::align_of::<FileHandle>() >= 4);

fn read_kernfs_id(path: &Path) -> Option<u64> {
    let text = path.to_str()?;
    let c_path = std::ffi::CString::new(text).ok()?;
    let mut handle = FileHandle {
        handle_bytes: cgroup::CGROUP_HANDLE_BYTES,
        handle_type: 0,
        f_handle: [0u8; 8],
    };
    let mut mount_id = 0i32;
    // SAFETY: `c_path` is NUL-terminated and `handle` matches `struct file_handle` with
    // 4-byte alignment and 8-byte `f_handle` capacity.
    let rc = unsafe { name_to_handle_at(AT_FDCWD, c_path.as_ptr(), &mut handle, &mut mount_id, 0) };
    if rc != 0 {
        return None;
    }
    let mut raw = [0u8; 16];
    raw[0..4].copy_from_slice(&handle.handle_bytes.to_ne_bytes());
    raw[4..8].copy_from_slice(&handle.handle_type.to_ne_bytes());
    raw[8..16].copy_from_slice(&handle.f_handle);
    cgroup::parse_cgroup_id_handle(&raw).ok()
}

enum Link {
    #[cfg(feature = "ebpf")]
    Live(crate::bpf_attach::AttachHandle),
    Idle,
}

impl Link {
    fn empty() -> Self {
        Self::Idle
    }

    fn bound_ifindex(&self) -> Option<u32> {
        match self {
            #[cfg(feature = "ebpf")]
            Self::Live(handle) => Some(handle.ifindex()),
            Self::Idle => None,
        }
    }

    fn shutdown(&mut self) {
        *self = Self::Idle;
    }
}

impl SlotOps for Link {
    fn is_live(&self) -> bool {
        match self {
            #[cfg(feature = "ebpf")]
            Self::Live(_) => true,
            Self::Idle => false,
        }
    }

    fn sums(&self) -> Result<Option<[netledger_bpf_abi::SlotCounters; 32]>, String> {
        match self {
            #[cfg(feature = "ebpf")]
            Self::Live(handle) => handle.sums().map(Some),
            Self::Idle => Ok(None),
        }
    }

    fn remove_stale_ids(
        &mut self,
        active_ids: &[(u64, u32)],
        reset_slots: &[u32],
        preserve_slots: &[u32],
    ) -> Result<(), String> {
        match self {
            #[cfg(feature = "ebpf")]
            Self::Live(handle) => handle.remove_stale_ids(active_ids, reset_slots, preserve_slots),
            Self::Idle => {
                let _ = (active_ids, reset_slots, preserve_slots);
                Ok(())
            }
        }
    }

    fn wait_rcu_grace_period(&mut self) -> Result<(), String> {
        match self {
            #[cfg(feature = "ebpf")]
            Self::Live(_) => wait_linux_rcu_grace_period(),
            Self::Idle => Ok(()),
        }
    }

    fn zero_slot(&mut self, slot: u32) -> Result<(), String> {
        match self {
            #[cfg(feature = "ebpf")]
            Self::Live(handle) => handle.zero_slot(slot),
            Self::Idle => {
                let _ = slot;
                Ok(())
            }
        }
    }

    fn insert_ids(&mut self, active_ids: &[(u64, u32)]) -> Result<(), String> {
        match self {
            #[cfg(feature = "ebpf")]
            Self::Live(handle) => handle.insert_ids(active_ids),
            Self::Idle => {
                let _ = active_ids;
                Ok(())
            }
        }
    }
}

#[cfg(all(
    any(test, feature = "ebpf"),
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
fn wait_linux_rcu_grace_period() -> Result<(), String> {
    // SAFETY: variadic `syscall` with `SYS_MEMBARRIER`, `MEMBARRIER_CMD_GLOBAL` (1), and
    // flags `0` takes no pointers and runs Linux `synchronize_rcu()` across all CPUs so any
    // in-flight eBPF program that read an evicted cgroup slot completes before `zero_slot()`.
    let rc = unsafe { syscall(SYS_MEMBARRIER, MEMBARRIER_CMD_GLOBAL, 0 as std::ffi::c_long) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if matches!(err.raw_os_error(), Some(ENOSYS_ERRNO | EINVAL_ERRNO)) {
        return Ok(());
    }
    Err(format!("membarrier(MEMBARRIER_CMD_GLOBAL) failed: {err}"))
}

#[cfg(all(
    any(test, feature = "ebpf"),
    not(any(target_arch = "x86_64", target_arch = "aarch64"))
))]
fn wait_linux_rcu_grace_period() -> Result<(), String> {
    Ok(())
}

fn load_attached(
    ifindex: u32,
    release: &str,
    rollup: &CgroupRollup,
) -> Result<(Link, Vec<String>), String> {
    let pairs = admit_ids(rollup, netledger_bpf_abi::CGROUP_MAP_CAP as usize);
    let search_limited = rollup.search_limited.clone();
    let hook = select_egress(false, release);
    #[cfg(feature = "ebpf")]
    {
        let handle = crate::bpf_attach::attach(ifindex, &pairs, hook)?;
        Ok((Link::Live(handle), search_limited))
    }
    #[cfg(not(feature = "ebpf"))]
    {
        let _ = (ifindex, pairs, search_limited, hook);
        Err("ebpf feature not compiled".to_string())
    }
}

#[repr(C)]
struct SigSet([std::ffi::c_ulong; 16]);

const _: () = assert!(std::mem::size_of::<SigSet>() == 128);
const _: () = assert!(std::mem::align_of::<SigSet>() >= std::mem::align_of::<std::ffi::c_ulong>());

fn build_shutdown_sigset() -> Result<SigSet, CollectError> {
    let mut mask = SigSet([0; 16]);
    // SAFETY: `mask` is properly aligned and sized for Linux `sigset_t`.
    let rc = unsafe { sigemptyset(&mut mask) };
    if rc != 0 {
        return Err(CollectError::new(format!(
            "sigemptyset failed: {}",
            io::Error::last_os_error()
        )));
    }
    for sig in SHUTDOWN_SIGNALS {
        // SAFETY: `mask` was initialized by `sigemptyset` above.
        let rc = unsafe { sigaddset(&mut mask, sig) };
        if rc != 0 {
            return Err(CollectError::new(format!(
                "sigaddset({sig}) failed: {}",
                io::Error::last_os_error()
            )));
        }
    }
    Ok(mask)
}

struct SignalFd {
    fd: i32,
}

impl SignalFd {
    fn install() -> Result<Self, CollectError> {
        let mask = build_shutdown_sigset()?;
        // SAFETY: `mask` is an initialized, aligned `sigset_t`.
        let rc = unsafe { sigprocmask(SIG_BLOCK, &mask, std::ptr::null_mut()) };
        if rc != 0 {
            return Err(CollectError::new(format!(
                "sigprocmask failed: {}",
                io::Error::last_os_error()
            )));
        }
        // SAFETY: `mask` is an initialized, aligned `sigset_t`.
        let fd = unsafe { signalfd(-1, &mask, SFD_CLOEXEC | SFD_NONBLOCK) };
        if fd < 0 {
            return Err(CollectError::new(format!(
                "signalfd failed: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(Self { fd })
    }

    fn wait(
        &self,
        watches: Option<&mut CgroupWatch>,
        timeout_ms: i32,
    ) -> Result<WaitEvent, CollectError> {
        let watch_fd = watches.as_ref().map(|watch| watch.fd).unwrap_or(-1);
        // A rescan or overflow saved while replacing watches must not wait out the
        // full timeout. `poll` still runs so SIGTERM is observed without blocking.
        let timeout_ms = if watches.as_ref().is_some_and(|watch| watch.has_pending()) {
            0
        } else {
            timeout_ms
        };
        let mut polls = [
            PollFd {
                fd: self.fd,
                events: POLLIN,
                revents: 0,
            },
            PollFd {
                fd: watch_fd,
                events: POLLIN,
                revents: 0,
            },
        ];
        let count = if watches.is_some() { 2 } else { 1 };
        loop {
            let rc = unsafe { poll(polls.as_mut_ptr(), count, timeout_ms) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(CollectError::new(format!("poll failed: {err}")));
            }
            break;
        }
        let mut event = WaitEvent {
            signal: polls[0].revents & POLLIN != 0,
            inotify: false,
            overflow: false,
        };
        if event.signal {
            let mut info = [0u64; 16];
            let _ = unsafe {
                c_read(
                    self.fd,
                    info.as_mut_ptr().cast(),
                    std::mem::size_of_val(&info),
                )
            };
        }
        if let Some(watch) = watches {
            if polls[1].revents & POLLIN != 0 {
                let (inotify, overflow) = watch.drain();
                event.inotify = inotify;
                event.overflow = overflow;
            }
            let (pending_rescan, pending_overflow) = watch.take_pending();
            event.inotify |= pending_rescan;
            event.overflow |= pending_overflow;
        }
        Ok(event)
    }
}

impl Drop for SignalFd {
    fn drop(&mut self) {
        unsafe { c_close(self.fd) };
    }
}

struct WaitEvent {
    signal: bool,
    inotify: bool,
    overflow: bool,
}

struct CgroupWatch {
    fd: i32,
    /// Watch descriptor and the unit `generation_id` it was installed for.
    /// `system.slice` uses `None`.
    by_path: BTreeMap<PathBuf, (i32, Option<u64>)>,
    /// Rescan or overflow seen while draining `IN_IGNORED` during [`Self::sync`].
    pending_rescan: bool,
    pending_overflow: bool,
}

fn read_ne4(buf: &[u8], offset: usize) -> Option<[u8; 4]> {
    let end = offset.checked_add(4)?;
    buf.get(offset..end)?.try_into().ok()
}

impl CgroupWatch {
    fn open() -> io::Result<Self> {
        let fd = unsafe { inotify_init1(IN_CLOEXEC | IN_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            fd,
            by_path: BTreeMap::new(),
            pending_rescan: false,
            pending_overflow: false,
        })
    }

    fn has_pending(&self) -> bool {
        self.pending_rescan || self.pending_overflow
    }

    fn take_pending(&mut self) -> (bool, bool) {
        let pending = (self.pending_rescan, self.pending_overflow);
        self.pending_rescan = false;
        self.pending_overflow = false;
        pending
    }

    /// Add watches that are missing and drop watches whose path or generation left the set.
    ///
    /// An unchanged path and generation keeps its watch descriptor. A new `generation_id`
    /// replaces the watch, including when `IN_Q_OVERFLOW` dropped `IN_IGNORED` for the
    /// deleted inode. Removing a watch queues `IN_IGNORED`. Those events are drained before
    /// new watches are added, so a reused descriptor is not mistaken for the watch that just
    /// went away. A real create, delete, or overflow read by that drain is kept and reported
    /// on the next wait. `IN_IGNORED` alone does not.
    fn sync(&mut self, desired: &BTreeMap<PathBuf, Option<u64>>) {
        let current: BTreeMap<PathBuf, Option<u64>> = self
            .by_path
            .iter()
            .map(|(path, (_, generation))| (path.clone(), *generation))
            .collect();
        let (remove, add) = watch_diff(&current, desired);
        if remove.is_empty() && add.is_empty() {
            return;
        }
        for path in &remove {
            if let Some((wd, _)) = self.by_path.remove(path) {
                unsafe { inotify_rm_watch(self.fd, wd) };
            }
        }
        if !remove.is_empty() {
            let (saw, overflow) = self.drain();
            self.pending_rescan |= saw;
            self.pending_overflow |= overflow;
        }
        for path in add {
            let generation = desired.get(&path).copied().unwrap_or(None);
            self.add(path, generation);
        }
    }

    fn add(&mut self, path: PathBuf, generation: Option<u64>) {
        let Some(text) = path.to_str() else {
            return;
        };
        let Ok(c_path) = std::ffi::CString::new(text) else {
            return;
        };
        let wd = unsafe { inotify_add_watch(self.fd, c_path.as_ptr(), WATCH_MASK) };
        if wd >= 0 {
            self.by_path.insert(path, (wd, generation));
        }
    }

    fn drain(&mut self) -> (bool, bool) {
        let mut saw = false;
        let mut overflow = false;
        let mut buf = [0u8; 4096];
        loop {
            let n = unsafe { c_read(self.fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
            let Ok(len) = usize::try_from(n) else {
                break;
            };
            let mut offset = 0usize;
            while offset + 16 <= len {
                let Some(wd_bytes) = read_ne4(&buf, offset) else {
                    break;
                };
                let Some(mask_bytes) = read_ne4(&buf, offset + 4) else {
                    break;
                };
                let wd = i32::from_ne_bytes(wd_bytes);
                let mask = u32::from_ne_bytes(mask_bytes);
                if mask & IN_IGNORED != 0 {
                    self.by_path.retain(|_, (known, _)| *known != wd);
                }
                if inotify_wants_rescan(mask) {
                    saw = true;
                }
                if mask & IN_Q_OVERFLOW != 0 {
                    overflow = true;
                }
                let Some(name_bytes) = read_ne4(&buf, offset + 12) else {
                    break;
                };
                let Some(name_len) = usize::try_from(u32::from_ne_bytes(name_bytes)).ok() else {
                    break;
                };
                let step = 16 + name_len;
                if offset + step > len {
                    break;
                }
                offset += step;
            }
        }
        (saw, overflow)
    }
}

impl Drop for CgroupWatch {
    fn drop(&mut self) {
        unsafe { c_close(self.fd) };
    }
}

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

unsafe extern "C" {
    fn name_to_handle_at(
        dirfd: i32,
        pathname: *const std::ffi::c_char,
        handle: *mut FileHandle,
        mount_id: *mut i32,
        flags: i32,
    ) -> i32;
    fn sigemptyset(set: *mut SigSet) -> i32;
    fn sigaddset(set: *mut SigSet, signum: i32) -> i32;
    #[cfg(test)]
    fn sigismember(set: *const SigSet, signum: i32) -> i32;
    fn sigprocmask(how: i32, set: *const SigSet, oldset: *mut SigSet) -> i32;
    fn signalfd(fd: i32, mask: *const SigSet, flags: i32) -> i32;
    fn poll(fds: *mut PollFd, nfds: u64, timeout: i32) -> i32;
    fn inotify_init1(flags: i32) -> i32;
    fn inotify_add_watch(fd: i32, pathname: *const std::ffi::c_char, mask: u32) -> i32;
    fn inotify_rm_watch(fd: i32, wd: i32) -> i32;
    #[link_name = "read"]
    fn c_read(fd: i32, buf: *mut std::ffi::c_void, count: usize) -> isize;
    #[link_name = "close"]
    fn c_close(fd: i32) -> i32;
    #[cfg(all(
        any(test, feature = "ebpf"),
        any(target_arch = "x86_64", target_arch = "aarch64")
    ))]
    fn syscall(number: std::ffi::c_long, ...) -> std::ffi::c_long;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bpf_account::ServiceCounters;
    use crate::cgroup::UnitSlot;
    use crate::clock::ClockSnapshot;
    use crate::source::EntityKey;
    use netledger_bpf_abi::SlotCounters;
    use std::cell::RefCell;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn format_error_chain_keeps_errno_and_skips_duplicate_suffixes() {
        #[derive(Debug)]
        struct Msg {
            text: &'static str,
            source: Option<Box<dyn std::error::Error>>,
        }

        impl std::fmt::Display for Msg {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.text)
            }
        }

        impl std::error::Error for Msg {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                self.source.as_deref()
            }
        }

        let einval = || std::io::Error::from_raw_os_error(22);
        let lone = Msg {
            text: "missing map",
            source: None,
        };
        assert_eq!(format_error_chain(&lone), "missing map");

        let syscall = Msg {
            text: "`bpf_link_create` failed",
            source: Some(Box::new(einval())),
        };
        assert_eq!(
            format_error_chain(&syscall),
            "`bpf_link_create` failed: Invalid argument (os error 22)"
        );

        let embedded = Msg {
            text: "attach failed: Invalid argument (os error 22)",
            source: Some(Box::new(einval())),
        };
        assert_eq!(
            format_error_chain(&embedded),
            "attach failed: Invalid argument (os error 22)"
        );

        let middle = Msg {
            text: "load returned Invalid argument (os error 22). verifier log empty",
            source: Some(Box::new(einval())),
        };
        assert_eq!(
            format_error_chain(&middle),
            "load returned Invalid argument (os error 22). verifier log empty: Invalid argument (os error 22)"
        );

        let deep = Msg {
            text: "netlink error",
            source: Some(Box::new(Msg {
                text: "`bpf_link_create` failed",
                source: Some(Box::new(einval())),
            })),
        };
        assert_eq!(
            format_error_chain(&deep),
            "netlink error: `bpf_link_create` failed: Invalid argument (os error 22)"
        );

        let skipped_middle = Msg {
            text: "wrapper: `bpf_link_create` failed",
            source: Some(Box::new(Msg {
                text: "`bpf_link_create` failed",
                source: Some(Box::new(einval())),
            })),
        };
        assert_eq!(
            format_error_chain(&skipped_middle),
            "wrapper: `bpf_link_create` failed: Invalid argument (os error 22)"
        );

        let empty_middle = Msg {
            text: "outer",
            source: Some(Box::new(Msg {
                text: "",
                source: Some(Box::new(einval())),
            })),
        };
        assert_eq!(
            format_error_chain(&empty_middle),
            "outer: Invalid argument (os error 22)"
        );
    }

    #[test]
    fn kernel_cgroup_and_egress_decisions() {
        assert!(kernel_at_least("5.10.0", 5, 10));
        assert!(kernel_at_least("6.8.0-51-generic", 5, 10));
        assert!(!kernel_at_least("5.9.17-1", 5, 10));
        assert!(kernel_at_least("6.6.0", 6, 6));
        assert!(!kernel_at_least("6.5.12", 6, 6));

        assert_eq!(
            classify_cgroup("0::/init.scope\n", true),
            CgroupLayout::UnifiedV2
        );
        assert_eq!(
            classify_cgroup("12:cpu,cpuacct:/\n0::/\n", true),
            CgroupLayout::NotUnified
        );
        assert_eq!(classify_cgroup("0::/\n", false), CgroupLayout::NotUnified);

        assert_eq!(select_egress(false, "6.8.0"), EgressHook::Clsact);
        assert_eq!(select_egress(true, "6.8.0"), EgressHook::Tcx);
        assert_eq!(select_egress(true, "5.15.0"), EgressHook::Clsact);

        assert_eq!(
            decide_attach(false, "6.8.0", CgroupLayout::UnifiedV2, 2),
            AttachDecision::Degrade {
                reason: "ebpf feature not compiled".to_string(),
            }
        );
        assert!(matches!(
            decide_attach(true, "5.4.0", CgroupLayout::UnifiedV2, 2),
            AttachDecision::Degrade { .. }
        ));
        assert!(matches!(
            decide_attach(true, "6.8.0", CgroupLayout::NotUnified, 2),
            AttachDecision::Degrade { .. }
        ));
        assert_eq!(
            decide_attach(true, "6.8.0", CgroupLayout::UnifiedV2, 2),
            AttachDecision::Attach { ifindex: 2 }
        );
    }

    #[test]
    fn ignored_inotify_events_do_not_request_a_rescan() {
        assert!(!inotify_wants_rescan(IN_IGNORED));
        assert!(inotify_wants_rescan(IN_DELETE));
        assert!(inotify_wants_rescan(IN_Q_OVERFLOW));
    }

    #[test]
    fn positive_sub_millisecond_timeouts_wait_at_least_one_millisecond() {
        assert_eq!(poll_timeout_millis(Duration::ZERO), 0);
        assert_eq!(poll_timeout_millis(Duration::from_nanos(1)), 1);
        assert_eq!(poll_timeout_millis(Duration::from_micros(999)), 1);
        assert_eq!(poll_timeout_millis(Duration::from_millis(1)), 1);
        assert_eq!(poll_timeout_millis(Duration::from_millis(5)), 5);
        assert_eq!(poll_timeout_millis(Duration::from_secs(5)), 5_000);
        assert_eq!(
            poll_timeout_millis(Duration::from_millis(u64::try_from(i32::MAX).unwrap())),
            i32::MAX
        );
        assert_eq!(
            poll_timeout_millis(Duration::from_millis(u64::try_from(i32::MAX).unwrap() + 10)),
            i32::MAX
        );
    }

    #[test]
    fn persist_health_keeps_running_when_the_data_dir_is_not_a_directory() {
        let dir = temp_dir("health-block");
        fs::create_dir_all(&dir).unwrap();
        let blocker = dir.join("not-a-dir");
        fs::write(&blocker, b"x").unwrap();
        let health = CollectHealth::new(BpfHealth::Degraded, "busy", "2026-12-04T00:00:00Z");
        persist_health(&blocker, &health);
        assert!(read_health(&blocker).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    struct CountingTree<'a> {
        inner: &'a crate::cgroup::MemoryCgroupTree,
        calls: &'a std::cell::Cell<usize>,
    }

    impl CgroupTree for CountingTree<'_> {
        fn cgroup_id(&self, rel_path: &str) -> Option<u64> {
            self.calls.set(self.calls.get() + 1);
            self.inner.cgroup_id(rel_path)
        }

        fn child_names(&self, rel_path: &str) -> Vec<String> {
            self.calls.set(self.calls.get() + 1);
            self.inner.child_names(rel_path)
        }
    }

    #[test]
    fn one_rollup_updates_watches_and_the_snapshot_without_a_second_walk() {
        let dir = temp_dir("rollup-once");
        let cfg = enabled_config(&dir);
        let mut tree = crate::cgroup::MemoryCgroupTree::default();
        tree.insert("system.slice/edge-proxy.service", 10).unwrap();
        let calls = std::cell::Cell::new(0usize);
        let counting = CountingTree {
            inner: &tree,
            calls: &calls,
        };
        let rollup = service_rollup(&cfg, &counting).unwrap();
        let walked = calls.get();
        assert!(walked > 0);

        let paths = cgroup_watch_paths(Some(&rollup));
        let slice = PathBuf::from("/sys/fs/cgroup/system.slice");
        let unit = PathBuf::from("/sys/fs/cgroup/system.slice/edge-proxy.service");
        assert_eq!(paths.get(&slice).copied(), Some(None));
        assert_eq!(paths.get(&unit).copied(), Some(Some(10)));
        assert!(!paths.keys().any(|path| path.ends_with("app.service")));
        let (remove, add) = watch_diff(&paths, &paths);
        assert!(remove.is_empty());
        assert!(add.is_empty());

        let mut narrowed = paths.clone();
        narrowed.remove(&unit);
        let (remove, add) = watch_diff(&paths, &narrowed);
        assert_eq!(remove, vec![unit]);
        assert!(add.is_empty());

        let mut ops = MockSlotOps::new();
        ops.totals[0] = SlotCounters { rx: 4, tx: 1 };
        let snapshot = snapshot_from_rollup(&rollup, &ops, &[], &BTreeSet::new()).unwrap();
        assert_eq!(snapshot.observed.len(), 1);
        assert_eq!(snapshot.observed[0].state.unit, "edge-proxy.service");
        assert_eq!(snapshot.observed[0].state.generation_id, 10);
        assert_eq!(snapshot.observed[0].state.rx_bytes, 4);
        assert_eq!(
            calls.get(),
            walked,
            "snapshot and watch paths reuse the rollup"
        );

        let off = ServiceRollup::Off;
        let failed = ServiceRollup::Failed(CollectError::new("cgroup walk failed"));
        let ready = ServiceRollup::Ready(rollup);
        fs::create_dir_all(&dir).unwrap();
        let clock = TestClock::new("2026-12-04T00:00:00Z", 1_000);
        let store = LedgerStore::new(&dir);
        let nic_src = SliceSource(vec![nic("eth0", 1_000, 0)]);
        let env = FlushEnv {
            config: &cfg,
            clock: &clock,
            nic: &nic_src,
            store: &store,
            quiet: true,
        };
        let mut health = CollectHealth::new(BpfHealth::Ok, "", "2026-12-04T00:00:00Z");
        let mut tracked = Vec::new();
        let mut pending = BTreeSet::new();
        flush_with(
            &env,
            &counting,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Prepared(&off),
        )
        .unwrap();
        clock.set("2026-12-04T00:01:00Z", 1_060);
        flush_with(
            &env,
            &counting,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Prepared(&failed),
        )
        .unwrap();
        assert_eq!(
            calls.get(),
            walked,
            "off and failed rollups do not walk again"
        );
        assert!(tracked.is_empty());
        clock.set("2026-12-04T00:02:00Z", 1_120);
        flush_with(
            &env,
            &counting,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Prepared(&ready),
        )
        .unwrap();
        assert_eq!(calls.get(), walked, "a prepared rollup is not walked again");
        assert_eq!(tracked.len(), 1);
        assert_eq!(tracked[0].state.unit, "edge-proxy.service");
        let _ = fs::remove_dir_all(&dir);
        assert_eq!(
            cgroup_watch_paths(None),
            BTreeMap::from([(PathBuf::from("/sys/fs/cgroup/system.slice"), None)])
        );
    }

    #[test]
    fn unchanged_inotify_sync_keeps_the_watch_and_does_not_queue_a_rescan() {
        let dir = temp_dir("inotify");
        fs::create_dir_all(&dir).unwrap();
        let mut watch = CgroupWatch::open().expect("inotify");
        let paths = BTreeMap::from([(dir.clone(), None)]);
        watch.sync(&paths);
        let (wd, generation) = watch.by_path.get(&dir).copied().expect("watch added");
        assert_eq!(generation, None);
        watch.sync(&paths);
        assert_eq!(watch.by_path.get(&dir).copied(), Some((wd, None)));
        assert_eq!(watch.by_path.len(), 1);
        let (saw, overflow) = watch.drain();
        assert!(!saw);
        assert!(!overflow);

        let child = dir.join("unit.service");
        fs::create_dir(&child).unwrap();
        let (saw, overflow) = watch.drain();
        assert!(saw);
        assert!(!overflow);
        assert_eq!(watch.by_path.get(&dir).copied(), Some((wd, None)));

        let next = BTreeMap::from([(child.clone(), None)]);
        watch.sync(&next);
        assert!(!watch.by_path.contains_key(&dir));
        assert!(watch.by_path.contains_key(&child));
        let (saw, overflow) = watch.drain();
        assert!(!saw, "IN_IGNORED from a removed watch is not a rescan");
        assert!(!overflow);
        assert!(watch.by_path.contains_key(&child));
        assert!(
            !watch.has_pending(),
            "IN_IGNORED alone does not request another rescan"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sync_preserves_a_create_seen_while_removing_another_watch() {
        let dir = temp_dir("inotify-pending");
        let keep = dir.join("keep");
        let drop_dir = dir.join("drop");
        fs::create_dir_all(&keep).unwrap();
        fs::create_dir_all(&drop_dir).unwrap();
        let mut watch = CgroupWatch::open().expect("inotify");
        let both = BTreeMap::from([(keep.clone(), None), (drop_dir.clone(), None)]);
        watch.sync(&both);
        assert!(!watch.has_pending());

        let only_keep = BTreeMap::from([(keep.clone(), None)]);
        watch.sync(&only_keep);
        assert!(
            !watch.has_pending(),
            "removing a watch with no other events leaves no pending rescan"
        );
        assert_eq!(watch.take_pending(), (false, false));
        assert!(!watch.by_path.contains_key(&drop_dir));

        watch.sync(&both);
        assert!(!watch.has_pending());
        fs::create_dir(keep.join("child")).unwrap();
        watch.sync(&only_keep);
        assert!(watch.has_pending());
        assert_eq!(watch.take_pending(), (true, false));
        assert!(!watch.has_pending());
        assert!(watch.by_path.contains_key(&keep));
        assert!(!watch.by_path.contains_key(&drop_dir));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recreated_unit_directory_replaces_the_watch_when_generation_changes() {
        let dir = temp_dir("inotify-gen");
        let unit = dir.join("edge-proxy.service");
        fs::create_dir_all(&unit).unwrap();
        let mut watch = CgroupWatch::open().expect("inotify");
        let mut desired = BTreeMap::from([(unit.clone(), Some(10u64))]);
        watch.sync(&desired);
        let (old_wd, generation) = watch.by_path.get(&unit).copied().expect("watched");
        assert_eq!(generation, Some(10));

        let current: BTreeMap<PathBuf, Option<u64>> = watch
            .by_path
            .iter()
            .map(|(path, (_, generation))| (path.clone(), *generation))
            .collect();
        let (remove, add) = watch_diff(&current, &desired);
        assert!(remove.is_empty());
        assert!(add.is_empty());
        watch.sync(&desired);
        assert_eq!(watch.by_path.get(&unit).copied(), Some((old_wd, Some(10))));

        // Recreate the directory at the same path and leave IN_IGNORED queued, as
        // IN_Q_OVERFLOW would if it dropped that event before drain saw it.
        fs::remove_dir(&unit).unwrap();
        fs::create_dir(&unit).unwrap();
        assert_eq!(watch.by_path.get(&unit).copied(), Some((old_wd, Some(10))));

        desired.insert(unit.clone(), Some(11));
        let (remove, add) = watch_diff(&current, &desired);
        assert_eq!(remove, vec![unit.clone()]);
        assert_eq!(add, vec![unit.clone()]);
        watch.sync(&desired);

        let (new_wd, generation) = watch.by_path.get(&unit).copied().expect("rewatched");
        assert_eq!(generation, Some(11));
        assert_ne!(new_wd, old_wd);
        watch.sync(&desired);
        assert_eq!(watch.by_path.get(&unit).copied(), Some((new_wd, Some(11))));

        let child = unit.join("child");
        fs::create_dir(&child).unwrap();
        let (saw, overflow) = watch.drain();
        assert!(saw, "the recreated directory is watched");
        assert!(!overflow);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn socket_unit_watch_paths_follow_generation_beside_a_service() {
        let dir = temp_dir("socket-paths");
        let cfg = Config::from_toml_str(&format!(
            r#"
            [general]
            data_dir = "{}"
            timezone = "UTC"

            [[interfaces]]
            name = "eth0"

            [services]
            enabled = true
            units = ["ssh.socket", "haproxy.service"]
            "#,
            dir.display()
        ))
        .unwrap();
        let mut live = crate::cgroup::MemoryCgroupTree::default();
        live.insert("system.slice/ssh.socket", 20).unwrap();
        live.insert("system.slice/ssh.socket/child", 21).unwrap();
        live.insert("system.slice/haproxy.service", 30).unwrap();
        let rollup = service_rollup(&cfg, &live).unwrap();
        assert_eq!(rollup.units[0].cgroup_ids, vec![20, 21]);
        let paths = cgroup_watch_paths(Some(&rollup));
        let socket = PathBuf::from("/sys/fs/cgroup/system.slice/ssh.socket");
        let service = PathBuf::from("/sys/fs/cgroup/system.slice/haproxy.service");
        assert_eq!(paths.get(&socket).copied(), Some(Some(20)));
        assert_eq!(paths.get(&service).copied(), Some(Some(30)));
        assert!(!paths.keys().any(|path| path.ends_with("child")));

        let mut recreated = crate::cgroup::MemoryCgroupTree::default();
        recreated.insert("system.slice/ssh.socket", 22).unwrap();
        recreated
            .insert("system.slice/haproxy.service", 30)
            .unwrap();
        let next_paths = cgroup_watch_paths(Some(&service_rollup(&cfg, &recreated).unwrap()));
        let (remove, add) = watch_diff(&paths, &next_paths);
        assert_eq!(remove, vec![socket.clone()]);
        assert_eq!(add, vec![socket.clone()]);
        assert_eq!(next_paths.get(&service).copied(), Some(Some(30)));

        let mut gone = crate::cgroup::MemoryCgroupTree::default();
        gone.insert("system.slice/haproxy.service", 30).unwrap();
        let gone_rollup = service_rollup(&cfg, &gone).unwrap();
        assert_eq!(gone_rollup.units[0].generation_id, None);
        assert_eq!(gone_rollup.units[1].generation_id, Some(30));
        let gone_paths = cgroup_watch_paths(Some(&gone_rollup));
        let (remove, add) = watch_diff(&next_paths, &gone_paths);
        assert!(!gone_paths.contains_key(&socket));
        assert_eq!(remove, vec![socket]);
        assert!(add.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn destroyed_unit_flushes_the_live_map_total() {
        let mut tracked = vec![Tracked {
            slot: 0,
            state: UnitSlot {
                unit: "edge-proxy.service".to_string(),
                generation_id: 10,
                rx_bytes: 100,
                tx_bytes: 4,
            },
        }];
        let mut totals = [SlotCounters::default(); 32];
        totals[0] = SlotCounters { rx: 140, tx: 9 };
        apply_slot_totals(&mut tracked, &totals);
        let step = plan(true, &tracked, CollectWake::Rescan, &[]).unwrap();
        assert!(step.flush);
        assert_eq!(step.service_samples[0].generation_id, 10);
        assert_eq!(step.service_samples[0].rx_bytes, 140);
        assert_eq!(step.service_samples[0].tx_bytes, 9);
        assert!(step.next_tracked.is_empty());
        assert_eq!(step.zero_slots, vec![0]);
    }

    #[test]
    fn map_restart_below_the_old_cursor_counts_only_the_new_life() {
        let dir = temp_dir("baseline");
        let cfg = enabled_config(&dir);
        let clock = TestClock::new("2026-12-04T00:00:00Z", 4_000);
        let store = LedgerStore::new(&dir);
        sample_once_with(
            &cfg,
            &SliceSource(vec![
                nic("eth0", 1_000, 0),
                service("edge-proxy.service", 100, 0, 10),
            ]),
            &clock,
            &store,
            SamplePurpose::Collect,
        )
        .unwrap();
        clock.set("2026-12-04T00:01:00Z", 4_060);
        sample_once_with(
            &cfg,
            &SliceSource(vec![
                nic("eth0", 1_000, 0),
                service("edge-proxy.service", 0, 0, 10),
            ]),
            &clock,
            &store,
            SamplePurpose::Collect,
        )
        .unwrap();
        clock.set("2026-12-04T00:02:00Z", 4_120);
        let outcome = sample_once_with(
            &cfg,
            &SliceSource(vec![
                nic("eth0", 1_000, 0),
                service("edge-proxy.service", 150, 0, 10),
            ]),
            &clock,
            &store,
            SamplePurpose::Collect,
        )
        .unwrap();
        assert_eq!(
            outcome.deltas[&EntityKey::Service("edge-proxy.service".to_string())].rx_bytes,
            150
        );
        let state = store.read_current().unwrap().unwrap();
        assert_eq!(state.cursors.services["edge-proxy.service"].rx_bytes, 150);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn admit_ids_keeps_every_unit_root_before_descendants() {
        let rollup = CgroupRollup {
            units: vec![
                crate::cgroup::UnitRollup {
                    slot: 0,
                    unit: "edge-proxy.service".to_string(),
                    generation_id: Some(1),
                    rel_path: None,
                    depth: 2,
                    cgroup_ids: vec![1, 11, 12],
                },
                crate::cgroup::UnitRollup {
                    slot: 1,
                    unit: "app.service".to_string(),
                    generation_id: Some(2),
                    rel_path: None,
                    depth: 2,
                    cgroup_ids: vec![2, 21],
                },
            ],
            id_to_slot: std::collections::BTreeMap::new(),
            truncated: std::collections::BTreeMap::new(),
            search_limited: Vec::new(),
        };
        assert_eq!(admit_ids(&rollup, 3), vec![(1, 0), (2, 1), (11, 0)]);
    }

    #[test]
    fn unit_restart_flushes_the_old_generation_then_zeros_the_slot() {
        let dir = temp_dir("restart");
        let cfg = enabled_config(&dir);
        let clock = TestClock::new("2026-12-04T00:00:00Z", 1_000);
        let store = LedgerStore::new(&dir);
        let baseline = vec![
            nic("eth0", 1_000, 2_000),
            service("edge-proxy.service", 100, 10, 10),
        ];
        sample_once_with(
            &cfg,
            &SliceSource(baseline),
            &clock,
            &store,
            SamplePurpose::Collect,
        )
        .unwrap();

        let tracked = vec![Tracked {
            slot: 0,
            state: UnitSlot {
                unit: "edge-proxy.service".to_string(),
                generation_id: 10,
                rx_bytes: 100,
                tx_bytes: 10,
            },
        }];
        let observed = vec![Tracked {
            slot: 0,
            state: UnitSlot {
                unit: "edge-proxy.service".to_string(),
                generation_id: 11,
                rx_bytes: 140,
                tx_bytes: 10,
            },
        }];
        clock.set("2026-12-04T00:01:00Z", 1_060);
        let step = plan(true, &tracked, CollectWake::Rescan, &observed).unwrap();
        assert!(step.flush);
        assert_eq!(step.zero_slots, vec![0]);
        assert_eq!(step.service_samples[0].generation_id, 10);
        assert_eq!(step.service_samples[0].rx_bytes, 140);
        let mut samples = vec![nic("eth0", 1_500, 2_000)];
        samples.extend(step.service_samples);
        let outcome = sample_once_with(
            &cfg,
            &SliceSource(samples),
            &clock,
            &store,
            SamplePurpose::Collect,
        )
        .unwrap();
        assert_eq!(
            outcome.deltas[&EntityKey::Service("edge-proxy.service".to_string())].rx_bytes,
            40
        );
        let state = store.read_current().unwrap().unwrap();
        assert_eq!(state.seq, 2);
        assert_eq!(
            state.cursors.services["edge-proxy.service"].generation_id,
            10
        );
        assert_eq!(step.next_tracked[0].state.generation_id, 11);
        assert_eq!(step.next_tracked[0].state.rx_bytes, 0);

        clock.set("2026-12-04T00:02:00Z", 1_120);
        let followed = plan(
            true,
            &step.next_tracked,
            CollectWake::Tick,
            &[Tracked {
                slot: 0,
                state: UnitSlot {
                    unit: "edge-proxy.service".to_string(),
                    generation_id: 11,
                    rx_bytes: 15,
                    tx_bytes: 0,
                },
            }],
        )
        .unwrap();
        let mut samples = vec![nic("eth0", 1_500, 2_000)];
        samples.extend(followed.service_samples);
        let outcome = sample_once_with(
            &cfg,
            &SliceSource(samples),
            &clock,
            &store,
            SamplePurpose::Collect,
        )
        .unwrap();
        assert_eq!(
            outcome.deltas[&EntityKey::Service("edge-proxy.service".to_string())].rx_bytes,
            15
        );
        let state = store.read_current().unwrap().unwrap();
        assert_eq!(state.seq, 3);
        assert_eq!(
            state.cursors.services["edge-proxy.service"].generation_id,
            11
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sigterm_flushes_once() {
        let dir = temp_dir("sigterm");
        let cfg = enabled_config(&dir);
        let clock = TestClock::new("2026-12-04T00:00:00Z", 2_000);
        let store = LedgerStore::new(&dir);
        sample_once_with(
            &cfg,
            &SliceSource(vec![
                nic("eth0", 10, 20),
                service("edge-proxy.service", 5, 1, 7),
            ]),
            &clock,
            &store,
            SamplePurpose::Collect,
        )
        .unwrap();
        let tracked = vec![Tracked {
            slot: 0,
            state: UnitSlot {
                unit: "edge-proxy.service".to_string(),
                generation_id: 7,
                rx_bytes: 5,
                tx_bytes: 1,
            },
        }];
        let observed = vec![Tracked {
            slot: 0,
            state: UnitSlot {
                unit: "edge-proxy.service".to_string(),
                generation_id: 7,
                rx_bytes: 25,
                tx_bytes: 1,
            },
        }];
        clock.set("2026-12-04T00:01:00Z", 2_060);
        let step = plan(true, &tracked, CollectWake::Sigterm, &observed).unwrap();
        assert!(step.flush);
        let mut samples = vec![nic("eth0", 30, 20)];
        samples.extend(step.service_samples);
        let outcome = sample_once_with(
            &cfg,
            &SliceSource(samples),
            &clock,
            &store,
            SamplePurpose::Collect,
        )
        .unwrap();
        assert_eq!(
            outcome.deltas[&EntityKey::Interface("eth0".to_string())].rx_bytes,
            20
        );
        assert_eq!(
            outcome.deltas[&EntityKey::Service("edge-proxy.service".to_string())].rx_bytes,
            20
        );
        assert_eq!(store.read_current().unwrap().unwrap().seq, 2);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn degraded_sample_once_keeps_the_nic_and_marks_the_service_missing() {
        let dir = temp_dir("degraded");
        let cfg = enabled_config(&dir);
        let clock = TestClock::new("2026-12-04T00:00:00Z", 3_000);
        let store = LedgerStore::new(&dir);
        sample_once_with(
            &cfg,
            &SliceSource(vec![
                nic("eth0", 100, 50),
                service("edge-proxy.service", 80, 10, 3),
            ]),
            &clock,
            &store,
            SamplePurpose::Collect,
        )
        .unwrap();
        clock.set("2026-12-04T00:01:00Z", 3_060);
        let step = plan(false, &[], CollectWake::Tick, &[]).unwrap();
        assert!(step.flush);
        assert!(step.service_samples.is_empty());
        let outcome = sample_once_with(
            &cfg,
            &SliceSource(vec![nic("eth0", 600, 50)]),
            &clock,
            &store,
            SamplePurpose::Collect,
        )
        .unwrap();
        assert_eq!(
            outcome.deltas[&EntityKey::Interface("eth0".to_string())].rx_bytes,
            500
        );
        assert!(
            !outcome
                .deltas
                .contains_key(&EntityKey::Service("edge-proxy.service".to_string()))
        );
        assert!(
            outcome
                .missing_entities
                .contains(&EntityKey::Service("edge-proxy.service".to_string()))
        );
        let state = store.read_current().unwrap().unwrap();
        assert!(state.cursors.services["edge-proxy.service"].missing);
        assert_eq!(state.cursors.services["edge-proxy.service"].rx_bytes, 80);
        assert_eq!(state.seq, 2);

        let health = CollectHealth::new(
            BpfHealth::Degraded,
            "ebpf feature not compiled",
            "2026-12-04T00:01:00Z",
        );
        write_health(&dir, &health).unwrap();
        let loaded = read_health(&dir).unwrap();
        assert_eq!(loaded, health);
        let names: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name().to_string_lossy().into_owned())
            .collect();
        assert!(names.iter().any(|name| name == "collect-health.json"));
        assert!(names.iter().all(|name| !name.contains(".tmp.")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn shutdown_sigset_includes_sigterm_and_sigint() {
        let mask = build_shutdown_sigset().unwrap();
        // SAFETY: `mask` was initialized by `build_shutdown_sigset`.
        unsafe {
            assert_eq!(sigismember(&mask, SIGTERM), 1);
            assert_eq!(sigismember(&mask, SIGINT), 1);
        }
    }

    #[test]
    fn linux_rcu_grace_period_barrier_succeeds() {
        wait_linux_rcu_grace_period().unwrap();
    }

    #[derive(Debug, PartialEq, Eq)]
    enum SlotOpRecord {
        Sums,
        RemoveStale(Vec<(u64, u32)>, Vec<u32>, Vec<u32>),
        WaitRcu,
        ZeroSlot(u32),
        InsertIds(Vec<(u64, u32)>),
    }

    struct MockSlotOps {
        totals: [SlotCounters; 32],
        ops: RefCell<Vec<SlotOpRecord>>,
        fail_remove: bool,
        fail_zero: bool,
        inflight_on_rcu: Option<(usize, u64, u64)>,
    }

    impl MockSlotOps {
        fn new() -> Self {
            Self {
                totals: [SlotCounters::default(); 32],
                ops: RefCell::new(Vec::new()),
                fail_remove: false,
                fail_zero: false,
                inflight_on_rcu: None,
            }
        }

        fn take_ops(&self) -> Vec<SlotOpRecord> {
            std::mem::take(&mut *self.ops.borrow_mut())
        }
    }

    impl SlotOps for MockSlotOps {
        fn is_live(&self) -> bool {
            true
        }

        fn sums(&self) -> Result<Option<[SlotCounters; 32]>, String> {
            self.ops.borrow_mut().push(SlotOpRecord::Sums);
            Ok(Some(self.totals))
        }

        fn remove_stale_ids(
            &mut self,
            active_ids: &[(u64, u32)],
            reset_slots: &[u32],
            preserve_slots: &[u32],
        ) -> Result<(), String> {
            self.ops.borrow_mut().push(SlotOpRecord::RemoveStale(
                active_ids.to_vec(),
                reset_slots.to_vec(),
                preserve_slots.to_vec(),
            ));
            if self.fail_remove {
                return Err("injected delete failure".to_string());
            }
            Ok(())
        }

        fn wait_rcu_grace_period(&mut self) -> Result<(), String> {
            self.ops.borrow_mut().push(SlotOpRecord::WaitRcu);
            // Simulate an in-flight eBPF execution finishing before the grace period ends.
            if let Some((slot, rx, tx)) = self.inflight_on_rcu.take() {
                self.totals[slot].rx = self.totals[slot].rx.wrapping_add(rx);
                self.totals[slot].tx = self.totals[slot].tx.wrapping_add(tx);
            }
            Ok(())
        }

        fn zero_slot(&mut self, slot: u32) -> Result<(), String> {
            self.ops.borrow_mut().push(SlotOpRecord::ZeroSlot(slot));
            if self.fail_zero {
                return Err("injected zero failure".to_string());
            }
            self.totals[usize::try_from(slot).unwrap()] = SlotCounters::default();
            Ok(())
        }

        fn insert_ids(&mut self, active_ids: &[(u64, u32)]) -> Result<(), String> {
            self.ops
                .borrow_mut()
                .push(SlotOpRecord::InsertIds(active_ids.to_vec()));
            Ok(())
        }
    }

    #[test]
    fn flush_reads_sums_once_and_drains_inflight_writers_before_zeroing_slot() {
        let dir = temp_dir("slot-order");
        let cfg = enabled_config(&dir);
        let clock = TestClock::new("2026-12-04T00:00:00Z", 1_000);
        let store = LedgerStore::new(&dir);
        let nic_src = SliceSource(vec![nic("eth0", 1_000, 2_000)]);
        let env = FlushEnv {
            config: &cfg,
            clock: &clock,
            nic: &nic_src,
            store: &store,
            quiet: true,
        };
        let mut health = CollectHealth::new(BpfHealth::Ok, "", "2026-12-04T00:00:00Z");
        let mut tracked = Vec::new();
        let mut pending = BTreeSet::new();
        let mut ops = MockSlotOps::new();
        ops.totals[0] = SlotCounters { rx: 100, tx: 10 };

        let mut tree = crate::cgroup::MemoryCgroupTree::default();
        tree.insert("system.slice/edge-proxy.service", 10).unwrap();

        // 1. Baseline tick (no resets -> single sums(), no RCU wait).
        flush_best_effort_with(
            &env,
            &tree,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
        )
        .unwrap();
        assert_eq!(
            ops.take_ops(),
            vec![
                SlotOpRecord::Sums,
                SlotOpRecord::RemoveStale(vec![(10, 0)], vec![], vec![]),
                SlotOpRecord::InsertIds(vec![(10, 0)]),
            ]
        );
        assert!(pending.is_empty());

        // 2. Unit restarts (gen 10 -> gen 11); an in-flight writer adds +55/+15 before the RCU
        // grace period completes. The quiesced final sums() captures 200/40 for gen 10 before
        // zero_slot wipes slot 0 and gen 11 is admitted.
        clock.set("2026-12-04T00:01:00Z", 1_060);
        ops.totals[0] = SlotCounters { rx: 145, tx: 25 };
        ops.inflight_on_rcu = Some((0, 55, 15));
        let mut restarted_tree = crate::cgroup::MemoryCgroupTree::default();
        restarted_tree
            .insert("system.slice/edge-proxy.service", 11)
            .unwrap();
        flush_best_effort_with(
            &env,
            &restarted_tree,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Rescan,
        )
        .unwrap();
        assert_eq!(
            ops.take_ops(),
            vec![
                SlotOpRecord::Sums,
                SlotOpRecord::RemoveStale(vec![(11, 0)], vec![0], vec![]),
                SlotOpRecord::WaitRcu,
                SlotOpRecord::Sums,
                SlotOpRecord::ZeroSlot(0),
                SlotOpRecord::InsertIds(vec![(11, 0)]),
            ]
        );
        assert_eq!(ops.totals[0], SlotCounters::default());
        assert!(pending.is_empty());
        let state = store.read_current().unwrap().unwrap();
        assert_eq!(
            state.cursors.services["edge-proxy.service"].generation_id,
            10
        );
        assert_eq!(state.cursors.services["edge-proxy.service"].rx_bytes, 200);
        assert_eq!(state.cursors.services["edge-proxy.service"].tx_bytes, 40);

        // 3. Unit stops completely: stale gen 11 is removed, RCU drained, final sums persisted,
        // then slot 0 zeroed.
        clock.set("2026-12-04T00:02:00Z", 1_120);
        ops.totals[0] = SlotCounters { rx: 30, tx: 5 };
        let empty_tree = crate::cgroup::MemoryCgroupTree::default();
        flush_best_effort_with(
            &env,
            &empty_tree,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Rescan,
        )
        .unwrap();
        assert_eq!(
            ops.take_ops(),
            vec![
                SlotOpRecord::Sums,
                SlotOpRecord::RemoveStale(vec![], vec![0], vec![]),
                SlotOpRecord::WaitRcu,
                SlotOpRecord::Sums,
                SlotOpRecord::ZeroSlot(0),
                SlotOpRecord::InsertIds(vec![]),
            ]
        );
        assert_eq!(ops.totals[0], SlotCounters::default());
        assert!(pending.is_empty());
        let state = store.read_current().unwrap().unwrap();
        assert_eq!(
            state.cursors.services["edge-proxy.service"].generation_id,
            11
        );
        assert_eq!(state.cursors.services["edge-proxy.service"].rx_bytes, 30);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_remove_or_zero_blocks_slot_reuse_and_retries_without_double_counting() {
        let dir = temp_dir("slot-fail-gate");
        let cfg = enabled_config(&dir);
        let clock = TestClock::new("2026-12-04T00:00:00Z", 1_000);
        let store = LedgerStore::new(&dir);
        let nic_src = SliceSource(vec![nic("eth0", 1_000, 2_000)]);
        let env = FlushEnv {
            config: &cfg,
            clock: &clock,
            nic: &nic_src,
            store: &store,
            quiet: true,
        };
        let mut health = CollectHealth::new(BpfHealth::Ok, "", "2026-12-04T00:00:00Z");
        let mut tracked = Vec::new();
        let mut pending = BTreeSet::new();
        let mut ops = MockSlotOps::new();
        ops.totals[0] = SlotCounters { rx: 100, tx: 10 };

        let mut tree = crate::cgroup::MemoryCgroupTree::default();
        tree.insert("system.slice/edge-proxy.service", 10).unwrap();
        flush_best_effort_with(
            &env,
            &tree,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
        )
        .unwrap();
        ops.take_ops();

        // Restart gen 10 -> gen 11, but `remove_stale_ids` fails: must NOT zero or insert gen 11.
        clock.set("2026-12-04T00:01:00Z", 1_060);
        ops.totals[0] = SlotCounters { rx: 145, tx: 25 };
        ops.fail_remove = true;
        let mut restarted = crate::cgroup::MemoryCgroupTree::default();
        restarted
            .insert("system.slice/edge-proxy.service", 11)
            .unwrap();
        flush_best_effort_with(
            &env,
            &restarted,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Rescan,
        )
        .unwrap();
        assert_eq!(
            ops.take_ops(),
            vec![
                SlotOpRecord::Sums,
                SlotOpRecord::RemoveStale(vec![(11, 0)], vec![0], vec![]),
            ]
        );
        assert!(pending.contains(&0));
        assert!(tracked.is_empty());
        assert_eq!(ops.totals[0], SlotCounters { rx: 145, tx: 25 });

        // Next rescan: remove succeeds, but `zero_slot` fails -> gen 11 must still be withheld
        // from `insert_ids` and dirty counter 145 must not be booked as gen 11.
        ops.fail_remove = false;
        ops.fail_zero = true;
        flush_best_effort_with(
            &env,
            &restarted,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Rescan,
        )
        .unwrap();
        assert_eq!(
            ops.take_ops(),
            vec![
                SlotOpRecord::Sums,
                SlotOpRecord::RemoveStale(vec![(11, 0)], vec![0], vec![]),
                SlotOpRecord::WaitRcu,
                SlotOpRecord::ZeroSlot(0),
                SlotOpRecord::InsertIds(vec![]),
            ]
        );
        assert!(pending.contains(&0));
        assert!(tracked.is_empty());
        assert_eq!(ops.totals[0], SlotCounters { rx: 145, tx: 25 });

        // Next rescan: `zero_slot` succeeds -> slot 0 clears, gen 11 is admitted, AND a
        // zero-valued `Tracked` entry is established immediately for gen 11.
        ops.fail_zero = false;
        flush_best_effort_with(
            &env,
            &restarted,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Rescan,
        )
        .unwrap();
        assert_eq!(
            ops.take_ops(),
            vec![
                SlotOpRecord::Sums,
                SlotOpRecord::RemoveStale(vec![(11, 0)], vec![0], vec![]),
                SlotOpRecord::WaitRcu,
                SlotOpRecord::ZeroSlot(0),
                SlotOpRecord::InsertIds(vec![(11, 0)]),
            ]
        );
        assert!(pending.is_empty());
        assert_eq!(ops.totals[0], SlotCounters::default());
        assert_eq!(tracked.len(), 1);
        assert_eq!(tracked[0].state.generation_id, 11);
        assert_eq!(tracked[0].state.rx_bytes, 0);

        // If gen 11 sends 25/5 bytes and immediately stops before the next observation, the
        // zero-valued `Tracked` entry ensures its final counters are flushed and reset cleanly.
        clock.set("2026-12-04T00:02:00Z", 1_120);
        ops.totals[0] = SlotCounters { rx: 25, tx: 5 };
        let stopped = crate::cgroup::MemoryCgroupTree::default();
        flush_best_effort_with(
            &env,
            &stopped,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Rescan,
        )
        .unwrap();
        assert!(tracked.is_empty());
        assert_eq!(ops.totals[0], SlotCounters::default());
        let d = jiff::civil::Date::constant(2026, 12, 4);
        let range = store.read_range(d, d).unwrap();
        assert_eq!(
            range[&d].services["edge-proxy.service"],
            crate::source::TrafficBytes::new(70, 20)
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn search_limited_running_unit_preserves_counter_continuity_on_same_id_recovery() {
        let dir = temp_dir("search-limited-continuity");
        let cfg = enabled_config(&dir);
        let clock = TestClock::new("2026-12-04T00:00:00Z", 1_000);
        let store = LedgerStore::new(&dir);
        let nic_src = SliceSource(vec![nic("eth0", 1_000, 2_000)]);
        let env = FlushEnv {
            config: &cfg,
            clock: &clock,
            nic: &nic_src,
            store: &store,
            quiet: true,
        };
        let mut health = CollectHealth::new(BpfHealth::Ok, "", "2026-12-04T00:00:00Z");
        let mut tracked = Vec::new();
        let mut pending = BTreeSet::new();
        let mut ops = MockSlotOps::new();
        ops.totals[1] = SlotCounters { rx: 100, tx: 10 };

        // 1. `app.service` starts in a non-system.slice path and establishes baseline (gen 20).
        let mut normal = crate::cgroup::MemoryCgroupTree::default();
        normal.insert("custom.slice/app.service", 20).unwrap();
        flush_best_effort_with(
            &env,
            &normal,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
        )
        .unwrap();
        ops.take_ops();

        // 2. Tree grows past MAX_RESOLVE_NODES so `app.service` hits SearchLimit while still
        // running: slot 1 must be preserved (not zeroed, not evicted) and traffic continues.
        let mut crowded = crate::cgroup::MemoryCgroupTree::default();
        for i in 0..1_100 {
            crowded
                .insert(&format!("n{i:04}"), u64::try_from(i).unwrap() + 100)
                .unwrap();
        }
        clock.set("2026-12-04T00:01:00Z", 1_060);
        ops.totals[1] = SlotCounters { rx: 145, tx: 25 };
        flush_best_effort_with(
            &env,
            &crowded,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
        )
        .unwrap();
        assert_eq!(
            ops.take_ops(),
            vec![
                SlotOpRecord::Sums,
                SlotOpRecord::RemoveStale(vec![], vec![], vec![1]),
                SlotOpRecord::InsertIds(vec![]),
            ]
        );
        assert_eq!(ops.totals[1], SlotCounters { rx: 145, tx: 25 });
        assert!(read_health(&dir).unwrap().reason.contains("app.service"));

        // 3. Tree shrinks and `app.service` resolves again with the same gen 20 at rx=300:
        // counter continuity is preserved (delta = 300 - 100 = 200, no under-count).
        clock.set("2026-12-04T00:02:00Z", 1_120);
        ops.totals[1] = SlotCounters { rx: 300, tx: 50 };
        flush_best_effort_with(
            &env,
            &normal,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
        )
        .unwrap();
        assert!(read_health(&dir).unwrap().reason.is_empty());
        let d = jiff::civil::Date::constant(2026, 12, 4);
        let range = store.read_range(d, d).unwrap();
        assert_eq!(
            range[&d].services["app.service"],
            crate::source::TrafficBytes::new(200, 40)
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn search_limited_unit_surfaces_in_collect_health_and_clears_on_recovery() {
        let dir = temp_dir("search-limited-health");
        let cfg = enabled_config(&dir);
        let clock = TestClock::new("2026-12-04T00:00:00Z", 1_000);
        let store = LedgerStore::new(&dir);
        let nic_src = SliceSource(vec![nic("eth0", 1_000, 2_000)]);
        let env = FlushEnv {
            config: &cfg,
            clock: &clock,
            nic: &nic_src,
            store: &store,
            quiet: true,
        };
        let mut health = CollectHealth::new(BpfHealth::Ok, "", "2026-12-04T00:00:00Z");
        let mut tracked = Vec::new();
        let mut pending = BTreeSet::new();
        let mut ops = MockSlotOps::new();

        let mut crowded = crate::cgroup::MemoryCgroupTree::default();
        for i in 0..1_100 {
            crowded
                .insert(&format!("n{i:04}"), u64::try_from(i).unwrap() + 1)
                .unwrap();
        }
        crowded
            .insert("system.slice/edge-proxy.service", 9_001)
            .unwrap();

        // `app.service` hits MAX_RESOLVE_NODES while `edge-proxy.service` stays active.
        flush_best_effort_with(
            &env,
            &crowded,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
        )
        .unwrap();
        let saved = read_health(&dir).unwrap();
        assert_eq!(saved.bpf, BpfHealth::Ok);
        assert!(saved.reason.contains("app.service"));
        assert_eq!(tracked.len(), 1);
        assert_eq!(tracked[0].state.unit, "edge-proxy.service");

        // Once `app.service` appears under system.slice, the warning reason clears.
        crowded.insert("system.slice/app.service", 9_002).unwrap();
        clock.set("2026-12-04T00:01:00Z", 1_060);
        flush_best_effort_with(
            &env,
            &crowded,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Rescan,
        )
        .unwrap();
        let cleared = read_health(&dir).unwrap();
        assert_eq!(cleared.bpf, BpfHealth::Ok);
        assert!(cleared.reason.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn per_cpu_sum_is_the_service_sample_on_a_tick() {
        let mut maps = ServiceCounters::new(2, 2);
        maps.insert_cgroup(10, 0).unwrap();
        maps.account_ingress(0, &crate::bpf_account::Packet::new(10, 2, 10));
        maps.account_egress(1, &crate::bpf_account::Packet::new(7, 2, 10));
        let summed = maps.sum();
        let observed = vec![Tracked {
            slot: 0,
            state: UnitSlot {
                unit: "edge-proxy.service".to_string(),
                generation_id: 4,
                rx_bytes: summed[0].rx,
                tx_bytes: summed[0].tx,
            },
        }];
        let step = plan(true, &[], CollectWake::Tick, &observed).unwrap();
        assert_eq!(step.service_samples.len(), 1);
        assert_eq!(step.service_samples[0].rx_bytes, 10);
        assert_eq!(step.service_samples[0].tx_bytes, 7);
        assert_eq!(summed[0], SlotCounters { rx: 10, tx: 7 });
    }

    struct TestClock {
        snap: RefCell<ClockSnapshot>,
    }

    impl TestClock {
        fn new(wall: &str, boot_secs: u64) -> Self {
            Self {
                snap: RefCell::new(ClockSnapshot {
                    wall_time: wall.parse().unwrap(),
                    boot_time_ns: boot_secs * 1_000_000_000,
                    boot_id: "boot".to_string(),
                }),
            }
        }

        fn set(&self, wall: &str, boot_secs: u64) {
            *self.snap.borrow_mut() = ClockSnapshot {
                wall_time: wall.parse().unwrap(),
                boot_time_ns: boot_secs * 1_000_000_000,
                boot_id: "boot".to_string(),
            };
        }
    }

    impl Clock for TestClock {
        fn now(&self) -> Result<ClockSnapshot, crate::clock::ClockError> {
            Ok(self.snap.borrow().clone())
        }
    }

    fn nic(name: &str, rx: u64, tx: u64) -> RawCounterSample {
        RawCounterSample {
            entity: EntityKey::Interface(name.to_string()),
            rx_bytes: rx,
            tx_bytes: tx,
            generation_id: 2,
        }
    }

    fn service(unit: &str, rx: u64, tx: u64, generation: u64) -> RawCounterSample {
        RawCounterSample {
            entity: EntityKey::Service(unit.to_string()),
            rx_bytes: rx,
            tx_bytes: tx,
            generation_id: generation,
        }
    }

    fn enabled_config(dir: &Path) -> Config {
        Config::from_toml_str(&format!(
            r#"
            [general]
            data_dir = "{}"
            timezone = "UTC"

            [[interfaces]]
            name = "eth0"
            primary = true

            [services]
            enabled = true
            units = ["edge-proxy.service", "app.service"]
            "#,
            dir.display()
        ))
        .unwrap()
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "netledger-collect-{tag}-{}-{nanos}",
            std::process::id()
        ))
    }
}

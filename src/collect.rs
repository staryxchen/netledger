//! Resident sampler for `netledger collect`.
//!
//! The loop is single-threaded. One [`CollectSession`] owns the health record and the
//! slot table. Ledger writes stay inside `sample_once`. `collect-health.json` is a
//! separate file and does not advance ledger `seq`.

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
const SIGTERM: i32 = 15;
const SIG_BLOCK: i32 = 0;
const SFD_CLOEXEC: i32 = 0x80000;
const SFD_NONBLOCK: i32 = 0x800;
const AT_FDCWD: i32 = -100;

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
pub enum ClsactDetach {
    RemoveFilterOnly,
    RemoveFilterAndQdisc,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CollectWake {
    Tick,
    Rescan,
    Overflow,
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
    pub full_rescan: bool,
    pub detach: bool,
    pub exit: bool,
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

pub fn clsact_created_by_us(already_present: bool) -> bool {
    !already_present
}

pub fn clsact_detach(created_by_us: bool, other_filters: usize) -> ClsactDetach {
    if created_by_us && other_filters == 0 {
        ClsactDetach::RemoveFilterAndQdisc
    } else {
        ClsactDetach::RemoveFilterOnly
    }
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
    if wake == CollectWake::Overflow {
        return Ok(Step {
            flush: false,
            service_samples: Vec::new(),
            next_tracked: tracked.to_vec(),
            zero_slots: Vec::new(),
            full_rescan: true,
            detach: false,
            exit: false,
        });
    }

    let changed = generations_changed(tracked, observed);
    let flush = match wake {
        CollectWake::Tick | CollectWake::Sigterm => true,
        CollectWake::Rescan => attached && changed,
        CollectWake::Overflow => false,
    };
    if !flush {
        return Ok(Step {
            flush: false,
            service_samples: Vec::new(),
            next_tracked: tracked.to_vec(),
            zero_slots: Vec::new(),
            full_rescan: false,
            detach: false,
            exit: false,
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
        full_rescan: false,
        detach: wake == CollectWake::Sigterm,
        exit: wake == CollectWake::Sigterm,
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
    if let Some(watch) = watches.as_mut() {
        watch.rewatch(config);
    }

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
    let mut baseline = false;
    let mut health = if config.services.enabled {
        match open_link(config) {
            Opened::Ready(opened) => {
                link = opened;
                baseline = true;
                fresh_health(clock, BpfHealth::Ok, "")?
            }
            Opened::Degraded(reason) => fresh_health(clock, BpfHealth::Degraded, &reason)?,
        }
    } else {
        fresh_health(clock, BpfHealth::Off, "services disabled")?
    };
    write_health(&config.general.data_dir, &health)?;
    if baseline {
        flush_best_effort(
            &env,
            &mut link,
            &mut tracked,
            &mut health,
            CollectWake::Tick,
        )?;
        baseline = false;
    }

    let mut next_tick = Instant::now() + FLUSH_INTERVAL;
    let mut next_rescan = Instant::now() + RESCAN_INTERVAL;

    loop {
        let timeout = wait_timeout(config.services.enabled, next_tick, next_rescan);
        let event = signal.wait(watches.as_ref(), timeout)?;
        if event.signal {
            flush_best_effort(
                &env,
                &mut link,
                &mut tracked,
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
        if let Some(watch) = watches.as_mut() {
            watch.rewatch(config);
        }

        if tick_due && let Some(bound) = link.bound_ifindex() {
            let current = read_ifindex(&config.primary_interface().name);
            if current != bound {
                flush_best_effort(
                    &env,
                    &mut link,
                    &mut tracked,
                    &mut health,
                    CollectWake::Tick,
                )?;
                link.shutdown();
                tracked.clear();
                health = fresh_health(clock, BpfHealth::Degraded, "primary interface changed")?;
                write_health(&config.general.data_dir, &health)?;
            }
        }

        if config.services.enabled && !link.is_live() && (tick_due || event.overflow) {
            match open_link(config) {
                Opened::Ready(opened) => {
                    link = opened;
                    tracked.clear();
                    baseline = true;
                    health = fresh_health(clock, BpfHealth::Ok, "")?;
                    write_health(&config.general.data_dir, &health)?;
                }
                Opened::Degraded(reason) => {
                    baseline = false;
                    if health.bpf != BpfHealth::Degraded || health.reason != reason {
                        health = fresh_health(clock, BpfHealth::Degraded, &reason)?;
                        write_health(&config.general.data_dir, &health)?;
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
        flush_best_effort(&env, &mut link, &mut tracked, &mut health, wake)?;
        if tick_due {
            next_tick = Instant::now() + FLUSH_INTERVAL;
            next_rescan = Instant::now() + RESCAN_INTERVAL;
        } else if rescan_due {
            next_rescan = Instant::now() + RESCAN_INTERVAL;
        }
    }
}

fn flush_best_effort(
    env: &FlushEnv<'_>,
    link: &mut Link,
    tracked: &mut Vec<Tracked>,
    health: &mut CollectHealth,
    wake: CollectWake,
) -> Result<(), CollectError> {
    let (observed, nic_only) = match observe(env.config, link) {
        Ok(observed) => (observed, false),
        Err(err) => {
            let _ = writeln!(io::stderr(), "error: {err}");
            (Vec::new(), true)
        }
    };
    finish_flush(env, link, tracked, health, wake, &observed, nic_only)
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

fn wait_timeout(enabled: bool, next_tick: Instant, next_rescan: Instant) -> i32 {
    let mut deadline = next_tick;
    if enabled && next_rescan < deadline {
        deadline = next_rescan;
    }
    let now = Instant::now();
    if deadline <= now {
        return 0;
    }
    let millis = deadline.saturating_duration_since(now).as_millis();
    i32::try_from(millis).unwrap_or(i32::MAX)
}

struct FlushEnv<'a> {
    config: &'a Config,
    clock: &'a dyn Clock,
    nic: &'a ProcNetDevSource,
    store: &'a LedgerStore,
    quiet: bool,
}

struct LiveSource<'a> {
    nic: &'a ProcNetDevSource,
    services: &'a [RawCounterSample],
}

impl CounterSource for LiveSource<'_> {
    fn read_counters(&self) -> Result<Vec<RawCounterSample>, crate::source::SourceError> {
        let mut samples = self.nic.read_counters()?;
        samples.extend(self.services.iter().cloned());
        Ok(samples)
    }
}

fn finish_flush(
    env: &FlushEnv<'_>,
    link: &mut Link,
    tracked: &mut Vec<Tracked>,
    health: &mut CollectHealth,
    wake: CollectWake,
    observed: &[Tracked],
    nic_only: bool,
) -> Result<(), CollectError> {
    let attached = link.is_live() && !nic_only;
    if attached && let Ok(Some(totals)) = link.sums() {
        apply_slot_totals(tracked, &totals);
    }
    let step = match plan(attached, tracked, wake, observed) {
        Ok(step) => step,
        Err(err) => {
            let _ = writeln!(io::stderr(), "error: {err}");
            return Ok(());
        }
    };
    if !step.flush {
        return Ok(());
    }
    let live = LiveSource {
        nic: env.nic,
        services: &step.service_samples,
    };
    match sample_once_with(
        env.config,
        &live,
        env.clock,
        env.store,
        SamplePurpose::Collect,
    ) {
        Ok(outcome) => {
            *tracked = step.next_tracked;
            for slot in step.zero_slots {
                if let Err(err) = link.zero_slot(slot) {
                    let _ = writeln!(io::stderr(), "error: {err}");
                }
            }
            if link.is_live()
                && let Err(err) = sync_link(env.config, link)
            {
                let _ = writeln!(io::stderr(), "error: {err}");
            }
            let snap = outcome.sampled_at.to_string();
            health.updated_at = snap.clone();
            if let Err(err) = write_health(&env.config.general.data_dir, health) {
                let _ = writeln!(io::stderr(), "error: {err}");
            }
            if !env.quiet {
                let _ = writeln!(io::stdout(), "collected {snap}");
            }
        }
        Err(err) => {
            let _ = writeln!(io::stderr(), "error: {err}");
        }
    }
    Ok(())
}

#[cfg(test)]
struct SliceSource(Vec<RawCounterSample>);

#[cfg(test)]
impl CounterSource for SliceSource {
    fn read_counters(&self) -> Result<Vec<RawCounterSample>, crate::source::SourceError> {
        Ok(self.0.clone())
    }
}

fn observe(config: &Config, link: &Link) -> Result<Vec<Tracked>, CollectError> {
    if !config.services.enabled || !link.is_live() {
        return Ok(Vec::new());
    }
    let sums = link.sums().map_err(CollectError::new)?;
    let Some(sums) = sums else {
        return Ok(Vec::new());
    };
    let units = config
        .services
        .units
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    let rollup = rollup_units(&FsCgroupTree, &units)?;
    let mut observed = Vec::new();
    for unit in rollup.units {
        let Some(generation_id) = unit.generation_id else {
            continue;
        };
        let index = usize::from(unit.slot);
        let counters = sums.get(index).copied().unwrap_or_default();
        observed.push(Tracked {
            slot: u32::from(unit.slot),
            state: UnitSlot {
                unit: unit.unit,
                generation_id,
                rx_bytes: counters.rx,
                tx_bytes: counters.tx,
            },
        });
    }
    Ok(observed)
}

fn sync_link(config: &Config, link: &mut Link) -> Result<(), CollectError> {
    let units = config
        .services
        .units
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    let rollup = rollup_units(&FsCgroupTree, &units)?;
    let pairs = admit_ids(&rollup, netledger_bpf_abi::CGROUP_MAP_CAP as usize);
    link.sync_ids(&pairs).map_err(CollectError::new)
}

enum Opened {
    Ready(Link),
    Degraded(String),
}

fn open_link(config: &Config) -> Opened {
    let release = read_text("/proc/sys/kernel/osrelease").unwrap_or_default();
    let self_cgroup = read_text("/proc/self/cgroup").unwrap_or_default();
    let controllers = Path::new(CGROUP_MOUNT).join("cgroup.controllers").is_file();
    let layout = classify_cgroup(&self_cgroup, controllers);
    let ifindex = read_ifindex(&config.primary_interface().name);
    match decide_attach(cfg!(feature = "ebpf"), release.trim(), layout, ifindex) {
        AttachDecision::Degrade { reason } => Opened::Degraded(reason),
        AttachDecision::Attach { ifindex } => {
            match load_attached(config, ifindex, release.trim()) {
                Ok(link) => Opened::Ready(link),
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

fn read_kernfs_id(path: &Path) -> Option<u64> {
    let text = path.to_str()?;
    let c_path = std::ffi::CString::new(text).ok()?;
    let mut raw = [0u8; 16];
    raw[..4].copy_from_slice(&cgroup::CGROUP_HANDLE_BYTES.to_ne_bytes());
    let mut mount_id = 0i32;
    let rc = unsafe {
        name_to_handle_at(
            AT_FDCWD,
            c_path.as_ptr(),
            raw.as_mut_ptr(),
            &mut mount_id,
            0,
        )
    };
    if rc != 0 {
        return None;
    }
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

    fn sync_ids(&mut self, ids: &[(u64, u32)]) -> Result<(), String> {
        match self {
            #[cfg(feature = "ebpf")]
            Self::Live(handle) => handle.sync_ids(ids),
            Self::Idle => {
                let _ = ids;
                Ok(())
            }
        }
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

fn load_attached(config: &Config, ifindex: u32, release: &str) -> Result<Link, String> {
    let units = config
        .services
        .units
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    let rollup = rollup_units(&FsCgroupTree, &units).map_err(|err| err.to_string())?;
    let pairs = admit_ids(&rollup, netledger_bpf_abi::CGROUP_MAP_CAP as usize);
    let hook = select_egress(false, release);
    #[cfg(feature = "ebpf")]
    {
        let handle = crate::bpf_attach::attach(ifindex, &pairs, hook)?;
        Ok(Link::Live(handle))
    }
    #[cfg(not(feature = "ebpf"))]
    {
        let _ = (ifindex, pairs, hook);
        Err("ebpf feature not compiled".to_string())
    }
}

struct SignalFd {
    fd: i32,
}

impl SignalFd {
    fn install() -> Result<Self, CollectError> {
        let mut mask = [0u8; 128];
        let rc = unsafe { sigemptyset(mask.as_mut_ptr()) };
        if rc != 0 {
            return Err(CollectError::new(format!(
                "sigemptyset failed: {}",
                io::Error::last_os_error()
            )));
        }
        let rc = unsafe { sigaddset(mask.as_mut_ptr(), SIGTERM) };
        if rc != 0 {
            return Err(CollectError::new(format!(
                "sigaddset failed: {}",
                io::Error::last_os_error()
            )));
        }
        let rc = unsafe { sigprocmask(SIG_BLOCK, mask.as_ptr(), std::ptr::null_mut()) };
        if rc != 0 {
            return Err(CollectError::new(format!(
                "sigprocmask failed: {}",
                io::Error::last_os_error()
            )));
        }
        let fd = unsafe { signalfd(-1, mask.as_ptr(), SFD_CLOEXEC | SFD_NONBLOCK) };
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
        watches: Option<&CgroupWatch>,
        timeout_ms: i32,
    ) -> Result<WaitEvent, CollectError> {
        let mut polls = [
            PollFd {
                fd: self.fd,
                events: POLLIN,
                revents: 0,
            },
            PollFd {
                fd: watches.map(|watch| watch.fd).unwrap_or(-1),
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
            let mut info = [0u8; 128];
            let _ = unsafe { c_read(self.fd, info.as_mut_ptr().cast(), info.len()) };
        }
        if let Some(watch) = watches {
            if polls[1].revents & POLLIN != 0 {
                let (inotify, overflow) = watch.drain();
                event.inotify = inotify;
                event.overflow = overflow;
            }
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
    wds: Vec<i32>,
}

impl CgroupWatch {
    fn open() -> io::Result<Self> {
        let fd = unsafe { inotify_init1(IN_CLOEXEC | IN_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            fd,
            wds: Vec::new(),
        })
    }

    fn rewatch(&mut self, config: &Config) {
        for wd in self.wds.drain(..) {
            unsafe { inotify_rm_watch(self.fd, wd) };
        }
        self.add(Path::new(CGROUP_MOUNT).join("system.slice"));
        let units = config
            .services
            .units
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>();
        if let Ok(rollup) = rollup_units(&FsCgroupTree, &units) {
            for unit in rollup.units {
                if let Some(rel) = unit.rel_path {
                    self.add(Path::new(CGROUP_MOUNT).join(rel));
                }
            }
        }
    }

    fn add(&mut self, path: PathBuf) {
        let Some(text) = path.to_str() else {
            return;
        };
        let Ok(c_path) = std::ffi::CString::new(text) else {
            return;
        };
        let wd = unsafe { inotify_add_watch(self.fd, c_path.as_ptr(), WATCH_MASK) };
        if wd >= 0 {
            self.wds.push(wd);
        }
    }

    fn drain(&self) -> (bool, bool) {
        let mut saw = false;
        let mut overflow = false;
        let mut buf = [0u8; 4096];
        loop {
            let n = unsafe { c_read(self.fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
            let mut offset = 0usize;
            let len = n as usize;
            while offset + 16 <= len {
                let mask = u32::from_ne_bytes(buf[offset + 4..offset + 8].try_into().unwrap());
                if inotify_wants_rescan(mask) {
                    saw = true;
                }
                if mask & IN_Q_OVERFLOW != 0 {
                    overflow = true;
                }
                let name_len =
                    u32::from_ne_bytes(buf[offset + 12..offset + 16].try_into().unwrap()) as usize;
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
        handle: *mut u8,
        mount_id: *mut i32,
        flags: i32,
    ) -> i32;
    fn sigemptyset(set: *mut u8) -> i32;
    fn sigaddset(set: *mut u8, signum: i32) -> i32;
    fn sigprocmask(how: i32, set: *const u8, oldset: *mut u8) -> i32;
    fn signalfd(fd: i32, mask: *const u8, flags: i32) -> i32;
    fn poll(fds: *mut PollFd, nfds: u64, timeout: i32) -> i32;
    fn inotify_init1(flags: i32) -> i32;
    fn inotify_add_watch(fd: i32, pathname: *const std::ffi::c_char, mask: u32) -> i32;
    fn inotify_rm_watch(fd: i32, wd: i32) -> i32;
    #[link_name = "read"]
    fn c_read(fd: i32, buf: *mut std::ffi::c_void, count: usize) -> isize;
    #[link_name = "close"]
    fn c_close(fd: i32) -> i32;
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
        assert!(!clsact_created_by_us(true));
        assert!(clsact_created_by_us(false));
        assert_eq!(clsact_detach(true, 0), ClsactDetach::RemoveFilterAndQdisc);
        assert_eq!(clsact_detach(true, 2), ClsactDetach::RemoveFilterOnly);
        assert_eq!(clsact_detach(false, 0), ClsactDetach::RemoveFilterOnly);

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
    fn overflow_requests_a_full_rescan_without_flushing() {
        let step = plan(true, &[], CollectWake::Overflow, &[]).unwrap();
        assert!(step.full_rescan);
        assert!(!step.flush);
        assert!(step.service_samples.is_empty());
    }

    #[test]
    fn ignored_inotify_events_do_not_request_a_rescan() {
        assert!(!inotify_wants_rescan(IN_IGNORED));
        assert!(inotify_wants_rescan(IN_DELETE));
        assert!(inotify_wants_rescan(IN_Q_OVERFLOW));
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
    fn sigterm_flushes_once_and_requests_detach() {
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
        assert!(step.detach);
        assert!(step.exit);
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

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::{self, Write};
use std::path::Path;

use super::driver::{FsCgroupTree, Link};
use super::step::{
    AdmitOverflow, BpfHealth, CollectError, CollectHealth, CollectWake, Tracked, admit_ids,
    apply_slot_totals, health_path, plan, should_flush, write_health,
};
use crate::cgroup::{
    CgroupRollup, CgroupTree, ResolveOptions, Truncation, UnitSlot, rollup_units,
    rollup_units_with_options,
};
use crate::clock::Clock;
use crate::config::Config;
use crate::ledger::LedgerStore;
use crate::sampler::{SamplePurpose, SamplerError, sample_once_with};
use crate::source::{CounterSource, RawCounterSample};

const MAX_REASON_UNITS: usize = 3;
const MAX_HEALTH_REASON_LEN: usize = 240;

pub(super) struct ObservedSnapshot {
    pub(super) observed: Vec<Tracked>,
    admitted_ids: Vec<(u64, u32)>,
    search_limited: Vec<String>,
    truncated: BTreeMap<String, Truncation>,
    admit_overflow: AdmitOverflow,
    preserved_slots: Vec<u32>,
    pending_candidates: Vec<(u32, String, u64)>,
}

impl ObservedSnapshot {
    fn empty() -> Self {
        Self {
            observed: Vec::new(),
            admitted_ids: Vec::new(),
            search_limited: Vec::new(),
            truncated: BTreeMap::new(),
            admit_overflow: AdmitOverflow::default(),
            preserved_slots: Vec::new(),
            pending_candidates: Vec::new(),
        }
    }
}

fn normalize_single_line(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn bound_reason_len(reason: String) -> String {
    if reason.chars().count() <= MAX_HEALTH_REASON_LEN {
        return reason;
    }
    let keep = MAX_HEALTH_REASON_LEN.saturating_sub(3);
    let mut out: String = reason.chars().take(keep).collect();
    while out.ends_with(' ') || out.ends_with(';') || out.ends_with(',') {
        out.pop();
    }
    out.push_str("...");
    out
}

pub(super) fn compose_health_reason(
    runtime_error: Option<&str>,
    search_limited: &[String],
    truncated: &BTreeMap<String, Truncation>,
    admit_overflow: &AdmitOverflow,
) -> String {
    let mut parts = Vec::new();
    if let Some(err) = runtime_error {
        let normalized = normalize_single_line(err);
        if !normalized.is_empty() {
            parts.push(normalized);
        }
    }
    if !search_limited.is_empty() {
        let shown = search_limited.len().min(MAX_REASON_UNITS);
        let mut text = format!(
            "cgroup search limit reached for: {}",
            search_limited[..shown].join(", ")
        );
        if search_limited.len() > shown {
            let _ = write!(text, ", +{} more", search_limited.len() - shown);
        }
        parts.push(text);
    }
    if !truncated.is_empty() {
        let total_dropped = truncated
            .values()
            .fold(0u64, |acc, item| acc.saturating_add(item.dropped));
        let entries: Vec<String> = truncated
            .iter()
            .take(MAX_REASON_UNITS)
            .map(|(unit, item)| format!("{unit} ({})", item.dropped))
            .collect();
        let mut text = format!(
            "cgroup ids truncated ({total_dropped} dropped): {}",
            entries.join(", ")
        );
        if truncated.len() > MAX_REASON_UNITS {
            let _ = write!(text, ", +{} more", truncated.len() - MAX_REASON_UNITS);
        }
        parts.push(text);
    }
    if !admit_overflow.is_empty() {
        let shown = admit_overflow.units.len().min(MAX_REASON_UNITS);
        let extra = (admit_overflow.units.len() - shown) + admit_overflow.more_units;
        let mut text = format!(
            "cgroup map cap ({}) exceeded ({} dropped): {}",
            netledger_bpf_abi::CGROUP_MAP_CAP,
            admit_overflow.dropped,
            admit_overflow.units[..shown].join(", ")
        );
        if extra > 0 {
            let _ = write!(text, ", +{extra} more");
        }
        parts.push(text);
    }
    bound_reason_len(parts.join("; "))
}

pub(super) fn format_degraded_log(reason: &str) -> String {
    if reason.is_empty() {
        "warning: service attribution degraded".to_string()
    } else {
        format!("warning: service attribution degraded: {reason}")
    }
}

pub(super) fn format_health_transition(
    prev_bpf: BpfHealth,
    prev_reason: &str,
    next_bpf: BpfHealth,
    next_reason: &str,
) -> Option<String> {
    if prev_bpf == next_bpf && prev_reason == next_reason {
        return None;
    }
    match (prev_bpf, next_bpf) {
        (_, BpfHealth::Degraded) => Some(format_degraded_log(next_reason)),
        (BpfHealth::Degraded, BpfHealth::Ok) => {
            if next_reason.is_empty() {
                Some("info: service attribution recovered".to_string())
            } else {
                Some(format!(
                    "info: service attribution recovered (warning: {next_reason})"
                ))
            }
        }
        (_, BpfHealth::Ok) => {
            if next_reason.is_empty() {
                Some("info: cgroup attribution limits cleared".to_string())
            } else {
                Some(format!("warning: {next_reason}"))
            }
        }
        (_, BpfHealth::Off) => None,
    }
}

pub(super) trait SlotOps {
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

#[derive(Debug, Default)]
pub(super) struct CgroupScanCache {
    path_hints: BTreeMap<String, String>,
    last_search_limited: BTreeSet<String>,
}

impl CgroupScanCache {
    pub(super) fn clear(&mut self) {
        self.path_hints.clear();
        self.last_search_limited.clear();
    }
}

pub(super) fn flush_best_effort(
    env: &FlushEnv<'_>,
    link: &mut Link,
    tracked: &mut Vec<Tracked>,
    pending_zero_slots: &mut BTreeSet<u32>,
    health: &mut HealthState,
    scan_cache: &mut CgroupScanCache,
    wake: CollectWake,
) -> Result<(), CollectError> {
    let prepared = if link.is_live() {
        load_service_rollup_with_cache(env.config, &FsCgroupTree, scan_cache, false)
    } else {
        ServiceRollup::Off
    };
    flush_with(
        env,
        &FsCgroupTree,
        link,
        tracked,
        pending_zero_slots,
        health,
        wake,
        RollupInput::Prepared(&prepared),
    )
}

#[cfg(test)]
fn flush_best_effort_with(
    env: &FlushEnv<'_>,
    tree: &dyn CgroupTree,
    link: &mut dyn SlotOps,
    tracked: &mut Vec<Tracked>,
    pending_zero_slots: &mut BTreeSet<u32>,
    health: &mut HealthState,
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

pub(super) enum ServiceRollup {
    Off,
    Ready(CgroupRollup),
    Failed(CollectError),
}

pub(super) enum RollupInput<'a> {
    /// Walk the cgroup tree while observing. Used when no rollup was prepared.
    #[cfg_attr(not(test), allow(dead_code))]
    Resolve,
    /// Use a rollup already loaded for this iteration. `Off` does not walk.
    Prepared(&'a ServiceRollup),
}

pub(super) fn load_service_rollup_with_cache(
    config: &Config,
    tree: &dyn CgroupTree,
    cache: &mut CgroupScanCache,
    allow_fallback_bfs: bool,
) -> ServiceRollup {
    if !config.services.enabled {
        return ServiceRollup::Off;
    }
    let units = config
        .services
        .units
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>();
    let options = ResolveOptions {
        path_hints: &cache.path_hints,
        allow_fallback_bfs,
    };
    match rollup_units_with_options(tree, &units, options) {
        Ok(mut rollup) => {
            if allow_fallback_bfs {
                cache.path_hints.clear();
                for unit in &rollup.units {
                    if let Some(rel_path) = &unit.rel_path {
                        cache.path_hints.insert(unit.unit.clone(), rel_path.clone());
                    }
                }
                cache.last_search_limited = rollup.search_limited.iter().cloned().collect();
            } else {
                for unit in &rollup.units {
                    if let Some(rel_path) = &unit.rel_path {
                        cache.path_hints.insert(unit.unit.clone(), rel_path.clone());
                        cache.last_search_limited.remove(&unit.unit);
                    } else if cache.last_search_limited.contains(&unit.unit) {
                        rollup.search_limited.push(unit.unit.clone());
                    }
                }
            }
            ServiceRollup::Ready(rollup)
        }
        Err(err) => ServiceRollup::Failed(err.into()),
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FlushErrorPolicy {
    BestEffort,
    FailFastOnFatal,
}

fn is_fatal_startup_sampler_error(err: &SamplerError) -> bool {
    matches!(err, SamplerError::Ledger(_) | SamplerError::State(_))
}

#[allow(clippy::too_many_arguments)]
pub(super) fn flush_with(
    env: &FlushEnv<'_>,
    tree: &dyn CgroupTree,
    link: &mut dyn SlotOps,
    tracked: &mut Vec<Tracked>,
    pending_zero_slots: &mut BTreeSet<u32>,
    health: &mut HealthState,
    wake: CollectWake,
    rollup: RollupInput<'_>,
) -> Result<(), CollectError> {
    let mut stderr = io::stderr();
    flush_with_stderr_and_policy(
        env,
        tree,
        link,
        tracked,
        pending_zero_slots,
        health,
        wake,
        rollup,
        FlushErrorPolicy::BestEffort,
        &mut stderr,
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) fn flush_startup_with(
    env: &FlushEnv<'_>,
    tree: &dyn CgroupTree,
    link: &mut dyn SlotOps,
    tracked: &mut Vec<Tracked>,
    pending_zero_slots: &mut BTreeSet<u32>,
    health: &mut HealthState,
    wake: CollectWake,
    rollup: RollupInput<'_>,
) -> Result<(), CollectError> {
    let mut stderr = io::stderr();
    flush_with_stderr_and_policy(
        env,
        tree,
        link,
        tracked,
        pending_zero_slots,
        health,
        wake,
        rollup,
        FlushErrorPolicy::FailFastOnFatal,
        &mut stderr,
    )
}

#[cfg(test)]
#[allow(clippy::too_many_arguments)]
fn flush_with_stderr(
    env: &FlushEnv<'_>,
    tree: &dyn CgroupTree,
    link: &mut dyn SlotOps,
    tracked: &mut Vec<Tracked>,
    pending_zero_slots: &mut BTreeSet<u32>,
    health: &mut HealthState,
    wake: CollectWake,
    rollup: RollupInput<'_>,
    stderr: &mut dyn Write,
) -> Result<(), CollectError> {
    flush_with_stderr_and_policy(
        env,
        tree,
        link,
        tracked,
        pending_zero_slots,
        health,
        wake,
        rollup,
        FlushErrorPolicy::BestEffort,
        stderr,
    )
}

#[allow(clippy::too_many_arguments)]
fn flush_with_stderr_and_policy(
    env: &FlushEnv<'_>,
    tree: &dyn CgroupTree,
    link: &mut dyn SlotOps,
    tracked: &mut Vec<Tracked>,
    pending_zero_slots: &mut BTreeSet<u32>,
    health: &mut HealthState,
    wake: CollectWake,
    rollup: RollupInput<'_>,
    policy: FlushErrorPolicy,
    stderr: &mut dyn Write,
) -> Result<(), CollectError> {
    let (mut snapshot, nic_only, rollup_error) = match rollup {
        RollupInput::Resolve => {
            match observe_with(env.config, tree, link, tracked, pending_zero_slots) {
                Ok(snapshot) => (snapshot, false, None),
                Err(err) => (
                    ObservedSnapshot::empty(),
                    true,
                    Some(format!("cgroup rollup failed: {err}")),
                ),
            }
        }
        RollupInput::Prepared(ServiceRollup::Off) => (ObservedSnapshot::empty(), false, None),
        RollupInput::Prepared(ServiceRollup::Ready(rollup)) => {
            if !link.is_live() {
                (ObservedSnapshot::empty(), false, None)
            } else {
                (
                    snapshot_from_rollup(rollup, tracked, pending_zero_slots),
                    false,
                    None,
                )
            }
        }
        RollupInput::Prepared(ServiceRollup::Failed(err)) => {
            let nic_only = env.config.services.enabled && link.is_live();
            let rollup_error = nic_only.then(|| format!("cgroup rollup failed: {err}"));
            (ObservedSnapshot::empty(), nic_only, rollup_error)
        }
    };
    finish_flush(
        env,
        link,
        tracked,
        pending_zero_slots,
        health,
        wake,
        &mut snapshot,
        nic_only,
        rollup_error,
        policy,
        stderr,
    )
}

pub(super) fn fresh_health(
    clock: &dyn Clock,
    bpf: BpfHealth,
    reason: &str,
) -> Result<CollectHealth, CollectError> {
    let snap = clock
        .now()
        .map_err(|err| CollectError::new(err.to_string()))?;
    Ok(CollectHealth::new(bpf, reason, snap.wall_time.to_string()))
}

pub(super) struct HealthState {
    pub(super) current: CollectHealth,
    pub(super) pending_persist: bool,
}

impl HealthState {
    pub(super) fn new(health: CollectHealth) -> Self {
        Self {
            current: health,
            pending_persist: false,
        }
    }

    pub(super) fn persist(&mut self, data_dir: &Path) -> bool {
        let saved = persist_health(data_dir, &self.current);
        self.pending_persist = !saved;
        saved
    }

    pub(super) fn update_and_persist(&mut self, data_dir: &Path, next: CollectHealth) -> bool {
        self.current = next;
        self.pending_persist = true;
        self.persist(data_dir)
    }
}

pub(super) fn persist_health(data_dir: &Path, health: &CollectHealth) -> bool {
    match write_health(data_dir, health) {
        Ok(()) => true,
        Err(err) => {
            let _ = writeln!(io::stderr(), "error: {err}");
            false
        }
    }
}

pub(super) struct FlushEnv<'a> {
    pub(super) config: &'a Config,
    pub(super) clock: &'a dyn Clock,
    pub(super) nic: &'a dyn CounterSource,
    pub(super) store: &'a LedgerStore,
    pub(super) quiet: bool,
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

fn apply_live_health_transition(
    health: &mut HealthState,
    next_bpf: BpfHealth,
    next_reason: String,
    stderr: &mut dyn Write,
) {
    if let Some(line) = format_health_transition(
        health.current.bpf,
        &health.current.reason,
        next_bpf,
        &next_reason,
    ) {
        let _ = writeln!(stderr, "{line}");
        health.current.bpf = next_bpf;
        health.current.reason = next_reason;
        health.pending_persist = true;
    }
}

#[derive(Clone, Copy)]
enum LiveHealthMode {
    DegradeOnly,
    RefreshOk,
    AllowRecover,
}

fn update_live_health(
    link: &dyn SlotOps,
    health: &mut HealthState,
    snapshot: &ObservedSnapshot,
    runtime_errors: &[String],
    mode: LiveHealthMode,
    stderr: &mut dyn Write,
) {
    if !link.is_live() {
        return;
    }
    if !runtime_errors.is_empty() {
        let err_summary = runtime_errors.join("; ");
        let next_reason = compose_health_reason(
            Some(&err_summary),
            &snapshot.search_limited,
            &snapshot.truncated,
            &snapshot.admit_overflow,
        );
        apply_live_health_transition(health, BpfHealth::Degraded, next_reason, stderr);
        return;
    }
    let update_ok = match mode {
        LiveHealthMode::DegradeOnly => false,
        LiveHealthMode::RefreshOk => health.current.bpf == BpfHealth::Ok,
        LiveHealthMode::AllowRecover => true,
    };
    if update_ok {
        let next_reason = compose_health_reason(
            None,
            &snapshot.search_limited,
            &snapshot.truncated,
            &snapshot.admit_overflow,
        );
        apply_live_health_transition(health, BpfHealth::Ok, next_reason, stderr);
    }
}

fn persist_pending_health(env: &FlushEnv<'_>, health: &mut HealthState) {
    if health.pending_persist {
        if let Ok(snap) = env.clock.now() {
            health.current.updated_at = snap.wall_time.to_string();
        }
        health.persist(&env.config.general.data_dir);
    }
}

#[allow(clippy::too_many_arguments)]
fn finish_flush(
    env: &FlushEnv<'_>,
    link: &mut dyn SlotOps,
    tracked: &mut Vec<Tracked>,
    pending_zero_slots: &mut BTreeSet<u32>,
    health: &mut HealthState,
    wake: CollectWake,
    snapshot: &mut ObservedSnapshot,
    nic_only: bool,
    rollup_error: Option<String>,
    policy: FlushErrorPolicy,
    stderr: &mut dyn Write,
) -> Result<(), CollectError> {
    let mut attached = link.is_live() && !nic_only;
    let mut runtime_errors = Vec::new();
    if let Some(err) = rollup_error {
        runtime_errors.push(err);
    }

    if !should_flush(attached, tracked, wake, &snapshot.observed) {
        if attached && !pending_zero_slots.is_empty() {
            let before_pending = pending_zero_slots.clone();
            let reset_slots: Vec<u32> = pending_zero_slots.iter().copied().collect();
            match quiesce_reset_slots(
                link,
                &snapshot.admitted_ids,
                &reset_slots,
                &snapshot.preserved_slots,
            ) {
                Ok(()) => {
                    if let Some(err) = zero_and_insert_slots(
                        link,
                        &snapshot.admitted_ids,
                        &reset_slots,
                        pending_zero_slots,
                    ) {
                        runtime_errors.push(err);
                    }
                    admit_recovered_tracked(
                        tracked,
                        &before_pending,
                        pending_zero_slots,
                        &snapshot.pending_candidates,
                    );
                }
                Err(err) => {
                    runtime_errors.push(err);
                }
            }
        }
        update_live_health(
            link,
            health,
            snapshot,
            &runtime_errors,
            LiveHealthMode::RefreshOk,
            stderr,
        );
        persist_pending_health(env, health);
        return Ok(());
    }

    if attached {
        match link.sums() {
            Ok(Some(totals)) => {
                apply_slot_totals(tracked, &totals);
                apply_slot_totals(&mut snapshot.observed, &totals);
            }
            Ok(None) => {
                attached = false;
            }
            Err(err) => {
                runtime_errors.push(format!("bpf sums failed: {err}"));
                attached = false;
            }
        }
    }

    let step = match plan(attached, tracked, wake, &snapshot.observed) {
        Ok(step) => step,
        Err(err) => {
            let _ = writeln!(stderr, "error: {err}");
            update_live_health(
                link,
                health,
                snapshot,
                &runtime_errors,
                LiveHealthMode::DegradeOnly,
                stderr,
            );
            persist_pending_health(env, health);
            return Ok(());
        }
    };
    if !step.flush {
        update_live_health(
            link,
            health,
            snapshot,
            &runtime_errors,
            LiveHealthMode::RefreshOk,
            stderr,
        );
        persist_pending_health(env, health);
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
        match quiesce_reset_slots(
            link,
            &snapshot.admitted_ids,
            &reset_slots,
            &snapshot.preserved_slots,
        ) {
            Ok(()) => {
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
                        runtime_errors.push(format!("bpf sums failed: {err}"));
                    }
                }
            }
            Err(err) => {
                runtime_errors.push(err);
                quiesce_failed = true;
            }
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
                } else if pre_quiesced {
                    if let Some(err) = zero_and_insert_slots(
                        link,
                        &snapshot.admitted_ids,
                        &reset_slots,
                        pending_zero_slots,
                    ) {
                        runtime_errors.push(err);
                    }
                } else {
                    match quiesce_reset_slots(
                        link,
                        &snapshot.admitted_ids,
                        &reset_slots,
                        &snapshot.preserved_slots,
                    ) {
                        Ok(()) => {
                            if let Some(err) = zero_and_insert_slots(
                                link,
                                &snapshot.admitted_ids,
                                &reset_slots,
                                pending_zero_slots,
                            ) {
                                runtime_errors.push(err);
                            }
                        }
                        Err(err) => {
                            runtime_errors.push(err);
                            pending_zero_slots.extend(&reset_slots);
                        }
                    }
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
            let mode = if attached && pending_zero_slots.is_empty() {
                LiveHealthMode::AllowRecover
            } else {
                LiveHealthMode::RefreshOk
            };
            update_live_health(link, health, snapshot, &runtime_errors, mode, stderr);
            let snap = outcome.sampled_at.to_string();
            if health.pending_persist || !health_path(&env.config.general.data_dir).exists() {
                health.current.updated_at = snap.clone();
                health.persist(&env.config.general.data_dir);
            }
            if !env.quiet {
                let _ = writeln!(io::stdout(), "collected {snap}");
            }
        }
        Err(err) => {
            if policy == FlushErrorPolicy::FailFastOnFatal && is_fatal_startup_sampler_error(&err) {
                return Err(CollectError::new(err.to_string()));
            }
            let _ = writeln!(stderr, "error: {err}");
            update_live_health(
                link,
                health,
                snapshot,
                &runtime_errors,
                LiveHealthMode::DegradeOnly,
                stderr,
            );
            persist_pending_health(env, health);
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
) -> Result<(), String> {
    if let Err(err) = link.remove_stale_ids(admitted_ids, reset_slots, preserve_slots) {
        return Err(format!("bpf map remove failed: {err}"));
    }
    if !reset_slots.is_empty() {
        if let Err(err) = link.wait_rcu_grace_period() {
            return Err(format!("bpf rcu wait failed: {err}"));
        }
    }
    Ok(())
}

/// Zero all quiesced reset slots, track any failed resets in `pending_zero_slots`, and admit
/// active IDs only for slots not blocked on a pending reset.
fn zero_and_insert_slots(
    link: &mut dyn SlotOps,
    admitted_ids: &[(u64, u32)],
    reset_slots: &[u32],
    pending_zero_slots: &mut BTreeSet<u32>,
) -> Option<String> {
    let mut errors = Vec::new();
    for &slot in reset_slots {
        match link.zero_slot(slot) {
            Ok(()) => {
                pending_zero_slots.remove(&slot);
            }
            Err(err) => {
                errors.push(format!("bpf zero slot {slot} failed: {err}"));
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
        errors.push(format!("bpf map insert failed: {err}"));
    }
    if errors.is_empty() {
        None
    } else {
        Some(errors.join("; "))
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
    Ok(snapshot_from_rollup(&rollup, tracked, pending_zero_slots))
}

pub(super) fn snapshot_from_rollup(
    rollup: &CgroupRollup,
    tracked: &[Tracked],
    pending_zero_slots: &BTreeSet<u32>,
) -> ObservedSnapshot {
    let admitted = admit_ids(rollup, netledger_bpf_abi::CGROUP_MAP_CAP as usize);
    let search_limited = rollup.search_limited.clone();
    let truncated = rollup.truncated.clone();
    let mut observed = Vec::new();
    let mut preserved_slots = Vec::new();
    let mut pending_candidates = Vec::new();
    for unit in &rollup.units {
        let slot = u32::from(unit.slot);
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
                    rx_bytes: 0,
                    tx_bytes: 0,
                },
            });
            continue;
        }
        // When fallback search hit the node budget, the unit may still be running. Keep any
        // already-tracked generation and its CGROUP_SLOTS intact so counters are not reset.
        if search_limited.iter().any(|limited| limited == &unit.unit) {
            if let Some(prev) = tracked.iter().find(|item| item.state.unit == unit.unit) {
                preserved_slots.push(slot);
                observed.push(Tracked {
                    slot,
                    state: UnitSlot {
                        unit: unit.unit.clone(),
                        generation_id: prev.state.generation_id,
                        rx_bytes: 0,
                        tx_bytes: 0,
                    },
                });
            }
        }
    }
    ObservedSnapshot {
        observed,
        admitted_ids: admitted.ids,
        search_limited,
        truncated,
        admit_overflow: admitted.overflow,
        preserved_slots,
        pending_candidates,
    }
}

#[cfg(test)]
mod tests {
    use super::super::step::read_health;
    use super::super::test_util::{SliceSource, TestClock, enabled_config, nic};
    use super::*;
    use crate::source::EntityKey;
    use crate::test_support::temp_dir;
    use netledger_bpf_abi::SlotCounters;
    use std::cell::RefCell;
    use std::fs;

    #[test]
    fn persist_health_keeps_running_when_the_data_dir_is_not_a_directory() {
        let dir = temp_dir("health-block");
        fs::create_dir_all(&dir).unwrap();
        let blocker = dir.join("not-a-dir");
        fs::write(&blocker, b"x").unwrap();
        let health = CollectHealth::new(BpfHealth::Degraded, "busy", "2026-12-04T00:00:00Z");
        assert!(!persist_health(&blocker, &health));
        assert!(read_health(&blocker).is_err());
        let _ = fs::remove_dir_all(&dir);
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
        fail_sums: bool,
        fail_remove: bool,
        fail_rcu: bool,
        fail_zero: bool,
        fail_insert: bool,
        inflight_on_rcu: Option<(usize, u64, u64)>,
    }

    impl MockSlotOps {
        fn new() -> Self {
            Self {
                totals: [SlotCounters::default(); 32],
                ops: RefCell::new(Vec::new()),
                fail_sums: false,
                fail_remove: false,
                fail_rcu: false,
                fail_zero: false,
                fail_insert: false,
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
            if self.fail_sums {
                return Err("injected sums failure".to_string());
            }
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
            if self.fail_rcu {
                return Err("injected rcu wait failure".to_string());
            }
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
            if self.fail_insert {
                return Err("injected insert failure".to_string());
            }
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
        let mut health = HealthState::new(CollectHealth::new(
            BpfHealth::Ok,
            "",
            "2026-12-04T00:00:00Z",
        ));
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
        let mut health = HealthState::new(CollectHealth::new(
            BpfHealth::Ok,
            "",
            "2026-12-04T00:00:00Z",
        ));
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
        let mut health = HealthState::new(CollectHealth::new(
            BpfHealth::Ok,
            "",
            "2026-12-04T00:00:00Z",
        ));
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
        let mut health = HealthState::new(CollectHealth::new(
            BpfHealth::Ok,
            "",
            "2026-12-04T00:00:00Z",
        ));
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
    fn unchanged_consecutive_flushes_do_not_rewrite_collect_health() {
        use std::os::unix::fs::MetadataExt;

        let dir = temp_dir("health-unchanged-skip");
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
        let mut health = HealthState::new(CollectHealth::new(
            BpfHealth::Ok,
            "",
            "2026-12-04T00:00:00Z",
        ));
        let mut tracked = Vec::new();
        let mut pending = BTreeSet::new();
        let mut ops = MockSlotOps::new();

        let mut tree = crate::cgroup::MemoryCgroupTree::default();
        tree.insert("system.slice/edge-proxy.service", 10).unwrap();
        tree.insert("system.slice/app.service", 20).unwrap();

        // First tick creates collect-health.json because it does not exist yet.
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
        let path = health_path(&dir);
        let meta_first = fs::metadata(&path).unwrap();
        assert_eq!(
            read_health(&dir).unwrap().updated_at,
            "2026-12-04T00:00:00Z"
        );
        assert_eq!(store.read_current().unwrap().unwrap().seq, 1);

        // Second and third unchanged ticks advance ledger seq without rewriting collect-health.json.
        for (idx, (wall, boot_secs)) in [
            ("2026-12-04T00:01:00Z", 1_060),
            ("2026-12-04T00:02:00Z", 1_120),
        ]
        .into_iter()
        .enumerate()
        {
            clock.set(wall, boot_secs);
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
            let meta_after = fs::metadata(&path).unwrap();
            assert_eq!(meta_after.ino(), meta_first.ino());
            assert_eq!(
                meta_after.modified().unwrap(),
                meta_first.modified().unwrap()
            );
            assert_eq!(health.current.updated_at, "2026-12-04T00:00:00Z");
            assert_eq!(
                read_health(&dir).unwrap().updated_at,
                "2026-12-04T00:00:00Z"
            );
            assert_eq!(
                store.read_current().unwrap().unwrap().seq,
                u64::try_from(idx + 2).unwrap()
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_health_file_or_reason_change_rewrites_collect_health() {
        let dir = temp_dir("health-rewrite-triggers");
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
        let mut health = HealthState::new(CollectHealth::new(
            BpfHealth::Ok,
            "",
            "2026-12-04T00:00:00Z",
        ));
        let mut tracked = Vec::new();
        let mut pending = BTreeSet::new();
        let mut ops = MockSlotOps::new();

        let mut normal = crate::cgroup::MemoryCgroupTree::default();
        normal
            .insert("system.slice/edge-proxy.service", 10)
            .unwrap();
        normal.insert("system.slice/app.service", 20).unwrap();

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
        let path = health_path(&dir);
        assert!(path.exists());

        // Removing collect-health.json triggers recreation on the next flush even when unchanged.
        fs::remove_file(&path).unwrap();
        assert!(!path.exists());
        clock.set("2026-12-04T00:01:00Z", 1_060);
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
        let recreated = read_health(&dir).unwrap();
        assert_eq!(recreated.bpf, BpfHealth::Ok);
        assert!(recreated.reason.is_empty());
        assert_eq!(recreated.updated_at, "2026-12-04T00:01:00Z");

        // Changing health.reason triggers an atomic rewrite with the new reason and timestamp.
        let mut crowded = crate::cgroup::MemoryCgroupTree::default();
        for i in 0..1_100 {
            crowded
                .insert(&format!("n{i:04}"), u64::try_from(i).unwrap() + 100)
                .unwrap();
        }
        crowded
            .insert("system.slice/edge-proxy.service", 10)
            .unwrap();
        clock.set("2026-12-04T00:02:00Z", 1_120);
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
        let degraded_reason = read_health(&dir).unwrap();
        assert_eq!(degraded_reason.bpf, BpfHealth::Ok);
        assert!(degraded_reason.reason.contains("app.service"));
        assert_eq!(degraded_reason.updated_at, "2026-12-04T00:02:00Z");

        // Clearing health.reason also triggers a rewrite on the next flush.
        clock.set("2026-12-04T00:03:00Z", 1_180);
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
        let recovered = read_health(&dir).unwrap();
        assert_eq!(recovered.bpf, BpfHealth::Ok);
        assert!(recovered.reason.is_empty());
        assert_eq!(recovered.updated_at, "2026-12-04T00:03:00Z");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn failed_health_persist_retries_and_heals_stale_file_on_next_flush() {
        use std::os::unix::fs::MetadataExt;

        let dir = temp_dir("health-stale-recovery");
        let blocker_root = temp_dir("health-stale-blocker");
        fs::create_dir_all(&blocker_root).unwrap();
        let blocker = blocker_root.join("not-a-dir");
        fs::write(&blocker, b"x").unwrap();

        let cfg = enabled_config(&dir);
        let failing_cfg = enabled_config(&blocker);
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
        let failing_env = FlushEnv {
            config: &failing_cfg,
            clock: &clock,
            nic: &nic_src,
            store: &store,
            quiet: true,
        };
        let mut tracked = Vec::new();
        let mut pending = BTreeSet::new();
        let mut ops = MockSlotOps::new();

        let mut normal = crate::cgroup::MemoryCgroupTree::default();
        normal
            .insert("system.slice/edge-proxy.service", 10)
            .unwrap();
        normal.insert("system.slice/app.service", 20).unwrap();

        let mut crowded = crate::cgroup::MemoryCgroupTree::default();
        for i in 0..1_100 {
            crowded
                .insert(&format!("n{i:04}"), u64::try_from(i).unwrap() + 100)
                .unwrap();
        }
        crowded
            .insert("system.slice/edge-proxy.service", 10)
            .unwrap();

        // 1. Seed a stale `degraded` collect-health.json on disk, then transition to `ok`
        //    while persistence fails (simulating a transient write error such as ENOSPC).
        let mut health = HealthState::new(CollectHealth::new(
            BpfHealth::Degraded,
            "primary interface changed",
            "2026-12-04T00:00:00Z",
        ));
        assert!(health.persist(&dir));
        assert!(!health.pending_persist);
        assert_eq!(read_health(&dir).unwrap().bpf, BpfHealth::Degraded);

        assert!(!health.update_and_persist(
            &blocker,
            CollectHealth::new(BpfHealth::Ok, "", "2026-12-04T00:00:30Z"),
        ));
        assert!(health.pending_persist);
        assert_eq!(read_health(&dir).unwrap().bpf, BpfHealth::Degraded);

        // Next flush has no new transition and the stale file still exists, yet sticky
        // `pending_persist` retries and self-heals collect-health.json to `ok`.
        clock.set("2026-12-04T00:01:00Z", 1_060);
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
        assert!(!health.pending_persist);
        let healed = read_health(&dir).unwrap();
        assert_eq!(healed.bpf, BpfHealth::Ok);
        assert!(healed.reason.is_empty());
        assert_eq!(healed.updated_at, "2026-12-04T00:01:00Z");

        // 2. Persist a search-limited reason, then clear it during a tick whose health write fails.
        clock.set("2026-12-04T00:02:00Z", 1_120);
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
        assert!(!health.pending_persist);
        assert!(read_health(&dir).unwrap().reason.contains("app.service"));

        clock.set("2026-12-04T00:03:00Z", 1_180);
        flush_best_effort_with(
            &failing_env,
            &normal,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
        )
        .unwrap();
        assert!(health.current.reason.is_empty());
        assert!(health.pending_persist);
        assert!(read_health(&dir).unwrap().reason.contains("app.service"));

        // Following unchanged tick with writable data_dir heals the stale reason on disk.
        clock.set("2026-12-04T00:04:00Z", 1_240);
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
        assert!(!health.pending_persist);
        let healed_reason = read_health(&dir).unwrap();
        assert_eq!(healed_reason.bpf, BpfHealth::Ok);
        assert!(healed_reason.reason.is_empty());
        assert_eq!(healed_reason.updated_at, "2026-12-04T00:04:00Z");

        // Once healed, subsequent unchanged flushes skip rewriting again.
        let path = health_path(&dir);
        let meta_healed = fs::metadata(&path).unwrap();
        clock.set("2026-12-04T00:05:00Z", 1_300);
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
        assert_eq!(fs::metadata(&path).unwrap().ino(), meta_healed.ino());
        assert_eq!(
            read_health(&dir).unwrap().updated_at,
            "2026-12-04T00:04:00Z"
        );

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&blocker_root);
    }

    #[test]
    fn steady_state_rescans_skip_sums_until_flush_tick() {
        let dir = temp_dir("steady-state-rescans");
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
        let mut health = HealthState::new(CollectHealth::new(
            BpfHealth::Ok,
            "",
            "2026-12-04T00:00:00Z",
        ));
        let mut tracked = Vec::new();
        let mut pending = BTreeSet::new();
        let mut ops = MockSlotOps::new();
        ops.totals[0] = SlotCounters { rx: 100, tx: 10 };
        ops.totals[1] = SlotCounters { rx: 200, tx: 20 };

        let mut tree = crate::cgroup::MemoryCgroupTree::default();
        tree.insert("system.slice/edge-proxy.service", 10).unwrap();
        tree.insert("system.slice/app.service", 20).unwrap();

        // Establish baseline on initial tick.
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

        // Simulate 11 steady-state 5-second rescans followed by 1 60-second tick.
        ops.totals[0] = SlotCounters { rx: 150, tx: 25 };
        ops.totals[1] = SlotCounters { rx: 260, tx: 40 };
        for i in 1..=11u64 {
            clock.set(&format!("2026-12-04T00:00:{:02}Z", i * 5), 1_000 + i * 5);
            flush_best_effort_with(
                &env,
                &tree,
                &mut ops,
                &mut tracked,
                &mut pending,
                &mut health,
                CollectWake::Rescan,
            )
            .unwrap();
        }
        assert!(
            ops.take_ops().is_empty(),
            "steady-state rescans must perform zero BPF counter reads"
        );

        clock.set("2026-12-04T00:01:00Z", 1_060);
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
        let tick_ops = ops.take_ops();
        let sums_calls = tick_ops
            .iter()
            .filter(|op| matches!(op, SlotOpRecord::Sums))
            .count();
        assert_eq!(sums_calls, 1);

        let d = jiff::civil::Date::constant(2026, 12, 4);
        let range = store.read_range(d, d).unwrap();
        assert_eq!(
            range[&d].services["edge-proxy.service"],
            crate::source::TrafficBytes::new(50, 15)
        );
        assert_eq!(
            range[&d].services["app.service"],
            crate::source::TrafficBytes::new(60, 20)
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sums_error_skips_rescan_flush_and_falls_back_to_nic_only_on_tick() {
        let dir = temp_dir("sums-error-fallback");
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
        let mut health = HealthState::new(CollectHealth::new(
            BpfHealth::Ok,
            "",
            "2026-12-04T00:00:00Z",
        ));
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
        assert_eq!(store.read_current().unwrap().unwrap().seq, 1);

        // On Rescan with a generation change, a `sums` failure must not flush or mutate slots.
        ops.fail_sums = true;
        let mut restarted = crate::cgroup::MemoryCgroupTree::default();
        restarted
            .insert("system.slice/edge-proxy.service", 11)
            .unwrap();
        clock.set("2026-12-04T00:00:30Z", 1_030);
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
        assert_eq!(ops.take_ops(), vec![SlotOpRecord::Sums]);
        assert_eq!(store.read_current().unwrap().unwrap().seq, 1);
        assert_eq!(tracked.len(), 1);
        assert_eq!(tracked[0].state.generation_id, 10);
        assert!(pending.is_empty());

        // On Tick, a `sums` failure must fall back to flushing NIC counters only.
        let nic_next = SliceSource(vec![nic("eth0", 1_500, 2_250)]);
        let env_next = FlushEnv {
            config: &cfg,
            clock: &clock,
            nic: &nic_next,
            store: &store,
            quiet: true,
        };
        clock.set("2026-12-04T00:01:00Z", 1_060);
        flush_best_effort_with(
            &env_next,
            &restarted,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
        )
        .unwrap();
        assert_eq!(ops.take_ops(), vec![SlotOpRecord::Sums]);
        let state = store.read_current().unwrap().unwrap();
        assert_eq!(state.seq, 2);
        assert!(state.cursors.services["edge-proxy.service"].missing);
        assert_eq!(tracked.len(), 1);
        assert_eq!(tracked[0].state.generation_id, 10);
        let d = jiff::civil::Date::constant(2026, 12, 4);
        let range = store.read_range(d, d).unwrap();
        assert_eq!(
            range[&d].interfaces["eth0"],
            crate::source::TrafficBytes::new(500, 250)
        );

        let _ = fs::remove_dir_all(&dir);
    }

    fn service(unit: &str, rx: u64, tx: u64, generation: u64) -> RawCounterSample {
        RawCounterSample {
            entity: EntityKey::Service(unit.to_string()),
            rx_bytes: rx,
            tx_bytes: tx,
            generation_id: generation,
        }
    }

    #[test]
    fn truncation_and_map_cap_overflow_populate_reason_persist_once_and_clear_on_recovery() {
        use std::os::unix::fs::MetadataExt;

        let dir = temp_dir("trunc-and-cap-overflow");
        let cfg = Config::from_toml_str(&format!(
            r#"
            [general]
            data_dir = "{}"
            timezone = "UTC"

            [[interfaces]]
            name = "eth0"
            primary = true

            [services]
            enabled = true
            units = ["s0.service", "s1.service", "s2.service", "s3.service", "s4.service"]
            "#,
            dir.display()
        ))
        .unwrap();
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
        let mut health = HealthState::new(CollectHealth::new(
            BpfHealth::Ok,
            "",
            "2026-12-04T00:00:00Z",
        ));
        let mut tracked = Vec::new();
        let mut pending = BTreeSet::new();
        let mut ops = MockSlotOps::new();

        // Build a tree where s0 exceeds MAX_IDS_PER_UNIT (64 -> 5 dropped by truncation) and
        // total admitted ids across s0..=s4 exceed CGROUP_MAP_CAP (5 * 60 + 4 = 304 > 256).
        let mut crowded = crate::cgroup::MemoryCgroupTree::default();
        for u in 0..5u64 {
            let unit = format!("s{u}.service");
            let base = (u + 1) * 10_000;
            crowded
                .insert(&format!("system.slice/{unit}"), base)
                .unwrap();
            let children = if u == 0 { 68 } else { 59 };
            for c in 1..=children {
                crowded
                    .insert(&format!("system.slice/{unit}/c{c:03}"), base + c)
                    .unwrap();
            }
        }

        // Tick 1: both truncation and CGROUP_MAP_CAP overflow enter CollectHealth.reason and emit
        // exactly one edge-triggered stderr warning line.
        let mut log = Vec::new();
        flush_with_stderr(
            &env,
            &crowded,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Resolve,
            &mut log,
        )
        .unwrap();
        let path = health_path(&dir);
        let saved = read_health(&dir).unwrap();
        assert_eq!(saved.schema_version, 1);
        assert_eq!(saved.bpf, BpfHealth::Ok);
        assert!(
            saved
                .reason
                .contains("cgroup ids truncated (5 dropped): s0.service (5)")
        );
        assert!(
            saved
                .reason
                .contains("cgroup map cap (256) exceeded (48 dropped): s4.service")
        );
        assert!(!saved.reason.contains('\n'));
        assert!(saved.reason.chars().count() <= MAX_HEALTH_REASON_LEN);
        let log_text = String::from_utf8(log).unwrap();
        assert_eq!(log_text.lines().count(), 1);
        assert!(log_text.starts_with("warning: "));

        // Tick 2 (unchanged): advances ledger seq, emits zero stderr lines, and does NOT rewrite
        // collect-health.json.
        let meta_first = fs::metadata(&path).unwrap();
        clock.set("2026-12-04T00:01:00Z", 1_060);
        let mut log2 = Vec::new();
        flush_with_stderr(
            &env,
            &crowded,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Resolve,
            &mut log2,
        )
        .unwrap();
        let meta_second = fs::metadata(&path).unwrap();
        assert_eq!(meta_second.ino(), meta_first.ino());
        assert_eq!(
            meta_second.modified().unwrap(),
            meta_first.modified().unwrap()
        );
        assert!(log2.is_empty());
        assert_eq!(store.read_current().unwrap().unwrap().seq, 2);

        // Tick 3 (recovered): normal tree clears reason, rewrites collect-health.json once, and
        // emits one edge-triggered clear line.
        let mut normal = crate::cgroup::MemoryCgroupTree::default();
        for u in 0..5u64 {
            normal
                .insert(&format!("system.slice/s{u}.service"), (u + 1) * 10_000)
                .unwrap();
        }
        clock.set("2026-12-04T00:02:00Z", 1_120);
        let mut log3 = Vec::new();
        flush_with_stderr(
            &env,
            &normal,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Resolve,
            &mut log3,
        )
        .unwrap();
        let cleared = read_health(&dir).unwrap();
        assert_eq!(cleared.bpf, BpfHealth::Ok);
        assert!(cleared.reason.is_empty());
        let log3_text = String::from_utf8(log3).unwrap();
        assert_eq!(log3_text.trim(), "info: cgroup attribution limits cleared");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn runtime_rollup_sums_quiesce_and_insert_errors_degrade_and_recover_on_clean_tick() {
        use std::os::unix::fs::MetadataExt;

        let dir = temp_dir("runtime-degrade-recover");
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
        let mut health = HealthState::new(CollectHealth::new(
            BpfHealth::Ok,
            "",
            "2026-12-04T00:00:00Z",
        ));
        let mut tracked = Vec::new();
        let mut pending = BTreeSet::new();
        let mut ops = MockSlotOps::new();

        let mut tree = crate::cgroup::MemoryCgroupTree::default();
        tree.insert("system.slice/edge-proxy.service", 10).unwrap();

        // Baseline clean tick.
        let mut log = Vec::new();
        flush_with_stderr(
            &env,
            &tree,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Resolve,
            &mut log,
        )
        .unwrap();
        assert_eq!(read_health(&dir).unwrap().bpf, BpfHealth::Ok);
        assert!(log.is_empty());

        // 1. ServiceRollup::Failed degrades bpf, steady repeat writes nothing, clean tick recovers.
        let failed_rollup = ServiceRollup::Failed(CollectError::new("cgroup walk failed"));
        clock.set("2026-12-04T00:01:00Z", 1_060);
        log.clear();
        flush_with_stderr(
            &env,
            &tree,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Prepared(&failed_rollup),
            &mut log,
        )
        .unwrap();
        let degraded = read_health(&dir).unwrap();
        assert_eq!(degraded.bpf, BpfHealth::Degraded);
        assert!(
            degraded
                .reason
                .contains("cgroup rollup failed: cgroup walk failed")
        );
        assert_eq!(String::from_utf8_lossy(&log).lines().count(), 1);

        let meta_degraded = fs::metadata(health_path(&dir)).unwrap();
        clock.set("2026-12-04T00:02:00Z", 1_120);
        log.clear();
        flush_with_stderr(
            &env,
            &tree,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Prepared(&failed_rollup),
            &mut log,
        )
        .unwrap();
        assert_eq!(
            fs::metadata(health_path(&dir)).unwrap().ino(),
            meta_degraded.ino()
        );
        assert!(log.is_empty());

        clock.set("2026-12-04T00:03:00Z", 1_180);
        log.clear();
        flush_with_stderr(
            &env,
            &tree,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Resolve,
            &mut log,
        )
        .unwrap();
        let recovered = read_health(&dir).unwrap();
        assert_eq!(recovered.bpf, BpfHealth::Ok);
        assert!(recovered.reason.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&log).trim(),
            "info: service attribution recovered"
        );

        // 2. link.sums() error degrades bpf and recovers on the next clean tick.
        ops.fail_sums = true;
        clock.set("2026-12-04T00:04:00Z", 1_240);
        log.clear();
        flush_with_stderr(
            &env,
            &tree,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Resolve,
            &mut log,
        )
        .unwrap();
        let sums_err = read_health(&dir).unwrap();
        assert_eq!(sums_err.bpf, BpfHealth::Degraded);
        assert!(
            sums_err
                .reason
                .contains("bpf sums failed: injected sums failure")
        );
        assert_eq!(String::from_utf8_lossy(&log).lines().count(), 1);

        ops.fail_sums = false;
        clock.set("2026-12-04T00:05:00Z", 1_300);
        log.clear();
        flush_with_stderr(
            &env,
            &tree,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Resolve,
            &mut log,
        )
        .unwrap();
        assert_eq!(read_health(&dir).unwrap().bpf, BpfHealth::Ok);
        assert!(read_health(&dir).unwrap().reason.is_empty());

        // 3. quiesce_reset_slots (remove_stale_ids + wait_rcu_grace_period) errors degrade & recover.
        ops.fail_remove = true;
        clock.set("2026-12-04T00:06:00Z", 1_360);
        flush_with_stderr(
            &env,
            &tree,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Resolve,
            &mut log,
        )
        .unwrap();
        assert_eq!(read_health(&dir).unwrap().bpf, BpfHealth::Degraded);
        assert!(
            read_health(&dir)
                .unwrap()
                .reason
                .contains("bpf map remove failed")
        );

        ops.fail_remove = false;
        ops.fail_rcu = true;
        let mut restarted = crate::cgroup::MemoryCgroupTree::default();
        restarted
            .insert("system.slice/edge-proxy.service", 11)
            .unwrap();
        clock.set("2026-12-04T00:07:00Z", 1_420);
        flush_with_stderr(
            &env,
            &restarted,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Resolve,
            &mut log,
        )
        .unwrap();
        assert_eq!(read_health(&dir).unwrap().bpf, BpfHealth::Degraded);
        assert!(
            read_health(&dir)
                .unwrap()
                .reason
                .contains("bpf rcu wait failed")
        );

        // 4. zero_and_insert_slots (zero_slot + insert_ids) errors degrade & recover on clean tick.
        ops.fail_rcu = false;
        ops.fail_zero = true;
        clock.set("2026-12-04T00:08:00Z", 1_480);
        flush_with_stderr(
            &env,
            &restarted,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Resolve,
            &mut log,
        )
        .unwrap();
        assert_eq!(read_health(&dir).unwrap().bpf, BpfHealth::Degraded);
        assert!(
            read_health(&dir)
                .unwrap()
                .reason
                .contains("bpf zero slot 0 failed")
        );

        ops.fail_zero = false;
        ops.fail_insert = true;
        clock.set("2026-12-04T00:09:00Z", 1_540);
        flush_with_stderr(
            &env,
            &restarted,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Resolve,
            &mut log,
        )
        .unwrap();
        assert_eq!(read_health(&dir).unwrap().bpf, BpfHealth::Degraded);
        assert!(
            read_health(&dir)
                .unwrap()
                .reason
                .contains("bpf map insert failed")
        );

        ops.fail_insert = false;
        clock.set("2026-12-04T00:10:00Z", 1_600);
        log.clear();
        flush_with_stderr(
            &env,
            &restarted,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Resolve,
            &mut log,
        )
        .unwrap();
        let final_health = read_health(&dir).unwrap();
        assert_eq!(final_health.bpf, BpfHealth::Ok);
        assert!(final_health.reason.is_empty());
        assert_eq!(
            String::from_utf8_lossy(&log).trim(),
            "info: service attribution recovered"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn compose_health_reason_is_deterministic_single_line_and_bounded() {
        let mut truncated = BTreeMap::new();
        for i in 0..5 {
            truncated.insert(
                format!("very-long-service-unit-name-{i}.service"),
                Truncation {
                    dropped: u64::try_from(i + 1).unwrap(),
                },
            );
        }
        let overflow = AdmitOverflow {
            dropped: 42,
            units: vec![
                "alpha.service".to_string(),
                "beta.service".to_string(),
                "gamma.service".to_string(),
                "delta.service".to_string(),
            ],
            more_units: 2,
        };
        let search_limited = vec![
            "s1.service".to_string(),
            "s2.service".to_string(),
            "s3.service".to_string(),
            "s4.service".to_string(),
        ];
        let reason = compose_health_reason(
            Some("bpf sums failed:\n\tpermission denied"),
            &search_limited,
            &truncated,
            &overflow,
        );
        assert!(!reason.contains('\n'));
        assert!(!reason.contains('\t'));
        assert!(reason.chars().count() <= MAX_HEALTH_REASON_LEN);
        assert!(reason.starts_with("bpf sums failed: permission denied; cgroup search limit"));
        assert!(reason.ends_with("..."));
    }

    #[test]
    fn format_health_transition_handles_empty_degraded_reason_without_trailing_colon() {
        assert_eq!(
            format_health_transition(BpfHealth::Ok, "", BpfHealth::Degraded, ""),
            Some("warning: service attribution degraded".to_string())
        );
        assert_eq!(
            format_health_transition(BpfHealth::Ok, "", BpfHealth::Degraded, "bpf sums failed"),
            Some("warning: service attribution degraded: bpf sums failed".to_string())
        );
        assert_eq!(
            format_health_transition(BpfHealth::Degraded, "", BpfHealth::Degraded, ""),
            None
        );
    }

    struct CountingCgroupTree<'a> {
        inner: &'a dyn CgroupTree,
        child_names_paths: RefCell<Vec<String>>,
    }

    impl<'a> CountingCgroupTree<'a> {
        fn new(inner: &'a dyn CgroupTree) -> Self {
            Self {
                inner,
                child_names_paths: RefCell::new(Vec::new()),
            }
        }

        fn child_names_calls(&self) -> usize {
            self.child_names_paths.borrow().len()
        }

        fn reset(&self) {
            self.child_names_paths.borrow_mut().clear();
        }
    }

    impl CgroupTree for CountingCgroupTree<'_> {
        fn cgroup_id(&self, rel_path: &str) -> Option<u64> {
            self.inner.cgroup_id(rel_path)
        }

        fn child_names(&self, rel_path: &str, limit: usize) -> crate::cgroup::ChildNames {
            self.child_names_paths
                .borrow_mut()
                .push(rel_path.to_string());
            self.inner.child_names(rel_path, limit)
        }
    }

    #[test]
    fn scan_cache_preserves_search_limited_and_slots_across_fast_and_full_scans() {
        let dir = temp_dir("cache-search-limited");
        let cfg = enabled_config(&dir);
        let clock = TestClock::new("2026-12-04T00:00:00Z", 1_000);
        let store = LedgerStore::new(&dir);
        let nic_src = SliceSource(vec![nic("eth0", 1_000, 500)]);
        let env = FlushEnv {
            config: &cfg,
            clock: &clock,
            nic: &nic_src,
            store: &store,
            quiet: true,
        };

        let mut crowded = crate::cgroup::MemoryCgroupTree::default();
        crowded
            .insert("system.slice/edge-proxy.service", 10)
            .unwrap();
        for i in 0..1_200 {
            crowded
                .insert(
                    &format!("wide.slice/noise-{i:04}"),
                    10_000 + u64::try_from(i).unwrap(),
                )
                .unwrap();
        }

        let mut ops = MockSlotOps::new();
        let mut tracked = vec![Tracked {
            slot: 1,
            state: UnitSlot {
                unit: "app.service".to_string(),
                generation_id: 99,
                rx_bytes: 0,
                tx_bytes: 0,
            },
        }];
        let mut pending = BTreeSet::new();
        let mut health = HealthState::new(fresh_health(&clock, BpfHealth::Ok, "").unwrap());
        let mut cache = CgroupScanCache::default();
        let mut log = Vec::new();

        // Full scan (60s tick) hits MAX_RESOLVE_NODES for app.service.
        let full = load_service_rollup_with_cache(&cfg, &crowded, &mut cache, true);
        let ServiceRollup::Ready(ref rollup) = full else {
            panic!("expected ready rollup");
        };
        assert_eq!(rollup.search_limited, vec!["app.service".to_string()]);
        flush_with_stderr(
            &env,
            &crowded,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Prepared(&full),
            &mut log,
        )
        .unwrap();
        assert_eq!(health.current.bpf, BpfHealth::Ok);
        assert!(
            health
                .current
                .reason
                .contains("cgroup search limit reached for: app.service")
        );
        assert!(
            tracked
                .iter()
                .any(|item| item.state.unit == "app.service" && item.state.generation_id == 99)
        );
        let ops_after_full = ops.take_ops();
        assert!(ops_after_full.iter().any(|op| {
            matches!(op, SlotOpRecord::RemoveStale(_, _, preserved) if preserved == &[1])
        }));

        // Fast scan (5s rescan) carries forward search_limited without health flapping or dropping slot 1.
        log.clear();
        let counting = CountingCgroupTree::new(&crowded);
        let fast = load_service_rollup_with_cache(&cfg, &counting, &mut cache, false);
        // Only edge-proxy.service's own leaf dir is checked by collect_subtree (no root BFS).
        assert_eq!(counting.child_names_calls(), 1);
        let ServiceRollup::Ready(ref fast_rollup) = fast else {
            panic!("expected ready rollup");
        };
        assert_eq!(fast_rollup.search_limited, vec!["app.service".to_string()]);
        let snapshot = snapshot_from_rollup(fast_rollup, &tracked, &pending);
        assert_eq!(snapshot.preserved_slots, vec![1]);

        clock.set("2026-12-04T00:00:05Z", 1_005);
        flush_with_stderr(
            &env,
            &counting,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Rescan,
            RollupInput::Prepared(&fast),
            &mut log,
        )
        .unwrap();
        assert!(
            log.is_empty(),
            "fast scan must not flap health warnings: {}",
            String::from_utf8_lossy(&log)
        );
        assert!(
            tracked
                .iter()
                .any(|item| item.state.unit == "app.service" && item.state.generation_id == 99)
        );

        // When app.service appears in system.slice, fast scan resolves it and clears search_limited.
        crowded.insert("system.slice/app.service", 101).unwrap();
        clock.set("2026-12-04T00:00:10Z", 1_010);
        let recovered = load_service_rollup_with_cache(&cfg, &crowded, &mut cache, false);
        let ServiceRollup::Ready(ref recovered_rollup) = recovered else {
            panic!("expected ready rollup");
        };
        assert!(recovered_rollup.search_limited.is_empty());
        flush_with_stderr(
            &env,
            &crowded,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Rescan,
            RollupInput::Prepared(&recovered),
            &mut log,
        )
        .unwrap();
        assert!(health.current.reason.is_empty());
        assert!(String::from_utf8_lossy(&log).contains("info: cgroup attribution limits cleared"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_cache_detects_nested_restart_stop_and_sighup_migration_without_routine_bfs() {
        let dir = temp_dir("cache-nested-lifecycle");
        let cfg = enabled_config(&dir);
        let clock = TestClock::new("2026-12-04T00:00:00Z", 1_000);
        let store = LedgerStore::new(&dir);
        let nic_src = SliceSource(vec![nic("eth0", 2_000, 1_000)]);
        let env = FlushEnv {
            config: &cfg,
            clock: &clock,
            nic: &nic_src,
            store: &store,
            quiet: true,
        };

        let mut tree = crate::cgroup::MemoryCgroupTree::default();
        // edge-proxy.service is stopped; app.service runs in a nested slice among 250 unrelated dirs.
        tree.insert("custom.slice/app.service", 50).unwrap();
        for i in 0..250 {
            tree.insert(
                &format!("noise.slice/u-{i:03}.service"),
                1_000 + u64::try_from(i).unwrap(),
            )
            .unwrap();
        }

        let mut ops = MockSlotOps::new();
        ops.totals[1] = SlotCounters { rx: 300, tx: 100 };
        let mut tracked = Vec::new();
        let mut pending = BTreeSet::new();
        let mut health = HealthState::new(fresh_health(&clock, BpfHealth::Ok, "").unwrap());
        let mut cache = CgroupScanCache::default();
        let mut log = Vec::new();

        // Startup full scan discovers custom.slice/app.service via BFS.
        let counting = CountingCgroupTree::new(&tree);
        let startup = load_service_rollup_with_cache(&cfg, &counting, &mut cache, true);
        assert!(counting.child_names_calls() > 200);
        flush_with_stderr(
            &env,
            &counting,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Prepared(&startup),
            &mut log,
        )
        .unwrap();
        assert_eq!(tracked.len(), 1);
        assert_eq!(tracked[0].state.unit, "app.service");
        assert_eq!(tracked[0].state.generation_id, 50);

        // Routine fast scan: nested unit hits cache, stopped unit does NOT trigger BFS.
        counting.reset();
        let steady = load_service_rollup_with_cache(&cfg, &counting, &mut cache, false);
        // Exactly 1 child_names call: collect_subtree on custom.slice/app.service itself.
        assert_eq!(counting.child_names_calls(), 1);
        let ServiceRollup::Ready(ref steady_rollup) = steady else {
            panic!("expected ready rollup");
        };
        assert_eq!(steady_rollup.units[1].generation_id, Some(50));

        // Nested service restarts with a new generation_id at the same path -> detected on fast scan.
        let mut restarted = crate::cgroup::MemoryCgroupTree::default();
        restarted.insert("custom.slice/app.service", 51).unwrap();
        for i in 0..250 {
            restarted
                .insert(
                    &format!("noise.slice/u-{i:03}.service"),
                    1_000 + u64::try_from(i).unwrap(),
                )
                .unwrap();
        }
        ops.totals[1] = SlotCounters { rx: 450, tx: 120 };
        clock.set("2026-12-04T00:00:05Z", 1_005);
        let counting_restarted = CountingCgroupTree::new(&restarted);
        let restart_rollup =
            load_service_rollup_with_cache(&cfg, &counting_restarted, &mut cache, false);
        assert_eq!(counting_restarted.child_names_calls(), 1);
        flush_with_stderr(
            &env,
            &counting_restarted,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Rescan,
            RollupInput::Prepared(&restart_rollup),
            &mut log,
        )
        .unwrap();
        assert_eq!(tracked[0].state.generation_id, 51);
        assert_eq!(store.read_current().unwrap().unwrap().seq, 2);

        // Nested service stops -> detected immediately on fast scan with 0 child_names calls.
        let mut stopped = crate::cgroup::MemoryCgroupTree::default();
        for i in 0..250 {
            stopped
                .insert(
                    &format!("noise.slice/u-{i:03}.service"),
                    1_000 + u64::try_from(i).unwrap(),
                )
                .unwrap();
        }
        clock.set("2026-12-04T00:00:10Z", 1_010);
        let counting_stopped = CountingCgroupTree::new(&stopped);
        let stop_rollup =
            load_service_rollup_with_cache(&cfg, &counting_stopped, &mut cache, false);
        assert_eq!(counting_stopped.child_names_calls(), 0);
        flush_with_stderr(
            &env,
            &counting_stopped,
            &mut ops,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Rescan,
            RollupInput::Prepared(&stop_rollup),
            &mut log,
        )
        .unwrap();
        assert!(tracked.is_empty());
        assert_eq!(store.read_current().unwrap().unwrap().seq, 3);

        // Service migrates to another slice; SIGHUP clears cache and full scan rediscovers it.
        let mut migrated = stopped;
        migrated.insert("other.slice/app.service", 52).unwrap();
        cache.clear();
        let reloaded = load_service_rollup_with_cache(&cfg, &migrated, &mut cache, true);
        let ServiceRollup::Ready(ref reloaded_rollup) = reloaded else {
            panic!("expected ready rollup");
        };
        assert_eq!(
            reloaded_rollup.units[1].rel_path.as_deref(),
            Some("other.slice/app.service")
        );
        assert_eq!(reloaded_rollup.units[1].generation_id, Some(52));

        // Subsequent fast scan hits the newly cached migrated path without BFS.
        let counting_migrated = CountingCgroupTree::new(&migrated);
        let after_reload =
            load_service_rollup_with_cache(&cfg, &counting_migrated, &mut cache, false);
        assert_eq!(counting_migrated.child_names_calls(), 1);
        let ServiceRollup::Ready(ref after_rollup) = after_reload else {
            panic!("expected ready rollup");
        };
        assert_eq!(after_rollup.units[1].generation_id, Some(52));

        let _ = fs::remove_dir_all(&dir);
    }

    fn disabled_config(dir: &Path) -> Config {
        Config::from_toml_str(&format!(
            r#"
            [general]
            data_dir = "{}"
            timezone = "UTC"

            [[interfaces]]
            name = "eth0"
            primary = true
            "#,
            dir.display()
        ))
        .unwrap()
    }

    struct FailingSource(&'static str);

    impl CounterSource for FailingSource {
        fn read_counters(&self) -> Result<Vec<RawCounterSample>, crate::source::SourceError> {
            Err(crate::source::SourceError::new(self.0))
        }
    }

    #[test]
    fn startup_baseline_off_mode_writes_initial_cursor_and_first_tick_counts_first_minute_delta() {
        let dir = temp_dir("startup-baseline-off");
        let cfg = disabled_config(&dir);
        let clock = TestClock::new("2026-12-04T00:00:00Z", 1_000);
        let store = LedgerStore::new(&dir);
        let tree = crate::cgroup::MemoryCgroupTree::default();
        let mut link = Link::empty();
        let mut tracked = Vec::new();
        let mut pending = BTreeSet::new();
        let mut health = HealthState::new(CollectHealth::new(
            BpfHealth::Off,
            "services disabled",
            "2026-12-04T00:00:00Z",
        ));
        let mut log = Vec::new();

        // T=0s: startup baseline flush writes current.json with initial cursor and updated_at.
        let start_src = SliceSource(vec![nic("eth0", 1_000, 2_000)]);
        let start_env = FlushEnv {
            config: &cfg,
            clock: &clock,
            nic: &start_src,
            store: &store,
            quiet: true,
        };
        flush_with_stderr_and_policy(
            &start_env,
            &tree,
            &mut link,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Prepared(&ServiceRollup::Off),
            FlushErrorPolicy::FailFastOnFatal,
            &mut log,
        )
        .unwrap();
        assert!(log.is_empty());

        let baseline = store.read_current().unwrap().expect("baseline written");
        assert_eq!(baseline.seq, 1);
        assert_eq!(baseline.updated_at.as_deref(), Some("2026-12-04T00:00:00Z"));
        assert_eq!(baseline.cursors.interfaces["eth0"].rx_bytes, 1_000);
        assert_eq!(baseline.cursors.interfaces["eth0"].tx_bytes, 2_000);
        assert!(
            !baseline
                .active_day
                .as_ref()
                .unwrap()
                .interfaces
                .contains_key("eth0")
        );

        // T=60s: first periodic tick counts T=0s..T=60s delta into today's stats.
        clock.set("2026-12-04T00:01:00Z", 1_060);
        let tick_src = SliceSource(vec![nic("eth0", 1_600, 2_400)]);
        let tick_env = FlushEnv {
            config: &cfg,
            clock: &clock,
            nic: &tick_src,
            store: &store,
            quiet: true,
        };
        flush_with_stderr(
            &tick_env,
            &tree,
            &mut link,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Prepared(&ServiceRollup::Off),
            &mut log,
        )
        .unwrap();

        let after_tick = store.read_current().unwrap().unwrap();
        assert_eq!(after_tick.seq, 2);
        let eth0_day = after_tick.active_day.as_ref().unwrap().interfaces["eth0"];
        assert_eq!(eth0_day.rx_bytes, 600);
        assert_eq!(eth0_day.tx_bytes, 400);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn startup_baseline_degraded_mode_writes_initial_cursor_and_first_tick_counts_delta() {
        let dir = temp_dir("startup-baseline-degraded");
        let cfg = enabled_config(&dir);
        let clock = TestClock::new("2026-12-04T00:00:00Z", 1_000);
        let store = LedgerStore::new(&dir);
        let mut tree = crate::cgroup::MemoryCgroupTree::default();
        tree.insert("system.slice/edge-proxy.service", 10).unwrap();
        let mut cache = CgroupScanCache::default();
        let startup = load_service_rollup_with_cache(&cfg, &tree, &mut cache, true);
        let mut link = Link::empty();
        let mut tracked = Vec::new();
        let mut pending = BTreeSet::new();
        let mut health = HealthState::new(CollectHealth::new(
            BpfHealth::Degraded,
            "kernel 5.4.0 is below 5.10",
            "2026-12-04T00:00:00Z",
        ));
        let mut log = Vec::new();

        // T=0s: degraded startup still writes NIC baseline without touching eBPF slots.
        let start_src = SliceSource(vec![nic("eth0", 5_000, 7_000)]);
        let start_env = FlushEnv {
            config: &cfg,
            clock: &clock,
            nic: &start_src,
            store: &store,
            quiet: true,
        };
        flush_with_stderr_and_policy(
            &start_env,
            &tree,
            &mut link,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Prepared(&startup),
            FlushErrorPolicy::FailFastOnFatal,
            &mut log,
        )
        .unwrap();
        assert!(log.is_empty());
        assert!(tracked.is_empty());

        let baseline = store.read_current().unwrap().expect("baseline written");
        assert_eq!(baseline.seq, 1);
        assert_eq!(baseline.updated_at.as_deref(), Some("2026-12-04T00:00:00Z"));
        assert_eq!(baseline.cursors.interfaces["eth0"].rx_bytes, 5_000);
        assert_eq!(baseline.cursors.interfaces["eth0"].tx_bytes, 7_000);

        // T=60s: first periodic tick counts first-minute NIC delta.
        clock.set("2026-12-04T00:01:00Z", 1_060);
        let tick_src = SliceSource(vec![nic("eth0", 5_800, 7_250)]);
        let tick_env = FlushEnv {
            config: &cfg,
            clock: &clock,
            nic: &tick_src,
            store: &store,
            quiet: true,
        };
        flush_with_stderr(
            &tick_env,
            &tree,
            &mut link,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Prepared(&startup),
            &mut log,
        )
        .unwrap();

        let after_tick = store.read_current().unwrap().unwrap();
        assert_eq!(after_tick.seq, 2);
        let eth0_day = after_tick.active_day.as_ref().unwrap().interfaces["eth0"];
        assert_eq!(eth0_day.rx_bytes, 800);
        assert_eq!(eth0_day.tx_bytes, 250);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn startup_baseline_fails_fast_on_fatal_ledger_and_state_errors_while_steady_state_tolerates() {
        let tree = crate::cgroup::MemoryCgroupTree::default();
        let clock = TestClock::new("2026-12-04T00:00:00Z", 1_000);
        let nic_src = SliceSource(vec![nic("eth0", 1_000, 2_000)]);

        // 1. Corrupt current.json fails fast on startup.
        let corrupt_dir = temp_dir("startup-corrupt-current");
        fs::create_dir_all(&corrupt_dir).unwrap();
        fs::write(corrupt_dir.join("current.json"), b"{corrupt json").unwrap();
        let corrupt_cfg = disabled_config(&corrupt_dir);
        let corrupt_store = LedgerStore::new(&corrupt_dir);
        let env = FlushEnv {
            config: &corrupt_cfg,
            clock: &clock,
            nic: &nic_src,
            store: &corrupt_store,
            quiet: true,
        };
        let mut link = Link::empty();
        let mut tracked = Vec::new();
        let mut pending = BTreeSet::new();
        let mut health = HealthState::new(CollectHealth::new(
            BpfHealth::Off,
            "services disabled",
            "2026-12-04T00:00:00Z",
        ));
        let mut log = Vec::new();
        let err = flush_with_stderr_and_policy(
            &env,
            &tree,
            &mut link,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Prepared(&ServiceRollup::Off),
            FlushErrorPolicy::FailFastOnFatal,
            &mut log,
        )
        .unwrap_err();
        assert!(err.to_string().contains("ledger error"));
        assert!(log.is_empty(), "caller prints fatal startup error once");

        // Steady-state BestEffort flush logs and stays alive on the same error.
        flush_with_stderr(
            &env,
            &tree,
            &mut link,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Prepared(&ServiceRollup::Off),
            &mut log,
        )
        .unwrap();
        assert!(String::from_utf8_lossy(&log).contains("error: ledger error"));
        let _ = fs::remove_dir_all(&corrupt_dir);

        // 2. Unsupported schema_version fails fast on startup.
        let schema_dir = temp_dir("startup-bad-schema");
        fs::create_dir_all(&schema_dir).unwrap();
        fs::write(
            schema_dir.join("current.json"),
            br#"{"schema_version":2,"seq":1,"updated_at":null,"active_day":null,"cursors":{"interfaces":{},"services":{}},"missing_interfaces":[],"anomalies":{"reboots":0,"generation_changes":0,"counter_wraps":0,"counter_resets":0,"clock_jumps":0}}"#,
        )
        .unwrap();
        let schema_cfg = disabled_config(&schema_dir);
        let schema_store = LedgerStore::new(&schema_dir);
        let env = FlushEnv {
            config: &schema_cfg,
            clock: &clock,
            nic: &nic_src,
            store: &schema_store,
            quiet: true,
        };
        let mut log = Vec::new();
        let err = flush_with_stderr_and_policy(
            &env,
            &tree,
            &mut link,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Prepared(&ServiceRollup::Off),
            FlushErrorPolicy::FailFastOnFatal,
            &mut log,
        )
        .unwrap_err();
        assert!(err.to_string().contains("schema_version"));
        let _ = fs::remove_dir_all(&schema_dir);

        // 3. Unwritable / non-directory data_dir fails fast on startup.
        let blocked_root = temp_dir("startup-blocked-dir");
        fs::create_dir_all(&blocked_root).unwrap();
        let blocker = blocked_root.join("not-a-dir");
        fs::write(&blocker, b"x").unwrap();
        let blocked_cfg = disabled_config(&blocker);
        let blocked_store = LedgerStore::new(&blocker);
        let env = FlushEnv {
            config: &blocked_cfg,
            clock: &clock,
            nic: &nic_src,
            store: &blocked_store,
            quiet: true,
        };
        let mut log = Vec::new();
        let err = flush_with_stderr_and_policy(
            &env,
            &tree,
            &mut link,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Prepared(&ServiceRollup::Off),
            FlushErrorPolicy::FailFastOnFatal,
            &mut log,
        )
        .unwrap_err();
        assert!(err.to_string().contains("ledger error"));
        let _ = fs::remove_dir_all(&blocked_root);

        // 4. SamplerError::State (saturated seq = u64::MAX) fails fast on startup.
        let state_dir = temp_dir("startup-saturated-seq");
        fs::create_dir_all(&state_dir).unwrap();
        fs::write(
            state_dir.join("current.json"),
            format!(
                r#"{{"schema_version":1,"seq":{},"updated_at":"2026-12-03T23:59:00Z","active_day":null,"cursors":{{"interfaces":{{}},"services":{{}}}},"missing_interfaces":[],"anomalies":{{"reboots":0,"generation_changes":0,"counter_wraps":0,"counter_resets":0,"clock_jumps":0}}}}"#,
                u64::MAX
            ),
        )
        .unwrap();
        let state_cfg = disabled_config(&state_dir);
        let state_store = LedgerStore::new(&state_dir);
        let env = FlushEnv {
            config: &state_cfg,
            clock: &clock,
            nic: &nic_src,
            store: &state_store,
            quiet: true,
        };
        let mut log = Vec::new();
        let err = flush_with_stderr_and_policy(
            &env,
            &tree,
            &mut link,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Prepared(&ServiceRollup::Off),
            FlushErrorPolicy::FailFastOnFatal,
            &mut log,
        )
        .unwrap_err();
        assert!(err.to_string().contains("sampler state error"));
        let _ = fs::remove_dir_all(&state_dir);
    }

    #[test]
    fn startup_baseline_tolerates_source_error_and_missing_interface() {
        let tree = crate::cgroup::MemoryCgroupTree::default();
        let clock = TestClock::new("2026-12-04T00:00:00Z", 1_000);

        // 1. Transient SamplerError::Source logs error and returns Ok(()) so daemon stays resident.
        let source_dir = temp_dir("startup-source-err");
        let cfg = disabled_config(&source_dir);
        let store = LedgerStore::new(&source_dir);
        let failing_src = FailingSource("proc/net/dev temporarily unavailable");
        let env = FlushEnv {
            config: &cfg,
            clock: &clock,
            nic: &failing_src,
            store: &store,
            quiet: true,
        };
        let mut link = Link::empty();
        let mut tracked = Vec::new();
        let mut pending = BTreeSet::new();
        let mut health = HealthState::new(CollectHealth::new(
            BpfHealth::Off,
            "services disabled",
            "2026-12-04T00:00:00Z",
        ));
        let mut log = Vec::new();
        flush_with_stderr_and_policy(
            &env,
            &tree,
            &mut link,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Prepared(&ServiceRollup::Off),
            FlushErrorPolicy::FailFastOnFatal,
            &mut log,
        )
        .unwrap();
        let log_text = String::from_utf8_lossy(&log);
        assert!(
            log_text.contains("error: counter source error: proc/net/dev temporarily unavailable")
        );
        assert!(store.read_current().unwrap().is_none());
        let _ = fs::remove_dir_all(&source_dir);

        // 2. Missing configured interface records missing_interfaces and writes baseline.
        let missing_dir = temp_dir("startup-missing-iface");
        let missing_cfg = disabled_config(&missing_dir);
        let missing_store = LedgerStore::new(&missing_dir);
        let empty_src = SliceSource(Vec::new());
        let env = FlushEnv {
            config: &missing_cfg,
            clock: &clock,
            nic: &empty_src,
            store: &missing_store,
            quiet: true,
        };
        let mut log = Vec::new();
        flush_with_stderr_and_policy(
            &env,
            &tree,
            &mut link,
            &mut tracked,
            &mut pending,
            &mut health,
            CollectWake::Tick,
            RollupInput::Prepared(&ServiceRollup::Off),
            FlushErrorPolicy::FailFastOnFatal,
            &mut log,
        )
        .unwrap();
        assert!(log.is_empty());
        let state = missing_store
            .read_current()
            .unwrap()
            .expect("baseline written");
        assert_eq!(state.seq, 1);
        assert_eq!(state.updated_at.as_deref(), Some("2026-12-04T00:00:00Z"));
        assert_eq!(
            state.missing_interfaces,
            BTreeSet::from(["eth0".to_string()])
        );
        let _ = fs::remove_dir_all(&missing_dir);
    }
}

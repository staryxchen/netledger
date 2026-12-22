use std::collections::BTreeSet;
use std::io::{self, Write};
use std::path::Path;

use super::driver::{FsCgroupTree, Link};
use super::step::{
    BpfHealth, CollectError, CollectHealth, CollectWake, Tracked, admit_ids, apply_slot_totals,
    health_path, plan, should_flush, write_health,
};
use crate::cgroup::{CgroupRollup, CgroupTree, UnitSlot, rollup_units};
use crate::clock::Clock;
use crate::config::Config;
use crate::ledger::LedgerStore;
use crate::sampler::{SamplePurpose, sample_once_with};
use crate::source::{CounterSource, RawCounterSample};

pub(super) struct ObservedSnapshot {
    pub(super) observed: Vec<Tracked>,
    admitted_ids: Vec<(u64, u32)>,
    search_limited: Vec<String>,
    preserved_slots: Vec<u32>,
    pending_candidates: Vec<(u32, String, u64)>,
}

impl ObservedSnapshot {
    fn empty() -> Self {
        Self {
            observed: Vec::new(),
            admitted_ids: Vec::new(),
            search_limited: Vec::new(),
            preserved_slots: Vec::new(),
            pending_candidates: Vec::new(),
        }
    }
}

pub(super) fn search_limited_reason(units: &[String]) -> String {
    if units.is_empty() {
        String::new()
    } else {
        format!("cgroup search limit reached for: {}", units.join(", "))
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

pub(super) fn flush_best_effort(
    env: &FlushEnv<'_>,
    link: &mut Link,
    tracked: &mut Vec<Tracked>,
    pending_zero_slots: &mut BTreeSet<u32>,
    health: &mut HealthState,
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
    Resolve,
    /// Use a rollup already loaded for this iteration. `Off` does not walk.
    Prepared(&'a ServiceRollup),
}

pub(super) fn load_service_rollup(config: &Config, tree: &dyn CgroupTree) -> ServiceRollup {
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

pub(super) fn log_attached_rollup_error(link: &impl SlotOps, rollup: &ServiceRollup) {
    if let ServiceRollup::Failed(err) = rollup {
        if link.is_live() {
            let _ = writeln!(io::stderr(), "error: {err}");
        }
    }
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
    let (mut snapshot, nic_only) = match rollup {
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
                (
                    snapshot_from_rollup(rollup, tracked, pending_zero_slots),
                    false,
                )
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
        &mut snapshot,
        nic_only,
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
) -> Result<(), CollectError> {
    let mut attached = link.is_live() && !nic_only;
    if attached && health.current.bpf == BpfHealth::Ok {
        let next_reason = search_limited_reason(&snapshot.search_limited);
        if health.current.reason != next_reason {
            if !next_reason.is_empty() {
                let _ = writeln!(io::stderr(), "warning: {next_reason}");
            }
            health.current.reason = next_reason;
            health.pending_persist = true;
        }
    }
    if !should_flush(attached, tracked, wake, &snapshot.observed) {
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
        if health.pending_persist {
            health.persist(&env.config.general.data_dir);
        }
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
                let _ = writeln!(io::stderr(), "error: {err}");
                attached = false;
            }
        }
    }

    let step = match plan(attached, tracked, wake, &snapshot.observed) {
        Ok(step) => step,
        Err(err) => {
            let _ = writeln!(io::stderr(), "error: {err}");
            return Ok(());
        }
    };
    if !step.flush {
        if health.pending_persist {
            health.persist(&env.config.general.data_dir);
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
            if health.pending_persist || !health_path(&env.config.general.data_dir).exists() {
                health.current.updated_at = snap.clone();
                health.persist(&env.config.general.data_dir);
            }
            if !env.quiet {
                let _ = writeln!(io::stdout(), "collected {snap}");
            }
        }
        Err(err) => {
            let _ = writeln!(io::stderr(), "error: {err}");
            if health.pending_persist {
                health.persist(&env.config.general.data_dir);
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
    if !reset_slots.is_empty() {
        if let Err(err) = link.wait_rcu_grace_period() {
            let _ = writeln!(io::stderr(), "error: {err}");
            return false;
        }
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
    Ok(snapshot_from_rollup(&rollup, tracked, pending_zero_slots))
}

pub(super) fn snapshot_from_rollup(
    rollup: &CgroupRollup,
    tracked: &[Tracked],
    pending_zero_slots: &BTreeSet<u32>,
) -> ObservedSnapshot {
    let admitted_ids = admit_ids(rollup, netledger_bpf_abi::CGROUP_MAP_CAP as usize);
    let search_limited = rollup.search_limited.clone();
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
        admitted_ids,
        search_limited,
        preserved_slots,
        pending_candidates,
    }
}

#[cfg(test)]
mod tests {
    use super::super::step::read_health;
    use super::*;
    use crate::clock::ClockSnapshot;
    use crate::source::EntityKey;
    use netledger_bpf_abi::SlotCounters;
    use std::cell::RefCell;
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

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
        fail_zero: bool,
        inflight_on_rcu: Option<(usize, u64, u64)>,
    }

    impl MockSlotOps {
        fn new() -> Self {
            Self {
                totals: [SlotCounters::default(); 32],
                ops: RefCell::new(Vec::new()),
                fail_sums: false,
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

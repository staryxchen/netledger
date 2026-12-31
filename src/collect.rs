//! Resident sampler for `netledger collect`.
//!
//! The loop is single-threaded. One [`CollectSession`] owns the health record and the
//! slot table. Ledger writes stay inside `sample_once`. `collect-health.json` is a
//! separate file and does not advance ledger `seq`.

mod driver;
mod flush;
mod step;

pub(crate) use driver::FsCgroupTree;
pub use step::{
    AttachDecision, BpfHealth, CgroupLayout, CollectError, CollectHealth, CollectWake, EgressHook,
    FLUSH_INTERVAL, HEALTH_FILE_NAME, HEALTH_SCHEMA_VERSION, INOTIFY_RESCAN_DEBOUNCE,
    RESCAN_INTERVAL, Step, Tracked, classify_cgroup, decide_attach, health_path, kernel_at_least,
    plan, read_health, select_egress, write_health,
};
#[cfg(feature = "ebpf")]
pub(crate) use step::{
    AttachStage, format_attach_error, format_attach_message, format_error_chain,
};

use std::collections::BTreeSet;
use std::io::{self, Write};
use std::path::Path;
use std::time::{Duration, Instant};

use crate::caps::{self, LinuxCaps};
use crate::clock::Clock;
use crate::config::Config;
use crate::ledger::LedgerStore;
use crate::source::ProcNetDevSource;
use driver::{
    CgroupWatch, Link, Opened, SignalFd, SignalKind, open_enabled, read_ifindex, sync_watches,
};
use flush::{
    CgroupScanCache, FlushEnv, HealthState, SlotOps, flush_best_effort, flush_startup_with,
    flush_with, format_degraded_log, fresh_health, load_service_rollup_with_cache,
};

fn format_inotify_fallback_log(err: &dyn std::fmt::Display) -> String {
    format!("warning: cgroup inotify unavailable ({err}); falling back to periodic rescan")
}

fn format_degraded_startup_log(reason: &str) -> String {
    if reason.is_empty() {
        "warning: service attribution degraded at startup".to_string()
    } else {
        format!("warning: service attribution degraded at startup: {reason}")
    }
}

fn format_interface_detach_log(iface: &str, old_ifindex: u32, new_ifindex: u32) -> String {
    if new_ifindex == 0 {
        format!(
            "warning: primary interface '{iface}' changed (ifindex {old_ifindex} -> missing); service attribution degraded"
        )
    } else {
        format!(
            "warning: primary interface '{iface}' changed (ifindex {old_ifindex} -> {new_ifindex}); service attribution degraded"
        )
    }
}

fn format_reattach_recovery_log(iface: &str, reason: &str) -> String {
    if reason.is_empty() {
        format!("info: service attribution recovered on '{iface}'")
    } else {
        format!("info: service attribution recovered on '{iface}' (warning: {reason})")
    }
}

fn format_reload_error_log(path: &Path, err: &dyn std::fmt::Display) -> String {
    format!(
        "error: failed to reload config '{}': {err}; keeping active configuration",
        path.display()
    )
}

fn format_reload_applied_log(path: &Path) -> String {
    format!("info: reloaded config from '{}'", path.display())
}

fn format_reload_skipped_log(path: &Path, has_restart_warnings: bool) -> String {
    if has_restart_warnings {
        format!(
            "info: no hot-reloadable changes in '{}'; run 'systemctl restart netledger.service' to apply restart-only changes",
            path.display()
        )
    } else {
        format!(
            "info: no config changes to reload from '{}'",
            path.display()
        )
    }
}

fn dispatch_reload_plan<W, F>(
    config_path: &Path,
    plan: ReloadPlan,
    mut err_out: W,
    apply_hot_reload: F,
) -> Result<bool, CollectError>
where
    W: Write,
    F: FnOnce(ReloadPlan) -> Result<(), CollectError>,
{
    for warning in &plan.warnings {
        let _ = writeln!(err_out, "{warning}");
    }
    if !plan.has_hot_changes() {
        let _ = writeln!(
            err_out,
            "{}",
            format_reload_skipped_log(config_path, !plan.warnings.is_empty())
        );
        return Ok(false);
    }
    apply_hot_reload(plan)?;
    let _ = writeln!(err_out, "{}", format_reload_applied_log(config_path));
    Ok(true)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DegradedLogPolicy {
    Always,
    DedupeUnchanged,
}

#[allow(clippy::too_many_arguments)]
fn apply_reattach_outcome<W: Write>(
    opened: Opened,
    config: &Config,
    clock: &dyn Clock,
    link: &mut Link,
    tracked: &mut Vec<Tracked>,
    pending_zero_slots: &mut BTreeSet<u32>,
    health: &mut HealthState,
    degraded_policy: DegradedLogPolicy,
    mut err_out: W,
) -> Result<bool, CollectError> {
    match opened {
        Opened::Ready {
            link: next_link,
            reason,
        } => {
            *link = next_link;
            tracked.clear();
            pending_zero_slots.clear();
            let _ = writeln!(
                err_out,
                "{}",
                format_reattach_recovery_log(&config.primary_interface().name, &reason)
            );
            let next = fresh_health(clock, BpfHealth::Ok, &reason)?;
            health.update_and_persist(&config.general.data_dir, next);
            Ok(true)
        }
        Opened::Degraded(reason) => {
            if degraded_policy == DegradedLogPolicy::Always
                || health.current.bpf != BpfHealth::Degraded
                || health.current.reason != reason
            {
                let _ = writeln!(err_out, "{}", format_degraded_log(&reason));
                let next = fresh_health(clock, BpfHealth::Degraded, &reason)?;
                health.update_and_persist(&config.general.data_dir, next);
            }
            Ok(false)
        }
    }
}

fn interface_names(config: &Config) -> Vec<String> {
    config
        .interfaces
        .iter()
        .map(|iface| iface.name.clone())
        .collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ReloadPlan {
    next_config: Config,
    warnings: Vec<String>,
    primary_changed: bool,
    interfaces_changed: bool,
    units_changed: bool,
    timezone_changed: bool,
}

impl ReloadPlan {
    fn has_hot_changes(&self) -> bool {
        self.interfaces_changed || self.units_changed || self.timezone_changed
    }
}

fn plan_config_reload(active: &Config, candidate: Config) -> ReloadPlan {
    let mut warnings = Vec::new();
    let mut next_config = candidate;

    if next_config.general.data_dir != active.general.data_dir {
        warnings.push(format!(
            "warning: general.data_dir changed ('{}' -> '{}'); requires 'systemctl restart netledger.service' (keeping '{}')",
            active.general.data_dir.display(),
            next_config.general.data_dir.display(),
            active.general.data_dir.display(),
        ));
        next_config.general.data_dir = active.general.data_dir.clone();
    }

    if next_config.services.enabled != active.services.enabled {
        warnings.push(format!(
            "warning: services.enabled changed ({} -> {}); requires 'systemctl restart netledger.service' (keeping {})",
            active.services.enabled,
            next_config.services.enabled,
            active.services.enabled,
        ));
        next_config.services.enabled = active.services.enabled;
    }

    let primary_changed = next_config.primary_interface().name != active.primary_interface().name;
    let interfaces_changed = next_config.interfaces != active.interfaces;
    let units_changed = next_config.services.units != active.services.units;
    let timezone_changed = next_config.general.timezone != active.general.timezone;

    ReloadPlan {
        next_config,
        warnings,
        primary_changed,
        interfaces_changed,
        units_changed,
        timezone_changed,
    }
}

fn reload_config_from_path(active: &Config, config_path: &Path) -> Result<ReloadPlan, String> {
    let candidate = Config::load(config_path).map_err(|err| err.to_string())?;
    Ok(plan_config_reload(active, candidate))
}

/// Retains tracked entries whose `(slot, unit)` mapping is unchanged in `new_units`.
/// Removed or slot-shifted entries are dropped from `tracked` and queued in `pending_zero_slots`
/// so the next flush quiesces, waits an RCU grace period, zeroes the slot, and re-admits cleanly.
fn reconcile_tracked_slots_for_reload(
    tracked: &mut Vec<Tracked>,
    pending_zero_slots: &mut BTreeSet<u32>,
    new_units: &[String],
) {
    tracked.retain(|item| {
        let keep = usize::try_from(item.slot)
            .ok()
            .and_then(|idx| new_units.get(idx))
            .is_some_and(|unit| unit == &item.state.unit);
        if !keep {
            pending_zero_slots.insert(item.slot);
        }
        keep
    });
}

pub fn run(
    config: &Config,
    config_path: &Path,
    clock: &dyn Clock,
    quiet: bool,
) -> Result<(), CollectError> {
    let mut config = config.clone();
    let mut caps = LinuxCaps;
    caps::apply_capability_policy(config.services.enabled, &mut caps)
        .map_err(|err| CollectError::new(err.to_string()))?;

    let signal = SignalFd::install()?;
    let mut watches = if config.services.enabled {
        match CgroupWatch::open() {
            Ok(watch) => Some(watch),
            Err(err) => {
                let _ = writeln!(io::stderr(), "{}", format_inotify_fallback_log(&err));
                None
            }
        }
    } else {
        None
    };

    let store = LedgerStore::new(&config.general.data_dir);
    let mut nic = ProcNetDevSource::new(interface_names(&config));

    let mut link = Link::empty();
    let mut tracked = Vec::new();
    let mut pending_zero_slots = BTreeSet::new();
    let mut scan_cache = CgroupScanCache::default();
    let mut baseline = false;
    let startup = load_service_rollup_with_cache(&config, &FsCgroupTree, &mut scan_cache, true);
    if let Some(watch) = watches.as_mut() {
        sync_watches(watch, &startup);
    }
    let mut health = HealthState::new(if config.services.enabled {
        match open_enabled(&config, &startup) {
            Opened::Ready {
                link: opened,
                reason,
            } => {
                link = opened;
                if !reason.is_empty() {
                    let _ = writeln!(io::stderr(), "warning: {reason}");
                }
                fresh_health(clock, BpfHealth::Ok, &reason)?
            }
            Opened::Degraded(reason) => {
                let _ = writeln!(io::stderr(), "{}", format_degraded_startup_log(&reason));
                fresh_health(clock, BpfHealth::Degraded, &reason)?
            }
        }
    } else {
        fresh_health(clock, BpfHealth::Off, "services disabled")?
    });
    health.persist(&config.general.data_dir);
    {
        let env = FlushEnv {
            config: &config,
            clock,
            nic: &nic,
            store: &store,
            quiet,
        };
        flush_startup_with(
            &env,
            &mut link,
            &mut tracked,
            &mut pending_zero_slots,
            &mut health,
            CollectWake::Tick,
            &startup,
        )?;
    }

    let started = Instant::now();
    let mut next_tick = started + FLUSH_INTERVAL;
    let mut next_rescan = started + RESCAN_INTERVAL;
    let mut throttle = RescanThrottle::new(INOTIFY_RESCAN_DEBOUNCE, started);

    loop {
        let wait_now = Instant::now();
        let poll_watches = config.services.enabled && throttle.should_poll_watches(wait_now);
        let timeout = wait_timeout(
            config.services.enabled,
            wait_now,
            next_tick,
            next_rescan,
            throttle.next_deadline(),
        );
        let event = signal.wait(if poll_watches { watches.as_mut() } else { None }, timeout)?;
        match event.signal {
            Some(SignalKind::Shutdown) => {
                let env = FlushEnv {
                    config: &config,
                    clock,
                    nic: &nic,
                    store: &store,
                    quiet,
                };
                flush_best_effort(
                    &env,
                    &mut link,
                    &mut tracked,
                    &mut pending_zero_slots,
                    &mut health,
                    &mut scan_cache,
                    CollectWake::Sigterm,
                )?;
                link.shutdown();
                return Ok(());
            }
            Some(SignalKind::Reload) => {
                let plan = match reload_config_from_path(&config, config_path) {
                    Ok(plan) => plan,
                    Err(err) => {
                        let _ = writeln!(
                            io::stderr(),
                            "{}",
                            format_reload_error_log(config_path, &err)
                        );
                        continue;
                    }
                };
                dispatch_reload_plan(config_path, plan, io::stderr(), |plan| {
                    {
                        let env = FlushEnv {
                            config: &config,
                            clock,
                            nic: &nic,
                            store: &store,
                            quiet,
                        };
                        flush_best_effort(
                            &env,
                            &mut link,
                            &mut tracked,
                            &mut pending_zero_slots,
                            &mut health,
                            &mut scan_cache,
                            CollectWake::Tick,
                        )?;
                    }

                    config = plan.next_config.clone();
                    nic = ProcNetDevSource::new(interface_names(&config));
                    scan_cache.clear();
                    let prepared = load_service_rollup_with_cache(
                        &config,
                        &FsCgroupTree,
                        &mut scan_cache,
                        true,
                    );
                    if let Some(watch) = watches.as_mut() {
                        sync_watches(watch, &prepared);
                    }

                    if config.services.enabled {
                        if plan.primary_changed {
                            if link.is_live() {
                                link.shutdown();
                                tracked.clear();
                                pending_zero_slots.clear();
                            }
                            let _ = apply_reattach_outcome(
                                open_enabled(&config, &prepared),
                                &config,
                                clock,
                                &mut link,
                                &mut tracked,
                                &mut pending_zero_slots,
                                &mut health,
                                DegradedLogPolicy::Always,
                                io::stderr(),
                            )?;
                        } else if link.is_live() {
                            reconcile_tracked_slots_for_reload(
                                &mut tracked,
                                &mut pending_zero_slots,
                                &config.services.units,
                            );
                            link.set_slot_count(config.services.units.len());
                        }
                    }

                    {
                        let env = FlushEnv {
                            config: &config,
                            clock,
                            nic: &nic,
                            store: &store,
                            quiet,
                        };
                        flush_with(
                            &env,
                            &mut link,
                            &mut tracked,
                            &mut pending_zero_slots,
                            &mut health,
                            CollectWake::Tick,
                            &prepared,
                        )?;
                    }

                    let done = Instant::now();
                    next_tick = done + FLUSH_INTERVAL;
                    next_rescan = done + RESCAN_INTERVAL;
                    throttle.record_rescan(done);
                    Ok(())
                })?;
                continue;
            }
            None => {}
        }

        let now = Instant::now();
        let tick_due = now >= next_tick;
        let periodic_rescan_due = config.services.enabled && now >= next_rescan;
        throttle.note_event(event.inotify, event.overflow);
        let (rescan_due, mut overflow_due) =
            throttle.check_due(now, config.services.enabled, tick_due, periodic_rescan_due);
        if !tick_due && !rescan_due && !overflow_due {
            continue;
        }
        if !poll_watches {
            if let Some(watch) = watches.as_mut() {
                let (_, drained_overflow) = watch.drain_events();
                overflow_due |= drained_overflow;
            }
        }
        let allow_fallback_bfs = should_allow_fallback_bfs(tick_due, overflow_due);
        let prepared = load_service_rollup_with_cache(
            &config,
            &FsCgroupTree,
            &mut scan_cache,
            allow_fallback_bfs,
        );
        if let Some(watch) = watches.as_mut() {
            sync_watches(watch, &prepared);
        }

        if tick_due {
            if let Some(bound) = link.bound_ifindex() {
                let primary_name = &config.primary_interface().name;
                let current = read_ifindex(primary_name);
                if current != bound {
                    let env = FlushEnv {
                        config: &config,
                        clock,
                        nic: &nic,
                        store: &store,
                        quiet,
                    };
                    flush_with(
                        &env,
                        &mut link,
                        &mut tracked,
                        &mut pending_zero_slots,
                        &mut health,
                        CollectWake::Tick,
                        &prepared,
                    )?;
                    link.shutdown();
                    tracked.clear();
                    pending_zero_slots.clear();
                    let _ = writeln!(
                        io::stderr(),
                        "{}",
                        format_interface_detach_log(primary_name, bound, current)
                    );
                    let next =
                        fresh_health(clock, BpfHealth::Degraded, "primary interface changed")?;
                    health.update_and_persist(&config.general.data_dir, next);
                }
            }
        }

        if config.services.enabled && !link.is_live() && (tick_due || overflow_due) {
            baseline = apply_reattach_outcome(
                open_enabled(&config, &prepared),
                &config,
                clock,
                &mut link,
                &mut tracked,
                &mut pending_zero_slots,
                &mut health,
                DegradedLogPolicy::DedupeUnchanged,
                io::stderr(),
            )?;
        }

        let wake = if tick_due || baseline {
            CollectWake::Tick
        } else {
            CollectWake::Rescan
        };
        baseline = false;
        let env = FlushEnv {
            config: &config,
            clock,
            nic: &nic,
            store: &store,
            quiet,
        };
        flush_with(
            &env,
            &mut link,
            &mut tracked,
            &mut pending_zero_slots,
            &mut health,
            wake,
            &prepared,
        )?;
        let done = Instant::now();
        if tick_due {
            next_tick = done + FLUSH_INTERVAL;
            next_rescan = done + RESCAN_INTERVAL;
            throttle.record_rescan(done);
        } else if rescan_due || overflow_due {
            next_rescan = done + RESCAN_INTERVAL;
            throttle.record_rescan(done);
        }
    }
}

fn should_allow_fallback_bfs(tick_due: bool, overflow_due: bool) -> bool {
    tick_due || overflow_due
}

/// Coalesces inotify-triggered rescans so rapid event bursts run at most once per debounce window.
struct RescanThrottle {
    debounce: Duration,
    cooldown_until: Instant,
    pending_inotify: bool,
    pending_overflow: bool,
}

impl RescanThrottle {
    fn new(debounce: Duration, last_rescan: Instant) -> Self {
        Self {
            debounce,
            cooldown_until: last_rescan + debounce,
            pending_inotify: false,
            pending_overflow: false,
        }
    }

    fn has_pending(&self) -> bool {
        self.pending_inotify || self.pending_overflow
    }

    fn in_cooldown(&self, now: Instant) -> bool {
        now < self.cooldown_until
    }

    fn should_poll_watches(&self, now: Instant) -> bool {
        !(self.has_pending() && self.in_cooldown(now))
    }

    fn next_deadline(&self) -> Option<Instant> {
        self.has_pending().then_some(self.cooldown_until)
    }

    fn note_event(&mut self, inotify: bool, overflow: bool) {
        self.pending_inotify |= inotify;
        self.pending_overflow |= overflow;
    }

    fn check_due(
        &mut self,
        now: Instant,
        enabled: bool,
        tick_due: bool,
        periodic_rescan_due: bool,
    ) -> (bool, bool) {
        if !enabled {
            self.pending_inotify = false;
            self.pending_overflow = false;
            return (false, false);
        }
        let inotify_ready = self.has_pending() && !self.in_cooldown(now);
        if tick_due || periodic_rescan_due || inotify_ready {
            let overflow_due = self.pending_overflow;
            let rescan_due = periodic_rescan_due || inotify_ready;
            self.pending_inotify = false;
            self.pending_overflow = false;
            (rescan_due, overflow_due)
        } else {
            (false, false)
        }
    }

    fn record_rescan(&mut self, now: Instant) {
        self.cooldown_until = now + self.debounce;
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

fn wait_timeout(
    enabled: bool,
    now: Instant,
    next_tick: Instant,
    next_rescan: Instant,
    inotify_deadline: Option<Instant>,
) -> i32 {
    let mut deadline = next_tick;
    if enabled && next_rescan < deadline {
        deadline = next_rescan;
    }
    if enabled {
        if let Some(debounce_at) = inotify_deadline {
            if debounce_at < deadline {
                deadline = debounce_at;
            }
        }
    }
    if deadline <= now {
        return 0;
    }
    poll_timeout_millis(deadline.saturating_duration_since(now))
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn inotify_burst_coalesces_to_at_most_one_rescan_per_debounce_interval() {
        let start = Instant::now();
        let debounce = INOTIFY_RESCAN_DEBOUNCE;
        let mut throttle = RescanThrottle::new(debounce, start);

        // Once the initial cooldown has elapsed, an inotify event triggers immediately.
        let idle = start + debounce;
        throttle.note_event(true, false);
        assert_eq!(throttle.check_due(idle, true, false, false), (true, false));
        throttle.record_rescan(idle);

        // Continuous events arriving every 10ms over 3 debounce windows should trigger at most
        // once per debounce interval.
        let mut rescans = 0usize;
        let step = Duration::from_millis(10);
        let mut t = idle;
        for _ in 0..150 {
            t += step;
            throttle.note_event(true, false);
            let (rescan_due, overflow_due) = throttle.check_due(t, true, false, false);
            assert!(!overflow_due);
            if rescan_due {
                rescans += 1;
                throttle.record_rescan(t);
            }
        }
        // 150 * 10ms = 1500ms = 3 * 500ms -> exactly 3 coalesced rescans.
        assert_eq!(rescans, 3);
    }

    #[test]
    fn inotify_during_cooldown_mutes_watches_until_deadline_then_runs_trailing_rescan() {
        let start = Instant::now();
        let debounce = INOTIFY_RESCAN_DEBOUNCE;
        let mut throttle = RescanThrottle::new(debounce, start);
        let next_tick = start + FLUSH_INTERVAL;
        let next_rescan = start + RESCAN_INTERVAL;

        assert!(throttle.should_poll_watches(start + Duration::from_millis(50)));
        assert_eq!(throttle.next_deadline(), None);

        // Event arrives 100ms into cooldown: deferred, watches muted until cooldown expires.
        let t1 = start + Duration::from_millis(100);
        throttle.note_event(true, true);
        assert_eq!(throttle.check_due(t1, true, false, false), (false, false));
        assert!(!throttle.should_poll_watches(t1));
        assert_eq!(throttle.next_deadline(), Some(start + debounce));
        assert_eq!(
            wait_timeout(true, t1, next_tick, next_rescan, throttle.next_deadline()),
            400
        );

        // At cooldown expiry, trailing rescan fires with preserved overflow flag.
        let t2 = start + debounce;
        assert!(throttle.should_poll_watches(t2));
        assert_eq!(throttle.check_due(t2, true, false, false), (true, true));
        throttle.record_rescan(t2);
        assert_eq!(throttle.next_deadline(), None);
        assert!(throttle.should_poll_watches(t2 + Duration::from_millis(10)));
    }

    #[test]
    fn tick_due_runs_during_inotify_cooldown_and_clears_pending_flags() {
        let start = Instant::now();
        let mut throttle = RescanThrottle::new(INOTIFY_RESCAN_DEBOUNCE, start);
        let t = start + Duration::from_millis(100);
        throttle.note_event(true, true);
        assert_eq!(throttle.check_due(t, true, true, false), (false, true));
        assert_eq!(throttle.next_deadline(), None);
    }

    #[test]
    fn edge_triggered_lifecycle_stderr_formats_are_single_line_and_clear() {
        let io_err = io::Error::from_raw_os_error(24);
        let inotify_line = format_inotify_fallback_log(&io_err);
        assert!(inotify_line.starts_with("warning: cgroup inotify unavailable ("));
        assert!(inotify_line.ends_with("); falling back to periodic rescan"));
        assert!(!inotify_line.contains('\n'));

        let startup_line = format_degraded_startup_log("ebpf feature not compiled");
        assert_eq!(
            startup_line,
            "warning: service attribution degraded at startup: ebpf feature not compiled"
        );
        assert_eq!(
            format_degraded_startup_log(""),
            "warning: service attribution degraded at startup"
        );

        let detach_replaced = format_interface_detach_log("eth0", 2, 7);
        assert_eq!(
            detach_replaced,
            "warning: primary interface 'eth0' changed (ifindex 2 -> 7); service attribution degraded"
        );
        let detach_missing = format_interface_detach_log("eth0", 2, 0);
        assert_eq!(
            detach_missing,
            "warning: primary interface 'eth0' changed (ifindex 2 -> missing); service attribution degraded"
        );

        let recovered_clean = format_reattach_recovery_log("eth0", "");
        assert_eq!(
            recovered_clean,
            "info: service attribution recovered on 'eth0'"
        );
        let recovered_warn = format_reattach_recovery_log(
            "eth0",
            "cgroup map cap (256) exceeded (4 dropped): app.service",
        );
        assert_eq!(
            recovered_warn,
            "info: service attribution recovered on 'eth0' (warning: cgroup map cap (256) exceeded (4 dropped): app.service)"
        );

        let degraded_change = format_degraded_log("attach failed: clsact");
        assert_eq!(
            degraded_change,
            "warning: service attribution degraded: attach failed: clsact"
        );
        assert_eq!(
            format_degraded_log(""),
            "warning: service attribution degraded"
        );

        let reload_err = format_reload_error_log(Path::new("/etc/netledger/config.toml"), &"boom");
        assert_eq!(
            reload_err,
            "error: failed to reload config '/etc/netledger/config.toml': boom; keeping active configuration"
        );
        assert_eq!(
            format_reload_applied_log(Path::new("/etc/netledger/config.toml")),
            "info: reloaded config from '/etc/netledger/config.toml'"
        );
        assert_eq!(
            format_reload_skipped_log(Path::new("/etc/netledger/config.toml"), true),
            "info: no hot-reloadable changes in '/etc/netledger/config.toml'; run 'systemctl restart netledger.service' to apply restart-only changes"
        );
        assert_eq!(
            format_reload_skipped_log(Path::new("/etc/netledger/config.toml"), false),
            "info: no config changes to reload from '/etc/netledger/config.toml'"
        );
    }

    fn parse_cfg(toml_str: &str) -> Config {
        Config::from_toml_str(toml_str).unwrap()
    }

    #[test]
    fn plan_config_reload_applies_hot_reloadable_fields_without_warnings() {
        let active = parse_cfg(
            r#"
            [general]
            data_dir = "/var/lib/netledger"
            timezone = "UTC"

            [[interfaces]]
            name = "eth0"
            primary = true

            [services]
            enabled = true
            units = ["ssh.socket"]
            "#,
        );
        let candidate = parse_cfg(
            r#"
            [general]
            data_dir = "/var/lib/netledger"
            timezone = "Asia/Shanghai"

            [[interfaces]]
            name = "ens3"
            primary = true

            [[interfaces]]
            name = "wg0"
            primary = false

            [services]
            enabled = true
            units = ["ssh.socket", "edge-proxy.service"]
            "#,
        );

        let plan = plan_config_reload(&active, candidate.clone());
        assert!(plan.warnings.is_empty());
        assert!(plan.primary_changed);
        assert!(plan.interfaces_changed);
        assert!(plan.units_changed);
        assert!(plan.timezone_changed);
        assert!(plan.has_hot_changes());
        assert_eq!(plan.next_config, candidate);
    }

    #[test]
    fn plan_config_reload_warns_and_preserves_restart_only_fields_while_applying_hot_changes() {
        let active = parse_cfg(
            r#"
            [general]
            data_dir = "/var/lib/netledger"
            timezone = "UTC"

            [[interfaces]]
            name = "eth0"
            primary = true

            [services]
            enabled = false
            units = []
            "#,
        );
        let candidate = parse_cfg(
            r#"
            [general]
            data_dir = "/srv/netledger"
            timezone = "Asia/Shanghai"

            [[interfaces]]
            name = "eth0"
            primary = true

            [[interfaces]]
            name = "wg0"
            primary = false

            [services]
            enabled = true
            units = ["edge-proxy.service"]
            "#,
        );

        let plan = plan_config_reload(&active, candidate);
        assert_eq!(plan.warnings.len(), 2);
        assert!(plan.warnings[0].contains("general.data_dir"));
        assert!(plan.warnings[0].contains("systemctl restart netledger.service"));
        assert!(plan.warnings[1].contains("services.enabled"));
        assert!(plan.warnings[1].contains("systemctl restart netledger.service"));

        // Restart-only fields keep active values; capabilities must never be re-acquired.
        assert_eq!(
            plan.next_config.general.data_dir,
            std::path::PathBuf::from("/var/lib/netledger")
        );
        assert!(!plan.next_config.services.enabled);

        // Hot-reloadable fields are still applied.
        assert_eq!(plan.next_config.general.timezone, "Asia/Shanghai");
        assert_eq!(interface_names(&plan.next_config), vec!["eth0", "wg0"]);
        assert_eq!(plan.next_config.services.units, vec!["edge-proxy.service"]);
        assert!(!plan.primary_changed);
        assert!(plan.interfaces_changed);
        assert!(plan.units_changed);
        assert!(plan.timezone_changed);
    }

    #[test]
    fn dispatch_reload_plan_short_circuits_when_only_restart_only_fields_or_nothing_changed() {
        let active = parse_cfg(
            r#"
            [general]
            data_dir = "/var/lib/netledger"
            timezone = "UTC"

            [[interfaces]]
            name = "eth0"
            primary = true

            [services]
            enabled = false
            units = ["ssh.socket"]
            "#,
        );
        let path = Path::new("/etc/netledger/config.toml");

        // Case 1: Only services.enabled changed.
        let mut only_enabled = active.clone();
        only_enabled.services.enabled = true;
        let plan = plan_config_reload(&active, only_enabled);
        assert!(!plan.has_hot_changes());
        assert_eq!(plan.warnings.len(), 1);
        let mut applied = false;
        let mut log = Vec::new();
        let ran = dispatch_reload_plan(path, plan, &mut log, |_| {
            applied = true;
            Ok(())
        })
        .unwrap();
        assert!(!ran);
        assert!(!applied);
        let log_str = String::from_utf8(log).unwrap();
        assert!(log_str.contains("warning: services.enabled changed (false -> true)"));
        assert!(log_str.contains("no hot-reloadable changes"));
        assert!(log_str.contains("systemctl restart netledger.service"));
        assert!(!log_str.contains("info: reloaded config"));

        // Case 2: Only general.data_dir changed.
        let mut only_data_dir = active.clone();
        only_data_dir.general.data_dir = std::path::PathBuf::from("/srv/netledger");
        let plan = plan_config_reload(&active, only_data_dir);
        assert!(!plan.has_hot_changes());
        assert_eq!(plan.warnings.len(), 1);
        let mut applied = false;
        let mut log = Vec::new();
        let ran = dispatch_reload_plan(path, plan, &mut log, |_| {
            applied = true;
            Ok(())
        })
        .unwrap();
        assert!(!ran);
        assert!(!applied);
        let log_str = String::from_utf8(log).unwrap();
        assert!(log_str.contains("warning: general.data_dir changed"));
        assert!(log_str.contains("no hot-reloadable changes"));
        assert!(log_str.contains("systemctl restart netledger.service"));
        assert!(!log_str.contains("info: reloaded config"));

        // Case 3: No changes at all.
        let plan = plan_config_reload(&active, active.clone());
        assert!(!plan.has_hot_changes());
        assert!(plan.warnings.is_empty());
        let mut applied = false;
        let mut log = Vec::new();
        let ran = dispatch_reload_plan(path, plan, &mut log, |_| {
            applied = true;
            Ok(())
        })
        .unwrap();
        assert!(!ran);
        assert!(!applied);
        let log_str = String::from_utf8(log).unwrap();
        assert!(log_str.contains("info: no config changes to reload"));
        assert!(!log_str.contains("warning:"));
        assert!(!log_str.contains("info: reloaded config"));

        // Case 4: Mixed restart-only (services.enabled) + hot-reloadable (services.units) changes.
        let mut mixed = active.clone();
        mixed.services.enabled = true;
        mixed.services.units.push("edge-proxy.service".to_string());
        let plan = plan_config_reload(&active, mixed);
        assert!(plan.has_hot_changes());
        assert_eq!(plan.warnings.len(), 1);
        let mut captured_plan: Option<ReloadPlan> = None;
        let mut log = Vec::new();
        let ran = dispatch_reload_plan(path, plan, &mut log, |p| {
            captured_plan = Some(p);
            Ok(())
        })
        .unwrap();
        assert!(ran);
        let applied_plan = captured_plan.expect("hot reload callback must run");
        assert!(!applied_plan.next_config.services.enabled);
        assert_eq!(
            applied_plan.next_config.services.units,
            vec!["ssh.socket", "edge-proxy.service"]
        );
        let log_str = String::from_utf8(log).unwrap();
        assert!(log_str.contains("warning: services.enabled changed (false -> true)"));
        assert!(log_str.contains("info: reloaded config from '/etc/netledger/config.toml'"));
    }

    #[test]
    fn reload_config_from_path_is_fail_closed_on_invalid_configs() {
        let active = parse_cfg(
            r#"
            [general]
            data_dir = "/var/lib/netledger"
            timezone = "UTC"

            [[interfaces]]
            name = "eth0"
            primary = true
            "#,
        );
        let dir = crate::test_support::temp_dir("reload-test");
        std::fs::create_dir_all(&dir).unwrap();

        let missing = dir.join("missing.toml");
        assert!(reload_config_from_path(&active, &missing).is_err());

        let bad_toml = dir.join("bad.toml");
        std::fs::write(&bad_toml, "[general\ndata_dir = ").unwrap();
        assert!(reload_config_from_path(&active, &bad_toml).is_err());

        let unknown_field = dir.join("unknown.toml");
        std::fs::write(
            &unknown_field,
            r#"
            [general]
            data_dir = "/var/lib/netledger"
            timezone = "UTC"
            bogus = true

            [[interfaces]]
            name = "eth0"
            "#,
        )
        .unwrap();
        assert!(reload_config_from_path(&active, &unknown_field).is_err());

        let bad_unit = dir.join("bad-unit.toml");
        std::fs::write(
            &bad_unit,
            r#"
            [general]
            data_dir = "/var/lib/netledger"
            timezone = "UTC"

            [[interfaces]]
            name = "eth0"

            [services]
            enabled = true
            units = ["../escape.service"]
            "#,
        )
        .unwrap();
        assert!(reload_config_from_path(&active, &bad_unit).is_err());

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reconcile_tracked_slots_preserves_stable_slots_and_queues_removed_or_shifted_slots() {
        let mut tracked = vec![
            Tracked {
                slot: 0,
                state: crate::cgroup::UnitSlot {
                    unit: "a.service".to_string(),
                    generation_id: 10,
                    rx_bytes: 100,
                    tx_bytes: 50,
                },
            },
            Tracked {
                slot: 1,
                state: crate::cgroup::UnitSlot {
                    unit: "b.service".to_string(),
                    generation_id: 20,
                    rx_bytes: 200,
                    tx_bytes: 80,
                },
            },
        ];
        let mut pending = BTreeSet::new();

        // Appending a new unit keeps existing slots untouched.
        reconcile_tracked_slots_for_reload(
            &mut tracked,
            &mut pending,
            &[
                "a.service".to_string(),
                "b.service".to_string(),
                "c.service".to_string(),
            ],
        );
        assert_eq!(tracked.len(), 2);
        assert!(pending.is_empty());

        // Removing the first unit shifts b.service from slot 1 to slot 0: both old slots are queued.
        reconcile_tracked_slots_for_reload(&mut tracked, &mut pending, &["b.service".to_string()]);
        assert!(tracked.is_empty());
        assert_eq!(pending, BTreeSet::from([0, 1]));
    }

    #[test]
    fn fallback_bfs_runs_only_on_tick_or_inotify_overflow() {
        assert!(!should_allow_fallback_bfs(false, false));
        assert!(should_allow_fallback_bfs(true, false));
        assert!(should_allow_fallback_bfs(false, true));
        assert!(should_allow_fallback_bfs(true, true));
    }

    struct FailingClock;

    impl Clock for FailingClock {
        fn now(&self) -> Result<crate::clock::ClockSnapshot, crate::clock::ClockError> {
            Err(crate::clock::ClockError::new("clock unavailable"))
        }
    }

    fn sample_tracked() -> Vec<Tracked> {
        vec![Tracked {
            slot: 0,
            state: crate::cgroup::UnitSlot {
                unit: "edge-proxy.service".to_string(),
                generation_id: 42,
                rx_bytes: 128,
                tx_bytes: 64,
            },
        }]
    }

    #[test]
    fn apply_reattach_outcome_ready_clears_state_logs_recovery_persists_health_and_sets_baseline() {
        let dir = crate::test_support::temp_dir("reattach-ready");
        std::fs::create_dir_all(&dir).unwrap();
        let config = test_util::enabled_config(&dir);
        let clock = test_util::TestClock::new("2026-04-01T12:00:00Z", 100);
        let mut link = Link::empty();
        let mut tracked = sample_tracked();
        let mut pending_zero_slots = BTreeSet::from([0, 1]);
        let mut health = HealthState::new(CollectHealth::new(
            BpfHealth::Degraded,
            "attach failed",
            "2026-04-01T11:59:00Z",
        ));
        let mut err_out = Vec::new();

        let baseline = apply_reattach_outcome(
            Opened::Ready {
                link: Link::empty(),
                reason: "cgroup map cap exceeded".to_string(),
            },
            &config,
            &clock,
            &mut link,
            &mut tracked,
            &mut pending_zero_slots,
            &mut health,
            DegradedLogPolicy::DedupeUnchanged,
            &mut err_out,
        )
        .unwrap();

        assert!(baseline);
        assert!(tracked.is_empty());
        assert!(pending_zero_slots.is_empty());
        assert_eq!(
            String::from_utf8(err_out).unwrap(),
            "info: service attribution recovered on 'eth0' (warning: cgroup map cap exceeded)\n"
        );
        assert_eq!(health.current.bpf, BpfHealth::Ok);
        assert_eq!(health.current.reason, "cgroup map cap exceeded");
        assert_eq!(health.current.updated_at, "2026-04-01T12:00:00Z");
        assert!(!health.pending_persist);
        let on_disk = read_health(&dir).expect("health file persisted");
        assert_eq!(on_disk, health.current);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_reattach_outcome_degraded_dedupes_identical_reason_and_logs_changes() {
        let dir = crate::test_support::temp_dir("reattach-dedupe");
        std::fs::create_dir_all(&dir).unwrap();
        let config = test_util::enabled_config(&dir);
        let clock = test_util::TestClock::new("2026-04-01T12:00:00Z", 100);
        let mut link = Link::empty();
        let mut tracked = sample_tracked();
        let mut pending_zero_slots = BTreeSet::from([1]);
        let mut health = HealthState::new(CollectHealth::new(
            BpfHealth::Ok,
            "",
            "2026-04-01T11:59:00Z",
        ));

        // Transition Ok -> Degraded logs and persists.
        let mut err_out = Vec::new();
        let baseline = apply_reattach_outcome(
            Opened::Degraded("missing interface".to_string()),
            &config,
            &clock,
            &mut link,
            &mut tracked,
            &mut pending_zero_slots,
            &mut health,
            DegradedLogPolicy::DedupeUnchanged,
            &mut err_out,
        )
        .unwrap();
        assert!(!baseline);
        assert_eq!(tracked.len(), 1);
        assert_eq!(pending_zero_slots, BTreeSet::from([1]));
        assert_eq!(
            String::from_utf8(err_out).unwrap(),
            "warning: service attribution degraded: missing interface\n"
        );
        assert_eq!(health.current.bpf, BpfHealth::Degraded);
        assert_eq!(health.current.reason, "missing interface");
        assert_eq!(health.current.updated_at, "2026-04-01T12:00:00Z");
        let first_persisted = read_health(&dir).unwrap();
        assert_eq!(first_persisted, health.current);

        // Consecutive identical reason with DedupeUnchanged skips log, clock.now(), and disk write.
        let mut err_out = Vec::new();
        let baseline = apply_reattach_outcome(
            Opened::Degraded("missing interface".to_string()),
            &config,
            &FailingClock,
            &mut link,
            &mut tracked,
            &mut pending_zero_slots,
            &mut health,
            DegradedLogPolicy::DedupeUnchanged,
            &mut err_out,
        )
        .unwrap();
        assert!(!baseline);
        assert!(err_out.is_empty());
        assert_eq!(health.current, first_persisted);
        assert_eq!(read_health(&dir).unwrap(), first_persisted);

        // Changed degraded reason logs and persists with updated timestamp.
        clock.set("2026-04-01T12:05:00Z", 400);
        let mut err_out = Vec::new();
        let baseline = apply_reattach_outcome(
            Opened::Degraded("attach failed: clsact".to_string()),
            &config,
            &clock,
            &mut link,
            &mut tracked,
            &mut pending_zero_slots,
            &mut health,
            DegradedLogPolicy::DedupeUnchanged,
            &mut err_out,
        )
        .unwrap();
        assert!(!baseline);
        assert_eq!(
            String::from_utf8(err_out).unwrap(),
            "warning: service attribution degraded: attach failed: clsact\n"
        );
        assert_eq!(health.current.bpf, BpfHealth::Degraded);
        assert_eq!(health.current.reason, "attach failed: clsact");
        assert_eq!(health.current.updated_at, "2026-04-01T12:05:00Z");
        assert_eq!(read_health(&dir).unwrap(), health.current);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_reattach_outcome_degraded_without_dedupe_always_logs_and_persists() {
        let dir = crate::test_support::temp_dir("reattach-no-dedupe");
        std::fs::create_dir_all(&dir).unwrap();
        let config = test_util::enabled_config(&dir);
        let clock = test_util::TestClock::new("2026-04-01T12:10:00Z", 700);
        let mut link = Link::empty();
        let mut tracked = Vec::new();
        let mut pending_zero_slots = BTreeSet::new();
        let mut health = HealthState::new(CollectHealth::new(
            BpfHealth::Degraded,
            "missing interface",
            "2026-04-01T12:00:00Z",
        ));
        let mut err_out = Vec::new();

        let baseline = apply_reattach_outcome(
            Opened::Degraded("missing interface".to_string()),
            &config,
            &clock,
            &mut link,
            &mut tracked,
            &mut pending_zero_slots,
            &mut health,
            DegradedLogPolicy::Always,
            &mut err_out,
        )
        .unwrap();

        assert!(!baseline);
        assert_eq!(
            String::from_utf8(err_out).unwrap(),
            "warning: service attribution degraded: missing interface\n"
        );
        assert_eq!(health.current.bpf, BpfHealth::Degraded);
        assert_eq!(health.current.reason, "missing interface");
        assert_eq!(health.current.updated_at, "2026-04-01T12:10:00Z");
        assert_eq!(read_health(&dir).unwrap(), health.current);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn apply_reattach_outcome_ready_propagates_clock_error_without_updating_health() {
        let dir = crate::test_support::temp_dir("reattach-clock-err");
        std::fs::create_dir_all(&dir).unwrap();
        let config = test_util::enabled_config(&dir);
        let mut link = Link::empty();
        let mut tracked = sample_tracked();
        let mut pending_zero_slots = BTreeSet::from([0]);
        let initial_health =
            CollectHealth::new(BpfHealth::Degraded, "attach failed", "2026-04-01T11:59:00Z");
        let mut health = HealthState::new(initial_health.clone());
        let mut err_out = Vec::new();

        let err = apply_reattach_outcome(
            Opened::Ready {
                link: Link::empty(),
                reason: String::new(),
            },
            &config,
            &FailingClock,
            &mut link,
            &mut tracked,
            &mut pending_zero_slots,
            &mut health,
            DegradedLogPolicy::Always,
            &mut err_out,
        )
        .unwrap_err();

        assert!(err.to_string().contains("clock unavailable"));
        assert_eq!(health.current, initial_health);
        assert!(!health_path(&dir).exists());

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
pub(super) mod test_util {
    use crate::clock::{Clock, ClockError, ClockSnapshot};
    use crate::config::Config;
    use crate::source::{CounterSource, EntityKey, RawCounterSample, SourceError};
    use std::cell::RefCell;
    use std::path::Path;

    pub(super) struct SliceSource(pub(super) Vec<RawCounterSample>);

    impl CounterSource for SliceSource {
        fn read_counters(&self) -> Result<Vec<RawCounterSample>, SourceError> {
            Ok(self.0.clone())
        }
    }

    pub(super) struct TestClock {
        snap: RefCell<ClockSnapshot>,
    }

    impl TestClock {
        pub(super) fn new(wall: &str, boot_secs: u64) -> Self {
            Self {
                snap: RefCell::new(ClockSnapshot {
                    wall_time: wall.parse().unwrap(),
                    boot_time_ns: boot_secs * 1_000_000_000,
                    boot_id: "boot".to_string(),
                }),
            }
        }

        pub(super) fn set(&self, wall: &str, boot_secs: u64) {
            *self.snap.borrow_mut() = ClockSnapshot {
                wall_time: wall.parse().unwrap(),
                boot_time_ns: boot_secs * 1_000_000_000,
                boot_id: "boot".to_string(),
            };
        }
    }

    impl Clock for TestClock {
        fn now(&self) -> Result<ClockSnapshot, ClockError> {
            Ok(self.snap.borrow().clone())
        }
    }

    pub(super) fn nic(name: &str, rx: u64, tx: u64) -> RawCounterSample {
        RawCounterSample {
            entity: EntityKey::Interface(name.to_string()),
            rx_bytes: rx,
            tx_bytes: tx,
            rx_packets: 0,
            tx_packets: 0,
            generation_id: 2,
        }
    }

    pub(super) fn enabled_config(dir: &Path) -> Config {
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
}

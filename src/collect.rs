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
use std::time::{Duration, Instant};

use crate::caps::{self, LinuxCaps};
use crate::clock::Clock;
use crate::config::Config;
use crate::ledger::LedgerStore;
use crate::source::ProcNetDevSource;
use driver::{CgroupWatch, Link, Opened, SignalFd, open_enabled, read_ifindex, sync_watches};
use flush::{
    FlushEnv, HealthState, RollupInput, SlotOps, flush_best_effort, flush_with,
    format_degraded_log, fresh_health, load_service_rollup,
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

pub fn run(config: &Config, clock: &dyn Clock, quiet: bool) -> Result<(), CollectError> {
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
    let mut health = HealthState::new(if config.services.enabled {
        match open_enabled(config, &startup) {
            Opened::Ready {
                link: opened,
                reason,
            } => {
                link = opened;
                baseline = true;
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
    if baseline {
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
        let prepared = load_service_rollup(config, &FsCgroupTree);
        if let Some(watch) = watches.as_mut() {
            sync_watches(watch, &prepared);
        }

        if tick_due {
            if let Some(bound) = link.bound_ifindex() {
                let primary_name = &config.primary_interface().name;
                let current = read_ifindex(primary_name);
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
            match open_enabled(config, &prepared) {
                Opened::Ready {
                    link: opened,
                    reason,
                } => {
                    link = opened;
                    tracked.clear();
                    pending_zero_slots.clear();
                    baseline = true;
                    let _ = writeln!(
                        io::stderr(),
                        "{}",
                        format_reattach_recovery_log(&config.primary_interface().name, &reason)
                    );
                    let next = fresh_health(clock, BpfHealth::Ok, &reason)?;
                    health.update_and_persist(&config.general.data_dir, next);
                }
                Opened::Degraded(reason) => {
                    baseline = false;
                    if health.current.bpf != BpfHealth::Degraded || health.current.reason != reason
                    {
                        let _ = writeln!(io::stderr(), "{}", format_degraded_log(&reason));
                        let next = fresh_health(clock, BpfHealth::Degraded, &reason)?;
                        health.update_and_persist(&config.general.data_dir, next);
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
    }
}

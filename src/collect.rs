//! Resident sampler for `netledger collect`.
//!
//! The loop is single-threaded. One [`CollectSession`] owns the health record and the
//! slot table. Ledger writes stay inside `sample_once`. `collect-health.json` is a
//! separate file and does not advance ledger `seq`.

mod driver;
mod flush;
mod step;

#[cfg(feature = "ebpf")]
pub(crate) use step::format_error_chain;
pub use step::{
    AttachDecision, BpfHealth, CgroupLayout, CollectError, CollectHealth, CollectWake, EgressHook,
    FLUSH_INTERVAL, HEALTH_FILE_NAME, HEALTH_SCHEMA_VERSION, RESCAN_INTERVAL, Step, Tracked,
    classify_cgroup, decide_attach, health_path, kernel_at_least, plan, read_health, select_egress,
    write_health,
};

use std::collections::BTreeSet;
use std::io::{self, Write};
use std::time::{Duration, Instant};

use crate::caps::{self, LinuxCaps};
use crate::clock::Clock;
use crate::config::Config;
use crate::ledger::LedgerStore;
use crate::source::ProcNetDevSource;
use driver::{
    CgroupWatch, FsCgroupTree, Link, Opened, SignalFd, open_enabled, read_ifindex, sync_watches,
};
use flush::{
    FlushEnv, HealthState, RollupInput, SlotOps, flush_best_effort, flush_with, fresh_health,
    load_service_rollup, log_attached_rollup_error, search_limited_reason,
};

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
    let mut health = HealthState::new(if config.services.enabled {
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
    });
    health.persist(&config.general.data_dir);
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
                let next = fresh_health(clock, BpfHealth::Degraded, "primary interface changed")?;
                health.update_and_persist(&config.general.data_dir, next);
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
                    let next = fresh_health(clock, BpfHealth::Ok, &reason)?;
                    health.update_and_persist(&config.general.data_dir, next);
                }
                Opened::Degraded(reason) => {
                    baseline = false;
                    if health.current.bpf != BpfHealth::Degraded || health.current.reason != reason
                    {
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
        if tick_due {
            next_tick = Instant::now() + FLUSH_INTERVAL;
            next_rescan = Instant::now() + RESCAN_INTERVAL;
        } else if rescan_due {
            next_rescan = Instant::now() + RESCAN_INTERVAL;
        }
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
}

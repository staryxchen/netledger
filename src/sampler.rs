use std::collections::BTreeMap;
use std::fmt;

use jiff::Timestamp;
use jiff::civil::Date;
use jiff::tz::TimeZone;

use crate::clock::{Clock, ClockError, ClockSnapshot};
use crate::config::Config;
use crate::ledger::{
    AnomalyCounts, CurrentState, DayBucket, EntityCursor, LedgerError, LedgerStore,
};
use crate::source::{CounterSource, EntityKey, RawCounterSample, SourceError, TrafficBytes};

/// Maximum plausible link rate (100 Gbps = 12.5 GB/s) used to distinguish genuine u64 wraps
/// from counter resets (e.g. driver reloads or manual stats resets).
pub const MAX_WRAP_RATE_BYTES_PER_SEC: u64 = 12_500_000_000;

/// Maximum plausible packet rate (150 Mpps, matching 100 Gbps minimum Ethernet frame wire rate)
/// used to distinguish genuine u64 packet counter wraps from resets.
pub const MAX_WRAP_RATE_PACKETS_PER_SEC: u64 = 150_000_000;

/// Wall-clock forward jump tolerance relative to CLOCK_BOOTTIME elapsed seconds before treating
/// the jump as an NTP step instead of genuine elapsed downtime.
pub const MAX_CLOCK_DRIFT_SECS: i64 = 300;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SamplerError {
    Clock(ClockError),
    Source(SourceError),
    Ledger(LedgerError),
    State(String),
}

impl fmt::Display for SamplerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Clock(err) => write!(f, "clock error: {err}"),
            Self::Source(err) => write!(f, "counter source error: {err}"),
            Self::Ledger(err) => write!(f, "ledger error: {err}"),
            Self::State(msg) => write!(f, "sampler state error: {msg}"),
        }
    }
}

impl std::error::Error for SamplerError {}

impl From<ClockError> for SamplerError {
    fn from(value: ClockError) -> Self {
        Self::Clock(value)
    }
}

impl From<SourceError> for SamplerError {
    fn from(value: SourceError) -> Self {
        Self::Source(value)
    }
}

impl From<LedgerError> for SamplerError {
    fn from(value: LedgerError) -> Self {
        Self::Ledger(value)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CounterDelta {
    Normal(u64),
    Wrap(u64),
    Reset(u64),
}

impl CounterDelta {
    pub fn bytes(self) -> u64 {
        self.count()
    }

    pub fn count(self) -> u64 {
        match self {
            Self::Normal(v) | Self::Wrap(v) | Self::Reset(v) => v,
        }
    }
}

/// Computes the delta for a single 64-bit monotonic counter direction using a caller-supplied
/// maximum plausible per-second rate to distinguish genuine u64 wraps from counter resets.
pub fn compute_u64_delta_with_max_rate(
    prev: u64,
    curr: u64,
    boot_dt_ns: u64,
    max_wrap_rate_per_sec: u64,
) -> CounterDelta {
    if curr >= prev {
        return CounterDelta::Normal(curr - prev);
    }

    let wrap = prev.wrapping_neg().wrapping_add(curr);
    let dt_ns = (boot_dt_ns as u128).max(1_000_000_000);
    let max_plausible = (dt_ns * (max_wrap_rate_per_sec as u128)) / 1_000_000_000;
    if (wrap as u128) <= max_plausible {
        CounterDelta::Wrap(wrap)
    } else {
        CounterDelta::Reset(curr)
    }
}

/// Computes the byte delta for a single 64-bit monotonic counter direction.
pub fn compute_u64_delta(prev: u64, curr: u64, boot_dt_ns: u64) -> CounterDelta {
    compute_u64_delta_with_max_rate(prev, curr, boot_dt_ns, MAX_WRAP_RATE_BYTES_PER_SEC)
}

/// Proportionally splits `delta` across calendar days in `tz` over `[start, end]`,
/// guaranteeing exact byte conservation (`sum(slices) == delta`).
pub fn split_across_days(
    start: Timestamp,
    end: Timestamp,
    tz: &TimeZone,
    delta: TrafficBytes,
) -> Result<Vec<(Date, TrafficBytes)>, SamplerError> {
    let end_date = end.to_zoned_datetime(tz.clone()).date();
    if delta.is_zero() || end <= start {
        return Ok(vec![(end_date, delta)]);
    }

    let start_date = start.to_zoned_datetime(tz.clone()).date();
    if start_date == end_date {
        return Ok(vec![(end_date, delta)]);
    }

    let mut slices: Vec<(Date, u128)> = Vec::new();
    let mut cur_ts = start;
    let mut cur_date = start_date;

    while cur_date < end_date {
        let next_date = cur_date
            .tomorrow()
            .map_err(|err| SamplerError::State(format!("date overflow after {cur_date}: {err}")))?;
        let next_midnight = next_date
            .to_zoned_datetime(tz.clone())
            .map_err(|err| {
                SamplerError::State(format!("failed to resolve midnight for {next_date}: {err}"))
            })?
            .timestamp();
        let slice_end = if next_midnight < end {
            next_midnight
        } else {
            end
        };
        let slice_ns = u128::try_from((slice_end.as_nanosecond() - cur_ts.as_nanosecond()).max(0))
            .unwrap_or(0);
        slices.push((cur_date, slice_ns));
        cur_ts = slice_end;
        cur_date = next_date;
    }

    let final_ns =
        u128::try_from((end.as_nanosecond() - cur_ts.as_nanosecond()).max(0)).unwrap_or(0);
    slices.push((end_date, final_ns));

    let total_ns: u128 = slices.iter().map(|(_, ns)| *ns).sum();
    if total_ns == 0 {
        return Ok(vec![(end_date, delta)]);
    }

    let mut out = Vec::with_capacity(slices.len());
    let mut alloc_rx: u64 = 0;
    let mut alloc_tx: u64 = 0;

    for (idx, (date, slice_ns)) in slices.iter().enumerate() {
        let part = if idx + 1 == slices.len() {
            TrafficBytes::new(delta.rx_bytes - alloc_rx, delta.tx_bytes - alloc_tx)
        } else {
            let rx = u64::try_from((u128::from(delta.rx_bytes) * *slice_ns) / total_ns).map_err(
                |_| SamplerError::State("proportional day split exceeded u64".to_string()),
            )?;
            let tx = u64::try_from((u128::from(delta.tx_bytes) * *slice_ns) / total_ns).map_err(
                |_| SamplerError::State("proportional day split exceeded u64".to_string()),
            )?;
            alloc_rx += rx;
            alloc_tx += tx;
            TrafficBytes::new(rx, tx)
        };
        out.push((*date, part));
    }

    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SampleOutcome {
    pub sampled_at: Timestamp,
    /// Zero-allocation active ledger date for this sample, asserted by integration invariant tests.
    pub active_date: Date,
    pub deltas: BTreeMap<EntityKey, TrafficBytes>,
    pub missing_entities: Vec<EntityKey>,
    /// Zero-allocation anomaly counts observed in this sample, asserted by integration invariant tests.
    pub anomalies: AnomalyCounts,
}

/// Which entities a sampling cycle treats as expected.
///
/// [`SamplePurpose::Manual`] is `netledger sample`. It does not add configured service
/// units. [`SamplePurpose::Collect`] is `netledger collect`. It expects every configured
/// `services.units` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SamplePurpose {
    /// `netledger sample`: configured interfaces, plus keys this source actually returned.
    /// Configured units are not added, and service cursors omitted from the source stay as they are.
    Manual,
    /// Collector path: configured `services.units` join the expected-entity list. A unit with
    /// no sample keeps `cursor.missing = true`. `missing_interfaces` stays interface-only.
    Collect,
}

/// Executes one crash-consistent manual sample (`netledger sample`).
pub fn sample_once(
    config: &Config,
    source: &dyn CounterSource,
    clock: &dyn Clock,
    store: &LedgerStore,
) -> Result<SampleOutcome, SamplerError> {
    sample_once_with(config, source, clock, store, SamplePurpose::Manual)
}

/// Executes one crash-consistent sampling cycle.
///
/// [`SamplePurpose::Manual`] does not put configured units on the expected list, so a
/// manual sample cannot mark an existing service cursor missing. [`SamplePurpose::Collect`] does
/// when `config.services.enabled` is true.
pub fn sample_once_with(
    config: &Config,
    source: &dyn CounterSource,
    clock: &dyn Clock,
    store: &LedgerStore,
    purpose: SamplePurpose,
) -> Result<SampleOutcome, SamplerError> {
    if purpose == SamplePurpose::Collect && config.services.enabled {
        if let Err(err) = crate::cgroup::check_unit_limit(config.services.units.len()) {
            return Err(SamplerError::State(err.to_string()));
        }
    }

    let lock = store.lock_exclusive()?;
    // Finish any interrupted multi-file commit before reading fresh counters.
    store.recover_pending(&lock)?;
    let snap = clock.now()?;
    let raw_samples = source.read_counters()?;

    let mut samples_by_key: BTreeMap<EntityKey, RawCounterSample> = BTreeMap::new();
    for sample in raw_samples {
        if samples_by_key
            .insert(sample.entity.clone(), sample.clone())
            .is_some()
        {
            return Err(SamplerError::State(format!(
                "duplicate counter sample for {}",
                sample.entity
            )));
        }
    }

    let prev_state = store.read_current()?.unwrap_or_else(CurrentState::empty);
    // `commit` must not reread `current.json` to learn this. A saturated seq cannot order
    // the next flush against the archive.
    let next_seq = prev_state.seq.checked_add(1).ok_or_else(|| {
        SamplerError::State(
            "refusing to sample: persisted current.json seq is u64::MAX and cannot advance"
                .to_string(),
        )
    })?;
    let tz = config.timezone();
    let curr_date = snap.wall_time.to_zoned_datetime(tz.clone()).date();

    let mut next_state = prev_state.clone();
    next_state.seq = next_seq;
    next_state.updated_at = Some(snap.wall_time.to_string());

    let mut flushed_days: BTreeMap<Date, DayBucket> = BTreeMap::new();
    let mut sample_anomalies = AnomalyCounts::default();
    let mut clock_jump_recorded = false;

    let mut active_day = match prev_state.active_day {
        Some(prev_active) => {
            let prev_date = prev_active.parsed_date()?;
            if prev_date == curr_date {
                prev_active
            } else {
                if prev_date > curr_date {
                    sample_anomalies.clock_jumps = sample_anomalies.clock_jumps.saturating_add(1);
                    clock_jump_recorded = true;
                }
                if !prev_active.is_empty() {
                    flushed_days
                        .entry(prev_date)
                        .or_insert_with(|| DayBucket::new(prev_date))
                        .merge_from(&prev_active);
                }
                DayBucket::new(curr_date)
            }
        }
        None => DayBucket::new(curr_date),
    };

    // Configured interfaces, plus (on the collect path with services enabled) configured service
    // units that had no sample this cycle. Keys the source did return are always included.
    let mut expected_entities: Vec<EntityKey> = config
        .interfaces
        .iter()
        .map(|i| EntityKey::Interface(i.name.clone()))
        .collect();
    if purpose == SamplePurpose::Collect && config.services.enabled {
        for unit in &config.services.units {
            let key = EntityKey::Service(unit.clone());
            if !expected_entities.contains(&key) {
                expected_entities.push(key);
            }
        }
    }
    for key in samples_by_key.keys() {
        if !expected_entities.contains(key) {
            expected_entities.push(key.clone());
        }
    }

    let mut outcome_deltas = BTreeMap::new();
    let mut missing_entities = Vec::new();
    let mut host_reboot_recorded = false;

    for entity in expected_entities {
        let Some(sample) = samples_by_key.get(&entity) else {
            if let Some(cursor) = next_state.cursors.get_mut(&entity) {
                cursor.missing = true;
            }
            missing_entities.push(entity);
            continue;
        };

        let (delta, interval_start, jumped) = match prev_state.cursors.get(&entity) {
            None => (TrafficBytes::ZERO, None, false),
            Some(prev) => compute_entity_delta(
                prev,
                sample,
                &snap,
                &mut sample_anomalies,
                &mut host_reboot_recorded,
            )?,
        };

        if jumped && !clock_jump_recorded {
            sample_anomalies.clock_jumps = sample_anomalies.clock_jumps.saturating_add(1);
            clock_jump_recorded = true;
        }

        if !delta.is_zero() {
            let allocations = match interval_start {
                Some(start_ts) => split_across_days(start_ts, snap.wall_time, &tz, delta)?,
                None => vec![(curr_date, delta)],
            };

            for (date, part) in allocations {
                if part.is_zero() {
                    continue;
                }
                if date == curr_date {
                    active_day.add_traffic(&entity, part);
                } else {
                    flushed_days
                        .entry(date)
                        .or_insert_with(|| DayBucket::new(date))
                        .add_traffic(&entity, part);
                }
            }
        }

        outcome_deltas.insert(entity.clone(), delta);
        next_state.cursors.insert(
            entity,
            EntityCursor {
                boot_id: snap.boot_id.clone(),
                generation_id: sample.generation_id,
                boot_time_ns: snap.boot_time_ns,
                wall_time: snap.wall_time.to_string(),
                rx_bytes: sample.rx_bytes,
                tx_bytes: sample.tx_bytes,
                missing: false,
            },
        );
    }

    next_state.missing_interfaces = missing_entities
        .iter()
        .filter_map(|entity| match entity {
            EntityKey::Interface(name) => Some(name.clone()),
            EntityKey::Service(_) => None,
        })
        .collect();
    next_state.active_day = Some(active_day);
    next_state.anomalies.reboots = next_state
        .anomalies
        .reboots
        .saturating_add(sample_anomalies.reboots);
    next_state.anomalies.generation_changes = next_state
        .anomalies
        .generation_changes
        .saturating_add(sample_anomalies.generation_changes);
    next_state.anomalies.counter_wraps = next_state
        .anomalies
        .counter_wraps
        .saturating_add(sample_anomalies.counter_wraps);
    next_state.anomalies.counter_resets = next_state
        .anomalies
        .counter_resets
        .saturating_add(sample_anomalies.counter_resets);
    next_state.anomalies.clock_jumps = next_state
        .anomalies
        .clock_jumps
        .saturating_add(sample_anomalies.clock_jumps);

    store.commit(&lock, &flushed_days, &next_state)?;

    Ok(SampleOutcome {
        sampled_at: snap.wall_time,
        active_date: curr_date,
        deltas: outcome_deltas,
        missing_entities,
        anomalies: sample_anomalies,
    })
}

fn compute_entity_delta(
    prev: &EntityCursor,
    curr: &RawCounterSample,
    snap: &ClockSnapshot,
    anomalies: &mut AnomalyCounts,
    host_reboot_recorded: &mut bool,
) -> Result<(TrafficBytes, Option<Timestamp>, bool), SamplerError> {
    let prev_wall: Timestamp = prev.wall_time.parse().map_err(|err| {
        SamplerError::State(format!(
            "invalid cursor wall_time '{}': {err}",
            prev.wall_time
        ))
    })?;

    let rebooted = snap.boot_id != prev.boot_id || snap.boot_time_ns < prev.boot_time_ns;
    if rebooted {
        if !*host_reboot_recorded {
            anomalies.reboots = anomalies.reboots.saturating_add(1);
            *host_reboot_recorded = true;
        }
        let delta = TrafficBytes::new(curr.rx_bytes, curr.tx_bytes);
        if snap.wall_time < prev_wall {
            return Ok((delta, None, true));
        }
        let boot_secs = i64::try_from(snap.boot_time_ns / 1_000_000_000).unwrap_or(i64::MAX);
        let boot_wall = snap
            .wall_time
            .as_second()
            .checked_sub(boot_secs)
            .and_then(|s| Timestamp::from_second(s).ok());
        let start = match boot_wall {
            Some(bw) if bw >= prev_wall && bw <= snap.wall_time => Some(bw),
            _ => None,
        };
        return Ok((delta, start, false));
    }

    let boot_dt_ns = snap.boot_time_ns.saturating_sub(prev.boot_time_ns);
    let boot_dt_secs = (boot_dt_ns / 1_000_000_000) as i128;
    let wall_dt_secs = (snap.wall_time.as_second() as i128) - (prev_wall.as_second() as i128);
    let drift_secs = (wall_dt_secs - boot_dt_secs).unsigned_abs();

    let max_drift_secs = u128::try_from(MAX_CLOCK_DRIFT_SECS).unwrap_or(0);
    let (interval_start, clock_jumped) = if wall_dt_secs < 0 || drift_secs > max_drift_secs {
        (None, true)
    } else {
        (Some(prev_wall), false)
    };

    if curr.generation_id != prev.generation_id {
        anomalies.generation_changes = anomalies.generation_changes.saturating_add(1);
        return Ok((
            TrafficBytes::new(curr.rx_bytes, curr.tx_bytes),
            interval_start,
            clock_jumped,
        ));
    }

    let rx = compute_u64_delta(prev.rx_bytes, curr.rx_bytes, boot_dt_ns);
    let tx = compute_u64_delta(prev.tx_bytes, curr.tx_bytes, boot_dt_ns);
    for d in [rx, tx] {
        match d {
            CounterDelta::Normal(_) => {}
            CounterDelta::Wrap(_) => {
                anomalies.counter_wraps = anomalies.counter_wraps.saturating_add(1);
            }
            CounterDelta::Reset(_) => {
                anomalies.counter_resets = anomalies.counter_resets.saturating_add(1);
            }
        }
    }

    Ok((
        TrafficBytes::new(rx.bytes(), tx.bytes()),
        interval_start,
        clock_jumped,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::temp_dir;
    use std::cell::RefCell;
    use std::fs;
    use std::path::Path;

    struct MockClock {
        snap: RefCell<ClockSnapshot>,
    }

    impl MockClock {
        fn new(wall: &str, boot_secs: u64, boot_id: &str) -> Self {
            Self {
                snap: RefCell::new(ClockSnapshot {
                    wall_time: wall.parse().unwrap(),
                    boot_time_ns: boot_secs * 1_000_000_000,
                    boot_id: boot_id.to_string(),
                }),
            }
        }

        fn set(&self, wall: &str, boot_secs: u64, boot_id: &str) {
            *self.snap.borrow_mut() = ClockSnapshot {
                wall_time: wall.parse().unwrap(),
                boot_time_ns: boot_secs * 1_000_000_000,
                boot_id: boot_id.to_string(),
            };
        }
    }

    impl Clock for MockClock {
        fn now(&self) -> Result<ClockSnapshot, ClockError> {
            Ok(self.snap.borrow().clone())
        }
    }

    struct MockSource {
        samples: RefCell<Vec<RawCounterSample>>,
    }

    impl MockSource {
        fn new(samples: Vec<RawCounterSample>) -> Self {
            Self {
                samples: RefCell::new(samples),
            }
        }

        fn set(&self, samples: Vec<RawCounterSample>) {
            *self.samples.borrow_mut() = samples;
        }
    }

    impl CounterSource for MockSource {
        fn read_counters(&self) -> Result<Vec<RawCounterSample>, SourceError> {
            Ok(self.samples.borrow().clone())
        }
    }

    fn iface_sample(name: &str, rx: u64, tx: u64, ifindex: u64) -> RawCounterSample {
        RawCounterSample {
            entity: EntityKey::Interface(name.to_string()),
            rx_bytes: rx,
            tx_bytes: tx,
            rx_packets: 0,
            tx_packets: 0,
            generation_id: ifindex,
        }
    }

    fn test_config(dir: &Path, tz: &str) -> Config {
        Config::from_toml_str(&format!(
            r#"
            [general]
            data_dir = "{}"
            timezone = "{tz}"

            [[interfaces]]
            name = "eth0"
            primary = true

            [[interfaces]]
            name = "wg0"
            primary = false
            "#,
            dir.display()
        ))
        .unwrap()
    }

    #[test]
    fn computes_u64_normal_wrap_and_reset_deltas() {
        assert_eq!(
            compute_u64_delta(100, 250, 60_000_000_000),
            CounterDelta::Normal(150)
        );
        // Genuine u64 wrap near u64::MAX within 60s
        assert_eq!(
            compute_u64_delta(u64::MAX - 999, 500, 60_000_000_000),
            CounterDelta::Wrap(1500)
        );
        // Sub-second precision near 100 Gbps limit: 756 GB over 60.5s is valid (< 756.25 GB)
        let delta_756g = 756_000_000_000_u64;
        assert_eq!(
            compute_u64_delta(u64::MAX - delta_756g + 1, 0, 60_500_000_000),
            CounterDelta::Wrap(delta_756g)
        );
        // Implausible wrap (driver reset from 100 MiB back to 4096) -> Reset
        assert_eq!(
            compute_u64_delta(100_000_000, 4096, 60_000_000_000),
            CounterDelta::Reset(4096)
        );
        // 10 TiB dropping by 1 byte is not a wrap: the distance is ~u64::MAX, above the
        // 100 Gbps guard, so ADR-6 records Reset(curr) rather than a full-range wrap.
        let ten_tib = 10_u64 << 40;
        assert_eq!(
            compute_u64_delta(ten_tib, ten_tib - 1, 1_000_000_000),
            CounterDelta::Reset(ten_tib - 1)
        );
        // Packet-rate ceiling distinguishes genuine u64 packet wraps from resets.
        assert_eq!(
            compute_u64_delta_with_max_rate(
                u64::MAX - 99_999,
                50_000,
                1_000_000_000,
                MAX_WRAP_RATE_PACKETS_PER_SEC,
            ),
            CounterDelta::Wrap(150_000)
        );
        assert_eq!(
            compute_u64_delta_with_max_rate(
                u64::MAX - MAX_WRAP_RATE_PACKETS_PER_SEC,
                1,
                1_000_000_000,
                MAX_WRAP_RATE_PACKETS_PER_SEC,
            ),
            CounterDelta::Reset(1)
        );
    }

    #[test]
    fn splits_cross_day_and_cross_year_with_exact_byte_conservation() {
        let tz = TimeZone::get("Asia/Shanghai").unwrap();
        // 2026-12-31 23:59:30+08:00 -> 2027-01-01 00:00:30+08:00 (30s each side)
        let start: Timestamp = "2026-12-31T15:59:30Z".parse().unwrap();
        let end: Timestamp = "2026-12-31T16:00:30Z".parse().unwrap();
        let delta = TrafficBytes::new(101, 203);

        let parts = split_across_days(start, end, &tz, delta).unwrap();
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].0, Date::constant(2026, 12, 31));
        assert_eq!(parts[1].0, Date::constant(2027, 1, 1));
        assert_eq!(parts[0].1, TrafficBytes::new(50, 101));
        assert_eq!(parts[1].1, TrafficBytes::new(51, 102));
        assert_eq!(parts[0].1.rx_bytes + parts[1].1.rx_bytes, delta.rx_bytes);
        assert_eq!(parts[0].1.tx_bytes + parts[1].1.tx_bytes, delta.tx_bytes);

        // DST fall-back 25-hour day in America/New_York (2026-11-01)
        let ny = TimeZone::get("America/New_York").unwrap();
        let dst_start: Timestamp = "2026-11-01T04:00:00Z".parse().unwrap(); // 2026-11-01 00:00 EDT
        let dst_end: Timestamp = "2026-11-02T17:00:00Z".parse().unwrap(); // 2026-11-02 12:00 EST (25h + 12h = 37h)
        let dst_parts =
            split_across_days(dst_start, dst_end, &ny, TrafficBytes::new(3700, 7400)).unwrap();
        assert_eq!(dst_parts.len(), 2);
        assert_eq!(
            dst_parts[0],
            (Date::constant(2026, 11, 1), TrafficBytes::new(2500, 5000))
        );
        assert_eq!(
            dst_parts[1],
            (Date::constant(2026, 11, 2), TrafficBytes::new(1200, 2400))
        );
    }

    #[test]
    fn baseline_then_normal_then_reboot_and_rebuild_and_missing() {
        let dir = temp_dir("lifecycle");
        let cfg = test_config(&dir, "Asia/Shanghai");
        let store = LedgerStore::new(&dir);
        let clock = MockClock::new("2026-12-04T02:00:00Z", 1000, "boot-1");
        let source = MockSource::new(vec![
            iface_sample("eth0", 50_000, 80_000, 2),
            iface_sample("wg0", 1_000, 2_000, 5),
        ]);

        // 1. First sample only establishes baseline (zero delta)
        let r1 = sample_once(&cfg, &source, &clock, &store).unwrap();
        assert_eq!(
            r1.deltas[&EntityKey::Interface("eth0".to_string())],
            TrafficBytes::ZERO
        );
        assert!(r1.missing_entities.is_empty());

        // 2. Normal increment (+1000 rx, +2000 tx on eth0; wg0 temporarily missing)
        clock.set("2026-12-04T02:01:00Z", 1060, "boot-1");
        source.set(vec![iface_sample("eth0", 51_000, 82_000, 2)]);
        let r2 = sample_once(&cfg, &source, &clock, &store).unwrap();
        assert_eq!(
            r2.deltas[&EntityKey::Interface("eth0".to_string())],
            TrafficBytes::new(1_000, 2_000)
        );
        assert_eq!(
            r2.missing_entities,
            vec![EntityKey::Interface("wg0".to_string())]
        );
        let cur = store.read_current().unwrap().unwrap();
        assert!(cur.cursors.interfaces["wg0"].missing);
        assert_eq!(cur.cursors.interfaces["wg0"].rx_bytes, 1_000);

        // 3. wg0 rebuilt with new ifindex=9 -> counts full curr (300, 400); eth0 driver reset (from 51k to 500)
        clock.set("2026-12-04T02:02:00Z", 1120, "boot-1");
        source.set(vec![
            iface_sample("eth0", 500, 82_500, 2),
            iface_sample("wg0", 300, 400, 9),
        ]);
        let r3 = sample_once(&cfg, &source, &clock, &store).unwrap();
        assert_eq!(
            r3.deltas[&EntityKey::Interface("eth0".to_string())],
            TrafficBytes::new(500, 500)
        );
        assert_eq!(
            r3.deltas[&EntityKey::Interface("wg0".to_string())],
            TrafficBytes::new(300, 400)
        );
        assert_eq!(r3.anomalies.generation_changes, 1);
        assert_eq!(r3.anomalies.counter_resets, 1);

        // 4. Host reboot (new boot_id, boot_time=30s) -> counts post-boot traffic once, reboot counted once
        clock.set("2026-12-04T02:10:00Z", 30, "boot-2");
        source.set(vec![
            iface_sample("eth0", 700, 900, 2),
            iface_sample("wg0", 100, 200, 9),
        ]);
        let r4 = sample_once(&cfg, &source, &clock, &store).unwrap();
        assert_eq!(r4.anomalies.reboots, 1);
        assert_eq!(
            r4.deltas[&EntityKey::Interface("eth0".to_string())],
            TrafficBytes::new(700, 900)
        );

        let d = Date::constant(2026, 12, 4);
        let range = store.read_range(d, d).unwrap();
        assert_eq!(
            range[&d].interfaces["eth0"],
            TrafficBytes::new(1_000 + 500 + 700, 2_000 + 500 + 900)
        );
        assert_eq!(
            range[&d].interfaces["wg0"],
            TrafficBytes::new(300 + 100, 400 + 200)
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn handles_cross_day_flush_and_ntp_jumps_without_exploding_buckets() {
        let dir = temp_dir("ntp-crossday");
        let cfg = test_config(&dir, "Asia/Shanghai");
        let store = LedgerStore::new(&dir);

        // Baseline at 2026-12-03 23:59:30+08:00
        let clock = MockClock::new("2026-12-03T15:59:30Z", 1000, "boot-1");
        let source = MockSource::new(vec![iface_sample("eth0", 10_000, 20_000, 2)]);
        sample_once(&cfg, &source, &clock, &store).unwrap();

        // Cross midnight cleanly to 2026-12-04 00:00:30+08:00 (+600 rx, +1200 tx -> 300/600 per day)
        clock.set("2026-12-03T16:00:30Z", 1060, "boot-1");
        source.set(vec![iface_sample("eth0", 10_600, 21_200, 2)]);
        sample_once(&cfg, &source, &clock, &store).unwrap();
        let archived_2026 = store.read_year(2026).unwrap().unwrap();
        assert_eq!(
            archived_2026.days["2026-12-03"].interfaces["eth0"],
            TrafficBytes::new(300, 600)
        );

        // NTP forward jump of 10 days while boottime only advanced 60s -> attributed solely to curr_date
        clock.set("2026-12-13T16:01:30Z", 1120, "boot-1");
        source.set(vec![iface_sample("eth0", 11_600, 22_200, 2)]);
        let r_fwd = sample_once(&cfg, &source, &clock, &store).unwrap();
        assert_eq!(r_fwd.anomalies.clock_jumps, 1);

        // NTP backward jump by 2 days -> attributed to curr_date without error
        clock.set("2026-12-11T16:02:30Z", 1180, "boot-1");
        source.set(vec![iface_sample("eth0", 12_100, 22_700, 2)]);
        let r_bwd = sample_once(&cfg, &source, &clock, &store).unwrap();
        assert_eq!(r_bwd.anomalies.clock_jumps, 1);

        let d3 = Date::constant(2026, 12, 3);
        let d4 = Date::constant(2026, 12, 4);
        let d12 = Date::constant(2026, 12, 12);
        let d14 = Date::constant(2026, 12, 14);
        let all = store.read_range(d3, d14).unwrap();
        assert_eq!(all[&d3].interfaces["eth0"], TrafficBytes::new(300, 600));
        assert_eq!(all[&d4].interfaces["eth0"], TrafficBytes::new(300, 600));
        assert_eq!(
            all[&d14].interfaces["eth0"],
            TrafficBytes::new(1_000, 1_000)
        );
        assert_eq!(all[&d12].interfaces["eth0"], TrafficBytes::new(500, 500));
        // No intermediate phantom days created during 10-day NTP jump
        assert_eq!(all.len(), 4);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn attributes_service_samples_alongside_interfaces() {
        let dir = temp_dir("services");
        let cfg = test_config(&dir, "UTC");
        let store = LedgerStore::new(&dir);
        let clock = MockClock::new("2026-12-04T10:00:00Z", 500, "boot-1");
        let source = MockSource::new(vec![
            iface_sample("eth0", 1_000, 2_000, 2),
            RawCounterSample {
                entity: EntityKey::Service("xray.service".to_string()),
                rx_bytes: 500,
                tx_bytes: 1_000,
                rx_packets: 0,
                tx_packets: 0,
                generation_id: 42,
            },
        ]);
        sample_once(&cfg, &source, &clock, &store).unwrap();

        clock.set("2026-12-04T10:01:00Z", 560, "boot-1");
        source.set(vec![
            iface_sample("eth0", 1_800, 3_500, 2),
            RawCounterSample {
                entity: EntityKey::Service("xray.service".to_string()),
                rx_bytes: 1_100,
                tx_bytes: 2_200,
                rx_packets: 0,
                tx_packets: 0,
                generation_id: 42,
            },
        ]);
        sample_once(&cfg, &source, &clock, &store).unwrap();

        let d = Date::constant(2026, 12, 4);
        let range = store.read_range(d, d).unwrap();
        assert_eq!(range[&d].interfaces["eth0"], TrafficBytes::new(800, 1_500));
        assert_eq!(
            range[&d].services["xray.service"],
            TrafficBytes::new(600, 1_200)
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_backward_ntp_step_even_when_wall_dt_remains_positive() {
        let dir = temp_dir("ntp-partial-back");
        let cfg = test_config(&dir, "UTC");
        let store = LedgerStore::new(&dir);

        // Baseline at 2026-12-03T23:45:00Z
        let clock = MockClock::new("2026-12-03T23:45:00Z", 1_000, "boot-1");
        let source = MockSource::new(vec![iface_sample("eth0", 1_000, 2_000, 2)]);
        sample_once(&cfg, &source, &clock, &store).unwrap();

        // 1 hour of boottime elapsed (3600s), but NTP stepped back 30 min so wall_dt is +1800s.
        clock.set("2026-12-04T00:15:00Z", 4_600, "boot-1");
        source.set(vec![iface_sample("eth0", 2_000, 4_000, 2)]);
        let outcome = sample_once(&cfg, &source, &clock, &store).unwrap();
        assert_eq!(outcome.anomalies.clock_jumps, 1);

        let d3 = Date::constant(2026, 12, 3);
        let d4 = Date::constant(2026, 12, 4);
        let all = store.read_range(d3, d4).unwrap();
        assert!(!all.contains_key(&d3));
        assert_eq!(all[&d4].interfaces["eth0"], TrafficBytes::new(1_000, 2_000));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recovers_pending_commit_before_sampling_with_advancing_time_and_counters() {
        use crate::ledger::{LEDGER_SCHEMA_VERSION, PendingCommit, YearLedger};

        let dir = temp_dir("sample-recover");
        let cfg = test_config(&dir, "UTC");
        let store = LedgerStore::new(&dir);

        // Baseline on 2026-12-03T23:59:00Z (seq=1)
        let clock = MockClock::new("2026-12-03T23:59:00Z", 1_000, "boot-1");
        let source = MockSource::new(vec![iface_sample("eth0", 10_000, 20_000, 2)]);
        sample_once(&cfg, &source, &clock, &store).unwrap();

        // Simulate an interrupted midnight commit (seq=2) at 2026-12-04T00:01:00Z (+600 rx, +600 tx,
        // split 300/300 to Dec 3 and 300/300 to Dec 4) where ledger-2026.json already landed
        // and pending.json exists, but current.json is still at seq=1.
        let d3 = Date::constant(2026, 12, 3);
        let d4 = Date::constant(2026, 12, 4);

        let mut flushed_d3 = DayBucket::new(d3);
        flushed_d3.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(300, 300),
        );

        let mut pending_state = store.read_current().unwrap().unwrap();
        pending_state.seq = 2;
        pending_state.updated_at = Some("2026-12-04T00:01:00Z".to_string());
        let mut active_d4 = DayBucket::new(d4);
        active_d4.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(300, 300),
        );
        pending_state.active_day = Some(active_d4);
        let cur = pending_state.cursors.interfaces.get_mut("eth0").unwrap();
        cur.boot_time_ns = 1_120 * 1_000_000_000;
        cur.wall_time = "2026-12-04T00:01:00Z".to_string();
        cur.rx_bytes = 10_600;
        cur.tx_bytes = 20_600;

        let pending = PendingCommit {
            schema_version: LEDGER_SCHEMA_VERSION,
            seq: 2,
            flushed_days: BTreeMap::from([(d3.to_string(), flushed_d3.clone())]),
            next_state: pending_state,
        };
        fs::write(
            store.pending_path(),
            serde_json::to_vec_pretty(&pending).unwrap(),
        )
        .unwrap();

        let mut y = YearLedger::empty(2026);
        y.last_flush_seq = 2;
        y.days.insert(d3.to_string(), flushed_d3);
        fs::write(
            store.year_path(2026),
            serde_json::to_vec_pretty(&y).unwrap(),
        )
        .unwrap();

        // Next sample runs later with advancing time and counters (+400 rx, +500 tx on Dec 4).
        clock.set("2026-12-04T00:02:00Z", 1_180, "boot-1");
        source.set(vec![iface_sample("eth0", 11_000, 21_100, 2)]);
        let outcome = sample_once(&cfg, &source, &clock, &store).unwrap();
        assert_eq!(
            outcome.deltas[&EntityKey::Interface("eth0".to_string())],
            TrafficBytes::new(400, 500)
        );
        assert!(!store.pending_path().exists());

        // Exact conservation: Dec 3 = 300/300, Dec 4 = 300+400 / 300+500 (zero loss, zero dup).
        let all = store.read_range(d3, d4).unwrap();
        assert_eq!(all[&d3].interfaces["eth0"], TrafficBytes::new(300, 300));
        assert_eq!(all[&d4].interfaces["eth0"], TrafficBytes::new(700, 800));
        assert_eq!(store.read_current().unwrap().unwrap().seq, 3);

        let _ = fs::remove_dir_all(&dir);
    }

    fn single_iface_config(dir: &Path) -> Config {
        Config::from_toml_str(&format!(
            r#"
            [general]
            data_dir = "{}"
            timezone = "UTC"

            [[interfaces]]
            name = "eth0"
            "#,
            dir.display()
        ))
        .unwrap()
    }

    fn service_config(dir: &Path, units: &[&str]) -> Config {
        let joined = units
            .iter()
            .map(|unit| format!("\"{unit}\""))
            .collect::<Vec<_>>()
            .join(", ");
        Config::from_toml_str(&format!(
            r#"
            [general]
            data_dir = "{}"
            timezone = "UTC"

            [[interfaces]]
            name = "eth0"
            primary = true

            [[interfaces]]
            name = "wg0"
            primary = false

            [services]
            enabled = true
            units = [{joined}]
            "#,
            dir.display()
        ))
        .unwrap()
    }

    fn service_sample(unit: &str, rx: u64, tx: u64, generation_id: u64) -> RawCounterSample {
        RawCounterSample {
            entity: EntityKey::Service(unit.to_string()),
            rx_bytes: rx,
            tx_bytes: tx,
            rx_packets: 0,
            tx_packets: 0,
            generation_id,
        }
    }

    #[test]
    fn flush_then_reset_books_old_tail_once_and_then_only_the_new_cumulative() {
        use crate::cgroup::{UnitSlot, flush_then_reset};

        let dir = temp_dir("flush-reset");
        let cfg = single_iface_config(&dir);
        let store = LedgerStore::new(&dir);
        let clock = MockClock::new("2026-12-04T00:00:00Z", 1_000, "boot-1");
        let source = MockSource::new(vec![
            iface_sample("eth0", 1_000, 2_000, 2),
            service_sample("app.service", 100, 200, 10),
        ]);
        sample_once(&cfg, &source, &clock, &store).unwrap();

        clock.set("2026-12-04T00:01:00Z", 1_060, "boot-1");
        source.set(vec![
            iface_sample("eth0", 1_500, 2_500, 2),
            service_sample("app.service", 400, 700, 10),
        ]);
        let grown = sample_once(&cfg, &source, &clock, &store).unwrap();
        assert_eq!(
            grown.deltas[&EntityKey::Service("app.service".to_string())],
            TrafficBytes::new(300, 500)
        );

        let cursor = store.read_current().unwrap().unwrap();
        let saved = &cursor.cursors.services["app.service"];
        let planned = flush_then_reset(
            &[UnitSlot {
                unit: "app.service".to_string(),
                generation_id: saved.generation_id,
                rx_bytes: saved.rx_bytes,
                tx_bytes: saved.tx_bytes,
            }],
            &[UnitSlot {
                unit: "app.service".to_string(),
                generation_id: 11,
                rx_bytes: 450,
                tx_bytes: 800,
            }],
        )
        .unwrap();
        assert_eq!(planned.samples[0].generation_id, 10);
        assert_eq!(planned.slots[0].generation_id, 11);
        assert_eq!(planned.slots[0].rx_bytes, 0);

        clock.set("2026-12-04T00:02:00Z", 1_120, "boot-1");
        source.set(vec![iface_sample("eth0", 1_600, 2_700, 2)]);
        source
            .samples
            .borrow_mut()
            .extend(planned.samples.iter().cloned());
        let tail = sample_once(&cfg, &source, &clock, &store).unwrap();
        assert_eq!(tail.anomalies.generation_changes, 0);
        assert_eq!(
            tail.deltas[&EntityKey::Service("app.service".to_string())],
            TrafficBytes::new(50, 100)
        );

        let next = flush_then_reset(
            &planned.slots,
            &[UnitSlot {
                unit: "app.service".to_string(),
                generation_id: 11,
                rx_bytes: 30,
                tx_bytes: 40,
            }],
        )
        .unwrap();
        assert_eq!(next.samples[0].generation_id, 11);
        assert_eq!(next.samples[0].rx_bytes, 30);

        clock.set("2026-12-04T00:03:00Z", 1_180, "boot-1");
        source.set(vec![iface_sample("eth0", 2_000, 3_000, 2)]);
        source
            .samples
            .borrow_mut()
            .extend(next.samples.iter().cloned());
        let restarted = sample_once(&cfg, &source, &clock, &store).unwrap();
        assert_eq!(restarted.anomalies.generation_changes, 1);
        assert_eq!(
            restarted.deltas[&EntityKey::Service("app.service".to_string())],
            TrafficBytes::new(30, 40)
        );

        let d = Date::constant(2026, 12, 4);
        let range = store.read_range(d, d).unwrap();
        assert_eq!(
            range[&d].services["app.service"],
            TrafficBytes::new(380, 640)
        );
        assert_eq!(
            range[&d].interfaces["eth0"],
            TrafficBytes::new(1_000, 1_000)
        );
        let raw = fs::read_to_string(store.current_path()).unwrap();
        let value: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert!(value.get("unattributed").is_none());
        assert!(
            value["active_day"]["services"]
                .get("unattributed")
                .is_none()
        );
        assert!(value["cursors"]["services"].get("unattributed").is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_marks_absent_units_missing_while_manual_sample_does_not() {
        let dir = temp_dir("collect-missing");
        let cfg = service_config(&dir, &["app.service"]);
        let store = LedgerStore::new(&dir);
        let clock = MockClock::new("2026-12-04T00:00:00Z", 1_000, "boot-1");
        let source = MockSource::new(vec![
            iface_sample("eth0", 1_000, 2_000, 2),
            iface_sample("wg0", 10, 20, 5),
        ]);

        let first =
            sample_once_with(&cfg, &source, &clock, &store, SamplePurpose::Collect).unwrap();
        assert!(
            first
                .missing_entities
                .contains(&EntityKey::Service("app.service".to_string()))
        );
        assert!(
            !first
                .missing_entities
                .iter()
                .any(|entity| matches!(entity, EntityKey::Interface(_)))
        );
        let state = store.read_current().unwrap().unwrap();
        assert!(!state.cursors.services.contains_key("app.service"));
        assert!(state.missing_interfaces.is_empty());

        clock.set("2026-12-04T00:01:00Z", 1_060, "boot-1");
        source.set(vec![
            iface_sample("eth0", 1_500, 2_400, 2),
            iface_sample("wg0", 10, 20, 5),
            service_sample("app.service", 100, 200, 10),
        ]);
        sample_once_with(&cfg, &source, &clock, &store, SamplePurpose::Collect).unwrap();
        let established = store.read_current().unwrap().unwrap();
        assert!(!established.cursors.services["app.service"].missing);
        assert_eq!(established.cursors.services["app.service"].rx_bytes, 100);

        clock.set("2026-12-04T00:02:00Z", 1_120, "boot-1");
        source.set(vec![iface_sample("eth0", 1_900, 2_900, 2)]);
        let missing =
            sample_once_with(&cfg, &source, &clock, &store, SamplePurpose::Collect).unwrap();
        assert!(
            missing
                .missing_entities
                .contains(&EntityKey::Service("app.service".to_string()))
        );
        assert!(
            missing
                .missing_entities
                .contains(&EntityKey::Interface("wg0".to_string()))
        );
        let state = store.read_current().unwrap().unwrap();
        assert!(state.cursors.services["app.service"].missing);
        assert_eq!(state.cursors.services["app.service"].rx_bytes, 100);
        assert_eq!(state.cursors.services["app.service"].tx_bytes, 200);
        assert!(state.cursors.interfaces["wg0"].missing);
        assert_eq!(state.missing_interfaces.len(), 1);
        assert!(state.missing_interfaces.contains("wg0"));
        assert!(
            !state
                .missing_interfaces
                .iter()
                .any(|name| name.contains("service"))
        );

        let d = Date::constant(2026, 12, 4);
        let range = store.read_range(d, d).unwrap();
        assert_eq!(range[&d].interfaces["eth0"], TrafficBytes::new(900, 900));

        clock.set("2026-12-04T00:03:00Z", 1_180, "boot-1");
        source.set(vec![
            iface_sample("eth0", 2_200, 3_200, 2),
            iface_sample("wg0", 40, 50, 5),
        ]);
        sample_once(&cfg, &source, &clock, &store).unwrap();
        let after_manual = store.read_current().unwrap().unwrap();
        assert!(after_manual.cursors.services["app.service"].missing);
        assert_eq!(after_manual.cursors.services["app.service"].rx_bytes, 100);
        assert_eq!(after_manual.cursors.interfaces["eth0"].rx_bytes, 2_200);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn manual_sample_does_not_mark_a_live_service_cursor_missing() {
        let dir = temp_dir("manual-keeps-service");
        let cfg = service_config(&dir, &["app.service", "edge-proxy.service"]);
        let store = LedgerStore::new(&dir);
        let clock = MockClock::new("2026-12-04T00:00:00Z", 1_000, "boot-1");
        let source = MockSource::new(vec![
            iface_sample("eth0", 1_000, 2_000, 2),
            iface_sample("wg0", 10, 20, 5),
            service_sample("app.service", 100, 200, 10),
            service_sample("edge-proxy.service", 5, 6, 12),
        ]);
        sample_once_with(&cfg, &source, &clock, &store, SamplePurpose::Collect).unwrap();

        clock.set("2026-12-04T00:01:00Z", 1_060, "boot-1");
        source.set(vec![
            iface_sample("eth0", 1_800, 2_600, 2),
            iface_sample("wg0", 15, 25, 5),
        ]);
        let outcome = sample_once(&cfg, &source, &clock, &store).unwrap();
        assert!(
            !outcome
                .missing_entities
                .iter()
                .any(|entity| matches!(entity, EntityKey::Service(_)))
        );
        let state = store.read_current().unwrap().unwrap();
        assert!(!state.cursors.services["app.service"].missing);
        assert_eq!(state.cursors.services["app.service"].rx_bytes, 100);
        assert_eq!(state.cursors.services["app.service"].generation_id, 10);
        assert!(!state.cursors.services["edge-proxy.service"].missing);
        assert_eq!(state.cursors.services["edge-proxy.service"].rx_bytes, 5);
        assert_eq!(state.cursors.interfaces["eth0"].rx_bytes, 1_800);
        assert!(state.missing_interfaces.is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_rejects_more_than_32_configured_units() {
        let dir = temp_dir("too-many-units");
        let units: Vec<String> = (0..32).map(|i| format!("unit{i}.service")).collect();
        let refs: Vec<&str> = units.iter().map(String::as_str).collect();
        let mut cfg = service_config(&dir, &refs);
        cfg.services.units.push("unit32.service".to_string());
        let store = LedgerStore::new(&dir);
        let clock = MockClock::new("2026-12-04T00:00:00Z", 1_000, "boot-1");
        let source = MockSource::new(vec![iface_sample("eth0", 1, 1, 2)]);
        let err =
            sample_once_with(&cfg, &source, &clock, &store, SamplePurpose::Collect).unwrap_err();
        assert!(err.to_string().contains("32"));
        assert!(!store.current_path().exists());

        cfg.services.enabled = false;
        let outcome =
            sample_once_with(&cfg, &source, &clock, &store, SamplePurpose::Collect).unwrap();
        assert!(
            !outcome
                .missing_entities
                .iter()
                .any(|entity| matches!(entity, EntityKey::Service(_)))
        );
        assert!(store.current_path().exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn collect_with_services_disabled_keeps_nic_sampling_without_marking_services_missing() {
        let dir = temp_dir("collect-disabled-services");
        let mut cfg = service_config(&dir, &["app.service"]);
        let store = LedgerStore::new(&dir);
        let clock = MockClock::new("2026-12-04T00:00:00Z", 1_000, "boot-1");
        let source = MockSource::new(vec![
            iface_sample("eth0", 1_000, 2_000, 2),
            iface_sample("wg0", 10, 20, 5),
            service_sample("app.service", 100, 200, 10),
        ]);
        sample_once_with(&cfg, &source, &clock, &store, SamplePurpose::Collect).unwrap();

        cfg.services.enabled = false;
        clock.set("2026-12-04T00:01:00Z", 1_060, "boot-1");
        source.set(vec![
            iface_sample("eth0", 1_500, 2_400, 2),
            iface_sample("wg0", 15, 25, 5),
        ]);
        let outcome =
            sample_once_with(&cfg, &source, &clock, &store, SamplePurpose::Collect).unwrap();
        assert!(
            !outcome
                .missing_entities
                .iter()
                .any(|entity| matches!(entity, EntityKey::Service(_)))
        );
        assert_eq!(
            outcome.deltas[&EntityKey::Interface("eth0".to_string())],
            TrafficBytes::new(500, 400)
        );
        let state = store.read_current().unwrap().unwrap();
        assert!(!state.cursors.services["app.service"].missing);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn splits_three_days_and_a_23_hour_spring_forward_day() {
        let utc = TimeZone::UTC;
        let start: Timestamp = "2026-12-01T00:00:00Z".parse().unwrap();
        let end: Timestamp = "2026-12-03T12:00:00Z".parse().unwrap();
        let parts = split_across_days(start, end, &utc, TrafficBytes::new(60, 120)).unwrap();
        assert_eq!(
            parts,
            vec![
                (Date::constant(2026, 12, 1), TrafficBytes::new(24, 48)),
                (Date::constant(2026, 12, 2), TrafficBytes::new(24, 48)),
                (Date::constant(2026, 12, 3), TrafficBytes::new(12, 24)),
            ]
        );

        // America/New_York springs forward on 2026-03-08, so that local day is 23h.
        // 2026-03-08 00:00 EST -> 2026-03-09 01:00 EDT is 23h + 1h.
        let ny = TimeZone::get("America/New_York").unwrap();
        let spring_start: Timestamp = "2026-03-08T05:00:00Z".parse().unwrap();
        let spring_end: Timestamp = "2026-03-09T05:00:00Z".parse().unwrap();
        let spring =
            split_across_days(spring_start, spring_end, &ny, TrafficBytes::new(2400, 4800))
                .unwrap();
        assert_eq!(
            spring,
            vec![
                (Date::constant(2026, 3, 8), TrafficBytes::new(2300, 4600)),
                (Date::constant(2026, 3, 9), TrafficBytes::new(100, 200)),
            ]
        );
    }

    #[test]
    fn same_boot_id_with_earlier_boot_time_counts_the_full_counter_once() {
        let dir = temp_dir("boot-time-regress");
        let cfg = single_iface_config(&dir);
        let store = LedgerStore::new(&dir);
        let clock = MockClock::new("2026-12-04T01:00:00Z", 5_000, "boot-1");
        let source = MockSource::new(vec![iface_sample("eth0", 5_000, 8_000, 2)]);
        sample_once(&cfg, &source, &clock, &store).unwrap();

        clock.set("2026-12-04T01:01:00Z", 30, "boot-1");
        source.set(vec![iface_sample("eth0", 700, 900, 2)]);
        let outcome = sample_once(&cfg, &source, &clock, &store).unwrap();
        assert_eq!(outcome.anomalies.reboots, 1);
        assert_eq!(outcome.anomalies.counter_resets, 0);
        assert_eq!(outcome.anomalies.counter_wraps, 0);
        assert_eq!(
            outcome.deltas[&EntityKey::Interface("eth0".to_string())],
            TrafficBytes::new(700, 900)
        );
        let day = Date::constant(2026, 12, 4);
        let range = store.read_range(day, day).unwrap();
        assert_eq!(range[&day].interfaces["eth0"], TrafficBytes::new(700, 900));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn cross_day_sample_rejects_max_seq_without_touching_ledger_files() {
        use crate::ledger::YearLedger;

        let dir = temp_dir("seq-max");
        let cfg = single_iface_config(&dir);
        let store = LedgerStore::new(&dir);
        fs::create_dir_all(&dir).unwrap();

        let d3 = Date::constant(2026, 12, 3);
        let mut state = CurrentState::empty();
        state.seq = u64::MAX;
        state.updated_at = Some("2026-12-03T00:00:00Z".to_string());
        state.active_day = Some({
            let mut active = DayBucket::new(d3);
            active.add_traffic(
                &EntityKey::Interface("eth0".to_string()),
                TrafficBytes::new(40, 50),
            );
            active
        });
        state.cursors.insert(
            EntityKey::Interface("eth0".to_string()),
            EntityCursor {
                boot_id: "boot-1".to_string(),
                generation_id: 2,
                boot_time_ns: 1_000 * 1_000_000_000,
                wall_time: "2026-12-03T00:00:00Z".to_string(),
                rx_bytes: 1_000,
                tx_bytes: 2_000,
                missing: false,
            },
        );
        let mut year = YearLedger::empty(2026);
        year.last_flush_seq = 7;
        let mut archived = DayBucket::new(d3);
        archived.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(9, 8),
        );
        year.days.insert(d3.to_string(), archived);
        fs::write(
            store.current_path(),
            serde_json::to_vec_pretty(&state).unwrap(),
        )
        .unwrap();
        fs::write(
            store.year_path(2026),
            serde_json::to_vec_pretty(&year).unwrap(),
        )
        .unwrap();
        let current_before = fs::read(store.current_path()).unwrap();
        let year_before = fs::read(store.year_path(2026)).unwrap();

        let clock = MockClock::new("2026-12-04T00:00:00Z", 1_060, "boot-1");
        let source = MockSource::new(vec![iface_sample("eth0", 1_500, 2_500, 2)]);
        let err = sample_once(&cfg, &source, &clock, &store).unwrap_err();
        assert!(err.to_string().contains("u64::MAX"), "{err}");
        assert_eq!(fs::read(store.current_path()).unwrap(), current_before);
        assert_eq!(fs::read(store.year_path(2026)).unwrap(), year_before);
        assert!(!store.pending_path().exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn persisted_anomaly_counters_saturate_at_u64_max() {
        let dir = temp_dir("anomaly-sat");
        let cfg = single_iface_config(&dir);
        let store = LedgerStore::new(&dir);
        let ten_tib = 10_u64 << 40;
        let clock = MockClock::new("2026-12-04T00:00:00Z", 1_000, "boot-1");
        let source = MockSource::new(vec![iface_sample("eth0", ten_tib, u64::MAX - 1_000, 2)]);
        sample_once(&cfg, &source, &clock, &store).unwrap();

        let mut state = store.read_current().unwrap().unwrap();
        state.anomalies = AnomalyCounts {
            reboots: u64::MAX,
            generation_changes: u64::MAX,
            counter_wraps: u64::MAX,
            counter_resets: u64::MAX,
            clock_jumps: u64::MAX,
        };
        fs::write(
            store.current_path(),
            serde_json::to_vec_pretty(&state).unwrap(),
        )
        .unwrap();

        clock.set("2026-12-04T00:01:00Z", 1_060, "boot-1");
        source.set(vec![iface_sample("eth0", ten_tib - 1, 500, 2)]);
        let reset = sample_once(&cfg, &source, &clock, &store).unwrap();
        assert_eq!(reset.anomalies.counter_resets, 1);
        assert_eq!(reset.anomalies.counter_wraps, 1);

        clock.set("2026-12-04T00:02:00Z", 1_120, "boot-1");
        source.set(vec![iface_sample("eth0", 10, 10, 9)]);
        let generation = sample_once(&cfg, &source, &clock, &store).unwrap();
        assert_eq!(generation.anomalies.generation_changes, 1);

        clock.set("2026-12-04T00:07:01Z", 1_120, "boot-1");
        source.set(vec![iface_sample("eth0", 10, 10, 9)]);
        let jump = sample_once(&cfg, &source, &clock, &store).unwrap();
        assert_eq!(jump.anomalies.clock_jumps, 1);

        clock.set("2026-12-04T00:08:01Z", 10, "boot-1");
        source.set(vec![iface_sample("eth0", 20, 20, 9)]);
        let reboot = sample_once(&cfg, &source, &clock, &store).unwrap();
        assert_eq!(reboot.anomalies.reboots, 1);

        let persisted = store.read_current().unwrap().unwrap().anomalies;
        assert_eq!(persisted.reboots, u64::MAX);
        assert_eq!(persisted.generation_changes, u64::MAX);
        assert_eq!(persisted.counter_wraps, u64::MAX);
        assert_eq!(persisted.counter_resets, u64::MAX);
        assert_eq!(persisted.clock_jumps, u64::MAX);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn duplicate_samples_and_bad_cursor_wall_time_do_not_write() {
        let dir = temp_dir("dup-sample");
        let cfg = single_iface_config(&dir);
        let store = LedgerStore::new(&dir);
        let clock = MockClock::new("2026-12-04T00:00:00Z", 1_000, "boot-1");
        let source = MockSource::new(vec![
            iface_sample("eth0", 10, 20, 2),
            iface_sample("eth0", 11, 21, 2),
        ]);
        let err = sample_once(&cfg, &source, &clock, &store).unwrap_err();
        assert!(
            err.to_string().contains("duplicate counter sample"),
            "{err}"
        );
        assert!(!store.current_path().exists());
        assert!(!store.year_path(2026).exists());
        let _ = fs::remove_dir_all(&dir);

        let dir = temp_dir("bad-wall");
        let cfg = single_iface_config(&dir);
        let store = LedgerStore::new(&dir);
        let clock = MockClock::new("2026-12-03T00:00:00Z", 1_000, "boot-1");
        let source = MockSource::new(vec![iface_sample("eth0", 1_000, 2_000, 2)]);
        sample_once(&cfg, &source, &clock, &store).unwrap();
        clock.set("2026-12-03T00:01:00Z", 1_060, "boot-1");
        source.set(vec![iface_sample("eth0", 1_400, 2_500, 2)]);
        sample_once(&cfg, &source, &clock, &store).unwrap();

        let mut state = store.read_current().unwrap().unwrap();
        state.cursors.interfaces.get_mut("eth0").unwrap().wall_time = "not-a-timestamp".to_string();
        fs::write(
            store.current_path(),
            serde_json::to_vec_pretty(&state).unwrap(),
        )
        .unwrap();
        let current_before = fs::read(store.current_path()).unwrap();
        let year_before = store.year_path(2026).exists();

        clock.set("2026-12-04T00:00:00Z", 1_120, "boot-1");
        source.set(vec![iface_sample("eth0", 1_900, 3_000, 2)]);
        let err = sample_once(&cfg, &source, &clock, &store).unwrap_err();
        assert!(
            err.to_string().contains("invalid cursor wall_time"),
            "{err}"
        );
        assert_eq!(fs::read(store.current_path()).unwrap(), current_before);
        assert_eq!(store.year_path(2026).exists(), year_before);
        assert!(!store.pending_path().exists());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn clock_drift_of_300s_splits_the_day_and_301s_is_a_jump() {
        let run = |end: &str| {
            let dir = temp_dir("drift");
            let cfg = single_iface_config(&dir);
            let store = LedgerStore::new(&dir);
            let clock = MockClock::new("2026-12-03T23:55:00Z", 1_000, "boot-1");
            let source = MockSource::new(vec![iface_sample("eth0", 1_000, 2_000, 2)]);
            sample_once(&cfg, &source, &clock, &store).unwrap();
            clock.set(end, 1_000, "boot-1");
            source.set(vec![iface_sample("eth0", 1_600, 2_600, 2)]);
            let outcome = sample_once(&cfg, &source, &clock, &store).unwrap();
            let d3 = Date::constant(2026, 12, 3);
            let d4 = Date::constant(2026, 12, 4);
            let all = store.read_range(d3, d4).unwrap();
            let on = |day: Date| {
                all.get(&day)
                    .and_then(|bucket| bucket.interfaces.get("eth0"))
                    .copied()
                    .unwrap_or(TrafficBytes::ZERO)
            };
            let jumps = outcome.anomalies.clock_jumps;
            let _ = fs::remove_dir_all(&dir);
            (jumps, on(d3), on(d4))
        };

        let (jumps_300, dec3, dec4) = run("2026-12-04T00:00:00Z");
        assert_eq!(jumps_300, 0);
        assert_eq!(dec3, TrafficBytes::new(600, 600));
        assert_eq!(dec4, TrafficBytes::ZERO);

        let (jumps_301, dec3, dec4) = run("2026-12-04T00:00:01Z");
        assert_eq!(jumps_301, 1);
        assert_eq!(dec3, TrafficBytes::ZERO);
        assert_eq!(dec4, TrafficBytes::new(600, 600));
    }
}

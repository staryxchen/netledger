//! Seeded, deterministic invariants for the accounting core.
//!
//! The oracle below is independent of `compute_u64_delta`, `split_across_days`, and
//! `finish_pending`: it restates ADR-6 / ADR-7 (wrap vs reset, reboot and generation
//! absolutes, proportional day splits with the remainder on the last slice, and
//! `unattributed = primary - Σ units` kept signed). Each step compares that oracle to
//! the bytes actually stored in `current.json` and `ledger-YYYY.json`.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use jiff::SignedDuration;
use jiff::Timestamp;
use jiff::civil::Date;
use jiff::tz::TimeZone;

use netledger::bpf_account::{HopSide, Packet, ServiceCounters};
use netledger::cgroup::{self, UnitSlot, flush_then_reset};
use netledger::clock::{Clock, ClockError, ClockSnapshot};
use netledger::config::Config;
use netledger::ledger::{
    AnomalyCounts, CurrentState, DayBucket, LEDGER_SCHEMA_VERSION, LedgerStore, PendingCommit,
    YearLedger,
};
use netledger::report::{HistoryGranularity, build_history, build_status};
use netledger::sampler::{self, SamplePurpose, sample_once_with};
use netledger::source::{CounterSource, EntityKey, RawCounterSample, SourceError, TrafficBytes};

fn write_json(path: &Path, value: &impl serde::Serialize) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut payload = serde_json::to_vec_pretty(value).map_err(std::io::Error::other)?;
    payload.push(b'\n');
    fs::write(path, payload)
}

const POISON_RX: u64 = 888_888_887;
const WRAP_RATE: u128 = 12_500_000_000;

struct Scenario {
    seed: u64,
    tz: &'static str,
    start: &'static str,
    /// Forward instant. The walk elapses here with boot time matched, then steps 90s
    /// so the span crosses a year boundary or a DST transition in `tz`.
    boundary: &'static str,
}

const SCENARIOS: &[Scenario] = &[
    Scenario {
        seed: 0xA11C_E001,
        tz: "UTC",
        start: "2026-12-31T23:30:00Z",
        boundary: "2026-12-31T23:59:15Z",
    },
    Scenario {
        seed: 0x5EED_0002,
        tz: "Asia/Shanghai",
        start: "2026-12-31T15:30:00Z",
        boundary: "2026-12-31T15:59:15Z",
    },
    Scenario {
        seed: 0x1111_0003,
        tz: "America/New_York",
        start: "2026-03-08T05:10:00Z",
        boundary: "2026-03-09T04:58:30Z",
    },
    Scenario {
        seed: 0x2222_0004,
        tz: "America/New_York",
        start: "2026-11-01T05:10:00Z",
        boundary: "2026-11-02T04:58:30Z",
    },
    Scenario {
        seed: 0x3333_0005,
        tz: "Europe/Berlin",
        start: "2026-03-28T23:10:00Z",
        boundary: "2026-03-29T00:58:30Z",
    },
    Scenario {
        seed: 0x4444_0006,
        tz: "Australia/Sydney",
        start: "2026-04-04T14:10:00Z",
        boundary: "2026-04-05T13:58:00Z",
    },
    Scenario {
        seed: 0x5555_0007,
        tz: "Pacific/Auckland",
        start: "2026-09-26T13:10:00Z",
        boundary: "2026-09-27T10:58:00Z",
    },
    Scenario {
        seed: 0x6666_0008,
        tz: "America/Los_Angeles",
        start: "2026-11-01T08:10:00Z",
        boundary: "2026-11-02T07:58:00Z",
    },
];

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next_u64(&mut self) -> u64 {
        // SplitMix64
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n.max(1)
    }
}

struct MockClock {
    snap: RefCell<ClockSnapshot>,
}

impl MockClock {
    fn new(snap: ClockSnapshot) -> Self {
        Self {
            snap: RefCell::new(snap),
        }
    }

    fn set(&self, snap: ClockSnapshot) {
        *self.snap.borrow_mut() = snap;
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
    fn new() -> Self {
        Self {
            samples: RefCell::new(Vec::new()),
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

#[derive(Clone)]
struct Nic {
    name: &'static str,
    present: bool,
    ifindex: u64,
    rx: u64,
    tx: u64,
}

#[derive(Clone)]
struct UnitLive {
    name: &'static str,
    present: bool,
    generation: u64,
    rx: u64,
    tx: u64,
}

#[derive(Clone)]
struct Cur {
    boot_id: String,
    boot_ns: u64,
    wall: Timestamp,
    generation: u64,
    rx: u64,
    tx: u64,
    missing: bool,
}

struct StepSpec {
    deltas: BTreeMap<EntityKey, TrafficBytes>,
    missing: Vec<EntityKey>,
    anomalies: AnomalyCounts,
    allocations: Vec<(Date, EntityKey, TrafficBytes)>,
}

struct World {
    seed: u64,
    tz: TimeZone,
    boundary: Timestamp,
    cfg: Config,
    store: LedgerStore,
    clock: MockClock,
    source: MockSource,
    wall: Timestamp,
    boot_ns: u64,
    boot_serial: u64,
    nics: Vec<Nic>,
    units: Vec<UnitLive>,
    cursors: BTreeMap<EntityKey, Cur>,
    active_date: Option<Date>,
    expected: BTreeMap<(Date, EntityKey), (u128, u128)>,
    anomalies: AnomalyCounts,
    seq: u64,
    prev_stored: BTreeMap<(Date, EntityKey), (u64, u64)>,
    rng: Rng,
    next_ifindex: u64,
    next_gen: u64,
}

fn temp_dir(tag: &str) -> PathBuf {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "netledger-inv-{tag}-{}-{nanos}",
        std::process::id()
    ))
}

fn config_for(dir: &Path, tz: &str) -> Config {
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

        [services]
        enabled = true
        units = ["app.service", "edge.service", "ssh.socket"]
        "#,
        dir.display()
    ))
    .unwrap()
}

fn zoned_timestamp(tz: &TimeZone, y: i16, m: i8, d: i8, hh: i8, mm: i8, ss: i8) -> Timestamp {
    Date::new(y, m, d)
        .unwrap()
        .at(hh, mm, ss, 0)
        .to_zoned(tz.clone())
        .unwrap()
        .timestamp()
}

fn next_midnight(wall: Timestamp, tz: &TimeZone) -> Timestamp {
    let date = wall.to_zoned(tz.clone()).date();
    date.tomorrow()
        .unwrap()
        .to_zoned(tz.clone())
        .unwrap()
        .timestamp()
}

fn spec_u64_delta(prev: u64, curr: u64, boot_dt_ns: u64) -> (u64, bool, bool) {
    if curr >= prev {
        return (curr - prev, false, false);
    }
    let wrap = prev.wrapping_neg().wrapping_add(curr);
    let dt_ns = (boot_dt_ns as u128).max(1_000_000_000);
    let max_plausible = dt_ns * WRAP_RATE / 1_000_000_000;
    if (wrap as u128) <= max_plausible {
        (wrap, true, false)
    } else {
        (curr, false, true)
    }
}

fn spec_split(
    start: Timestamp,
    end: Timestamp,
    tz: &TimeZone,
    delta: TrafficBytes,
) -> Vec<(Date, TrafficBytes)> {
    let end_date = end.to_zoned(tz.clone()).date();
    if delta.is_zero() || end <= start {
        return vec![(end_date, delta)];
    }
    let start_date = start.to_zoned(tz.clone()).date();
    if start_date == end_date {
        return vec![(end_date, delta)];
    }

    let mut slices: Vec<(Date, u128)> = Vec::new();
    let mut cur_ts = start;
    let mut cur_date = start_date;
    while cur_date < end_date {
        let next_date = cur_date.tomorrow().unwrap();
        let next_midnight = next_date.to_zoned(tz.clone()).unwrap().timestamp();
        let slice_end = if next_midnight < end {
            next_midnight
        } else {
            end
        };
        let slice_ns = (slice_end.as_nanosecond() - cur_ts.as_nanosecond()).max(0) as u128;
        slices.push((cur_date, slice_ns));
        cur_ts = slice_end;
        cur_date = next_date;
    }
    let final_ns = (end.as_nanosecond() - cur_ts.as_nanosecond()).max(0) as u128;
    slices.push((end_date, final_ns));

    let total_ns: u128 = slices.iter().map(|(_, ns)| *ns).sum();
    if total_ns == 0 {
        return vec![(end_date, delta)];
    }

    let mut out = Vec::with_capacity(slices.len());
    let mut alloc_rx: u64 = 0;
    let mut alloc_tx: u64 = 0;
    for (idx, (date, slice_ns)) in slices.iter().enumerate() {
        let part = if idx + 1 == slices.len() {
            TrafficBytes::new(delta.rx_bytes - alloc_rx, delta.tx_bytes - alloc_tx)
        } else {
            let rx = ((delta.rx_bytes as u128 * *slice_ns) / total_ns) as u64;
            let tx = ((delta.tx_bytes as u128 * *slice_ns) / total_ns) as u64;
            alloc_rx += rx;
            alloc_tx += tx;
            TrafficBytes::new(rx, tx)
        };
        out.push((*date, part));
    }
    out
}

fn spec_flush(prev: &[UnitSlot], observed: &[UnitSlot]) -> (Vec<RawCounterSample>, Vec<UnitSlot>) {
    let mut prev_by_unit: BTreeMap<&str, &UnitSlot> = BTreeMap::new();
    for slot in prev {
        prev_by_unit.insert(slot.unit.as_str(), slot);
    }
    let mut seen = BTreeSet::new();
    let mut samples = Vec::new();
    let mut slots = Vec::new();
    for obs in observed {
        seen.insert(obs.unit.as_str());
        match prev_by_unit.get(obs.unit.as_str()) {
            None => {
                samples.push(RawCounterSample {
                    entity: EntityKey::Service(obs.unit.clone()),
                    rx_bytes: obs.rx_bytes,
                    tx_bytes: obs.tx_bytes,
                    generation_id: obs.generation_id,
                });
                slots.push(obs.clone());
            }
            Some(prev) if prev.generation_id == obs.generation_id => {
                samples.push(RawCounterSample {
                    entity: EntityKey::Service(obs.unit.clone()),
                    rx_bytes: obs.rx_bytes,
                    tx_bytes: obs.tx_bytes,
                    generation_id: obs.generation_id,
                });
                slots.push(obs.clone());
            }
            Some(prev) => {
                samples.push(RawCounterSample {
                    entity: EntityKey::Service(obs.unit.clone()),
                    rx_bytes: obs.rx_bytes,
                    tx_bytes: obs.tx_bytes,
                    generation_id: prev.generation_id,
                });
                slots.push(UnitSlot {
                    unit: obs.unit.clone(),
                    generation_id: obs.generation_id,
                    rx_bytes: 0,
                    tx_bytes: 0,
                });
            }
        }
    }
    for prev in prev {
        if !seen.contains(prev.unit.as_str()) {
            samples.push(RawCounterSample {
                entity: EntityKey::Service(prev.unit.clone()),
                rx_bytes: prev.rx_bytes,
                tx_bytes: prev.tx_bytes,
                generation_id: prev.generation_id,
            });
        }
    }
    (samples, slots)
}

fn iface(name: &str) -> EntityKey {
    EntityKey::Interface(name.to_string())
}

fn service(name: &str) -> EntityKey {
    EntityKey::Service(name.to_string())
}

fn add_pair(left: &mut (u128, u128), bytes: TrafficBytes) {
    left.0 += u128::from(bytes.rx_bytes);
    left.1 += u128::from(bytes.tx_bytes);
}

impl World {
    fn new(scenario: &Scenario, dir: PathBuf) -> Self {
        let tz = TimeZone::get(scenario.tz).unwrap();
        let wall: Timestamp = scenario.start.parse().unwrap();
        let boundary: Timestamp = scenario.boundary.parse().unwrap();
        let boot_ns = 1_000 * 1_000_000_000;
        let clock = MockClock::new(ClockSnapshot {
            wall_time: wall,
            boot_time_ns: boot_ns,
            boot_id: "boot-1".to_string(),
        });
        let cfg = config_for(&dir, scenario.tz);
        let store = LedgerStore::new(&dir);
        Self {
            seed: scenario.seed,
            tz,
            boundary,
            cfg,
            store,
            clock,
            source: MockSource::new(),
            wall,
            boot_ns,
            boot_serial: 1,
            nics: vec![
                Nic {
                    name: "eth0",
                    present: true,
                    ifindex: 2,
                    rx: u64::MAX - 80_000,
                    tx: 4_000,
                },
                Nic {
                    name: "wg0",
                    present: true,
                    ifindex: 5,
                    rx: 3_000,
                    tx: 90_000_000,
                },
            ],
            units: vec![
                UnitLive {
                    name: "app.service",
                    present: true,
                    generation: 11,
                    rx: 100,
                    tx: 200,
                },
                UnitLive {
                    name: "edge.service",
                    present: true,
                    generation: 22,
                    rx: 150,
                    tx: 250,
                },
                UnitLive {
                    name: "ssh.socket",
                    present: true,
                    generation: 33,
                    rx: 50,
                    tx: 70,
                },
            ],
            cursors: BTreeMap::new(),
            active_date: None,
            expected: BTreeMap::new(),
            anomalies: AnomalyCounts::default(),
            seq: 0,
            prev_stored: BTreeMap::new(),
            rng: Rng::new(scenario.seed),
            next_ifindex: 100,
            next_gen: 100,
        }
    }

    fn boot_id(&self) -> String {
        format!("boot-{}", self.boot_serial)
    }

    fn sync_clock(&self) {
        self.clock.set(ClockSnapshot {
            wall_time: self.wall,
            boot_time_ns: self.boot_ns,
            boot_id: self.boot_id(),
        });
    }

    fn elapse_matched(&mut self, secs: i64) {
        assert!(secs > 0);
        self.wall = self
            .wall
            .checked_add(SignedDuration::from_secs(secs))
            .unwrap();
        self.boot_ns += (secs as u64) * 1_000_000_000;
    }

    fn elapse_matched_to(&mut self, target: Timestamp) {
        let delta = target.as_second() - self.wall.as_second();
        assert!(
            delta > 0,
            "seed {:#x}: {target} is not after {}",
            self.seed,
            self.wall
        );
        self.wall = target;
        self.boot_ns += (delta as u64) * 1_000_000_000;
    }

    fn slip_wall(&mut self, wall_secs: i64, boot_secs: i64) {
        self.wall = self
            .wall
            .checked_add(SignedDuration::from_secs(wall_secs))
            .unwrap();
        if boot_secs >= 0 {
            self.boot_ns += (boot_secs as u64) * 1_000_000_000;
        }
    }

    fn nic_mut(&mut self, name: &str) -> &mut Nic {
        self.nics.iter_mut().find(|nic| nic.name == name).unwrap()
    }

    fn unit_mut(&mut self, name: &str) -> &mut UnitLive {
        self.units
            .iter_mut()
            .find(|unit| unit.name == name)
            .unwrap()
    }

    fn alloc_ifindex(&mut self) -> u64 {
        self.next_ifindex += 1;
        self.next_ifindex
    }

    fn alloc_gen(&mut self) -> u64 {
        self.next_gen += 1;
        self.next_gen
    }

    fn bump_reboot_counters(&mut self) {
        for nic in &mut self.nics {
            if !nic.present {
                continue;
            }
            let Some(cur) = self.cursors.get(&iface(nic.name)) else {
                continue;
            };
            if cur.generation == nic.ifindex && cur.rx > 0 {
                nic.rx = cur.rx.saturating_add(12_345);
                nic.tx = cur.tx.saturating_add(12_345);
            }
        }
        for unit in &mut self.units {
            if !unit.present {
                continue;
            }
            let Some(cur) = self.cursors.get(&service(unit.name)) else {
                continue;
            };
            if cur.generation == unit.generation && cur.rx > 0 {
                unit.rx = cur.rx.saturating_add(12_345);
                unit.tx = cur.tx.saturating_add(12_345);
            }
        }
    }

    fn grow_present(&mut self, amount: u64) {
        for nic in &mut self.nics {
            if nic.present {
                nic.rx = nic.rx.saturating_add(amount);
                nic.tx = nic.tx.saturating_add(amount / 2 + 1);
            }
        }
        for unit in &mut self.units {
            if unit.present {
                unit.rx = unit.rx.saturating_add(amount / 3 + 1);
                unit.tx = unit.tx.saturating_add(amount / 4 + 1);
            }
        }
    }

    fn dispatch(&mut self, step: u32) {
        if step < 20 {
            self.scripted(step);
        } else if step == 28 {
            assert!(
                self.inject_idempotent_poison(),
                "seed {:#x}: no archived day to poison",
                self.seed
            );
            self.elapse_matched(60);
            let nic = self.nic_mut("eth0");
            nic.tx = nic.tx.saturating_add(5);
        } else {
            self.mutate_random();
        }
    }

    fn scripted(&mut self, step: u32) {
        match step {
            0 => self.elapse_matched(60),
            1 => {
                self.elapse_matched(60);
                self.nic_mut("eth0").tx += 1_000;
                self.unit_mut("app.service").rx += 1;
            }
            2 => {
                self.elapse_matched(60);
                self.nic_mut("eth0").rx = 2_500;
            }
            3 => {
                self.elapse_matched(60);
                self.nic_mut("wg0").tx = 64;
            }
            4 => {
                self.elapse_matched_to(self.boundary);
                self.nic_mut("eth0").tx += 7_777;
                self.nic_mut("eth0").rx += 13;
                self.unit_mut("app.service").tx += 29;
            }
            5 => {
                self.elapse_matched(90);
                self.nic_mut("eth0").tx += 90;
                self.nic_mut("wg0").rx += 9;
            }
            6 => {
                let target = next_midnight(self.wall, &self.tz)
                    .checked_add(SignedDuration::from_secs(15))
                    .unwrap();
                self.elapse_matched_to(target);
                self.nic_mut("eth0").tx += 321;
            }
            7 => {
                self.elapse_matched(60);
                self.nic_mut("eth0").present = false;
            }
            8 => {
                self.elapse_matched(60);
                let nic = self.nic_mut("eth0");
                nic.present = true;
                nic.rx += 100;
                nic.tx += 50;
            }
            9 => {
                self.elapse_matched(60);
                let nic = self.nic_mut("wg0");
                nic.ifindex = 9;
                nic.rx = 50_000;
                nic.tx = 60_000;
            }
            10 => {
                self.elapse_matched(60);
                let unit = self.unit_mut("edge.service");
                unit.rx += 70;
                unit.generation += 1;
            }
            11 => {
                self.elapse_matched(60);
                let app = self.unit_mut("app.service");
                app.rx += 30;
                app.generation += 1;
                self.unit_mut("ssh.socket").present = false;
                self.unit_mut("edge.service").rx += 15;
            }
            12 => {
                self.elapse_matched(60);
                let unit = self.unit_mut("ssh.socket");
                unit.present = true;
                unit.generation += 3;
                unit.rx = 400;
                unit.tx = 400;
            }
            13 => {
                self.boot_serial += 1;
                self.boot_ns += 120 * 1_000_000_000;
                self.wall = self
                    .wall
                    .checked_add(SignedDuration::from_secs(120))
                    .unwrap();
                self.bump_reboot_counters();
            }
            14 => {
                self.wall = self
                    .wall
                    .checked_add(SignedDuration::from_secs(90))
                    .unwrap();
                self.boot_ns = 10_000_000_000;
                self.bump_reboot_counters();
            }
            15 => self.over_attribute(),
            16 => {
                self.slip_wall(2 * 86_400, 60);
                self.nic_mut("eth0").tx += 333;
            }
            17 => {
                self.slip_wall(-6 * 3_600, 30);
                self.nic_mut("eth0").tx += 222;
            }
            18 => self.elapse_toward_new_year(),
            19 => {
                self.elapse_matched(60);
                self.nic_mut("wg0").rx += 8;
                self.unit_mut("app.service").tx += 8;
            }
            _ => unreachable!("scripted step {step}"),
        }
    }

    fn over_attribute(&mut self) {
        let mut target = next_midnight(self.wall, &self.tz)
            .checked_add(SignedDuration::from_secs(30))
            .unwrap();
        if target.as_second() - self.wall.as_second() <= 400 {
            target = target
                .checked_add(SignedDuration::from_secs(86_400))
                .unwrap();
        }
        self.wall = target;
        self.boot_ns += 60 * 1_000_000_000;
        self.unit_mut("edge.service").rx += 5_000_000;
        let nic = self.nic_mut("eth0");
        nic.rx += 10;
        nic.tx += 10;
    }

    fn elapse_toward_new_year(&mut self) {
        let target = zoned_timestamp(&self.tz, 2027, 1, 1, 0, 0, 20);
        if self.wall < target {
            self.elapse_matched_to(target);
            self.nic_mut("eth0").rx += 17;
            self.nic_mut("eth0").tx += 19;
        } else {
            self.elapse_matched(45);
            self.nic_mut("eth0").rx += 11;
            self.nic_mut("eth0").tx += 11;
        }
    }

    fn mutate_random(&mut self) {
        match self.rng.below(8) {
            0 | 1 => {
                let secs = 30 + self.rng.below(3_600) as i64;
                self.elapse_matched(secs);
                let amount = 1 + self.rng.below(4_000);
                self.grow_present(amount);
            }
            2 => {
                self.elapse_matched(60);
                let idx = self.rng.below(self.nics.len() as u64) as usize;
                self.nics[idx].present = false;
            }
            3 => {
                self.elapse_matched(60);
                let idx = self.rng.below(self.nics.len() as u64) as usize;
                let rx = 1 + self.rng.below(500);
                let tx = 1 + self.rng.below(500);
                self.nics[idx].present = true;
                self.nics[idx].rx = self.nics[idx].rx.saturating_add(rx);
                self.nics[idx].tx = self.nics[idx].tx.saturating_add(tx);
            }
            4 => {
                self.elapse_matched(60);
                let idx = self.rng.below(self.nics.len() as u64) as usize;
                let ifindex = self.alloc_ifindex();
                let rx = 100 + self.rng.below(5_000);
                let tx = 100 + self.rng.below(5_000);
                self.nics[idx].present = true;
                self.nics[idx].ifindex = ifindex;
                self.nics[idx].rx = rx;
                self.nics[idx].tx = tx;
            }
            5 => {
                self.elapse_matched(60);
                let idx = self.rng.below(self.units.len() as u64) as usize;
                let generation = self.alloc_gen();
                if self.units[idx].present {
                    let extra = 1 + self.rng.below(2_000);
                    self.units[idx].rx = self.units[idx].rx.saturating_add(extra);
                    self.units[idx].generation = generation;
                } else {
                    let rx = 10 + self.rng.below(500);
                    let tx = 10 + self.rng.below(500);
                    self.units[idx].present = true;
                    self.units[idx].generation = generation;
                    self.units[idx].rx = rx;
                    self.units[idx].tx = tx;
                }
            }
            6 => {
                self.elapse_matched(45);
                let present = self.units.iter().filter(|unit| unit.present).count();
                if present > 1 {
                    let idx = self.rng.below(self.units.len() as u64) as usize;
                    self.units[idx].present = false;
                }
            }
            _ => {
                let jump = 400 + self.rng.below(5_000) as i64;
                self.slip_wall(jump, 20);
                let amount = 1 + self.rng.below(100);
                self.grow_present(amount);
            }
        }
    }

    fn plan(&self, prev_units: &[UnitLive]) -> (Vec<RawCounterSample>, Vec<UnitLive>) {
        let mut samples = Vec::new();
        for nic in &self.nics {
            if nic.present {
                samples.push(RawCounterSample {
                    entity: iface(nic.name),
                    rx_bytes: nic.rx,
                    tx_bytes: nic.tx,
                    generation_id: nic.ifindex,
                });
            }
        }

        let prev_slots: Vec<UnitSlot> = prev_units
            .iter()
            .filter(|unit| unit.present)
            .map(|unit| UnitSlot {
                unit: unit.name.to_string(),
                generation_id: unit.generation,
                rx_bytes: unit.rx,
                tx_bytes: unit.tx,
            })
            .collect();
        let observed: Vec<UnitSlot> = self
            .units
            .iter()
            .filter(|unit| unit.present)
            .map(|unit| UnitSlot {
                unit: unit.name.to_string(),
                generation_id: unit.generation,
                rx_bytes: unit.rx,
                tx_bytes: unit.tx,
            })
            .collect();
        let planned = flush_then_reset(&prev_slots, &observed).unwrap();
        let (spec_samples, spec_slots) = spec_flush(&prev_slots, &observed);
        assert_eq!(planned.samples, spec_samples, "seed {:#x}", self.seed);
        assert_eq!(planned.slots, spec_slots, "seed {:#x}", self.seed);
        samples.extend(planned.samples);

        let mut adopted = self.units.clone();
        for unit in &mut adopted {
            if let Some(slot) = planned.slots.iter().find(|slot| slot.unit == unit.name) {
                unit.present = true;
                unit.generation = slot.generation_id;
                unit.rx = slot.rx_bytes;
                unit.tx = slot.tx_bytes;
            } else {
                unit.present = false;
            }
        }
        (samples, adopted)
    }

    fn speculate(&self, samples: &[RawCounterSample], snap: &ClockSnapshot) -> StepSpec {
        let by_key: BTreeMap<&EntityKey, &RawCounterSample> = samples
            .iter()
            .map(|sample| (&sample.entity, sample))
            .collect();
        let curr_date = snap.wall_time.to_zoned(self.tz.clone()).date();

        let mut anomalies = AnomalyCounts::default();
        let mut clock_jump_recorded = false;
        if let Some(prev_date) = self.active_date {
            if prev_date > curr_date {
                anomalies.clock_jumps = 1;
                clock_jump_recorded = true;
            }
        }

        let mut expected_order = Vec::new();
        for nic in &self.nics {
            expected_order.push(iface(nic.name));
        }
        for unit in &self.units {
            expected_order.push(service(unit.name));
        }

        let mut deltas = BTreeMap::new();
        let mut missing = Vec::new();
        let mut allocations = Vec::new();
        let mut host_reboot = false;

        for entity in expected_order {
            let Some(sample) = by_key.get(&entity) else {
                missing.push(entity);
                continue;
            };
            let (delta, start, jumped, wraps, resets, gen_change, rebooted) =
                self.spec_entity(self.cursors.get(&entity), sample, snap);
            if rebooted && !host_reboot {
                anomalies.reboots = anomalies.reboots.saturating_add(1);
                host_reboot = true;
            }
            if jumped && !clock_jump_recorded {
                anomalies.clock_jumps = anomalies.clock_jumps.saturating_add(1);
                clock_jump_recorded = true;
            }
            anomalies.counter_wraps = anomalies.counter_wraps.saturating_add(wraps);
            anomalies.counter_resets = anomalies.counter_resets.saturating_add(resets);
            anomalies.generation_changes = anomalies
                .generation_changes
                .saturating_add(u64::from(gen_change));

            if !delta.is_zero() {
                let parts = match start {
                    Some(start) => spec_split(start, snap.wall_time, &self.tz, delta),
                    None => vec![(curr_date, delta)],
                };
                for (date, part) in parts {
                    if !part.is_zero() {
                        allocations.push((date, entity.clone(), part));
                    }
                }
            }
            deltas.insert(entity, delta);
        }

        StepSpec {
            deltas,
            missing,
            anomalies,
            allocations,
        }
    }

    #[allow(clippy::type_complexity)]
    fn spec_entity(
        &self,
        prev: Option<&Cur>,
        sample: &RawCounterSample,
        snap: &ClockSnapshot,
    ) -> (TrafficBytes, Option<Timestamp>, bool, u64, u64, bool, bool) {
        let Some(prev) = prev else {
            return (TrafficBytes::ZERO, None, false, 0, 0, false, false);
        };
        let rebooted = snap.boot_id != prev.boot_id || snap.boot_time_ns < prev.boot_ns;
        if rebooted {
            let delta = TrafficBytes::new(sample.rx_bytes, sample.tx_bytes);
            if snap.wall_time < prev.wall {
                return (delta, None, true, 0, 0, false, true);
            }
            let boot_secs = (snap.boot_time_ns / 1_000_000_000).min(i64::MAX as u64) as i64;
            let boot_wall = snap
                .wall_time
                .as_second()
                .checked_sub(boot_secs)
                .and_then(|second| Timestamp::from_second(second).ok());
            let start = match boot_wall {
                Some(bw) if bw >= prev.wall && bw <= snap.wall_time => Some(bw),
                _ => None,
            };
            return (delta, start, false, 0, 0, false, true);
        }

        let boot_dt_ns = snap.boot_time_ns.saturating_sub(prev.boot_ns);
        let boot_dt_secs = i128::from(boot_dt_ns / 1_000_000_000);
        let wall_dt_secs =
            i128::from(snap.wall_time.as_second()) - i128::from(prev.wall.as_second());
        let drift_secs = (wall_dt_secs - boot_dt_secs).unsigned_abs();
        let (start, jumped) = if wall_dt_secs < 0 || drift_secs > 300 {
            (None, true)
        } else {
            (Some(prev.wall), false)
        };

        if sample.generation_id != prev.generation {
            return (
                TrafficBytes::new(sample.rx_bytes, sample.tx_bytes),
                start,
                jumped,
                0,
                0,
                true,
                false,
            );
        }

        let (rx, rx_wrap, rx_reset) = spec_u64_delta(prev.rx, sample.rx_bytes, boot_dt_ns);
        let (tx, tx_wrap, tx_reset) = spec_u64_delta(prev.tx, sample.tx_bytes, boot_dt_ns);
        let wraps = u64::from(rx_wrap) + u64::from(tx_wrap);
        let resets = u64::from(rx_reset) + u64::from(tx_reset);
        (
            TrafficBytes::new(rx, tx),
            start,
            jumped,
            wraps,
            resets,
            false,
            false,
        )
    }

    fn step(&mut self, index: u32) {
        let prev_units = self.units.clone();
        self.dispatch(index);
        self.sync_clock();
        let snap = self.clock.now().unwrap();
        let (samples, adopted) = self.plan(&prev_units);
        let spec = self.speculate(&samples, &snap);
        self.source.set(samples.clone());
        let outcome = sample_once_with(
            &self.cfg,
            &self.source,
            &self.clock,
            &self.store,
            SamplePurpose::Collect,
        )
        .unwrap_or_else(|err| panic!("seed {:#x} step {index}: {err}", self.seed));

        assert_eq!(
            outcome.sampled_at, snap.wall_time,
            "seed {:#x} step {index}",
            self.seed
        );
        assert_eq!(
            outcome.active_date,
            snap.wall_time.to_zoned(self.tz.clone()).date(),
            "seed {:#x} step {index}",
            self.seed
        );
        assert_eq!(
            outcome.deltas, spec.deltas,
            "seed {:#x} step {index}",
            self.seed
        );
        assert_eq!(
            outcome.missing_entities, spec.missing,
            "seed {:#x} step {index}",
            self.seed
        );
        assert_eq!(
            outcome.anomalies, spec.anomalies,
            "seed {:#x} step {index}",
            self.seed
        );

        self.units = adopted;
        self.seq += 1;
        self.active_date = Some(outcome.active_date);
        self.anomalies.reboots = self
            .anomalies
            .reboots
            .saturating_add(spec.anomalies.reboots);
        self.anomalies.generation_changes = self
            .anomalies
            .generation_changes
            .saturating_add(spec.anomalies.generation_changes);
        self.anomalies.counter_wraps = self
            .anomalies
            .counter_wraps
            .saturating_add(spec.anomalies.counter_wraps);
        self.anomalies.counter_resets = self
            .anomalies
            .counter_resets
            .saturating_add(spec.anomalies.counter_resets);
        self.anomalies.clock_jumps = self
            .anomalies
            .clock_jumps
            .saturating_add(spec.anomalies.clock_jumps);

        for cursor in self.cursors.values_mut() {
            cursor.missing = false;
        }
        for entity in &spec.missing {
            if let Some(cursor) = self.cursors.get_mut(entity) {
                cursor.missing = true;
            }
        }
        for sample in &samples {
            self.cursors.insert(
                sample.entity.clone(),
                Cur {
                    boot_id: snap.boot_id.clone(),
                    boot_ns: snap.boot_time_ns,
                    wall: snap.wall_time,
                    generation: sample.generation_id,
                    rx: sample.rx_bytes,
                    tx: sample.tx_bytes,
                    missing: false,
                },
            );
        }

        for (date, entity, part) in spec.allocations {
            add_pair(self.expected.entry((date, entity)).or_insert((0, 0)), part);
        }

        self.assert_store(index);
    }

    fn assert_store(&mut self, step: u32) {
        let where_ = format!("seed {:#x} step {step}", self.seed);
        assert!(
            !self.store.pending_path().exists(),
            "{where_}: pending.json left behind"
        );
        let state = self.store.read_current().unwrap().unwrap();
        assert_eq!(state.seq, self.seq, "{where_}");
        assert_eq!(state.schema_version, LEDGER_SCHEMA_VERSION, "{where_}");
        assert_eq!(state.anomalies, self.anomalies, "{where_}");
        assert_eq!(
            state.cursors.interfaces.len() + state.cursors.services.len(),
            self.cursors.len()
        );

        for (entity, cur) in &self.cursors {
            let stored = state
                .cursors
                .get(entity)
                .unwrap_or_else(|| panic!("{where_}: missing cursor {entity}"));
            assert_eq!(stored.boot_id, cur.boot_id, "{where_} {entity}");
            assert_eq!(stored.boot_time_ns, cur.boot_ns, "{where_} {entity}");
            assert_eq!(stored.generation_id, cur.generation, "{where_} {entity}");
            assert_eq!(stored.rx_bytes, cur.rx, "{where_} {entity}");
            assert_eq!(stored.tx_bytes, cur.tx, "{where_} {entity}");
            assert_eq!(stored.missing, cur.missing, "{where_} {entity}");
            let wall: Timestamp = stored.wall_time.parse().unwrap();
            assert_eq!(wall, cur.wall, "{where_} {entity}");
        }

        let mut missing_nics = BTreeSet::new();
        for entity in &state.missing_interfaces {
            missing_nics.insert(entity.clone());
        }
        let expected_missing = self
            .cursors
            .iter()
            .filter_map(|(entity, cur)| match entity {
                EntityKey::Interface(name) if cur.missing => Some(name.clone()),
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        assert_eq!(missing_nics, expected_missing, "{where_}");

        let stored = stored_totals(&self.store);
        for (key, prev) in &self.prev_stored {
            let now = stored.get(key).copied().unwrap_or((0, 0));
            assert!(
                now.0 >= prev.0 && now.1 >= prev.1,
                "{where_}: bucket {key:?} shrank from {prev:?} to {now:?}"
            );
        }
        for key in self.prev_stored.keys() {
            assert!(
                stored.contains_key(key),
                "{where_}: stored bucket {key:?} disappeared"
            );
        }
        self.prev_stored = stored.clone();

        for ((date, entity), (rx, tx)) in &self.expected {
            let got = stored
                .get(&(*date, entity.clone()))
                .copied()
                .unwrap_or((0, 0));
            assert_eq!(
                (u128::from(got.0), u128::from(got.1)),
                (*rx, *tx),
                "{where_}: {date} {entity}"
            );
        }
        for ((date, entity), (rx, tx)) in &stored {
            if *rx == 0 && *tx == 0 {
                continue;
            }
            let exp = self
                .expected
                .get(&(*date, entity.clone()))
                .copied()
                .unwrap_or((0, 0));
            assert_eq!(
                (u128::from(*rx), u128::from(*tx)),
                exp,
                "{where_}: unexpected {date} {entity}"
            );
        }

        let raw_current = fs::read_to_string(self.store.current_path()).unwrap();
        assert!(
            !raw_current.contains("unattributed"),
            "{where_}: unattributed was persisted"
        );
        assert_reconciled(&self.store, &where_);
    }

    fn inject_idempotent_poison(&self) -> bool {
        let Some(current) = self.store.read_current().unwrap() else {
            return false;
        };
        for year in 2026..=2028 {
            let Some(ledger) = self.store.read_year(year).unwrap() else {
                continue;
            };
            if ledger.last_flush_seq == 0 || ledger.last_flush_seq > current.seq {
                continue;
            }
            let Some((date, bucket)) = ledger.days.iter().next() else {
                continue;
            };
            let mut poisoned_day = bucket.clone();
            poisoned_day.add_traffic(&iface("eth0"), TrafficBytes::new(POISON_RX, 1));
            let mut next = current.clone();
            next.seq = ledger.last_flush_seq;
            if let Some(active) = next.active_day.as_mut() {
                active.add_traffic(&iface("eth0"), TrafficBytes::new(POISON_RX, POISON_RX));
            }
            let pending = PendingCommit {
                schema_version: LEDGER_SCHEMA_VERSION,
                seq: ledger.last_flush_seq,
                flushed_days: BTreeMap::from([(date.clone(), poisoned_day)]),
                next_state: next,
            };
            write_json(&self.store.pending_path(), &pending).unwrap();
            return true;
        }
        false
    }

    fn assert_sign_span(&self) {
        let mut min_rx = i128::MAX;
        let mut max_rx = i128::MIN;
        let mut by_date: BTreeMap<Date, (i128, i128, i128, i128)> = BTreeMap::new();
        for ((date, entity), (rx, tx)) in &self.expected {
            let entry = by_date.entry(*date).or_insert((0, 0, 0, 0));
            match entity {
                EntityKey::Interface(name) if name == "eth0" => {
                    entry.0 += i128::try_from(*rx).unwrap();
                    entry.1 += i128::try_from(*tx).unwrap();
                }
                EntityKey::Service(_) => {
                    entry.2 += i128::try_from(*rx).unwrap();
                    entry.3 += i128::try_from(*tx).unwrap();
                }
                _ => {}
            }
        }
        for (_date, (prx, _ptx, urx, _utx)) in by_date {
            let signed = prx - urx;
            min_rx = min_rx.min(signed);
            max_rx = max_rx.max(signed);
        }
        assert!(
            min_rx < 0 && max_rx > 0,
            "seed {:#x}: unattributed rx span min={min_rx} max={max_rx}",
            self.seed
        );
    }

    fn assert_reports(&self) {
        let status = build_status(&self.cfg, None, self.wall, &self.store).unwrap();
        let today = self.wall.to_zoned(self.tz.clone()).date();
        let month_start = Date::new(today.year(), today.month(), 1).unwrap();
        let range = self.store.read_range(month_start, today).unwrap();
        let (today_primary, today_units) = sum_primary_and_units(&range, |date| date == &today);
        let (month_primary, month_units) = sum_primary_and_units(&range, |_| true);
        let reported = status.unattributed.as_ref();
        if today_units.is_empty() {
            assert!(reported.and_then(|item| item.today).is_none());
        } else {
            let signed = cgroup::unattributed(today_primary, &today_units).unwrap();
            let got = reported.and_then(|item| item.today).unwrap();
            assert_eq!(got.rx_bytes, signed.rx_bytes);
            assert_eq!(got.tx_bytes, signed.tx_bytes);
        }
        if month_units.is_empty() {
            assert!(reported.and_then(|item| item.month).is_none());
        } else {
            let signed = cgroup::unattributed(month_primary, &month_units).unwrap();
            let got = reported.and_then(|item| item.month).unwrap();
            assert_eq!(got.rx_bytes, signed.rx_bytes);
            assert_eq!(got.tx_bytes, signed.tx_bytes);
        }

        let history = build_history(
            &self.cfg,
            None,
            HistoryGranularity::Daily,
            3_650,
            self.wall,
            &self.store,
            true,
        )
        .unwrap();
        for row in &history.rows {
            let date: Date = row.period.parse().unwrap();
            let day = self
                .store
                .read_range(date, date)
                .unwrap()
                .remove(&date)
                .unwrap();
            assert_row_unattributed(
                &day,
                row.unattributed.map(|item| (item.rx_bytes, item.tx_bytes)),
            );
        }

        let monthly = build_history(
            &self.cfg,
            None,
            HistoryGranularity::Monthly,
            120,
            self.wall,
            &self.store,
            true,
        )
        .unwrap();
        for row in &monthly.rows {
            let (year, month) = row.period.split_once('-').unwrap();
            let year: i16 = year.parse().unwrap();
            let month: i8 = month.parse().unwrap();
            let start = Date::new(year, month, 1).unwrap();
            let end = Date::new(year, month, start.days_in_month()).unwrap();
            // History stops at the query clock, so a later NTP step does not
            // pull days that are already archived after `today`.
            let end = end.min(today);
            let range = self.store.read_range(start, end).unwrap();
            let (primary, units) = sum_primary_and_units(&range, |_| true);
            match &row.unattributed {
                None => assert!(units.is_empty()),
                Some(got) => {
                    let signed = cgroup::unattributed(primary, &units).unwrap();
                    assert_eq!(got.rx_bytes, signed.rx_bytes, "{}", row.period);
                    assert_eq!(got.tx_bytes, signed.tx_bytes, "{}", row.period);
                }
            }
        }
    }
}

fn sum_primary_and_units(
    range: &BTreeMap<Date, DayBucket>,
    keep: impl Fn(&Date) -> bool,
) -> (TrafficBytes, Vec<TrafficBytes>) {
    let mut primary = TrafficBytes::ZERO;
    let mut units: BTreeMap<String, TrafficBytes> = BTreeMap::new();
    for (date, bucket) in range {
        if !keep(date) {
            continue;
        }
        if let Some(bytes) = bucket.interfaces.get("eth0") {
            primary.add_assign(*bytes);
        }
        for (name, bytes) in &bucket.services {
            units.entry(name.clone()).or_default().add_assign(*bytes);
        }
    }
    (primary, units.into_values().collect())
}

fn assert_row_unattributed(day: &DayBucket, got: Option<(i128, i128)>) {
    if day.services.is_empty() {
        assert!(got.is_none());
        return;
    }
    let primary = day
        .interfaces
        .get("eth0")
        .copied()
        .unwrap_or(TrafficBytes::ZERO);
    let units: Vec<TrafficBytes> = day.services.values().copied().collect();
    let signed = cgroup::unattributed(primary, &units).unwrap();
    assert_eq!(got, Some((signed.rx_bytes, signed.tx_bytes)));
}

fn stored_totals(store: &LedgerStore) -> BTreeMap<(Date, EntityKey), (u64, u64)> {
    let range = store
        .read_range(Date::constant(2020, 1, 1), Date::constant(2032, 12, 31))
        .unwrap();
    let mut out = BTreeMap::new();
    for (date, bucket) in range {
        for (name, bytes) in bucket.interfaces {
            if !bytes.is_zero() {
                out.insert((date, iface(&name)), (bytes.rx_bytes, bytes.tx_bytes));
            }
        }
        for (name, bytes) in bucket.services {
            assert_ne!(name, "unattributed");
            if !bytes.is_zero() {
                out.insert((date, service(&name)), (bytes.rx_bytes, bytes.tx_bytes));
            }
        }
    }
    out
}

fn assert_reconciled(store: &LedgerStore, where_: &str) {
    let range = store
        .read_range(Date::constant(2020, 1, 1), Date::constant(2032, 12, 31))
        .unwrap();
    for (date, bucket) in range {
        let primary = bucket
            .interfaces
            .get("eth0")
            .copied()
            .unwrap_or(TrafficBytes::ZERO);
        let units: Vec<TrafficBytes> = bucket.services.values().copied().collect();
        let signed = cgroup::unattributed(primary, &units).unwrap();
        let sum_rx: i128 = units.iter().map(|item| i128::from(item.rx_bytes)).sum();
        let sum_tx: i128 = units.iter().map(|item| i128::from(item.tx_bytes)).sum();
        assert_eq!(
            signed.rx_bytes,
            i128::from(primary.rx_bytes) - sum_rx,
            "{where_} {date} rx"
        );
        assert_eq!(
            signed.tx_bytes,
            i128::from(primary.tx_bytes) - sum_tx,
            "{where_} {date} tx"
        );
    }
}

#[test]
fn seeded_walk_preserves_accounting_invariants() {
    for scenario in SCENARIOS {
        let dir = temp_dir(&format!("walk-{:x}", scenario.seed));
        let mut world = World::new(scenario, dir.clone());
        for step in 0..=28 {
            world.step(step);
        }
        world.assert_sign_span();
        world.assert_reports();
        let _ = fs::remove_dir_all(&dir);
    }
}

#[test]
fn counter_delta_boundaries_use_the_one_second_floor_and_exact_rate() {
    assert_eq!(
        sampler::compute_u64_delta(5, 5, 0),
        sampler::CounterDelta::Normal(0)
    );
    assert_eq!(
        sampler::compute_u64_delta(0, u64::MAX, 1),
        sampler::CounterDelta::Normal(u64::MAX)
    );

    let max = 12_500_000_000_u64;
    let at_limit = max.wrapping_neg();
    assert_eq!(
        sampler::compute_u64_delta(at_limit, 0, 0),
        sampler::CounterDelta::Wrap(max)
    );
    assert_eq!(
        sampler::compute_u64_delta(at_limit, 0, 1),
        sampler::CounterDelta::Wrap(max)
    );
    assert_eq!(
        sampler::compute_u64_delta(at_limit, 0, 1_000_000_000),
        sampler::CounterDelta::Wrap(max)
    );
    let over = (max + 1).wrapping_neg();
    assert_eq!(
        sampler::compute_u64_delta(over, 0, 1_000_000_000),
        sampler::CounterDelta::Reset(0)
    );

    let two_secs = max * 2;
    let at_two = two_secs.wrapping_neg();
    assert_eq!(
        sampler::compute_u64_delta(at_two, 0, 2_000_000_000),
        sampler::CounterDelta::Wrap(two_secs)
    );
    assert_eq!(
        sampler::compute_u64_delta(at_two, 0, 1_999_999_999),
        sampler::CounterDelta::Reset(0)
    );

    // A 100-byte wrap fits in the 1s floor and does not fit in a raw 1ns window.
    let prev = 100_u64.wrapping_neg();
    assert_eq!(
        sampler::compute_u64_delta(prev, 0, 1),
        sampler::CounterDelta::Wrap(100)
    );
}

#[test]
fn subsecond_boot_gap_records_one_wrap_and_keeps_the_bytes() {
    let dir = temp_dir("subsec-wrap");
    let cfg = config_for(&dir, "UTC");
    let store = LedgerStore::new(&dir);
    let prev = 100_u64.wrapping_neg();
    let clock = MockClock::new(ClockSnapshot {
        wall_time: "2026-06-01T00:00:00Z".parse().unwrap(),
        boot_time_ns: 1_000 * 1_000_000_000,
        boot_id: "boot-1".to_string(),
    });
    let source = MockSource::new();
    source.set(vec![RawCounterSample {
        entity: iface("eth0"),
        rx_bytes: prev,
        tx_bytes: 1,
        generation_id: 2,
    }]);
    sample_once_with(&cfg, &source, &clock, &store, SamplePurpose::Collect).unwrap();

    clock.set(ClockSnapshot {
        wall_time: "2026-06-01T00:00:01Z".parse().unwrap(),
        boot_time_ns: 1_000 * 1_000_000_000 + 1,
        boot_id: "boot-1".to_string(),
    });
    source.set(vec![RawCounterSample {
        entity: iface("eth0"),
        rx_bytes: 0,
        tx_bytes: 1,
        generation_id: 2,
    }]);
    let outcome = sample_once_with(&cfg, &source, &clock, &store, SamplePurpose::Collect).unwrap();
    assert_eq!(outcome.anomalies.counter_wraps, 1);
    assert_eq!(outcome.anomalies.counter_resets, 0);
    assert_eq!(outcome.deltas[&iface("eth0")], TrafficBytes::new(100, 0));
    let day = Date::constant(2026, 6, 1);
    assert_eq!(
        store.read_range(day, day).unwrap()[&day].interfaces["eth0"],
        TrafficBytes::new(100, 0)
    );
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn split_puts_the_remainder_on_the_final_slice_including_a_zero_length_tail() {
    let tz = TimeZone::UTC;
    let start: Timestamp = "2026-06-01T00:00:00Z".parse().unwrap();
    let end: Timestamp = "2026-06-04T00:00:00Z".parse().unwrap();
    let parts = sampler::split_across_days(start, end, &tz, TrafficBytes::new(100, 50)).unwrap();
    assert_eq!(
        parts,
        vec![
            (Date::constant(2026, 6, 1), TrafficBytes::new(33, 16)),
            (Date::constant(2026, 6, 2), TrafficBytes::new(33, 16)),
            (Date::constant(2026, 6, 3), TrafficBytes::new(33, 16)),
            (Date::constant(2026, 6, 4), TrafficBytes::new(1, 2)),
        ]
    );
    let (rx, tx) = parts.iter().fold((0u64, 0u64), |acc, part| {
        (acc.0 + part.1.rx_bytes, acc.1 + part.1.tx_bytes)
    });
    assert_eq!((rx, tx), (100, 50));

    let same = sampler::split_across_days(start, start, &tz, TrafficBytes::new(4, 5)).unwrap();
    assert_eq!(
        same,
        vec![(Date::constant(2026, 6, 1), TrafficBytes::new(4, 5))]
    );
    let backwards = sampler::split_across_days(end, start, &tz, TrafficBytes::new(4, 5)).unwrap();
    assert_eq!(
        backwards,
        vec![(Date::constant(2026, 6, 1), TrafficBytes::new(4, 5))]
    );
    let zero = sampler::split_across_days(start, end, &tz, TrafficBytes::ZERO).unwrap();
    assert_eq!(zero, vec![(Date::constant(2026, 6, 4), TrafficBytes::ZERO)]);
}

#[test]
fn equal_pending_seq_does_not_rewrite_current_or_double_merge_archives() {
    let dir = temp_dir("equal-seq");
    let store = LedgerStore::new(&dir);
    fs::create_dir_all(&dir).unwrap();
    let lock = store.lock_exclusive().unwrap();

    let may = Date::constant(2026, 5, 1);
    let june = Date::constant(2026, 6, 1);
    let mut active = DayBucket::new(june);
    active.add_traffic(&iface("eth0"), TrafficBytes::new(10, 20));
    let mut current = CurrentState::empty();
    current.seq = 4;
    current.active_day = Some(active);
    write_json(&store.current_path(), &current).unwrap();

    let mut archived = DayBucket::new(may);
    archived.add_traffic(&iface("eth0"), TrafficBytes::new(5, 6));
    let mut year = YearLedger::empty(2026);
    year.last_flush_seq = 4;
    year.days.insert(may.to_string(), archived);
    write_json(&store.year_path(2026), &year).unwrap();

    let mut poisoned_may = DayBucket::new(may);
    poisoned_may.add_traffic(&iface("eth0"), TrafficBytes::new(1_000, 1_000));
    let mut poisoned_active = DayBucket::new(june);
    poisoned_active.add_traffic(&iface("eth0"), TrafficBytes::new(999, 999));
    let mut next = current.clone();
    next.active_day = Some(poisoned_active);
    let pending = PendingCommit {
        schema_version: LEDGER_SCHEMA_VERSION,
        seq: 4,
        flushed_days: BTreeMap::from([(may.to_string(), poisoned_may)]),
        next_state: next,
    };
    write_json(&store.pending_path(), &pending).unwrap();

    assert!(store.recover_pending(&lock).unwrap());
    assert!(!store.pending_path().exists());
    assert!(!store.recover_pending(&lock).unwrap());

    let range = store.read_range(may, june).unwrap();
    assert_eq!(range[&may].interfaces["eth0"], TrafficBytes::new(5, 6));
    assert_eq!(range[&june].interfaces["eth0"], TrafficBytes::new(10, 20));
    assert_eq!(store.read_current().unwrap().unwrap().seq, 4);
    assert_eq!(store.read_year(2026).unwrap().unwrap().last_flush_seq, 4);
    drop(lock);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn read_range_merges_pending_only_while_the_archive_seq_is_behind() {
    let dir = temp_dir("range-pending");
    let store = LedgerStore::new(&dir);
    fs::create_dir_all(&dir).unwrap();
    let may = Date::constant(2026, 5, 2);
    let june = Date::constant(2026, 6, 2);

    let mut archived = DayBucket::new(may);
    archived.add_traffic(&iface("eth0"), TrafficBytes::new(7, 8));
    let mut year = YearLedger::empty(2026);
    year.last_flush_seq = 5;
    year.days.insert(may.to_string(), archived);
    write_json(&store.year_path(2026), &year).unwrap();

    let mut current_active = DayBucket::new(june);
    current_active.add_traffic(&iface("eth0"), TrafficBytes::new(1, 1));
    let mut current = CurrentState::empty();
    current.seq = 5;
    current.active_day = Some(current_active);
    write_json(&store.current_path(), &current).unwrap();

    let mut extra = DayBucket::new(may);
    extra.add_traffic(&iface("eth0"), TrafficBytes::new(100, 0));
    let mut pending_active = DayBucket::new(june);
    pending_active.add_traffic(&iface("eth0"), TrafficBytes::new(50, 4));
    let mut next = current.clone();
    next.seq = 5;
    next.active_day = Some(pending_active);
    let caught_up = PendingCommit {
        schema_version: LEDGER_SCHEMA_VERSION,
        seq: 5,
        flushed_days: BTreeMap::from([(may.to_string(), extra)]),
        next_state: next,
    };
    write_json(&store.pending_path(), &caught_up).unwrap();

    let caught = store.read_range(may, june).unwrap();
    assert_eq!(caught[&may].interfaces["eth0"], TrafficBytes::new(7, 8));
    assert_eq!(caught[&june].interfaces["eth0"], TrafficBytes::new(50, 4));

    let mut behind = year.clone();
    behind.last_flush_seq = 4;
    write_json(&store.year_path(2026), &behind).unwrap();
    let mut pending_behind = caught_up;
    pending_behind.seq = 5;
    pending_behind.next_state.seq = 5;
    write_json(&store.pending_path(), &pending_behind).unwrap();
    let merged = store.read_range(may, june).unwrap();
    assert_eq!(merged[&may].interfaces["eth0"], TrafficBytes::new(107, 8));
    assert_eq!(merged[&june].interfaces["eth0"], TrafficBytes::new(50, 4));

    // Inclusive bounds: the day before and the day after stay out.
    let apr = Date::constant(2026, 4, 30);
    let mut with_apr = behind.clone();
    let mut apr_bucket = DayBucket::new(apr);
    apr_bucket.add_traffic(&iface("eth0"), TrafficBytes::new(3, 3));
    with_apr.days.insert(apr.to_string(), apr_bucket);
    write_json(&store.year_path(2026), &with_apr).unwrap();
    fs::remove_file(store.pending_path()).unwrap();
    let only_may = store.read_range(may, may).unwrap();
    assert!(only_may.contains_key(&may));
    assert!(!only_may.contains_key(&apr));
    assert!(!only_may.contains_key(&june));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn partial_files_keep_the_last_commit_without_double_applying() {
    let dir = temp_dir("partial");
    let cfg = config_for(&dir, "UTC");
    let store = LedgerStore::new(&dir);
    let clock = MockClock::new(ClockSnapshot {
        wall_time: "2026-12-31T23:00:00Z".parse().unwrap(),
        boot_time_ns: 2_000 * 1_000_000_000,
        boot_id: "boot-1".to_string(),
    });
    let source = MockSource::new();
    source.set(vec![
        RawCounterSample {
            entity: iface("eth0"),
            rx_bytes: 1_000,
            tx_bytes: 2_000,
            generation_id: 2,
        },
        RawCounterSample {
            entity: service("app.service"),
            rx_bytes: 100,
            tx_bytes: 100,
            generation_id: 7,
        },
    ]);
    sample_once_with(&cfg, &source, &clock, &store, SamplePurpose::Collect).unwrap();

    clock.set(ClockSnapshot {
        wall_time: "2026-12-31T23:50:00Z".parse().unwrap(),
        boot_time_ns: 5_000 * 1_000_000_000,
        boot_id: "boot-1".to_string(),
    });
    source.set(vec![
        RawCounterSample {
            entity: iface("eth0"),
            rx_bytes: 1_600,
            tx_bytes: 2_800,
            generation_id: 2,
        },
        RawCounterSample {
            entity: service("app.service"),
            rx_bytes: 180,
            tx_bytes: 240,
            generation_id: 7,
        },
    ]);
    sample_once_with(&cfg, &source, &clock, &store, SamplePurpose::Collect).unwrap();

    clock.set(ClockSnapshot {
        wall_time: "2027-01-01T00:20:00Z".parse().unwrap(),
        boot_time_ns: 6_800 * 1_000_000_000,
        boot_id: "boot-1".to_string(),
    });
    source.set(vec![
        RawCounterSample {
            entity: iface("eth0"),
            rx_bytes: 2_200,
            tx_bytes: 3_400,
            generation_id: 2,
        },
        RawCounterSample {
            entity: service("app.service"),
            rx_bytes: 200,
            tx_bytes: 260,
            generation_id: 7,
        },
    ]);
    sample_once_with(&cfg, &source, &clock, &store, SamplePurpose::Collect).unwrap();

    let dec = Date::constant(2026, 12, 31);
    let jan = Date::constant(2027, 1, 1);
    let committed = store.read_range(dec, jan).unwrap();
    let current_bytes = fs::read(store.current_path()).unwrap();
    let year_2026 = fs::read(store.year_path(2026)).unwrap();
    let year_2027 = fs::read(store.year_path(2027)).ok();

    // Truncation is not a missing file: parsing fails and nothing is rewritten.
    fs::write(store.current_path(), &current_bytes[..8]).unwrap();
    assert!(store.read_current().is_err());
    assert!(store.read_range(dec, jan).is_err());
    clock.set(ClockSnapshot {
        wall_time: "2027-01-01T00:21:00Z".parse().unwrap(),
        boot_time_ns: 6_860 * 1_000_000_000,
        boot_id: "boot-1".to_string(),
    });
    let truncated_err =
        sample_once_with(&cfg, &source, &clock, &store, SamplePurpose::Collect).unwrap_err();
    assert!(
        truncated_err.to_string().contains("failed to parse"),
        "{truncated_err}"
    );
    assert_eq!(fs::read(store.current_path()).unwrap(), current_bytes[..8]);
    assert_eq!(fs::read(store.year_path(2026)).unwrap(), year_2026);
    fs::write(store.current_path(), &current_bytes).unwrap();

    // A corrupt journal fails closed and leaves the commit untouched.
    fs::write(store.pending_path(), b"{\"schema_version\":1,\"seq\":").unwrap();
    let pending_before = fs::read(store.pending_path()).unwrap();
    let corrupt_err =
        sample_once_with(&cfg, &source, &clock, &store, SamplePurpose::Collect).unwrap_err();
    assert!(
        corrupt_err.to_string().contains("failed to parse"),
        "{corrupt_err}"
    );
    assert_eq!(fs::read(store.current_path()).unwrap(), current_bytes);
    assert_eq!(fs::read(store.year_path(2026)).unwrap(), year_2026);
    assert_eq!(fs::read(store.pending_path()).unwrap(), pending_before);
    fs::remove_file(store.pending_path()).unwrap();

    // Leftover temp bytes are not a ledger and are not merged.
    let junk = dir.join(".current.json.tmp.999.1");
    fs::write(&junk, b"{\"seq\":999999}").unwrap();
    let after_junk = store.read_range(dec, jan).unwrap();
    assert_eq!(after_junk, committed);
    assert_eq!(fs::read(&junk).unwrap(), b"{\"seq\":999999}");

    // Missing current.json with an archive ahead of it is a torn snapshot.
    // Queries fail closed instead of dropping the active day or replaying the archive.
    fs::remove_file(store.current_path()).unwrap();
    let missing_err = store.read_range(dec, jan).unwrap_err();
    assert!(
        missing_err.to_string().contains("consistent"),
        "{missing_err}"
    );
    assert_eq!(fs::read(store.year_path(2026)).unwrap(), year_2026);
    source.set(vec![
        RawCounterSample {
            entity: iface("eth0"),
            rx_bytes: 2_200,
            tx_bytes: 3_400,
            generation_id: 2,
        },
        RawCounterSample {
            entity: service("app.service"),
            rx_bytes: 200,
            tx_bytes: 260,
            generation_id: 7,
        },
    ]);
    sample_once_with(&cfg, &source, &clock, &store, SamplePurpose::Collect).unwrap();
    assert_eq!(fs::read(store.year_path(2026)).unwrap(), year_2026);
    if let Some(bytes) = year_2027 {
        assert_eq!(fs::read(store.year_path(2027)).unwrap(), bytes);
    }
    let archived = store.read_year(2026).unwrap().unwrap();
    assert_eq!(
        archived.days[&dec.to_string()].interfaces["eth0"],
        committed[&dec].interfaces["eth0"]
    );
    // The replacement current is a fresh baseline and does not resurrect January.
    let resumed = store.read_current().unwrap().unwrap();
    assert!(!resumed.active_day.unwrap().interfaces.contains_key("eth0"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn interrupted_forward_commit_applies_once_and_then_samples_only_the_new_delta() {
    let dir = temp_dir("forward-once");
    let cfg = config_for(&dir, "UTC");
    let store = LedgerStore::new(&dir);
    let clock = MockClock::new(ClockSnapshot {
        wall_time: "2026-08-01T12:00:00Z".parse().unwrap(),
        boot_time_ns: 1_000 * 1_000_000_000,
        boot_id: "boot-1".to_string(),
    });
    let source = MockSource::new();
    source.set(vec![RawCounterSample {
        entity: iface("eth0"),
        rx_bytes: 500,
        tx_bytes: 800,
        generation_id: 2,
    }]);
    sample_once_with(&cfg, &source, &clock, &store, SamplePurpose::Collect).unwrap();
    clock.set(ClockSnapshot {
        wall_time: "2026-08-02T12:00:00Z".parse().unwrap(),
        boot_time_ns: 87_400 * 1_000_000_000,
        boot_id: "boot-1".to_string(),
    });
    source.set(vec![RawCounterSample {
        entity: iface("eth0"),
        rx_bytes: 900,
        tx_bytes: 1_000,
        generation_id: 2,
    }]);
    sample_once_with(&cfg, &source, &clock, &store, SamplePurpose::Collect).unwrap();

    let aug1 = Date::constant(2026, 8, 1);
    let aug2 = Date::constant(2026, 8, 2);
    let before = store.read_range(aug1, aug2).unwrap();
    let current = store.read_current().unwrap().unwrap();

    let aug3 = Date::constant(2026, 8, 3);
    let mut flushed = DayBucket::new(aug3);
    flushed.add_traffic(&iface("eth0"), TrafficBytes::new(42, 43));
    let mut next = current.clone();
    next.seq = current.seq + 1;
    let mut active = next.active_day.clone().unwrap();
    active.add_traffic(&iface("eth0"), TrafficBytes::new(7, 8));
    next.active_day = Some(active);
    let pending = PendingCommit {
        schema_version: LEDGER_SCHEMA_VERSION,
        seq: next.seq,
        flushed_days: BTreeMap::from([(aug3.to_string(), flushed)]),
        next_state: next,
    };

    // Archive landed, current.json did not.
    let mut year = store.read_year(2026).unwrap().unwrap();
    year.last_flush_seq = pending.seq;
    year.days.insert(
        aug3.to_string(),
        pending.flushed_days[&aug3.to_string()].clone(),
    );
    write_json(&store.year_path(2026), &year).unwrap();
    write_json(&store.pending_path(), &pending).unwrap();

    let lock = store.lock_exclusive().unwrap();
    assert!(store.recover_pending(&lock).unwrap());
    assert!(!store.recover_pending(&lock).unwrap());
    drop(lock);

    let once = store.read_range(aug1, aug3).unwrap();
    assert_eq!(
        once[&aug1].interfaces["eth0"],
        before[&aug1].interfaces["eth0"]
    );
    assert_eq!(
        once[&aug2].interfaces["eth0"].rx_bytes,
        before[&aug2].interfaces["eth0"].rx_bytes + 7
    );
    assert_eq!(once[&aug3].interfaces["eth0"], TrafficBytes::new(42, 43));

    clock.set(ClockSnapshot {
        wall_time: "2026-08-02T12:01:00Z".parse().unwrap(),
        boot_time_ns: 87_460 * 1_000_000_000,
        boot_id: "boot-1".to_string(),
    });
    source.set(vec![RawCounterSample {
        entity: iface("eth0"),
        rx_bytes: 910,
        tx_bytes: 1_010,
        generation_id: 2,
    }]);
    let outcome = sample_once_with(&cfg, &source, &clock, &store, SamplePurpose::Collect).unwrap();
    assert_eq!(outcome.deltas[&iface("eth0")], TrafficBytes::new(10, 10));
    let after = store.read_range(aug1, aug3).unwrap();
    assert_eq!(after[&aug3].interfaces["eth0"], TrafficBytes::new(42, 43));
    assert_eq!(
        after[&aug2].interfaces["eth0"].rx_bytes,
        once[&aug2].interfaces["eth0"].rx_bytes + 10
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn bpf_seeded_packets_match_an_independent_oracle() {
    for seed in [1_u64, 2, 7, 11, 42, 99, 1_000, 0xBEEF] {
        run_bpf_oracle(seed);
    }
}

struct BpfOracle {
    primary: u32,
    slots: BTreeMap<u64, u32>,
    per_cpu: Vec<[netledger_bpf_abi::SlotCounters; 32]>,
}

impl BpfOracle {
    fn new(cpus: usize, primary: u32) -> Self {
        Self {
            primary,
            slots: BTreeMap::new(),
            per_cpu: vec![[netledger_bpf_abi::SlotCounters::default(); 32]; cpus],
        }
    }

    fn insert(
        &mut self,
        cgroup_id: u64,
        slot: u32,
    ) -> Result<(), netledger::bpf_account::MapUpdateError> {
        use netledger::bpf_account::MapUpdateError;
        use netledger_bpf_abi::{CGROUP_MAP_CAP, SLOT_COUNT, SLOT_LEN};
        if cgroup_id == 0 {
            return Err(MapUpdateError::ZeroCgroupId);
        }
        if u32::try_from(SLOT_LEN).is_ok_and(|limit| slot >= limit) {
            return Err(MapUpdateError::SlotOutOfRange {
                slot,
                limit: SLOT_COUNT,
            });
        }
        if !self.slots.contains_key(&cgroup_id)
            && self.slots.len() >= usize::try_from(CGROUP_MAP_CAP).unwrap_or(usize::MAX)
        {
            return Err(MapUpdateError::Full {
                limit: CGROUP_MAP_CAP,
            });
        }
        self.slots.insert(cgroup_id, slot);
        Ok(())
    }

    fn resolve(&self, packet: &Packet) -> Option<usize> {
        if let Some(slot) = self.slots.get(&packet.cgroup_id).copied() {
            return slot_in_range(slot);
        }
        for level in (1..=netledger_bpf_abi::ANCESTOR_LEVELS).rev() {
            let ancestor = packet.ancestor_at_level[level];
            if ancestor == 0 {
                continue;
            }
            if let Some(slot) = self.slots.get(&ancestor).copied() {
                return slot_in_range(slot);
            }
        }
        None
    }

    fn add(&mut self, cpu: usize, slot: usize, len: u32, rx: bool) {
        let Some(cpu_slots) = self.per_cpu.get_mut(cpu) else {
            return;
        };
        let Some(counters) = cpu_slots.get_mut(slot) else {
            return;
        };
        if rx {
            counters.rx = counters.rx.wrapping_add(u64::from(len));
        } else {
            counters.tx = counters.tx.wrapping_add(u64::from(len));
        }
    }

    fn account_ingress(&mut self, cpu: usize, packet: &Packet) -> i32 {
        if self.primary != 0 && packet.ingress_ifindex == self.primary {
            if let Some(slot) = self.resolve(packet) {
                self.add(cpu, slot, packet.len, true);
            }
        }
        netledger_bpf_abi::CGROUP_SKB_ALLOW
    }

    fn account_egress(&mut self, cpu: usize, packet: &Packet) -> i32 {
        if let Some(slot) = self.resolve(packet) {
            self.add(cpu, slot, packet.len, false);
        }
        netledger_bpf_abi::TC_ACT_OK
    }

    fn account_observed(&mut self, dev: u32, side: HopSide, packet: &Packet) -> i32 {
        match side {
            HopSide::Ingress => self.account_ingress(0, packet),
            HopSide::Egress => {
                if dev != self.primary {
                    return netledger_bpf_abi::TC_ACT_OK;
                }
                self.account_egress(0, packet)
            }
        }
    }

    fn clear_slot(&mut self, slot: usize) {
        for cpu in &mut self.per_cpu {
            if let Some(counters) = cpu.get_mut(slot) {
                *counters = netledger_bpf_abi::SlotCounters::default();
            }
        }
    }
}

fn slot_in_range(slot: u32) -> Option<usize> {
    let slot = usize::try_from(slot).ok()?;
    if slot >= 32 { None } else { Some(slot) }
}

fn assert_bpf_match(live: &ServiceCounters, oracle: &BpfOracle, seed: u64, step: u32) {
    assert_eq!(
        live.per_cpu, oracle.per_cpu,
        "seed {seed} step {step} per-cpu"
    );
    assert_eq!(
        live.sum(),
        spec_sum(&oracle.per_cpu),
        "seed {seed} step {step} sum"
    );
}

fn spec_sum(
    per_cpu: &[[netledger_bpf_abi::SlotCounters; 32]],
) -> [netledger_bpf_abi::SlotCounters; 32] {
    let mut total = [netledger_bpf_abi::SlotCounters::default(); 32];
    for cpu in per_cpu {
        for (slot, value) in cpu.iter().enumerate() {
            total[slot].rx = total[slot].rx.wrapping_add(value.rx);
            total[slot].tx = total[slot].tx.wrapping_add(value.tx);
        }
    }
    total
}

fn run_bpf_oracle(seed: u64) {
    use netledger::bpf_account::MapUpdateError;
    let mut rng = Rng::new(seed);
    let mut live = ServiceCounters::new(2, 2);
    let mut oracle = BpfOracle::new(2, 2);

    // Level 0 is not a socket ancestor. A deeper mapped unit wins over a shallower one.
    live.insert_cgroup(100, 0).unwrap();
    oracle.insert(100, 0).unwrap();
    live.insert_cgroup(200, 1).unwrap();
    oracle.insert(200, 1).unwrap();
    let mut rooted = Packet::new(15, 2, 999);
    rooted.ancestor_at_level[0] = 100;
    assert_eq!(
        live.account_ingress(0, &rooted),
        oracle.account_ingress(0, &rooted)
    );
    assert_eq!(
        live.per_cpu[0][0].rx, 0,
        "seed {seed}: level 0 must not count"
    );

    let mut nested = Packet::new(21, 2, 999);
    nested.ancestor_at_level[2] = 100;
    nested.ancestor_at_level[6] = 200;
    assert_eq!(
        live.account_ingress(0, &nested),
        oracle.account_ingress(0, &nested)
    );
    assert_eq!(live.per_cpu[0][1].rx, 21, "seed {seed}: deeper ancestor");
    assert_eq!(live.per_cpu[0][0].rx, 0, "seed {seed}: shallower ancestor");

    let loopback = Packet::new(40, 1, 100);
    assert_eq!(
        live.account_observed(1, HopSide::Egress, &loopback),
        oracle.account_observed(1, HopSide::Egress, &loopback)
    );
    assert_eq!(live.per_cpu[0][0].tx, 0, "seed {seed}: egress off primary");
    assert_eq!(
        live.account_observed(2, HopSide::Ingress, &loopback),
        oracle.account_observed(2, HopSide::Ingress, &loopback)
    );
    assert_eq!(live.per_cpu[0][0].rx, 0, "seed {seed}: ingress off primary");

    let on_primary = Packet::new(8, 2, 100);
    assert_eq!(
        live.account_observed(2, HopSide::Egress, &on_primary),
        oracle.account_observed(2, HopSide::Egress, &on_primary)
    );
    assert_eq!(
        live.account_ingress(1, &on_primary),
        oracle.account_ingress(1, &on_primary)
    );
    assert_eq!(
        live.account_ingress(9, &on_primary),
        oracle.account_ingress(9, &on_primary)
    );

    assert_eq!(live.insert_cgroup(0, 0), Err(MapUpdateError::ZeroCgroupId));
    assert_eq!(oracle.insert(0, 0), Err(MapUpdateError::ZeroCgroupId));
    assert_eq!(
        live.insert_cgroup(5, 32),
        Err(MapUpdateError::SlotOutOfRange {
            slot: 32,
            limit: 32
        })
    );
    assert_eq!(
        oracle.insert(5, 32),
        Err(MapUpdateError::SlotOutOfRange {
            slot: 32,
            limit: 32
        })
    );
    live.insert_cgroup(5, 31).unwrap();
    oracle.insert(5, 31).unwrap();

    for step in 0..36 {
        match rng.below(5) {
            0 => {
                let id = 1_000 + rng.below(50);
                let slot = u32::try_from(rng.below(32)).unwrap();
                let live_res = live.insert_cgroup(id, slot);
                let oracle_res = oracle.insert(id, slot);
                assert_eq!(live_res, oracle_res, "seed {seed} step {step}");
            }
            1 => {
                let mut packet = Packet::new(
                    u32::try_from(1 + rng.below(1_500)).unwrap(),
                    if rng.below(4) == 0 { 1 } else { 2 },
                    1_000 + rng.below(50),
                );
                let level = 1 + rng.below(8) as usize;
                packet.ancestor_at_level[level] = if rng.below(2) == 0 { 100 } else { 200 };
                let side = if rng.below(2) == 0 {
                    HopSide::Ingress
                } else {
                    HopSide::Egress
                };
                let dev = if rng.below(3) == 0 { 1 } else { 2 };
                assert_eq!(
                    live.account_observed(dev, side, &packet),
                    oracle.account_observed(dev, side, &packet),
                    "seed {seed} step {step}"
                );
                if rng.below(4) == 0 {
                    assert_eq!(
                        live.account_egress(1, &packet),
                        oracle.account_egress(1, &packet)
                    );
                }
            }
            2 => {
                let slot = rng.below(40) as usize;
                live.clear_slot(slot);
                oracle.clear_slot(slot);
            }
            3 => {
                // Restart: a new id replaces the generation, the slot is zeroed, old id stops.
                let slot = u32::try_from(rng.below(4)).unwrap();
                let new_id = 5_000 + rng.below(20);
                let _ = live.insert_cgroup(new_id, slot);
                let _ = oracle.insert(new_id, slot);
                live.clear_slot(slot as usize);
                oracle.clear_slot(slot as usize);
            }
            _ => {
                live.per_cpu[0][0].rx = u64::MAX;
                oracle.per_cpu[0][0].rx = u64::MAX;
                let packet = Packet::new(1, 2, 100);
                assert_eq!(
                    live.account_ingress(0, &packet),
                    oracle.account_ingress(0, &packet)
                );
                assert_eq!(live.per_cpu[0][0].rx, 0, "seed {seed}: wrapping add");
            }
        }
        assert_bpf_match(&live, &oracle, seed, step);
    }

    // Replacing an existing id does not consume another map entry; a fresh 257th does.
    let mut full = ServiceCounters::new(1, 2);
    let mut full_oracle = BpfOracle::new(1, 2);
    for id in 1..=256 {
        full.insert_cgroup(id, 0).unwrap();
        full_oracle.insert(id, 0).unwrap();
    }
    assert_eq!(full.insert_cgroup(1, 4), Ok(()));
    assert_eq!(full_oracle.insert(1, 4), Ok(()));
    assert_eq!(
        full.insert_cgroup(257, 0),
        Err(MapUpdateError::Full { limit: 256 })
    );
    assert_eq!(
        full_oracle.insert(257, 0),
        Err(MapUpdateError::Full { limit: 256 })
    );
    assert_bpf_match(&full, &full_oracle, seed, 999);
}

fn pending_with_active(seq: u64, active: DayBucket) -> PendingCommit {
    let mut next = CurrentState::empty();
    next.seq = seq;
    next.active_day = Some(active);
    PendingCommit {
        schema_version: LEDGER_SCHEMA_VERSION,
        seq,
        flushed_days: BTreeMap::new(),
        next_state: next,
    }
}

#[test]
fn read_range_keeps_pending_days_on_both_bounds_and_drops_the_outside() {
    let dir = temp_dir("range-bounds");
    let store = LedgerStore::new(&dir);
    fs::create_dir_all(&dir).unwrap();

    let may = Date::constant(2026, 5, 1);
    let june_start = Date::constant(2026, 6, 1);
    let june_mid = Date::constant(2026, 6, 15);
    let june_end = Date::constant(2026, 6, 30);
    let july = Date::constant(2026, 7, 2);
    let august = Date::constant(2026, 8, 1);

    let mut active = DayBucket::new(august);
    active.add_traffic(&iface("eth0"), TrafficBytes::new(55, 5));
    let mut pending = pending_with_active(2, active);
    for (date, rx) in [
        (may, 11),
        (june_start, 21),
        (june_mid, 22),
        (june_end, 33),
        (july, 44),
    ] {
        let mut bucket = DayBucket::new(date);
        bucket.add_traffic(&iface("eth0"), TrafficBytes::new(rx, 1));
        pending.flushed_days.insert(date.to_string(), bucket);
    }
    write_json(&store.pending_path(), &pending).unwrap();

    let range = store.read_range(june_start, june_end).unwrap();
    assert_eq!(range[&june_start].interfaces["eth0"].rx_bytes, 21);
    assert_eq!(range[&june_mid].interfaces["eth0"].rx_bytes, 22);
    assert_eq!(range[&june_end].interfaces["eth0"].rx_bytes, 33);
    assert!(!range.contains_key(&may));
    assert!(!range.contains_key(&july));
    assert!(!range.contains_key(&august));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn reboot_boot_wall_inside_the_gap_splits_across_midnight() {
    let dir = temp_dir("reboot-boot-wall");
    let cfg = config_for(&dir, "UTC");
    let store = LedgerStore::new(&dir);
    let clock = MockClock::new(ClockSnapshot {
        wall_time: "2026-12-03T22:00:00Z".parse().unwrap(),
        boot_time_ns: 1_000 * 1_000_000_000,
        boot_id: "boot-1".to_string(),
    });
    let source = MockSource::new();
    source.set(vec![RawCounterSample {
        entity: iface("eth0"),
        rx_bytes: 1_000,
        tx_bytes: 1,
        generation_id: 2,
    }]);
    sample_once_with(&cfg, &source, &clock, &store, SamplePurpose::Collect).unwrap();

    // Exactly three hours of boot time, so the post-reboot window starts at the
    // previous sample and crosses midnight. A remainder lands on December 4.
    clock.set(ClockSnapshot {
        wall_time: "2026-12-04T01:00:00Z".parse().unwrap(),
        boot_time_ns: 3 * 3_600 * 1_000_000_000,
        boot_id: "boot-2".to_string(),
    });
    source.set(vec![RawCounterSample {
        entity: iface("eth0"),
        rx_bytes: 4_000,
        tx_bytes: 3,
        generation_id: 2,
    }]);
    let outcome = sample_once_with(&cfg, &source, &clock, &store, SamplePurpose::Collect).unwrap();
    assert_eq!(outcome.anomalies.reboots, 1);
    assert_eq!(outcome.anomalies.clock_jumps, 0);
    assert_eq!(outcome.deltas[&iface("eth0")], TrafficBytes::new(4_000, 3));

    let dec3 = Date::constant(2026, 12, 3);
    let dec4 = Date::constant(2026, 12, 4);
    let range = store.read_range(dec3, dec4).unwrap();
    assert_eq!(range[&dec3].interfaces["eth0"], TrafficBytes::new(2_666, 2));
    assert_eq!(range[&dec4].interfaces["eth0"], TrafficBytes::new(1_334, 1));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn equal_wall_time_on_reboot_is_not_a_clock_jump() {
    let dir = temp_dir("reboot-equal-wall");
    let cfg = config_for(&dir, "UTC");
    let store = LedgerStore::new(&dir);
    let wall: Timestamp = "2026-06-15T12:00:00Z".parse().unwrap();
    let clock = MockClock::new(ClockSnapshot {
        wall_time: wall,
        boot_time_ns: 5_000 * 1_000_000_000,
        boot_id: "boot-1".to_string(),
    });
    let source = MockSource::new();
    source.set(vec![RawCounterSample {
        entity: iface("eth0"),
        rx_bytes: 100,
        tx_bytes: 100,
        generation_id: 2,
    }]);
    sample_once_with(&cfg, &source, &clock, &store, SamplePurpose::Collect).unwrap();

    clock.set(ClockSnapshot {
        wall_time: wall,
        boot_time_ns: 30 * 1_000_000_000,
        boot_id: "boot-1".to_string(),
    });
    source.set(vec![RawCounterSample {
        entity: iface("eth0"),
        rx_bytes: 500,
        tx_bytes: 700,
        generation_id: 2,
    }]);
    let outcome = sample_once_with(&cfg, &source, &clock, &store, SamplePurpose::Collect).unwrap();
    assert_eq!(outcome.anomalies.reboots, 1);
    assert_eq!(outcome.anomalies.clock_jumps, 0);
    assert_eq!(outcome.deltas[&iface("eth0")], TrafficBytes::new(500, 700));
    let day = Date::constant(2026, 6, 15);
    assert_eq!(
        store.read_range(day, day).unwrap()[&day].interfaces["eth0"],
        TrafficBytes::new(500, 700)
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn stationary_wall_with_boottime_progress_is_not_a_clock_jump() {
    let dir = temp_dir("wall-stationary");
    let cfg = config_for(&dir, "UTC");
    let store = LedgerStore::new(&dir);
    let wall: Timestamp = "2026-06-15T12:00:00Z".parse().unwrap();
    let clock = MockClock::new(ClockSnapshot {
        wall_time: wall,
        boot_time_ns: 1_000 * 1_000_000_000,
        boot_id: "boot-1".to_string(),
    });
    let source = MockSource::new();
    source.set(vec![RawCounterSample {
        entity: iface("eth0"),
        rx_bytes: 1_000,
        tx_bytes: 2_000,
        generation_id: 2,
    }]);
    sample_once_with(&cfg, &source, &clock, &store, SamplePurpose::Collect).unwrap();

    clock.set(ClockSnapshot {
        wall_time: wall,
        boot_time_ns: 1_010 * 1_000_000_000,
        boot_id: "boot-1".to_string(),
    });
    source.set(vec![RawCounterSample {
        entity: iface("eth0"),
        rx_bytes: 1_100,
        tx_bytes: 2_050,
        generation_id: 2,
    }]);
    let outcome = sample_once_with(&cfg, &source, &clock, &store, SamplePurpose::Collect).unwrap();
    assert_eq!(outcome.anomalies.clock_jumps, 0);
    assert_eq!(outcome.anomalies.reboots, 0);
    assert_eq!(outcome.deltas[&iface("eth0")], TrafficBytes::new(100, 50));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn backward_day_with_no_entity_delta_still_counts_one_clock_jump() {
    let dir = temp_dir("clock-back-missing");
    let cfg = config_for(&dir, "UTC");
    let store = LedgerStore::new(&dir);
    let clock = MockClock::new(ClockSnapshot {
        wall_time: "2026-12-05T12:00:00Z".parse().unwrap(),
        boot_time_ns: 1_000 * 1_000_000_000,
        boot_id: "boot-1".to_string(),
    });
    let source = MockSource::new();
    source.set(vec![RawCounterSample {
        entity: iface("eth0"),
        rx_bytes: 1_000,
        tx_bytes: 2_000,
        generation_id: 2,
    }]);
    let baseline = sample_once_with(&cfg, &source, &clock, &store, SamplePurpose::Collect).unwrap();
    assert_eq!(baseline.anomalies.clock_jumps, 0);

    // The NIC is absent, so no entity sees the backward wall clock. The jump is
    // recorded only because the previous active day is after the new date.
    clock.set(ClockSnapshot {
        wall_time: "2026-12-04T12:00:00Z".parse().unwrap(),
        boot_time_ns: 1_060 * 1_000_000_000,
        boot_id: "boot-1".to_string(),
    });
    source.set(Vec::new());
    let outcome = sample_once_with(&cfg, &source, &clock, &store, SamplePurpose::Collect).unwrap();
    assert_eq!(outcome.anomalies.clock_jumps, 1);
    assert_eq!(outcome.anomalies.reboots, 0);
    assert!(outcome.deltas.is_empty());
    assert!(outcome.missing_entities.contains(&iface("eth0")));
    assert_eq!(
        store.read_current().unwrap().unwrap().anomalies.clock_jumps,
        1
    );

    let _ = fs::remove_dir_all(&dir);
}

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use jiff::civil::Date;
use serde::{Deserialize, Serialize};

use crate::source::{EntityKey, TrafficBytes};

pub const LEDGER_SCHEMA_VERSION: u32 = 1;

const LOCK_FILE_NAME: &str = "netledger.lock";
const CURRENT_FILE_NAME: &str = "current.json";
const PENDING_FILE_NAME: &str = "pending.json";
const MAX_READ_SNAPSHOT_ATTEMPTS: usize = 8;

const LOCK_EX: std::ffi::c_int = 2;
const LOCK_NB: std::ffi::c_int = 4;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

unsafe extern "C" {
    fn flock(fd: std::ffi::c_int, operation: std::ffi::c_int) -> std::ffi::c_int;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LedgerError {
    pub message: String,
}

impl LedgerError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for LedgerError {}

#[derive(Debug)]
pub struct FileLock {
    _file: File,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnomalyCounts {
    #[serde(default)]
    pub reboots: u64,
    #[serde(default)]
    pub generation_changes: u64,
    #[serde(default)]
    pub counter_wraps: u64,
    #[serde(default)]
    pub counter_resets: u64,
    #[serde(default)]
    pub clock_jumps: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EntityCursor {
    pub boot_id: String,
    pub generation_id: u64,
    pub boot_time_ns: u64,
    pub wall_time: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    #[serde(default)]
    pub missing: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CursorMap {
    #[serde(default)]
    pub interfaces: BTreeMap<String, EntityCursor>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub services: BTreeMap<String, EntityCursor>,
}

impl CursorMap {
    pub fn get(&self, key: &EntityKey) -> Option<&EntityCursor> {
        match key {
            EntityKey::Interface(name) => self.interfaces.get(name),
            EntityKey::Service(unit) => self.services.get(unit),
        }
    }

    pub fn get_mut(&mut self, key: &EntityKey) -> Option<&mut EntityCursor> {
        match key {
            EntityKey::Interface(name) => self.interfaces.get_mut(name),
            EntityKey::Service(unit) => self.services.get_mut(unit),
        }
    }

    pub fn insert(&mut self, key: EntityKey, cursor: EntityCursor) {
        match key {
            EntityKey::Interface(name) => {
                self.interfaces.insert(name, cursor);
            }
            EntityKey::Service(unit) => {
                self.services.insert(unit, cursor);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DayBucket {
    pub date: String,
    #[serde(default)]
    pub interfaces: BTreeMap<String, TrafficBytes>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub services: BTreeMap<String, TrafficBytes>,
}

impl DayBucket {
    pub fn new(date: Date) -> Self {
        Self {
            date: date.to_string(),
            interfaces: BTreeMap::new(),
            services: BTreeMap::new(),
        }
    }

    pub fn parsed_date(&self) -> Result<Date, LedgerError> {
        self.date
            .parse::<Date>()
            .map_err(|err| LedgerError::new(format!("invalid bucket date '{}': {err}", self.date)))
    }

    pub fn add_traffic(&mut self, entity: &EntityKey, delta: TrafficBytes) {
        if delta.is_zero() {
            return;
        }
        match entity {
            EntityKey::Interface(name) => {
                self.interfaces
                    .entry(name.clone())
                    .or_default()
                    .add_assign(delta);
            }
            EntityKey::Service(unit) => {
                self.services
                    .entry(unit.clone())
                    .or_default()
                    .add_assign(delta);
            }
        }
    }

    pub fn merge_from(&mut self, other: &DayBucket) {
        for (name, bytes) in &other.interfaces {
            self.interfaces
                .entry(name.clone())
                .or_default()
                .add_assign(*bytes);
        }
        for (unit, bytes) in &other.services {
            self.services
                .entry(unit.clone())
                .or_default()
                .add_assign(*bytes);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.interfaces.values().all(|v| v.is_zero()) && self.services.values().all(|v| v.is_zero())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CurrentState {
    pub schema_version: u32,
    pub seq: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub cursors: CursorMap,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub missing_interfaces: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_day: Option<DayBucket>,
    #[serde(default)]
    pub anomalies: AnomalyCounts,
}

impl CurrentState {
    pub fn empty() -> Self {
        Self {
            schema_version: LEDGER_SCHEMA_VERSION,
            seq: 0,
            updated_at: None,
            cursors: CursorMap::default(),
            missing_interfaces: BTreeSet::new(),
            active_day: None,
            anomalies: AnomalyCounts::default(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct YearLedger {
    pub schema_version: u32,
    pub year: i16,
    #[serde(default)]
    pub last_flush_seq: u64,
    #[serde(default)]
    pub days: BTreeMap<String, DayBucket>,
}

impl YearLedger {
    pub fn empty(year: i16) -> Self {
        Self {
            schema_version: LEDGER_SCHEMA_VERSION,
            year,
            last_flush_seq: 0,
            days: BTreeMap::new(),
        }
    }
}

/// Write-ahead commit intent persisted before multi-file updates (`ledger-YYYY.json` +
/// `current.json`) so interrupted commits replay with the exact original buckets and state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingCommit {
    pub schema_version: u32,
    pub seq: u64,
    #[serde(default)]
    pub flushed_days: BTreeMap<String, DayBucket>,
    pub next_state: CurrentState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RangeSnapshot {
    pub days: BTreeMap<Date, DayBucket>,
    pub state: Option<CurrentState>,
}

#[derive(Debug, Clone)]
pub struct LedgerStore {
    data_dir: PathBuf,
}

impl LedgerStore {
    pub fn new(data_dir: impl Into<PathBuf>) -> Self {
        Self {
            data_dir: data_dir.into(),
        }
    }

    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    pub fn current_path(&self) -> PathBuf {
        self.data_dir.join(CURRENT_FILE_NAME)
    }

    pub fn pending_path(&self) -> PathBuf {
        self.data_dir.join(PENDING_FILE_NAME)
    }

    pub fn year_path(&self, year: i16) -> PathBuf {
        self.data_dir.join(format!("ledger-{year:04}.json"))
    }

    fn lock_path(&self) -> PathBuf {
        self.data_dir.join(LOCK_FILE_NAME)
    }

    pub fn lock_exclusive(&self) -> Result<FileLock, LedgerError> {
        let file = self.open_lock_file()?;
        loop {
            // SAFETY: `file` owns a valid open file descriptor.
            let rc = unsafe { flock(file.as_raw_fd(), LOCK_EX) };
            if rc == 0 {
                return Ok(FileLock { _file: file });
            }
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(LedgerError::new(format!(
                "failed to acquire flock on '{}': {err}",
                self.lock_path().display()
            )));
        }
    }

    pub fn try_lock_exclusive(&self) -> Result<Option<FileLock>, LedgerError> {
        let file = self.open_lock_file()?;
        // SAFETY: `file` owns a valid open file descriptor.
        let rc = unsafe { flock(file.as_raw_fd(), LOCK_EX | LOCK_NB) };
        if rc == 0 {
            return Ok(Some(FileLock { _file: file }));
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::WouldBlock {
            return Ok(None);
        }
        Err(LedgerError::new(format!(
            "failed to acquire non-blocking flock on '{}': {err}",
            self.lock_path().display()
        )))
    }

    fn open_lock_file(&self) -> Result<File, LedgerError> {
        fs::create_dir_all(&self.data_dir).map_err(|err| {
            LedgerError::new(format!(
                "failed to create data_dir '{}': {err}",
                self.data_dir.display()
            ))
        })?;
        let lock_path = self.lock_path();
        OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .open(&lock_path)
            .map_err(|err| {
                LedgerError::new(format!(
                    "failed to open lock file '{}': {err}",
                    lock_path.display()
                ))
            })
    }

    pub fn read_current(&self) -> Result<Option<CurrentState>, LedgerError> {
        let path = self.current_path();
        let Some(content) = read_optional_string(&path)? else {
            return Ok(None);
        };
        let state: CurrentState = serde_json::from_str(&content).map_err(|err| {
            LedgerError::new(format!("failed to parse '{}': {err}", path.display()))
        })?;
        validate_schema_version(state.schema_version, &path)?;
        Ok(Some(state))
    }

    pub fn read_pending(&self) -> Result<Option<PendingCommit>, LedgerError> {
        let path = self.pending_path();
        let Some(content) = read_optional_string(&path)? else {
            return Ok(None);
        };
        let pending: PendingCommit = serde_json::from_str(&content).map_err(|err| {
            LedgerError::new(format!("failed to parse '{}': {err}", path.display()))
        })?;
        validate_schema_version(pending.schema_version, &path)?;
        validate_schema_version(pending.next_state.schema_version, &path)?;
        Ok(Some(pending))
    }

    pub fn read_year(&self, year: i16) -> Result<Option<YearLedger>, LedgerError> {
        let path = self.year_path(year);
        let Some(content) = read_optional_string(&path)? else {
            return Ok(None);
        };
        let ledger: YearLedger = serde_json::from_str(&content).map_err(|err| {
            LedgerError::new(format!("failed to parse '{}': {err}", path.display()))
        })?;
        validate_schema_version(ledger.schema_version, &path)?;
        if ledger.year != year {
            return Err(LedgerError::new(format!(
                "year mismatch in '{}': expected {year}, found {}",
                path.display(),
                ledger.year
            )));
        }
        Ok(Some(ledger))
    }

    /// Replays any interrupted multi-file commit recorded in `pending.json`.
    /// Must be called while holding the exclusive `FileLock` before computing a new sample.
    pub fn recover_pending(&self, lock: &FileLock) -> Result<bool, LedgerError> {
        let Some(pending) = self.read_pending()? else {
            return Ok(false);
        };
        self.apply_pending(lock, &pending)?;
        Ok(true)
    }

    /// Crash-safe commit of finalized day buckets and `current.json`.
    /// When yearly archives need updating, writes `pending.json` first so recovery always
    /// replays the exact same buckets and next state even if interrupted mid-commit.
    pub fn commit(
        &self,
        lock: &FileLock,
        flushed_days: &BTreeMap<Date, DayBucket>,
        next_state: &CurrentState,
    ) -> Result<(), LedgerError> {
        let non_empty: BTreeMap<String, DayBucket> = flushed_days
            .iter()
            .filter(|(_, bucket)| !bucket.is_empty())
            .map(|(date, bucket)| (date.to_string(), bucket.clone()))
            .collect();

        if non_empty.is_empty() {
            return atomic_write_json(&self.current_path(), next_state);
        }

        let pending = PendingCommit {
            schema_version: LEDGER_SCHEMA_VERSION,
            seq: next_state.seq,
            flushed_days: non_empty,
            next_state: next_state.clone(),
        };
        atomic_write_json(&self.pending_path(), &pending)?;
        self.apply_pending(lock, &pending)
    }

    fn apply_pending(&self, _lock: &FileLock, pending: &PendingCommit) -> Result<(), LedgerError> {
        let mut by_year: BTreeMap<i16, Vec<(Date, &DayBucket)>> = BTreeMap::new();
        for bucket in pending.flushed_days.values() {
            if !bucket.is_empty() {
                let date = bucket.parsed_date()?;
                by_year.entry(date.year()).or_default().push((date, bucket));
            }
        }

        for (year, buckets) in by_year {
            let mut year_ledger = self
                .read_year(year)?
                .unwrap_or_else(|| YearLedger::empty(year));
            if year_ledger.last_flush_seq >= pending.seq {
                continue;
            }
            for (date, bucket) in buckets {
                let key = date.to_string();
                year_ledger
                    .days
                    .entry(key)
                    .or_insert_with(|| DayBucket::new(date))
                    .merge_from(bucket);
            }
            year_ledger.last_flush_seq = pending.seq;
            atomic_write_json(&self.year_path(year), &year_ledger)?;
        }

        let current_seq = self.read_current()?.map(|c| c.seq).unwrap_or(0);
        if current_seq < pending.seq {
            atomic_write_json(&self.current_path(), &pending.next_state)?;
        }

        match fs::remove_file(self.pending_path()) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(LedgerError::new(format!(
                    "failed to remove '{}': {err}",
                    self.pending_path().display()
                )));
            }
        }
        sync_dir(&self.data_dir).map_err(|err| {
            LedgerError::new(format!(
                "failed to sync data_dir '{}': {err}",
                self.data_dir.display()
            ))
        })?;
        Ok(())
    }

    /// Lock-free read-only query merging archived yearly ledgers and `current.json` (plus any
    /// in-flight `pending.json`). Brackets archive reads with state checks and retries if a
    /// concurrent writer rotated files mid-read so no day can disappear from the snapshot.
    pub fn read_range(
        &self,
        start: Date,
        end: Date,
    ) -> Result<BTreeMap<Date, DayBucket>, LedgerError> {
        self.read_range_with_state(start, end).map(|s| s.days)
    }

    /// Snapshot-consistent query returning both merged day buckets in `[start, end]` and the
    /// corresponding `CurrentState` (`pending.next_state` when a commit is in flight).
    pub fn read_range_with_state(
        &self,
        start: Date,
        end: Date,
    ) -> Result<RangeSnapshot, LedgerError> {
        if start > end {
            return Err(LedgerError::new(format!(
                "invalid date range: start {start} > end {end}"
            )));
        }

        for _ in 0..MAX_READ_SNAPSHOT_ATTEMPTS {
            let current_before = self.read_current()?;
            let pending_before = self.read_pending()?;

            let mut year_ledgers: BTreeMap<i16, YearLedger> = BTreeMap::new();
            for year in start.year()..=end.year() {
                if let Some(ledger) = self.read_year(year)? {
                    year_ledgers.insert(year, ledger);
                }
            }

            // Read `pending` before `current` in the trailing pair (reverse of writer order:
            // create pending -> write archive -> write current -> remove pending) so a rollover
            // between archive reads and final checks cannot slip past equality validation.
            let pending_after = self.read_pending()?;
            let current_after = self.read_current()?;

            if current_before != current_after || pending_before != pending_after {
                continue;
            }

            if pending_after.is_none() {
                let current_seq = current_after.as_ref().map(|c| c.seq).unwrap_or(0);
                if year_ledgers
                    .values()
                    .any(|y| y.last_flush_seq > current_seq)
                {
                    continue;
                }
            }

            let days = merge_snapshot(
                start,
                end,
                &year_ledgers,
                current_after.as_ref(),
                pending_after.as_ref(),
            )?;
            let state = pending_after.map(|p| p.next_state).or(current_after);
            return Ok(RangeSnapshot { days, state });
        }

        Err(LedgerError::new(
            "failed to read a consistent ledger snapshot after concurrent updates",
        ))
    }
}

fn merge_snapshot(
    start: Date,
    end: Date,
    year_ledgers: &BTreeMap<i16, YearLedger>,
    current: Option<&CurrentState>,
    pending: Option<&PendingCommit>,
) -> Result<BTreeMap<Date, DayBucket>, LedgerError> {
    let mut merged: BTreeMap<Date, DayBucket> = BTreeMap::new();

    for ledger in year_ledgers.values() {
        for bucket in ledger.days.values() {
            let date = bucket.parsed_date()?;
            if date >= start && date <= end {
                merged
                    .entry(date)
                    .or_insert_with(|| DayBucket::new(date))
                    .merge_from(bucket);
            }
        }
    }

    if let Some(pending) = pending {
        // Apply any pending flushed days for years that have not yet committed `pending.seq`.
        for bucket in pending.flushed_days.values() {
            let date = bucket.parsed_date()?;
            if date < start || date > end {
                continue;
            }
            let year_seq = year_ledgers
                .get(&date.year())
                .map(|y| y.last_flush_seq)
                .unwrap_or(0);
            if year_seq < pending.seq {
                merged
                    .entry(date)
                    .or_insert_with(|| DayBucket::new(date))
                    .merge_from(bucket);
            }
        }

        if let Some(active) = &pending.next_state.active_day {
            let date = active.parsed_date()?;
            if date >= start && date <= end {
                merged
                    .entry(date)
                    .or_insert_with(|| DayBucket::new(date))
                    .merge_from(active);
            }
        }
    } else if let Some(current) = current
        && let Some(active) = &current.active_day
    {
        let date = active.parsed_date()?;
        if date >= start && date <= end {
            merged
                .entry(date)
                .or_insert_with(|| DayBucket::new(date))
                .merge_from(active);
        }
    }

    Ok(merged)
}

fn validate_schema_version(version: u32, path: &Path) -> Result<(), LedgerError> {
    if version != LEDGER_SCHEMA_VERSION {
        return Err(LedgerError::new(format!(
            "unsupported schema_version {version} in '{}' (expected {LEDGER_SCHEMA_VERSION})",
            path.display()
        )));
    }
    Ok(())
}

fn read_optional_string(path: &Path) -> Result<Option<String>, LedgerError> {
    match fs::read_to_string(path) {
        Ok(content) => Ok(Some(content)),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(LedgerError::new(format!(
            "failed to read '{}': {err}",
            path.display()
        ))),
    }
}

pub(crate) fn atomic_write_json<T: Serialize>(target: &Path, value: &T) -> Result<(), LedgerError> {
    let parent = target.parent().ok_or_else(|| {
        LedgerError::new(format!(
            "target '{}' has no parent directory",
            target.display()
        ))
    })?;
    let file_name = target
        .file_name()
        .and_then(|n| n.to_str())
        .ok_or_else(|| LedgerError::new(format!("invalid target path '{}'", target.display())))?;

    let mut payload = serde_json::to_vec_pretty(value)
        .map_err(|err| LedgerError::new(format!("failed to serialize JSON: {err}")))?;
    payload.push(b'\n');

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    let write_res = (|| -> io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)?;
        file.write_all(&payload)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, target)?;
        sync_dir(parent)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(LedgerError::new(format!(
            "atomic write to '{}' failed: {err}",
            target.display()
        )));
    }
    Ok(())
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    let handle = File::open(dir)?;
    handle.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "netledger-ledger-{tag}-{}-{nanos}",
            std::process::id()
        ))
    }

    #[test]
    fn flock_enforces_mutual_exclusion() {
        let dir = temp_dir("flock");
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();
        assert!(store.try_lock_exclusive().unwrap().is_none());
        drop(lock);
        assert!(store.try_lock_exclusive().unwrap().is_some());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn commits_cross_year_flushes_and_reads_merged_range() {
        let dir = temp_dir("cross-year");
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();

        let d1 = Date::constant(2026, 12, 31);
        let d2 = Date::constant(2027, 1, 1);
        let d3 = Date::constant(2027, 1, 2);

        let mut b1 = DayBucket::new(d1);
        b1.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(100, 200),
        );
        b1.add_traffic(
            &EntityKey::Service("xray.service".to_string()),
            TrafficBytes::new(40, 60),
        );

        let mut b2 = DayBucket::new(d2);
        b2.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(300, 400),
        );

        let mut active = DayBucket::new(d3);
        active.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(50, 60),
        );

        let mut flushed = BTreeMap::new();
        flushed.insert(d1, b1);
        flushed.insert(d2, b2);

        let mut state = CurrentState::empty();
        state.seq = 1;
        state.active_day = Some(active);

        store.commit(&lock, &flushed, &state).unwrap();
        drop(lock);

        assert!(!store.pending_path().exists());

        let range = store.read_range(d1, d3).unwrap();
        assert_eq!(range.len(), 3);
        assert_eq!(range[&d1].interfaces["eth0"], TrafficBytes::new(100, 200));
        assert_eq!(
            range[&d1].services["xray.service"],
            TrafficBytes::new(40, 60)
        );
        assert_eq!(range[&d2].interfaces["eth0"], TrafficBytes::new(300, 400));
        assert_eq!(range[&d3].interfaces["eth0"], TrafficBytes::new(50, 60));

        let entries: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert!(!entries.iter().any(|n| n.contains(".tmp.")));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn pending_commit_replays_exact_state_after_mid_flush_crash() {
        let dir = temp_dir("pending-replay");
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();

        let d1 = Date::constant(2026, 12, 3);
        let d2 = Date::constant(2026, 12, 4);

        // Initial committed state at seq=5 on d2 with eth0=500 (d1 was already archived as 100).
        let mut initial = CurrentState::empty();
        initial.seq = 5;
        let mut init_active = DayBucket::new(d2);
        init_active.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(500, 0),
        );
        initial.active_day = Some(init_active);
        store.commit(&lock, &BTreeMap::new(), &initial).unwrap();

        // Simulate missing wg0 returning on d2 with a historical d1 split (40 bytes) while
        // active_day stays on d2 (now eth0=500, wg0=60), crashing right after ledger-2026.json
        // was written with seq=6 and before current.json was updated.
        let mut wg_d1 = DayBucket::new(d1);
        wg_d1.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(40, 0),
        );

        let mut next = CurrentState::empty();
        next.seq = 6;
        let mut next_active = DayBucket::new(d2);
        next_active.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(500, 0),
        );
        next_active.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(60, 0),
        );
        next.active_day = Some(next_active);

        let pending = PendingCommit {
            schema_version: LEDGER_SCHEMA_VERSION,
            seq: 6,
            flushed_days: BTreeMap::from([(d1.to_string(), wg_d1.clone())]),
            next_state: next,
        };
        atomic_write_json(&store.pending_path(), &pending).unwrap();

        let mut y = YearLedger::empty(2026);
        y.last_flush_seq = 6;
        y.days.insert(d1.to_string(), wg_d1);
        atomic_write_json(&store.year_path(2026), &y).unwrap();

        // Even mid-crash, read_range sees BOTH archived d1 (40) AND active d2 (eth0=500, wg0=60)
        // without hiding active_day or double-counting d1.
        let mid_crash = store.read_range(d1, d2).unwrap();
        assert_eq!(mid_crash[&d1].interfaces["wg0"].rx_bytes, 40);
        assert_eq!(mid_crash[&d2].interfaces["eth0"].rx_bytes, 500);
        assert_eq!(mid_crash[&d2].interfaces["wg0"].rx_bytes, 60);

        // Recovery replays exact pending commit without double-adding d1 and cleans pending.json.
        assert!(store.recover_pending(&lock).unwrap());
        assert!(!store.pending_path().exists());
        assert!(!store.recover_pending(&lock).unwrap());
        drop(lock);

        let after = store.read_range(d1, d2).unwrap();
        assert_eq!(after[&d1].interfaces["wg0"].rx_bytes, 40);
        assert_eq!(after[&d2].interfaces["eth0"].rx_bytes, 500);
        assert_eq!(after[&d2].interfaces["wg0"].rx_bytes, 60);
        assert_eq!(store.read_current().unwrap().unwrap().seq, 6);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_unsupported_schema_version_and_invalid_range() {
        let dir = temp_dir("schema");
        let store = LedgerStore::new(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(store.current_path(), r#"{"schema_version": 99, "seq": 1}"#).unwrap();
        assert!(store.read_current().is_err());

        let d1 = Date::constant(2026, 12, 5);
        let d2 = Date::constant(2026, 12, 4);
        assert!(store.read_range(d1, d2).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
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
#[cfg(test)]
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

    #[cfg(test)]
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
        validate_pending_days(&pending)?;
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
        validate_archive_days(year, &ledger.days)?;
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
        validate_day_map(&non_empty)?;
        if let Some(active) = &next_state.active_day {
            active.parsed_date()?;
        }

        if non_empty.is_empty() {
            return atomic_write_json(&self.current_path(), next_state);
        }

        let pending = PendingCommit {
            schema_version: LEDGER_SCHEMA_VERSION,
            seq: next_state.seq,
            flushed_days: non_empty,
            next_state: next_state.clone(),
        };
        validate_pending_days(&pending)?;
        let by_year = pending_years(&pending)?;
        // Validate every target archive before the commit intent exists, so a corrupt
        // later year cannot leave `pending.json` stuck for the next sample.
        // The same map is reused for the write so the files are not read twice.
        let archives = self.load_archives(by_year.keys().copied())?;
        atomic_write_json(&self.pending_path(), &pending)?;
        self.finish_pending(lock, &pending, &by_year, archives)
    }

    fn load_archives(
        &self,
        years: impl IntoIterator<Item = i16>,
    ) -> Result<BTreeMap<i16, YearLedger>, LedgerError> {
        let mut archives = BTreeMap::new();
        for year in years {
            let ledger = self
                .read_year(year)?
                .unwrap_or_else(|| YearLedger::empty(year));
            archives.insert(year, ledger);
        }
        Ok(archives)
    }

    fn apply_pending(&self, lock: &FileLock, pending: &PendingCommit) -> Result<(), LedgerError> {
        validate_pending_days(pending)?;
        let by_year = pending_years(pending)?;
        let archives = self.load_archives(by_year.keys().copied())?;
        self.finish_pending(lock, pending, &by_year, archives)
    }

    fn finish_pending(
        &self,
        _lock: &FileLock,
        pending: &PendingCommit,
        by_year: &FlushedByYear<'_>,
        mut archives: BTreeMap<i16, YearLedger>,
    ) -> Result<(), LedgerError> {
        let current_seq = self.read_current()?.map(|c| c.seq).unwrap_or(0);
        // Both sides already at `u64::MAX` cannot order a new flush. Rewriting a behind
        // archive would merge the day again while `current.json` stays on the old active day.
        // If every target archive already reached this seq, only the journal needs cleanup.
        let skip_archive_writes = current_seq == u64::MAX && pending.seq == u64::MAX;
        if skip_archive_writes
            && archives
                .values()
                .any(|year| year.last_flush_seq < pending.seq)
        {
            return Err(LedgerError::new(
                "refusing to replay: current.json seq is u64::MAX and a target archive is behind pending seq",
            ));
        }

        if !skip_archive_writes {
            for (year, buckets) in by_year {
                let Some(year_ledger) = archives.get_mut(year) else {
                    return Err(LedgerError::new(format!(
                        "missing loaded archive for {year}"
                    )));
                };
                if year_ledger.last_flush_seq >= pending.seq {
                    continue;
                }
                for (date, bucket) in buckets {
                    let key = date.to_string();
                    year_ledger
                        .days
                        .entry(key)
                        .or_insert_with(|| DayBucket::new(*date))
                        .merge_from(bucket);
                }
                year_ledger.last_flush_seq = pending.seq;
                atomic_write_json(&self.year_path(*year), year_ledger)?;
            }
        }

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
    #[cfg(test)]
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

            let mut year_flush_seqs: BTreeMap<i16, u64> = BTreeMap::new();
            let mut days: BTreeMap<Date, DayBucket> = BTreeMap::new();
            let years: Vec<i16> = if start.year() == end.year() {
                vec![start.year()]
            } else {
                self.list_archive_years()?
                    .range(start.year()..=end.year())
                    .copied()
                    .collect()
            };
            for year in years {
                let Some(ledger) = self.read_year(year)? else {
                    continue;
                };
                year_flush_seqs.insert(year, ledger.last_flush_seq);
                for (key, bucket) in ledger.days {
                    let date = validate_bucket_key(&key, &bucket)?;
                    if date >= start && date <= end {
                        days.insert(date, bucket);
                    }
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
                if year_flush_seqs.values().any(|&seq| seq > current_seq) {
                    continue;
                }
            }

            merge_live_state(
                start,
                end,
                &year_flush_seqs,
                current_after.as_ref(),
                pending_after.as_ref(),
                &mut days,
            )?;
            let state = pending_after.map(|p| p.next_state).or(current_after);
            return Ok(RangeSnapshot { days, state });
        }

        Err(LedgerError::new(
            "failed to read a consistent ledger snapshot after concurrent updates",
        ))
    }

    /// Lock-free read-only scan discovering the earliest stored year across
    /// `ledger-YYYY.json` archive files, `current.json`, and `pending.json`.
    pub fn earliest_stored_year(&self) -> Result<Option<i16>, LedgerError> {
        let mut earliest: Option<i16> = None;

        // Read `pending` and `current` before scanning `data_dir` (reverse of writer order:
        // create pending -> write archive -> write current -> remove pending) so a concurrent
        // year-boundary rollover cannot hide the archived year between `read_dir` and `current`.
        if let Some(pending) = self.read_pending()? {
            for (key, bucket) in &pending.flushed_days {
                let year = validate_bucket_key(key, bucket)?.year();
                earliest = Some(earliest.map_or(year, |prev| prev.min(year)));
            }
            if let Some(active) = &pending.next_state.active_day {
                let year = active.parsed_date()?.year();
                earliest = Some(earliest.map_or(year, |prev| prev.min(year)));
            }
        }

        if let Some(active) = self.read_current()?.and_then(|current| current.active_day) {
            let year = active.parsed_date()?.year();
            earliest = Some(earliest.map_or(year, |prev| prev.min(year)));
        }

        if let Some(&year) = self.list_archive_years()?.first() {
            earliest = Some(earliest.map_or(year, |prev| prev.min(year)));
        }

        Ok(earliest)
    }

    fn list_archive_years(&self) -> Result<BTreeSet<i16>, LedgerError> {
        let mut years = BTreeSet::new();
        match fs::read_dir(&self.data_dir) {
            Ok(entries) => {
                for entry in entries {
                    let entry = entry.map_err(|err| {
                        LedgerError::new(format!(
                            "failed to read directory '{}': {err}",
                            self.data_dir.display()
                        ))
                    })?;
                    if let Some(year) = entry.file_name().to_str().and_then(parse_archive_year) {
                        years.insert(year);
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => {
                return Err(LedgerError::new(format!(
                    "failed to read directory '{}': {err}",
                    self.data_dir.display()
                )));
            }
        }
        Ok(years)
    }
}

fn parse_archive_year(file_name: &str) -> Option<i16> {
    let stem = file_name.strip_prefix("ledger-")?.strip_suffix(".json")?;
    if stem.len() != 4 || !stem.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let year: i16 = stem.parse().ok()?;
    Date::new(year, 1, 1).ok()?;
    Some(year)
}

fn merge_live_state(
    start: Date,
    end: Date,
    year_flush_seqs: &BTreeMap<i16, u64>,
    current: Option<&CurrentState>,
    pending: Option<&PendingCommit>,
    merged: &mut BTreeMap<Date, DayBucket>,
) -> Result<(), LedgerError> {
    if let Some(pending) = pending {
        // Apply any pending flushed days for years that have not yet committed `pending.seq`.
        for (key, bucket) in &pending.flushed_days {
            let date = validate_bucket_key(key, bucket)?;
            if date < start || date > end {
                continue;
            }
            let year_seq = year_flush_seqs.get(&date.year()).copied().unwrap_or(0);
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
    } else if let Some(active) = current.and_then(|current| current.active_day.as_ref()) {
        let date = active.parsed_date()?;
        if date >= start && date <= end {
            merged
                .entry(date)
                .or_insert_with(|| DayBucket::new(date))
                .merge_from(active);
        }
    }

    Ok(())
}

fn validate_bucket_key(key: &str, bucket: &DayBucket) -> Result<Date, LedgerError> {
    let date = bucket.parsed_date()?;
    if key != bucket.date {
        return Err(LedgerError::new(format!(
            "day bucket key '{key}' does not match date '{}'",
            bucket.date
        )));
    }
    Ok(date)
}

fn validate_day_map(days: &BTreeMap<String, DayBucket>) -> Result<(), LedgerError> {
    for (key, bucket) in days {
        validate_bucket_key(key, bucket)?;
    }
    Ok(())
}

fn validate_archive_days(year: i16, days: &BTreeMap<String, DayBucket>) -> Result<(), LedgerError> {
    for (key, bucket) in days {
        let date = validate_bucket_key(key, bucket)?;
        if date.year() != year {
            return Err(LedgerError::new(format!(
                "day bucket date {date} does not match archive year {year}"
            )));
        }
    }
    Ok(())
}

fn validate_pending_days(pending: &PendingCommit) -> Result<(), LedgerError> {
    if pending.seq != pending.next_state.seq {
        return Err(LedgerError::new(format!(
            "pending seq {} does not match next_state seq {}",
            pending.seq, pending.next_state.seq
        )));
    }
    validate_day_map(&pending.flushed_days)?;
    if let Some(active) = &pending.next_state.active_day {
        active.parsed_date()?;
    }
    Ok(())
}

type FlushedByYear<'a> = BTreeMap<i16, Vec<(Date, &'a DayBucket)>>;

fn pending_years(pending: &PendingCommit) -> Result<FlushedByYear<'_>, LedgerError> {
    let mut by_year: FlushedByYear<'_> = BTreeMap::new();
    for (key, bucket) in &pending.flushed_days {
        if bucket.is_empty() {
            continue;
        }
        let date = validate_bucket_key(key, bucket)?;
        by_year.entry(date.year()).or_default().push((date, bucket));
    }
    Ok(by_year)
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

pub(crate) fn atomic_write_bytes(
    target: &Path,
    payload: &[u8],
    mode: Option<u32>,
) -> io::Result<()> {
    let file_name = target.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid target path '{}'", target.display()),
        )
    })?;

    if target.as_os_str().as_bytes().ends_with(b"/")
        || fs::metadata(target).is_ok_and(|meta| meta.is_dir())
    {
        return Err(io::Error::new(
            io::ErrorKind::IsADirectory,
            format!("target '{}' is a directory", target.display()),
        ));
    }

    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };

    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.tmp.{}.{seq}", std::process::id()));

    let write_res = (|| -> io::Result<()> {
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        if let Some(m) = mode {
            options.mode(m);
        }
        let mut file = options.open(&tmp_path)?;
        file.write_all(payload)?;
        if let Some(m) = mode {
            file.set_permissions(fs::Permissions::from_mode(m))?;
        }
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp_path, target)?;
        sync_dir(parent)?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}

pub(crate) fn atomic_write_json<T: Serialize>(target: &Path, value: &T) -> Result<(), LedgerError> {
    if target.parent().is_none() {
        return Err(LedgerError::new(format!(
            "target '{}' has no parent directory",
            target.display()
        )));
    }
    if target.file_name().and_then(|n| n.to_str()).is_none() {
        return Err(LedgerError::new(format!(
            "invalid target path '{}'",
            target.display()
        )));
    }

    let mut payload = serde_json::to_vec_pretty(value)
        .map_err(|err| LedgerError::new(format!("failed to serialize JSON: {err}")))?;
    payload.push(b'\n');

    atomic_write_bytes(target, &payload, None).map_err(|err| {
        LedgerError::new(format!(
            "atomic write to '{}' failed: {err}",
            target.display()
        ))
    })
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    let handle = File::open(dir)?;
    handle.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::temp_dir;
    use std::time::{SystemTime, UNIX_EPOCH};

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

    fn write_json(path: &Path, value: &impl Serialize) {
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, serde_json::to_vec_pretty(value).unwrap()).unwrap();
    }

    fn file_bytes(path: &Path) -> Option<Vec<u8>> {
        match fs::read(path) {
            Ok(bytes) => Some(bytes),
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(err) => panic!("read {}: {err}", path.display()),
        }
    }

    fn iface_bucket(date: Date, rx: u64, tx: u64) -> DayBucket {
        let mut bucket = DayBucket::new(date);
        bucket.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(rx, tx),
        );
        bucket
    }

    #[test]
    fn read_range_rejects_mismatched_and_invalid_day_buckets() {
        let dir = temp_dir("bad-days");
        let store = LedgerStore::new(&dir);
        fs::create_dir_all(&dir).unwrap();
        let start = Date::constant(2026, 12, 1);
        let end = Date::constant(2026, 12, 31);

        let mut mismatch = DayBucket::new(Date::constant(2026, 12, 2));
        mismatch.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(5, 6),
        );
        let mut year = YearLedger::empty(2026);
        year.days.insert("2026-12-01".to_string(), mismatch);
        write_json(&store.year_path(2026), &year);
        let year_before = file_bytes(&store.year_path(2026));
        let err = store.read_range(start, end).unwrap_err();
        assert!(err.to_string().contains("does not match"));
        assert_eq!(file_bytes(&store.year_path(2026)), year_before);

        let invalid = DayBucket {
            date: "2026-02-31".to_string(),
            interfaces: BTreeMap::from([("eth0".to_string(), TrafficBytes::new(1, 2))]),
            services: BTreeMap::new(),
        };
        let mut bad_date = YearLedger::empty(2026);
        bad_date.days.insert("2026-02-31".to_string(), invalid);
        write_json(&store.year_path(2026), &bad_date);
        let err = store.read_range(start, end).unwrap_err();
        assert!(err.to_string().contains("invalid bucket date"));

        fs::remove_file(store.year_path(2026)).unwrap();
        let mut state = CurrentState::empty();
        state.seq = 1;
        state.active_day = Some(DayBucket {
            date: "not-a-date".to_string(),
            interfaces: BTreeMap::new(),
            services: BTreeMap::new(),
        });
        write_json(&store.current_path(), &state);
        let err = store.read_range(start, end).unwrap_err();
        assert!(err.to_string().contains("invalid bucket date"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recovery_and_reads_reject_bad_schema_year_and_pending_days() {
        let dir = temp_dir("recover-errors");
        let store = LedgerStore::new(&dir);
        fs::create_dir_all(&dir).unwrap();
        let lock = store.lock_exclusive().unwrap();
        let start = Date::constant(2026, 12, 1);
        let end = Date::constant(2026, 12, 31);

        let mut next = CurrentState::empty();
        next.seq = 1;
        let pending_schema = PendingCommit {
            schema_version: 2,
            seq: 1,
            flushed_days: BTreeMap::new(),
            next_state: next.clone(),
        };
        write_json(&store.pending_path(), &pending_schema);
        let pending_before = file_bytes(&store.pending_path());
        let err = store.recover_pending(&lock).unwrap_err();
        assert!(err.to_string().contains("unsupported schema_version"));
        assert_eq!(file_bytes(&store.pending_path()), pending_before);
        assert!(store.read_range(start, end).is_err());

        let mut bad_next = CurrentState::empty();
        bad_next.schema_version = 9;
        bad_next.seq = 1;
        let pending_next = PendingCommit {
            schema_version: LEDGER_SCHEMA_VERSION,
            seq: 1,
            flushed_days: BTreeMap::new(),
            next_state: bad_next,
        };
        write_json(&store.pending_path(), &pending_next);
        let err = store.read_pending().unwrap_err();
        assert!(err.to_string().contains("unsupported schema_version"));

        next.seq = 4;
        let mut mismatched = DayBucket::new(Date::constant(2026, 12, 2));
        mismatched.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(3, 4),
        );
        let pending_mismatch = PendingCommit {
            schema_version: LEDGER_SCHEMA_VERSION,
            seq: 4,
            flushed_days: BTreeMap::from([("2026-12-01".to_string(), mismatched)]),
            next_state: next.clone(),
        };
        write_json(&store.pending_path(), &pending_mismatch);
        let before = file_bytes(&store.pending_path());
        let err = store.recover_pending(&lock).unwrap_err();
        assert!(err.to_string().contains("does not match"));
        assert_eq!(file_bytes(&store.pending_path()), before);
        assert!(
            store
                .read_range(start, end)
                .unwrap_err()
                .to_string()
                .contains("does not match")
        );

        let pending_invalid = PendingCommit {
            schema_version: LEDGER_SCHEMA_VERSION,
            seq: 4,
            flushed_days: BTreeMap::from([(
                "2026-02-31".to_string(),
                DayBucket {
                    date: "2026-02-31".to_string(),
                    interfaces: BTreeMap::new(),
                    services: BTreeMap::new(),
                },
            )]),
            next_state: next.clone(),
        };
        write_json(&store.pending_path(), &pending_invalid);
        let err = store.recover_pending(&lock).unwrap_err();
        assert!(err.to_string().contains("invalid bucket date"));
        assert!(store.pending_path().exists());

        let flushed = iface_bucket(Date::constant(2026, 12, 3), 7, 8);
        let pending_ok = PendingCommit {
            schema_version: LEDGER_SCHEMA_VERSION,
            seq: 4,
            flushed_days: BTreeMap::from([(flushed.date.clone(), flushed)]),
            next_state: next,
        };
        write_json(&store.pending_path(), &pending_ok);
        let mut wrong_year = YearLedger::empty(2025);
        wrong_year.year = 2025;
        write_json(&store.year_path(2026), &wrong_year);
        let year_before = file_bytes(&store.year_path(2026));
        let current_before = file_bytes(&store.current_path());
        let err = store.recover_pending(&lock).unwrap_err();
        assert!(err.to_string().contains("year mismatch"));
        assert_eq!(file_bytes(&store.year_path(2026)), year_before);
        assert_eq!(file_bytes(&store.current_path()), current_before);
        assert!(store.pending_path().exists());
        drop(lock);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_range_rejects_a_day_from_another_archive_year() {
        let dir = temp_dir("archive-year");
        let store = LedgerStore::new(&dir);
        fs::create_dir_all(&dir).unwrap();
        let stray = iface_bucket(Date::constant(2025, 12, 31), 9, 8);
        let mut year = YearLedger::empty(2026);
        year.days.insert(stray.date.clone(), stray);
        write_json(&store.year_path(2026), &year);
        let before = file_bytes(&store.year_path(2026));

        let err = store
            .read_range(Date::constant(2025, 12, 1), Date::constant(2026, 1, 1))
            .unwrap_err();
        assert!(
            err.to_string().contains("does not match archive year"),
            "{err}"
        );
        assert_eq!(file_bytes(&store.year_path(2026)), before);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn recovery_rejects_pending_seq_mismatch_without_writes() {
        let dir = temp_dir("seq-mismatch");
        let store = LedgerStore::new(&dir);
        fs::create_dir_all(&dir).unwrap();
        let lock = store.lock_exclusive().unwrap();
        let mut current = CurrentState::empty();
        current.seq = 3;
        write_json(&store.current_path(), &current);
        let archived = iface_bucket(Date::constant(2026, 12, 1), 1, 1);
        let mut year = YearLedger::empty(2026);
        year.days.insert(archived.date.clone(), archived);
        write_json(&store.year_path(2026), &year);

        let mut next = CurrentState::empty();
        next.seq = 4;
        let pending = PendingCommit {
            schema_version: LEDGER_SCHEMA_VERSION,
            seq: 5,
            flushed_days: BTreeMap::from([(
                "2026-12-02".to_string(),
                iface_bucket(Date::constant(2026, 12, 2), 6, 7),
            )]),
            next_state: next,
        };
        write_json(&store.pending_path(), &pending);
        let pending_before = file_bytes(&store.pending_path());
        let current_before = file_bytes(&store.current_path());
        let year_before = file_bytes(&store.year_path(2026));

        let err = store.recover_pending(&lock).unwrap_err();
        assert!(err.to_string().contains("next_state seq"), "{err}");
        assert_eq!(file_bytes(&store.pending_path()), pending_before);
        assert_eq!(file_bytes(&store.current_path()), current_before);
        assert_eq!(file_bytes(&store.year_path(2026)), year_before);
        drop(lock);

        let _ = fs::remove_dir_all(&dir);
    }

    fn max_state(seq: u64) -> CurrentState {
        let mut state = CurrentState::empty();
        state.seq = seq;
        state
    }

    #[test]
    fn max_seq_replay_rejects_a_behind_archive_and_clears_a_finished_one() {
        let dir = temp_dir("max-replay");
        let store = LedgerStore::new(&dir);
        fs::create_dir_all(&dir).unwrap();
        let lock = store.lock_exclusive().unwrap();
        let day = iface_bucket(Date::constant(2026, 12, 3), 4, 5);

        write_json(&store.current_path(), &max_state(u64::MAX));
        let mut behind = YearLedger::empty(2026);
        behind.last_flush_seq = 1;
        write_json(&store.year_path(2026), &behind);
        let pending = PendingCommit {
            schema_version: LEDGER_SCHEMA_VERSION,
            seq: u64::MAX,
            flushed_days: BTreeMap::from([(day.date.clone(), day.clone())]),
            next_state: max_state(u64::MAX),
        };
        write_json(&store.pending_path(), &pending);
        let current_before = file_bytes(&store.current_path());
        let year_before = file_bytes(&store.year_path(2026));
        let pending_before = file_bytes(&store.pending_path());
        let err = store.recover_pending(&lock).unwrap_err();
        assert!(err.to_string().contains("u64::MAX"), "{err}");
        assert!(err.to_string().contains("behind"), "{err}");
        assert_eq!(file_bytes(&store.current_path()), current_before);
        assert_eq!(file_bytes(&store.year_path(2026)), year_before);
        assert_eq!(file_bytes(&store.pending_path()), pending_before);

        let mut caught_up = YearLedger::empty(2026);
        caught_up.last_flush_seq = u64::MAX;
        caught_up.days.insert(
            day.date.clone(),
            iface_bucket(Date::constant(2026, 12, 3), 1, 1),
        );
        write_json(&store.year_path(2026), &caught_up);
        let year_done = file_bytes(&store.year_path(2026));
        assert!(store.recover_pending(&lock).unwrap());
        assert!(!store.pending_path().exists());
        assert_eq!(file_bytes(&store.current_path()), current_before);
        assert_eq!(file_bytes(&store.year_path(2026)), year_done);

        let mut previous = max_state(u64::MAX - 1);
        previous.active_day = Some(DayBucket::new(Date::constant(2026, 12, 2)));
        write_json(&store.current_path(), &previous);
        let mut fresh = YearLedger::empty(2026);
        fresh.last_flush_seq = 0;
        write_json(&store.year_path(2026), &fresh);
        let advanced = PendingCommit {
            schema_version: LEDGER_SCHEMA_VERSION,
            seq: u64::MAX,
            flushed_days: BTreeMap::from([(day.date.clone(), day)]),
            next_state: max_state(u64::MAX),
        };
        write_json(&store.pending_path(), &advanced);
        assert!(store.recover_pending(&lock).unwrap());
        assert!(!store.pending_path().exists());
        assert_eq!(store.read_current().unwrap().unwrap().seq, u64::MAX);
        assert_eq!(
            store.read_year(2026).unwrap().unwrap().last_flush_seq,
            u64::MAX
        );
        assert_eq!(
            store.read_year(2026).unwrap().unwrap().days["2026-12-03"].interfaces["eth0"],
            TrafficBytes::new(4, 5)
        );
        drop(lock);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn two_year_flush_validates_every_archive_before_writing() {
        let dir = temp_dir("two-year");
        let store = LedgerStore::new(&dir);
        fs::create_dir_all(&dir).unwrap();
        let lock = store.lock_exclusive().unwrap();
        let dec31 = Date::constant(2026, 12, 31);
        let jan1 = Date::constant(2027, 1, 1);
        let mut corrupt = YearLedger::empty(2027);
        corrupt.days.insert(
            "2027-01-01".to_string(),
            iface_bucket(Date::constant(2027, 1, 2), 9, 9),
        );
        write_json(&store.year_path(2027), &corrupt);
        let corrupt_before = file_bytes(&store.year_path(2027));

        let mut state = CurrentState::empty();
        state.seq = 2;
        state.active_day = Some(DayBucket::new(Date::constant(2027, 1, 2)));
        let mut flushed = BTreeMap::new();
        flushed.insert(dec31, iface_bucket(dec31, 1, 2));
        flushed.insert(jan1, iface_bucket(jan1, 3, 4));
        let err = store.commit(&lock, &flushed, &state).unwrap_err();
        assert!(err.to_string().contains("does not match"), "{err}");
        assert!(file_bytes(&store.pending_path()).is_none());
        assert!(file_bytes(&store.year_path(2026)).is_none());
        assert!(file_bytes(&store.current_path()).is_none());
        assert_eq!(file_bytes(&store.year_path(2027)), corrupt_before);

        let pending = PendingCommit {
            schema_version: LEDGER_SCHEMA_VERSION,
            seq: 2,
            flushed_days: BTreeMap::from([
                (dec31.to_string(), iface_bucket(dec31, 1, 2)),
                (jan1.to_string(), iface_bucket(jan1, 3, 4)),
            ]),
            next_state: state,
        };
        write_json(&store.pending_path(), &pending);
        let pending_before = file_bytes(&store.pending_path());
        let err = store.recover_pending(&lock).unwrap_err();
        assert!(err.to_string().contains("does not match"), "{err}");
        assert_eq!(file_bytes(&store.pending_path()), pending_before);
        assert!(file_bytes(&store.year_path(2026)).is_none());
        assert_eq!(file_bytes(&store.year_path(2027)), corrupt_before);
        drop(lock);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn directory_paths_are_read_errors_not_missing_files() {
        let dir = temp_dir("eisdir-read");
        let store = LedgerStore::new(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::create_dir(store.current_path()).unwrap();
        fs::create_dir(store.year_path(2026)).unwrap();

        let current_err = store.read_current().unwrap_err();
        assert!(
            current_err.to_string().contains("failed to read"),
            "{current_err}"
        );
        let year_err = store.read_year(2026).unwrap_err();
        assert!(
            year_err.to_string().contains("failed to read"),
            "{year_err}"
        );
        assert!(store.current_path().is_dir());
        assert!(store.year_path(2026).is_dir());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn finish_pending_accepts_a_missing_journal_and_rejects_a_directory() {
        let dir = temp_dir("finish-unlink");
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();
        let mut next = CurrentState::empty();
        next.seq = 0;
        let pending = PendingCommit {
            schema_version: LEDGER_SCHEMA_VERSION,
            seq: 0,
            flushed_days: BTreeMap::new(),
            next_state: next,
        };
        let by_year = BTreeMap::new();
        let archives = BTreeMap::new();

        assert!(!store.pending_path().exists());
        store
            .finish_pending(&lock, &pending, &by_year, archives.clone())
            .unwrap();

        fs::create_dir(store.pending_path()).unwrap();
        let err = store
            .finish_pending(&lock, &pending, &by_year, archives)
            .unwrap_err();
        assert!(err.to_string().contains("failed to remove"), "{err}");
        assert!(store.pending_path().is_dir());
        drop(lock);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn streaming_merge_applies_lagging_pending_flushed_days_and_active_day() {
        let dir = temp_dir("streaming-pending");
        let store = LedgerStore::new(&dir);
        fs::create_dir_all(&dir).unwrap();

        let d1 = Date::constant(2025, 12, 31);
        let d2 = Date::constant(2026, 1, 1);
        let d3 = Date::constant(2026, 1, 2);

        // 2025 archive is behind pending.seq (seq=4 < 5), while 2026 archive already caught up (seq=5).
        let mut y2025 = YearLedger::empty(2025);
        y2025.last_flush_seq = 4;
        let mut d1_arch = iface_bucket(d1, 100, 10);
        d1_arch.add_traffic(
            &EntityKey::Service("svc-a.service".to_string()),
            TrafficBytes::new(50, 5),
        );
        y2025.days.insert(d1.to_string(), d1_arch);
        write_json(&store.year_path(2025), &y2025);

        let mut y2026 = YearLedger::empty(2026);
        y2026.last_flush_seq = 5;
        let mut d2_arch = iface_bucket(d2, 200, 20);
        d2_arch.add_traffic(
            &EntityKey::Service("svc-b.service".to_string()),
            TrafficBytes::new(80, 8),
        );
        y2026.days.insert(d2.to_string(), d2_arch);
        write_json(&store.year_path(2026), &y2026);

        let mut current = CurrentState::empty();
        current.seq = 4;
        current.active_day = Some(iface_bucket(d2, 999, 999));
        write_json(&store.current_path(), &current);

        let mut d1_pending = iface_bucket(d1, 25, 5);
        d1_pending.add_traffic(
            &EntityKey::Service("svc-a.service".to_string()),
            TrafficBytes::new(15, 2),
        );
        let mut d2_pending = iface_bucket(d2, 999, 999);
        d2_pending.add_traffic(
            &EntityKey::Service("svc-b.service".to_string()),
            TrafficBytes::new(999, 999),
        );
        let mut d3_active = iface_bucket(d3, 300, 30);
        d3_active.add_traffic(
            &EntityKey::Service("svc-c.service".to_string()),
            TrafficBytes::new(60, 6),
        );

        let mut next = CurrentState::empty();
        next.seq = 5;
        next.active_day = Some(d3_active);

        let pending = PendingCommit {
            schema_version: LEDGER_SCHEMA_VERSION,
            seq: 5,
            flushed_days: BTreeMap::from([
                (d1.to_string(), d1_pending),
                (d2.to_string(), d2_pending),
            ]),
            next_state: next,
        };
        write_json(&store.pending_path(), &pending);

        let full = store.read_range(d1, d3).unwrap();
        // 2025 lagged -> pending d1 merged onto archived d1.
        assert_eq!(full[&d1].interfaces["eth0"], TrafficBytes::new(125, 15));
        assert_eq!(
            full[&d1].services["svc-a.service"],
            TrafficBytes::new(65, 7)
        );
        // 2026 already at seq 5 -> pending d2 NOT double-counted.
        assert_eq!(full[&d2].interfaces["eth0"], TrafficBytes::new(200, 20));
        assert_eq!(
            full[&d2].services["svc-b.service"],
            TrafficBytes::new(80, 8)
        );
        // Active day comes from pending.next_state.
        assert_eq!(full[&d3].interfaces["eth0"], TrafficBytes::new(300, 30));
        assert_eq!(
            full[&d3].services["svc-c.service"],
            TrafficBytes::new(60, 6)
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_range_fails_closed_on_semantically_corrupt_services() {
        let dir = temp_dir("corrupt-services");
        let store = LedgerStore::new(&dir);
        fs::create_dir_all(&dir).unwrap();

        let d1 = Date::constant(2026, 1, 1);
        let corrupt_payloads = [
            // Wrong type for services value
            r#"{"schema_version":1,"year":2026,"last_flush_seq":1,"days":{"2026-01-01":{"date":"2026-01-01","interfaces":{"eth0":{"rx_bytes":10,"tx_bytes":20}},"services":{"nginx.service":"not-an-object"}}}}"#,
            // Negative byte count
            r#"{"schema_version":1,"year":2026,"last_flush_seq":1,"days":{"2026-01-01":{"date":"2026-01-01","interfaces":{"eth0":{"rx_bytes":10,"tx_bytes":20}},"services":{"nginx.service":{"rx_bytes":-1,"tx_bytes":20}}}}}"#,
            // Missing required tx_bytes field
            r#"{"schema_version":1,"year":2026,"last_flush_seq":1,"days":{"2026-01-01":{"date":"2026-01-01","interfaces":{"eth0":{"rx_bytes":10,"tx_bytes":20}},"services":{"nginx.service":{"rx_bytes":10}}}}}"#,
        ];

        for payload in corrupt_payloads {
            fs::write(store.year_path(2026), payload).unwrap();
            let err = store.read_range(d1, d1).unwrap_err();
            assert!(err.to_string().contains("failed to parse"), "{err}");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn earliest_stored_year_discovers_archives_current_and_pending() {
        let dir = temp_dir("earliest-year");
        let store = LedgerStore::new(&dir);

        // Missing data_dir returns Ok(None).
        assert_eq!(store.earliest_stored_year().unwrap(), None);

        // Empty directory with unrelated files returns Ok(None).
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("ledger-abcd.json"), b"{}").unwrap();
        fs::write(dir.join("ledger-2026.json.tmp"), b"{}").unwrap();
        assert_eq!(store.earliest_stored_year().unwrap(), None);

        // Active day in current.json alone.
        let lock = store.lock_exclusive().unwrap();
        let mut state = CurrentState::empty();
        state.seq = 1;
        state.active_day = Some(DayBucket::new(Date::constant(2026, 6, 1)));
        store.commit(&lock, &BTreeMap::new(), &state).unwrap();
        drop(lock);
        assert_eq!(store.earliest_stored_year().unwrap(), Some(2026));

        // Archived earlier year in ledger-YYYY.json takes precedence.
        let lock = store.lock_exclusive().unwrap();
        let d2024 = Date::constant(2024, 11, 15);
        let mut b2024 = DayBucket::new(d2024);
        b2024.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(100, 200),
        );
        state.seq = 2;
        store
            .commit(&lock, &BTreeMap::from([(d2024, b2024)]), &state)
            .unwrap();
        drop(lock);
        assert_eq!(store.earliest_stored_year().unwrap(), Some(2024));

        // In-flight pending.json with an even earlier flushed day.
        let d2022 = Date::constant(2022, 3, 10);
        let mut b2022 = DayBucket::new(d2022);
        b2022.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(50, 50),
        );
        let mut next = CurrentState::empty();
        next.seq = 3;
        next.active_day = Some(DayBucket::new(Date::constant(2026, 6, 2)));
        let pending = PendingCommit {
            schema_version: LEDGER_SCHEMA_VERSION,
            seq: 3,
            flushed_days: BTreeMap::from([(d2022.to_string(), b2022)]),
            next_state: next,
        };
        write_json(&store.pending_path(), &pending);
        assert_eq!(store.earliest_stored_year().unwrap(), Some(2022));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_range_wide_explicit_window_intersects_existing_archives() {
        let dir = temp_dir("wide-range");
        let store = LedgerStore::new(&dir);

        let min_date = Date::constant(1, 1, 1);
        let max_date = Date::constant(9999, 12, 31);

        // Missing data_dir returns empty snapshot cleanly.
        let empty = store.read_range_with_state(min_date, max_date).unwrap();
        assert!(empty.days.is_empty());
        assert!(empty.state.is_none());

        // Populate two sparse archive years and an active day.
        let lock = store.lock_exclusive().unwrap();
        let d2020 = Date::constant(2020, 5, 10);
        let mut b2020 = DayBucket::new(d2020);
        b2020.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(100, 200),
        );
        let d2026 = Date::constant(2026, 6, 15);
        let mut b2026 = DayBucket::new(d2026);
        b2026.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(300, 400),
        );
        let d_active = Date::constant(2026, 6, 16);
        let mut b_active = DayBucket::new(d_active);
        b_active.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(50, 60),
        );
        let mut state = CurrentState::empty();
        state.seq = 1;
        state.active_day = Some(b_active);
        store
            .commit(
                &lock,
                &BTreeMap::from([(d2020, b2020), (d2026, b2026)]),
                &state,
            )
            .unwrap();
        drop(lock);

        let full = store.read_range(min_date, max_date).unwrap();
        assert_eq!(full.len(), 3);
        assert_eq!(full[&d2020].interfaces["eth0"], TrafficBytes::new(100, 200));
        assert_eq!(full[&d2026].interfaces["eth0"], TrafficBytes::new(300, 400));
        assert_eq!(
            full[&d_active].interfaces["eth0"],
            TrafficBytes::new(50, 60)
        );

        let _ = fs::remove_dir_all(&dir);
    }

    fn has_tmp_files(dir: &Path) -> bool {
        fs::read_dir(dir)
            .unwrap()
            .filter_map(Result::ok)
            .any(|entry| entry.file_name().to_string_lossy().contains(".tmp."))
    }

    #[test]
    fn atomic_write_bytes_writes_default_and_overwrites_target() {
        let dir = temp_dir("atomic-bytes-default");
        fs::create_dir_all(&dir).unwrap();
        let target = dir.join("state.bin");

        atomic_write_bytes(&target, b"first payload\n", None).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"first payload\n");
        assert!(!has_tmp_files(&dir));

        atomic_write_bytes(&target, b"second payload\n", None).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"second payload\n");
        assert!(!has_tmp_files(&dir));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_write_bytes_applies_explicit_mode_overriding_umask() {
        let dir = temp_dir("atomic-bytes-mode");
        fs::create_dir_all(&dir).unwrap();

        let cfg = dir.join("config.toml");
        atomic_write_bytes(&cfg, b"key = 1\n", Some(0o644)).unwrap();
        let cfg_mode = fs::metadata(&cfg).unwrap().permissions().mode() & 0o777;
        assert_eq!(cfg_mode, 0o644);
        assert_eq!(fs::read(&cfg).unwrap(), b"key = 1\n");

        // 0o664 has group-write set, which default umask (0o022) would clear unless set_permissions runs.
        let group_rw = dir.join("group.bin");
        atomic_write_bytes(&group_rw, b"shared\n", Some(0o664)).unwrap();
        let group_mode = fs::metadata(&group_rw).unwrap().permissions().mode() & 0o777;
        assert_eq!(group_mode, 0o664);
        assert!(!has_tmp_files(&dir));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_write_bytes_handles_relative_filename_without_parent() {
        struct RemoveOnDrop(PathBuf);
        impl Drop for RemoveOnDrop {
            fn drop(&mut self) {
                let _ = fs::remove_file(&self.0);
            }
        }

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let rel_path = PathBuf::from(format!(
            ".netledger-atomic-rel-{}-{nanos}.test",
            std::process::id()
        ));
        let _guard = RemoveOnDrop(rel_path.clone());

        assert_eq!(rel_path.parent(), Some(Path::new("")));
        atomic_write_bytes(&rel_path, b"relative\n", Some(0o644)).unwrap();
        assert_eq!(fs::read(&rel_path).unwrap(), b"relative\n");
        let mode = fs::metadata(&rel_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
    }

    #[test]
    fn atomic_write_bytes_cleans_up_temp_file_on_failure() {
        let dir = temp_dir("atomic-bytes-fail");
        fs::create_dir_all(&dir).unwrap();

        // Target is an existing directory, so fs::rename must fail and clean up the temp file.
        let target_dir = dir.join("occupied");
        fs::create_dir(&target_dir).unwrap();
        let err = atomic_write_bytes(&target_dir, b"will fail", None).unwrap_err();
        assert!(err.kind() != io::ErrorKind::NotFound);
        assert!(!has_tmp_files(&dir));

        // Missing parent directory fails cleanly without creating anything.
        let missing_parent = dir.join("does-not-exist").join("file.bin");
        let err = atomic_write_bytes(&missing_parent, b"will fail", None).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::NotFound);

        // Path without a valid filename fails with InvalidInput.
        let err = atomic_write_bytes(Path::new("/"), b"will fail", None).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn atomic_write_bytes_rejects_directory_targets_before_touching_parent() {
        struct RestoreModeOnDrop {
            path: PathBuf,
            mode: u32,
        }
        impl Drop for RestoreModeOnDrop {
            fn drop(&mut self) {
                let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(self.mode));
            }
        }

        let dir = temp_dir("atomic-bytes-dir-check");
        fs::create_dir_all(&dir).unwrap();

        // 1. Existing directory under writable parent (without and with trailing slash).
        let writable_sub = dir.join("textfile");
        fs::create_dir(&writable_sub).unwrap();
        let err = atomic_write_bytes(&writable_sub, b"metrics\n", Some(0o644)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::IsADirectory);
        assert!(!has_tmp_files(&dir));
        assert!(!has_tmp_files(&writable_sub));

        let writable_sub_slash = PathBuf::from(format!("{}/", writable_sub.display()));
        let err = atomic_write_bytes(&writable_sub_slash, b"metrics\n", Some(0o644)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::IsADirectory);
        assert!(!has_tmp_files(&dir));
        assert!(!has_tmp_files(&writable_sub));

        // 2. Non-existent path ending with a trailing slash is also rejected as a directory.
        let missing_slash = PathBuf::from(format!("{}/", dir.join("missing-dir").display()));
        let err = atomic_write_bytes(&missing_slash, b"metrics\n", Some(0o644)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::IsADirectory);
        assert!(!has_tmp_files(&dir));

        // 3. Existing writable subdirectory (0755) under a read-only parent (0555)
        //    must fail with IsADirectory rather than PermissionDenied or NotADirectory.
        let ro_parent = dir.join("ro-parent");
        let ro_sub = ro_parent.join("textfile");
        fs::create_dir_all(&ro_sub).unwrap();
        fs::set_permissions(&ro_sub, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o555)).unwrap();
        let _restore = RestoreModeOnDrop {
            path: ro_parent.clone(),
            mode: 0o755,
        };

        let err = atomic_write_bytes(&ro_sub, b"metrics\n", Some(0o644)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::IsADirectory);
        assert!(!has_tmp_files(&ro_sub));

        let ro_sub_slash = PathBuf::from(format!("{}/", ro_sub.display()));
        let err = atomic_write_bytes(&ro_sub_slash, b"metrics\n", Some(0o644)).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::IsADirectory);
        assert!(!has_tmp_files(&ro_sub));

        drop(_restore);
        let _ = fs::remove_dir_all(&dir);
    }
}

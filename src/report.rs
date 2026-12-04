use std::collections::BTreeMap;
use std::fmt::{self, Write as _};

use jiff::civil::Date;
use jiff::tz::TimeZone;
use jiff::{Timestamp, ToSpan};
use serde::Serialize;

use crate::config::Config;
use crate::ledger::{AnomalyCounts, LedgerError, LedgerStore};
use crate::source::TrafficBytes;
use crate::units::{format_bytes, format_rate_per_day};

pub const REPORT_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_HISTORY_DAYS: u32 = 7;
pub const MAX_HISTORY_DAYS: u32 = 3650;
pub const MAX_HISTORY_MONTHS: u32 = 120;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportError {
    pub message: String,
}

impl ReportError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for ReportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ReportError {}

impl From<LedgerError> for ReportError {
    fn from(value: LedgerError) -> Self {
        Self::new(value.to_string())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DayStatus {
    pub date: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub total_bytes: u64,
    pub estimated_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct MonthStatus {
    pub month: String,
    pub day_of_month: i8,
    pub days_in_month: i8,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub total_bytes: u64,
    pub daily_avg_bytes: f64,
    pub estimated_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct StatusReport {
    pub schema_version: u32,
    pub interface: String,
    pub timezone: String,
    pub updated_at: Option<String>,
    pub missing: bool,
    pub today: DayStatus,
    pub month: MonthStatus,
    pub anomalies: AnomalyCounts,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryGranularity {
    Daily,
    Monthly,
}

impl fmt::Display for HistoryGranularity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Daily => f.write_str("daily"),
            Self::Monthly => f.write_str("monthly"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HistoryRow {
    pub period: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HistoryReport {
    pub schema_version: u32,
    pub interface: String,
    pub timezone: String,
    pub granularity: HistoryGranularity,
    pub limit: u32,
    pub rows: Vec<HistoryRow>,
}

pub fn resolve_interface<'a>(
    config: &'a Config,
    requested: Option<&str>,
) -> Result<&'a str, ReportError> {
    match requested {
        None => Ok(&config.primary_interface().name),
        Some(name) => {
            if let Some(iface) = config.interfaces.iter().find(|iface| iface.name == name) {
                Ok(iface.name.as_str())
            } else {
                let configured: Vec<&str> =
                    config.interfaces.iter().map(|i| i.name.as_str()).collect();
                Err(ReportError::new(format!(
                    "interface '{name}' is not configured (configured: {})",
                    configured.join(", ")
                )))
            }
        }
    }
}

pub fn build_status(
    config: &Config,
    requested_iface: Option<&str>,
    now_ts: Timestamp,
    store: &LedgerStore,
) -> Result<StatusReport, ReportError> {
    let iface = resolve_interface(config, requested_iface)?.to_string();
    let tz = config.timezone();
    let today = now_ts.to_zoned(tz.clone()).date();

    let month_start_date = Date::new(today.year(), today.month(), 1)
        .map_err(|err| ReportError::new(format!("invalid month start date: {err}")))?;
    let snapshot = store.read_range_with_state(month_start_date, today)?;

    let mut today_bytes = TrafficBytes::ZERO;
    let mut month_bytes = TrafficBytes::ZERO;
    for (date, bucket) in &snapshot.days {
        if let Some(bytes) = bucket.interfaces.get(&iface) {
            month_bytes.add_assign(*bytes);
            if *date == today {
                today_bytes.add_assign(*bytes);
            }
        }
    }

    let (updated_at, missing, anomalies, obs_ts) = match snapshot.state {
        Some(state) => {
            let cursor = state.cursors.interfaces.get(&iface);
            let obs_ts = match cursor {
                Some(c) => Some(c.wall_time.parse::<Timestamp>().map_err(|err| {
                    ReportError::new(format!("invalid cursor wall_time '{}': {err}", c.wall_time))
                })?),
                None => None,
            };
            let is_missing =
                state.missing_interfaces.contains(&iface) || cursor.is_some_and(|c| c.missing);
            (state.updated_at, is_missing, state.anomalies, obs_ts)
        }
        None => (None, false, AnomalyCounts::default(), None),
    };

    let day_elapsed = day_elapsed_secs(today, obs_ts, &tz)?;
    let month_elapsed = month_elapsed_secs(today, obs_ts, &tz)?;

    let today_est = day_elapsed
        .and_then(|(elapsed, total)| linear_estimate(today_bytes.total(), elapsed, total));
    let month_est = month_elapsed
        .and_then(|(elapsed, total)| linear_estimate(month_bytes.total(), elapsed, total));
    let daily_avg_bytes = match month_elapsed {
        Some((elapsed, _)) if elapsed > 0 => {
            (month_bytes.total() as f64) * 86_400.0 / (elapsed as f64)
        }
        _ => 0.0,
    };

    Ok(StatusReport {
        schema_version: REPORT_SCHEMA_VERSION,
        interface: iface,
        timezone: config.general.timezone.clone(),
        updated_at,
        missing,
        today: DayStatus {
            date: today.to_string(),
            rx_bytes: today_bytes.rx_bytes,
            tx_bytes: today_bytes.tx_bytes,
            total_bytes: today_bytes.total(),
            estimated_bytes: today_est,
        },
        month: MonthStatus {
            month: format!("{:04}-{:02}", today.year(), today.month()),
            day_of_month: today.day(),
            days_in_month: today.days_in_month(),
            rx_bytes: month_bytes.rx_bytes,
            tx_bytes: month_bytes.tx_bytes,
            total_bytes: month_bytes.total(),
            daily_avg_bytes,
            estimated_bytes: month_est,
        },
        anomalies,
    })
}

pub fn build_history(
    config: &Config,
    requested_iface: Option<&str>,
    granularity: HistoryGranularity,
    limit: u32,
    now_ts: Timestamp,
    store: &LedgerStore,
) -> Result<HistoryReport, ReportError> {
    let iface = resolve_interface(config, requested_iface)?.to_string();
    let tz = config.timezone();
    let today = now_ts.to_zoned(tz).date();

    let rows = match granularity {
        HistoryGranularity::Daily => {
            if limit == 0 || limit > MAX_HISTORY_DAYS {
                return Err(ReportError::new(format!(
                    "--days must be between 1 and {MAX_HISTORY_DAYS}"
                )));
            }
            let span = (i64::from(limit) - 1).days();
            let start = today
                .checked_sub(span)
                .map_err(|err| ReportError::new(format!("invalid day window: {err}")))?;
            let buckets = store.read_range(start, today)?;
            let mut out = Vec::new();
            for (date, bucket) in buckets {
                if let Some(bytes) = bucket.interfaces.get(&iface) {
                    out.push(HistoryRow {
                        period: date.to_string(),
                        rx_bytes: bytes.rx_bytes,
                        tx_bytes: bytes.tx_bytes,
                        total_bytes: bytes.total(),
                    });
                }
            }
            out
        }
        HistoryGranularity::Monthly => {
            if limit == 0 || limit > MAX_HISTORY_MONTHS {
                return Err(ReportError::new(format!(
                    "--months must be between 1 and {MAX_HISTORY_MONTHS}"
                )));
            }
            let start = subtract_months_to_first(today, limit - 1)?;
            let buckets = store.read_range(start, today)?;
            let mut by_month: BTreeMap<(i16, i8), TrafficBytes> = BTreeMap::new();
            for (date, bucket) in buckets {
                if let Some(bytes) = bucket.interfaces.get(&iface) {
                    by_month
                        .entry((date.year(), date.month()))
                        .or_default()
                        .add_assign(*bytes);
                }
            }
            by_month
                .into_iter()
                .map(|((year, month), bytes)| HistoryRow {
                    period: format!("{year:04}-{month:02}"),
                    rx_bytes: bytes.rx_bytes,
                    tx_bytes: bytes.tx_bytes,
                    total_bytes: bytes.total(),
                })
                .collect()
        }
    };

    Ok(HistoryReport {
        schema_version: REPORT_SCHEMA_VERSION,
        interface: iface,
        timezone: config.general.timezone.clone(),
        granularity,
        limit,
        rows,
    })
}

impl StatusReport {
    pub fn render_table(&self, tz: &TimeZone) -> String {
        let updated_label = match &self.updated_at {
            Some(ts) => format!("updated {}", format_local_minute(ts, tz)),
            None => "no samples yet".to_string(),
        };

        let mut out = String::new();
        let _ = writeln!(
            out,
            "{} ({}, {updated_label})",
            self.interface, self.timezone
        );
        let _ = writeln!(
            out,
            "{:<10} {:>11} / {:>11} / {:>11} / {:>11}",
            "", "rx", "tx", "total", "estimated"
        );
        let _ = writeln!(
            out,
            "  {:<8} {:>11} / {:>11} / {:>11} / {:>11}",
            "today:",
            format_bytes(self.today.rx_bytes),
            format_bytes(self.today.tx_bytes),
            format_bytes(self.today.total_bytes),
            format_optional_bytes(self.today.estimated_bytes),
        );
        let _ = writeln!(
            out,
            "  {:<8} {:>11} / {:>11} / {:>11} / {:>11}",
            format!("{}:", self.month.month),
            format_bytes(self.month.rx_bytes),
            format_bytes(self.month.tx_bytes),
            format_bytes(self.month.total_bytes),
            format_optional_bytes(self.month.estimated_bytes),
        );

        if self.missing {
            let _ = writeln!(
                out,
                "note: interface '{}' is currently missing",
                self.interface
            );
        }
        if let Some(summary) = format_anomalies(&self.anomalies) {
            let _ = writeln!(out, "anomalies: {summary}");
        }
        out
    }

    pub fn render_compact(&self) -> String {
        let mut line = format!(
            "{} today={} (rx={} tx={}) month={} avg={} est={}",
            self.interface,
            format_bytes(self.today.total_bytes),
            format_bytes(self.today.rx_bytes),
            format_bytes(self.today.tx_bytes),
            format_bytes(self.month.total_bytes),
            format_rate_per_day(self.month.daily_avg_bytes),
            format_optional_bytes(self.month.estimated_bytes),
        );
        if self.missing {
            line.push_str(" [missing]");
        }
        line.push('\n');
        line
    }

    pub fn render_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("StatusReport serialization never fails")
    }
}

impl HistoryReport {
    pub fn render_table(&self) -> String {
        let header_col = match self.granularity {
            HistoryGranularity::Daily => "date",
            HistoryGranularity::Monthly => "month",
        };
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{} {} ({})",
            self.interface, self.granularity, self.timezone
        );
        if self.rows.is_empty() {
            let _ = writeln!(out, "(no data)");
            return out;
        }
        let _ = writeln!(
            out,
            "{:<10} {:>11} | {:>11} | {:>11}",
            header_col, "rx", "tx", "total"
        );
        let _ = writeln!(out, "-----------+-------------+-------------+------------");
        for row in &self.rows {
            let _ = writeln!(
                out,
                "{:<10} {:>11} | {:>11} | {:>11}",
                row.period,
                format_bytes(row.rx_bytes),
                format_bytes(row.tx_bytes),
                format_bytes(row.total_bytes),
            );
        }
        out
    }

    pub fn render_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("HistoryReport serialization never fails")
    }
}

pub fn format_local_minute(rfc3339: &str, tz: &TimeZone) -> String {
    match rfc3339.parse::<Timestamp>() {
        Ok(ts) => {
            let z = ts.to_zoned(tz.clone());
            format!(
                "{:04}-{:02}-{:02} {:02}:{:02}",
                z.year(),
                z.month(),
                z.day(),
                z.hour(),
                z.minute()
            )
        }
        Err(_) => rfc3339.to_string(),
    }
}

fn format_optional_bytes(bytes: Option<u64>) -> String {
    match bytes {
        Some(v) => format_bytes(v),
        None => "--".to_string(),
    }
}

fn format_anomalies(anomalies: &AnomalyCounts) -> Option<String> {
    let mut parts = Vec::new();
    if anomalies.reboots > 0 {
        parts.push(format!("reboots={}", anomalies.reboots));
    }
    if anomalies.generation_changes > 0 {
        parts.push(format!("rebuilds={}", anomalies.generation_changes));
    }
    if anomalies.counter_wraps > 0 {
        parts.push(format!("wraps={}", anomalies.counter_wraps));
    }
    if anomalies.counter_resets > 0 {
        parts.push(format!("resets={}", anomalies.counter_resets));
    }
    if anomalies.clock_jumps > 0 {
        parts.push(format!("clock_jumps={}", anomalies.clock_jumps));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(", "))
    }
}

fn period_elapsed_secs(
    start: Timestamp,
    end: Timestamp,
    obs_ts: Option<Timestamp>,
) -> Option<(u64, u64)> {
    let total = (end.as_second() - start.as_second()).max(1) as u64;
    let obs = obs_ts?;
    if obs < start || obs >= end {
        return None;
    }
    let elapsed = (obs.as_second() - start.as_second()) as u64;
    Some((elapsed, total))
}

fn day_elapsed_secs(
    today: Date,
    obs_ts: Option<Timestamp>,
    tz: &TimeZone,
) -> Result<Option<(u64, u64)>, ReportError> {
    let start = today
        .to_zoned(tz.clone())
        .map_err(|err| ReportError::new(format!("failed to resolve start of {today}: {err}")))?
        .timestamp();
    let tomorrow = today
        .tomorrow()
        .map_err(|err| ReportError::new(format!("date overflow after {today}: {err}")))?;
    let end = tomorrow
        .to_zoned(tz.clone())
        .map_err(|err| ReportError::new(format!("failed to resolve start of {tomorrow}: {err}")))?
        .timestamp();
    Ok(period_elapsed_secs(start, end, obs_ts))
}

fn month_elapsed_secs(
    today: Date,
    obs_ts: Option<Timestamp>,
    tz: &TimeZone,
) -> Result<Option<(u64, u64)>, ReportError> {
    let month_start = Date::new(today.year(), today.month(), 1)
        .map_err(|err| ReportError::new(format!("invalid month start: {err}")))?;
    let next_month_start = if today.month() == 12 {
        Date::new(today.year() + 1, 1, 1)
    } else {
        Date::new(today.year(), today.month() + 1, 1)
    }
    .map_err(|err| ReportError::new(format!("invalid next month start: {err}")))?;

    let start = month_start
        .to_zoned(tz.clone())
        .map_err(|err| {
            ReportError::new(format!("failed to resolve start of {month_start}: {err}"))
        })?
        .timestamp();
    let end = next_month_start
        .to_zoned(tz.clone())
        .map_err(|err| {
            ReportError::new(format!(
                "failed to resolve start of {next_month_start}: {err}"
            ))
        })?
        .timestamp();

    Ok(period_elapsed_secs(start, end, obs_ts))
}

fn linear_estimate(total_bytes: u64, elapsed_secs: u64, period_secs: u64) -> Option<u64> {
    if elapsed_secs == 0 {
        return None;
    }
    let projected = ((total_bytes as u128) * (period_secs as u128)) / (elapsed_secs as u128);
    Some(projected.min(u64::MAX as u128) as u64)
}

fn subtract_months_to_first(today: Date, months_back: u32) -> Result<Date, ReportError> {
    let total_months = i32::from(today.year()) * 12 + i32::from(today.month() - 1);
    let target = total_months - (months_back as i32);
    let year = target.div_euclid(12) as i16;
    let month = (target.rem_euclid(12) + 1) as i8;
    Date::new(year, month, 1)
        .map_err(|err| ReportError::new(format!("invalid start month {year}-{month}: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{CurrentState, DayBucket, EntityCursor};
    use crate::source::EntityKey;
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(tag: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        std::env::temp_dir().join(format!(
            "netledger-report-{tag}-{}-{nanos}",
            std::process::id()
        ))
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
    fn computes_status_projections_and_renders_vnstat_table_compact_json() {
        let dir = temp_dir("status");
        let cfg = test_config(&dir, "Asia/Shanghai");
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();

        let d1 = Date::constant(2026, 12, 1);
        let d4 = Date::constant(2026, 12, 4);

        let mut b1 = DayBucket::new(d1);
        b1.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(10 * 1024_u64.pow(3), 20 * 1024_u64.pow(3)),
        );

        let mut b4 = DayBucket::new(d4);
        b4.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(2 * 1024_u64.pow(3), 4 * 1024_u64.pow(3)),
        );

        let mut state = CurrentState::empty();
        state.seq = 2;
        state.updated_at = Some("2026-12-04T04:00:00Z".to_string()); // 12:00+08:00 (half of day 4)
        state.active_day = Some(b4);
        state.anomalies.reboots = 1;
        state.cursors.interfaces.insert(
            "eth0".to_string(),
            EntityCursor {
                boot_id: "b1".to_string(),
                generation_id: 2,
                boot_time_ns: 100,
                wall_time: "2026-12-04T04:00:00Z".to_string(),
                rx_bytes: 0,
                tx_bytes: 0,
                missing: false,
            },
        );
        store
            .commit(&lock, &BTreeMap::from([(d1, b1)]), &state)
            .unwrap();
        drop(lock);

        let now: Timestamp = "2026-12-04T04:00:00Z".parse().unwrap(); // 2026-12-04 12:00 Asia/Shanghai
        let report = build_status(&cfg, None, now, &store).unwrap();

        assert_eq!(report.interface, "eth0");
        assert_eq!(report.today.total_bytes, 6 * 1024_u64.pow(3));
        // Exactly 12h elapsed out of 24h -> estimated today = 12 GiB
        assert_eq!(report.today.estimated_bytes, Some(12 * 1024_u64.pow(3)));
        assert_eq!(report.month.total_bytes, 36 * 1024_u64.pow(3));
        assert_eq!(report.month.day_of_month, 4);
        assert_eq!(report.month.days_in_month, 31);
        // 3.5 days elapsed -> 36 * (31 / 3.5) = 318.857... GiB
        assert!(report.month.estimated_bytes.unwrap() > 318 * 1024_u64.pow(3));

        let table = report.render_table(&cfg.timezone());
        assert!(table.contains("eth0 (Asia/Shanghai, updated 2026-12-04 12:00)"));
        assert!(table.contains("today:"));
        assert!(table.contains("2026-12:"));
        assert!(table.contains("12.00 GiB"));
        assert!(table.contains("anomalies: reboots=1"));

        let compact = report.render_compact();
        assert!(compact.starts_with("eth0 today=6.00 GiB"));
        assert!(compact.contains("month=36.00 GiB"));

        let json: serde_json::Value = serde_json::from_str(&report.render_json()).unwrap();
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["today"]["total_bytes"], 6 * 1024_u64.pow(3));
        assert_eq!(json["month"]["month"], "2026-12");

        // Querying 6 hours later (18:00+08:00) without new samples keeps the 12:00-based
        // projection (12 GiB, not 8 GiB).
        let later_same_day: Timestamp = "2026-12-04T10:00:00Z".parse().unwrap();
        let later_report = build_status(&cfg, None, later_same_day, &store).unwrap();
        assert_eq!(
            later_report.today.estimated_bytes,
            Some(12 * 1024_u64.pow(3))
        );
        assert_eq!(
            later_report.month.estimated_bytes,
            report.month.estimated_bytes
        );
        assert_eq!(
            later_report.month.daily_avg_bytes,
            report.month.daily_avg_bytes
        );

        // Next day (no observation on Dec 5): today estimate unavailable, month estimate still
        // anchored to Dec 4 12:00 observation.
        let next_day: Timestamp = "2026-12-05T04:00:00Z".parse().unwrap();
        let next_day_report = build_status(&cfg, None, next_day, &store).unwrap();
        assert_eq!(next_day_report.today.total_bytes, 0);
        assert_eq!(next_day_report.today.estimated_bytes, None);
        assert_eq!(
            next_day_report.month.estimated_bytes,
            report.month.estimated_bytes
        );

        // Next month (no observation in Jan 2027): both estimates unavailable and daily_avg is 0.
        let next_month: Timestamp = "2027-01-10T04:00:00Z".parse().unwrap();
        let next_month_report = build_status(&cfg, None, next_month, &store).unwrap();
        assert_eq!(next_month_report.today.estimated_bytes, None);
        assert_eq!(next_month_report.month.estimated_bytes, None);
        assert_eq!(next_month_report.month.daily_avg_bytes, 0.0);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn handles_empty_ledger_midnight_zero_elapsed_and_unknown_interface() {
        let dir = temp_dir("empty");
        let cfg = test_config(&dir, "UTC");
        let store = LedgerStore::new(&dir);

        // Exact midnight on first of month -> elapsed_secs == 0 -> estimated == None ("--")
        let midnight: Timestamp = "2026-12-01T00:00:00Z".parse().unwrap();
        let report = build_status(&cfg, None, midnight, &store).unwrap();
        assert_eq!(report.today.estimated_bytes, None);
        assert_eq!(report.month.estimated_bytes, None);
        assert_eq!(report.month.daily_avg_bytes, 0.0);
        let table = report.render_table(&cfg.timezone());
        assert!(table.contains("no samples yet"));
        assert!(table.contains("--"));

        // Missing interface note rendered in table and compact output
        let mut missing_report = report.clone();
        missing_report.missing = true;
        assert!(
            missing_report
                .render_table(&cfg.timezone())
                .contains("is currently missing")
        );
        assert!(missing_report.render_compact().contains("[missing]"));

        // Unknown interface rejected clearly
        let err = build_status(&cfg, Some("eth9"), midnight, &store).unwrap_err();
        assert!(err.to_string().contains("not configured"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn builds_daily_and_monthly_history_across_year_boundary() {
        let dir = temp_dir("history");
        let cfg = test_config(&dir, "UTC");
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();

        let d_nov = Date::constant(2025, 11, 20);
        let d_dec1 = Date::constant(2025, 12, 10);
        let d_dec2 = Date::constant(2025, 12, 31);
        let d_jan = Date::constant(2026, 1, 2);

        let mut flushed = BTreeMap::new();
        for (date, rx, tx) in [(d_nov, 100, 200), (d_dec1, 300, 400), (d_dec2, 500, 600)] {
            let mut b = DayBucket::new(date);
            b.add_traffic(
                &EntityKey::Interface("eth0".to_string()),
                TrafficBytes::new(rx, tx),
            );
            flushed.insert(date, b);
        }

        let mut state = CurrentState::empty();
        state.seq = 1;
        let mut active = DayBucket::new(d_jan);
        active.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(700, 800),
        );
        state.active_day = Some(active);
        store.commit(&lock, &flushed, &state).unwrap();
        drop(lock);

        let now: Timestamp = "2026-01-02T12:00:00Z".parse().unwrap();

        // Daily last 7 days includes Dec 31 and Jan 2 (not Dec 10)
        let daily = build_history(&cfg, None, HistoryGranularity::Daily, 7, now, &store).unwrap();
        assert_eq!(daily.rows.len(), 2);
        assert_eq!(daily.rows[0].period, "2025-12-31");
        assert_eq!(daily.rows[1].period, "2026-01-02");
        assert!(daily.render_table().contains("2025-12-31"));

        // Monthly last 3 months -> 2025-11, 2025-12 (merged 800/1000), 2026-01
        let monthly =
            build_history(&cfg, None, HistoryGranularity::Monthly, 3, now, &store).unwrap();
        assert_eq!(monthly.rows.len(), 3);
        assert_eq!(monthly.rows[0].period, "2025-11");
        assert_eq!(monthly.rows[1].period, "2025-12");
        assert_eq!(monthly.rows[1].rx_bytes, 800);
        assert_eq!(monthly.rows[1].tx_bytes, 1000);
        assert_eq!(monthly.rows[2].period, "2026-01");
        let monthly_table = monthly.render_table();
        assert!(monthly_table.contains("eth0 monthly (UTC)"));
        assert!(monthly_table.contains("2025-12"));

        // Empty interface wg0 renders "(no data)"
        let empty_hist =
            build_history(&cfg, Some("wg0"), HistoryGranularity::Daily, 7, now, &store).unwrap();
        assert!(empty_hist.rows.is_empty());
        assert!(empty_hist.render_table().contains("(no data)"));

        // Bounds validation
        assert!(build_history(&cfg, None, HistoryGranularity::Daily, 0, now, &store).is_err());
        assert!(build_history(&cfg, None, HistoryGranularity::Monthly, 999, now, &store).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}

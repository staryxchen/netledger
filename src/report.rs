use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::path::Path;

use jiff::civil::Date;
use jiff::tz::TimeZone;
use jiff::{Timestamp, ToSpan};
use serde::Serialize;

use crate::cgroup::{self, SignedTraffic};
use crate::collect::{self, BpfHealth};
use crate::config::Config;
use crate::ledger::{AnomalyCounts, LedgerError, LedgerStore};
use crate::source::TrafficBytes;
use crate::units::{format_bytes, format_rate_per_day, format_signed_bytes};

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ByteCount {
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub total_bytes: u64,
}

impl ByteCount {
    fn from_traffic(bytes: TrafficBytes) -> Self {
        Self {
            rx_bytes: bytes.rx_bytes,
            tx_bytes: bytes.tx_bytes,
            total_bytes: bytes.total(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SignedByteCount {
    pub rx_bytes: i128,
    pub tx_bytes: i128,
    pub total_bytes: i128,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServiceStatusRow {
    pub unit: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub today: Option<ByteCount>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub month: Option<ByteCount>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct UnattributedStatus {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub today: Option<SignedByteCount>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub month: Option<SignedByteCount>,
}

/// Collector health shown by a query. `bpf = ok` is omitted; the service rows are the ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HealthSurface {
    pub bpf: String,
    pub reason: String,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub services: Option<Vec<ServiceStatusRow>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unattributed: Option<UnattributedStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collect_health: Option<HealthSurface>,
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
pub struct HistoryServiceRow {
    pub unit: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HistoryRow {
    pub period: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub total_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub services: Option<Vec<HistoryServiceRow>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unattributed: Option<SignedByteCount>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HistoryReport {
    pub schema_version: u32,
    pub interface: String,
    pub timezone: String,
    pub granularity: HistoryGranularity,
    pub limit: u32,
    pub rows: Vec<HistoryRow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collect_health: Option<HealthSurface>,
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
    let show_services = service_view(config, &iface);

    let month_start_date = Date::new(today.year(), today.month(), 1)
        .map_err(|err| ReportError::new(format!("invalid month start date: {err}")))?;
    let snapshot = store.read_range_with_state(month_start_date, today)?;

    let mut today_bytes = TrafficBytes::ZERO;
    let mut month_bytes = TrafficBytes::ZERO;
    let mut today_services: BTreeMap<String, TrafficBytes> = BTreeMap::new();
    let mut month_services: BTreeMap<String, TrafficBytes> = BTreeMap::new();
    for (date, bucket) in &snapshot.days {
        if let Some(bytes) = bucket.interfaces.get(&iface) {
            month_bytes.add_assign(*bytes);
            if *date == today {
                today_bytes.add_assign(*bytes);
            }
        }
        if show_services {
            add_service_map(&mut month_services, &bucket.services);
            if *date == today {
                add_service_map(&mut today_services, &bucket.services);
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

    let (services, unattributed) = if show_services {
        status_service_fields(
            &config.services.units,
            today_bytes,
            &today_services,
            month_bytes,
            &month_services,
        )?
    } else {
        (None, None)
    };
    let collect_health = if show_services {
        health_surface(&config.general.data_dir)
    } else {
        None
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
        services,
        unattributed,
        collect_health,
    })
}

pub fn build_history(
    config: &Config,
    requested_iface: Option<&str>,
    granularity: HistoryGranularity,
    limit: u32,
    now_ts: Timestamp,
    store: &LedgerStore,
    by_service: bool,
) -> Result<HistoryReport, ReportError> {
    if by_service && !config.services.enabled {
        return Err(ReportError::new("service attribution is disabled"));
    }
    let iface = resolve_interface(config, requested_iface)?.to_string();
    if by_service && iface != config.primary_interface().name {
        return Err(ReportError::new(format!(
            "service reconciliation is only available for the primary interface '{}'",
            config.primary_interface().name
        )));
    }
    let tz = config.timezone();
    let today = now_ts.to_zoned(tz).date();
    let configured = config.services.units.as_slice();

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
                let iface_bytes = bucket.interfaces.get(&iface).copied();
                let breakdown = if by_service {
                    history_breakdown(
                        configured,
                        iface_bytes.unwrap_or(TrafficBytes::ZERO),
                        &bucket.services,
                    )?
                } else {
                    None
                };
                if iface_bytes.is_none() && breakdown.is_none() {
                    continue;
                }
                let bytes = iface_bytes.unwrap_or(TrafficBytes::ZERO);
                out.push(history_row(date.to_string(), bytes, breakdown));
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
            let mut by_month_services: BTreeMap<(i16, i8), BTreeMap<String, TrafficBytes>> =
                BTreeMap::new();
            for (date, bucket) in buckets {
                let key = (date.year(), date.month());
                if let Some(bytes) = bucket.interfaces.get(&iface) {
                    by_month.entry(key).or_default().add_assign(*bytes);
                }
                if by_service && !bucket.services.is_empty() {
                    add_service_map(by_month_services.entry(key).or_default(), &bucket.services);
                }
            }
            let mut keys: BTreeSet<(i16, i8)> = by_month.keys().copied().collect();
            if by_service {
                keys.extend(by_month_services.keys().copied());
            }
            keys.into_iter()
                .map(|(year, month)| {
                    let bytes = by_month.get(&(year, month)).copied().unwrap_or_default();
                    let services = by_month_services.get(&(year, month));
                    let breakdown = if by_service {
                        history_breakdown(configured, bytes, services.unwrap_or(&BTreeMap::new()))?
                    } else {
                        None
                    };
                    if !by_month.contains_key(&(year, month)) && breakdown.is_none() {
                        return Ok(None);
                    }
                    Ok(Some(history_row(
                        format!("{year:04}-{month:02}"),
                        bytes,
                        breakdown,
                    )))
                })
                .collect::<Result<Vec<_>, ReportError>>()?
                .into_iter()
                .flatten()
                .collect()
        }
    };

    let collect_health = if by_service {
        health_surface(&config.general.data_dir)
    } else {
        None
    };

    Ok(HistoryReport {
        schema_version: REPORT_SCHEMA_VERSION,
        interface: iface,
        timezone: config.general.timezone.clone(),
        granularity,
        limit,
        rows,
        collect_health,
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

        self.append_services(&mut out);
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
        if let Some(suffix) = self.service_compact_suffix() {
            line.push(' ');
            line.push_str(&suffix);
        }
        if self.missing {
            line.push_str(" [missing]");
        }
        line.push('\n');
        line
    }

    pub fn render_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("StatusReport serialization never fails")
    }

    fn append_services(&self, out: &mut String) {
        let has_rows = self.services.as_ref().is_some_and(|rows| !rows.is_empty());
        if !has_rows && self.collect_health.is_none() {
            return;
        }
        let _ = writeln!(out);
        let _ = writeln!(out, "services (primary {}):", self.interface);
        if let Some(health) = &self.collect_health {
            let _ = writeln!(out, "  {}", format_health_line(health));
        }
        let Some(rows) = &self.services else {
            return;
        };
        let Some(unattributed) = &self.unattributed else {
            return;
        };
        if unattributed.today.is_none() && unattributed.month.is_none() {
            return;
        }
        let width = service_label_width(rows);
        let _ = writeln!(
            out,
            "    {:<width$}  {:>11} / {:>11} / {:>11}",
            "", "rx", "tx", "total"
        );
        if let Some(signed) = unattributed.today {
            let period_rows = period_rows(rows, true);
            append_period(out, "today", &period_rows, signed, width);
        }
        if let Some(signed) = unattributed.month {
            let period_rows = period_rows(rows, false);
            append_period(out, &self.month.month, &period_rows, signed, width);
        }
    }

    fn service_compact_suffix(&self) -> Option<String> {
        let mut parts = Vec::new();
        if let Some(today) = self.unattributed.and_then(|item| item.today) {
            let count = self
                .services
                .as_ref()
                .map(|rows| rows.iter().filter(|row| row.today.is_some()).count())
                .unwrap_or(0);
            parts.push(format!("svc={count}"));
            parts.push(format!(
                "unattributed={}",
                format_signed_bytes(today.total_bytes)
            ));
        }
        if let Some(health) = &self.collect_health {
            parts.push(format_compact_health(health));
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(" "))
        }
    }
}

impl HistoryReport {
    pub fn render_table(&self) -> String {
        let header_col = match self.granularity {
            HistoryGranularity::Daily => "date",
            HistoryGranularity::Monthly => "month",
        };
        let width = self.label_width(header_col);
        let child_width = width.saturating_sub(2);
        let mut out = String::new();
        let _ = writeln!(
            out,
            "{} {} ({})",
            self.interface, self.granularity, self.timezone
        );
        if let Some(health) = &self.collect_health {
            let _ = writeln!(out, "{}", format_health_line(health));
        }
        if self.rows.is_empty() {
            let _ = writeln!(out, "(no data)");
            return out;
        }
        let _ = writeln!(
            out,
            "{:<width$} {:>11} | {:>11} | {:>11}",
            header_col, "rx", "tx", "total"
        );
        let _ = writeln!(
            out,
            "{}+-------------+-------------+------------",
            "-".repeat(width + 1)
        );
        for row in &self.rows {
            let _ = writeln!(
                out,
                "{:<width$} {:>11} | {:>11} | {:>11}",
                row.period,
                format_bytes(row.rx_bytes),
                format_bytes(row.tx_bytes),
                format_bytes(row.total_bytes),
            );
            if let Some(services) = &row.services {
                for svc in services {
                    let _ = writeln!(
                        out,
                        "  {:<child_width$} {:>11} | {:>11} | {:>11}",
                        svc.unit,
                        format_bytes(svc.rx_bytes),
                        format_bytes(svc.tx_bytes),
                        format_bytes(svc.total_bytes),
                    );
                }
            }
            if let Some(unattributed) = &row.unattributed {
                let _ = writeln!(
                    out,
                    "  {:<child_width$} {:>11} | {:>11} | {:>11}",
                    "unattributed",
                    format_signed_bytes(unattributed.rx_bytes),
                    format_signed_bytes(unattributed.tx_bytes),
                    format_signed_bytes(unattributed.total_bytes),
                );
            }
        }
        out
    }

    fn label_width(&self, header_col: &str) -> usize {
        let mut width = header_col.len().max(10);
        for row in &self.rows {
            width = width.max(row.period.len());
            if let Some(services) = &row.services {
                for svc in services {
                    width = width.max(svc.unit.len() + 2);
                }
            }
            if row.unattributed.is_some() {
                width = width.max("unattributed".len() + 2);
            }
        }
        width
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

fn service_view(config: &Config, iface: &str) -> bool {
    config.services.enabled && iface == config.primary_interface().name
}

fn add_service_map(dst: &mut BTreeMap<String, TrafficBytes>, src: &BTreeMap<String, TrafficBytes>) {
    for (unit, bytes) in src {
        dst.entry(unit.clone()).or_default().add_assign(*bytes);
    }
}

fn ordered_units(configured: &[String], services: &BTreeMap<String, TrafficBytes>) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    for unit in configured {
        if seen.insert(unit.clone()) {
            out.push(unit.clone());
        }
    }
    for unit in services.keys() {
        if seen.insert(unit.clone()) {
            out.push(unit.clone());
        }
    }
    out
}

fn signed_bytes(traffic: SignedTraffic) -> Result<SignedByteCount, ReportError> {
    let total_bytes = traffic
        .rx_bytes
        .checked_add(traffic.tx_bytes)
        .ok_or_else(|| ReportError::new("signed traffic total does not fit in i128"))?;
    Ok(SignedByteCount {
        rx_bytes: traffic.rx_bytes,
        tx_bytes: traffic.tx_bytes,
        total_bytes,
    })
}

fn reconcile(
    primary: TrafficBytes,
    services: &BTreeMap<String, TrafficBytes>,
) -> Result<Option<SignedByteCount>, ReportError> {
    if services.is_empty() {
        return Ok(None);
    }
    let values: Vec<TrafficBytes> = services.values().copied().collect();
    let signed =
        cgroup::unattributed(primary, &values).map_err(|err| ReportError::new(err.to_string()))?;
    Ok(Some(signed_bytes(signed)?))
}

struct HistoryBreakdown {
    rows: Vec<HistoryServiceRow>,
    unattributed: SignedByteCount,
}

fn history_breakdown(
    configured: &[String],
    primary: TrafficBytes,
    services: &BTreeMap<String, TrafficBytes>,
) -> Result<Option<HistoryBreakdown>, ReportError> {
    let Some(unattributed) = reconcile(primary, services)? else {
        return Ok(None);
    };
    let rows = ordered_units(configured, services)
        .into_iter()
        .map(|unit| {
            let bytes = services.get(&unit).copied().unwrap_or_default();
            HistoryServiceRow {
                unit,
                rx_bytes: bytes.rx_bytes,
                tx_bytes: bytes.tx_bytes,
                total_bytes: bytes.total(),
            }
        })
        .collect();
    Ok(Some(HistoryBreakdown { rows, unattributed }))
}

fn history_row(
    period: String,
    bytes: TrafficBytes,
    breakdown: Option<HistoryBreakdown>,
) -> HistoryRow {
    let (services, unattributed) = match breakdown {
        Some(breakdown) => (Some(breakdown.rows), Some(breakdown.unattributed)),
        None => (None, None),
    };
    HistoryRow {
        period,
        rx_bytes: bytes.rx_bytes,
        tx_bytes: bytes.tx_bytes,
        total_bytes: bytes.total(),
        services,
        unattributed,
    }
}

fn status_service_fields(
    configured: &[String],
    today_primary: TrafficBytes,
    today_services: &BTreeMap<String, TrafficBytes>,
    month_primary: TrafficBytes,
    month_services: &BTreeMap<String, TrafficBytes>,
) -> Result<(Option<Vec<ServiceStatusRow>>, Option<UnattributedStatus>), ReportError> {
    let today = reconcile(today_primary, today_services)?;
    let month = reconcile(month_primary, month_services)?;
    if today.is_none() && month.is_none() {
        return Ok((None, None));
    }
    let mut names = ordered_units(configured, &BTreeMap::new());
    let mut seen: BTreeSet<String> = names.iter().cloned().collect();
    for map in [today_services, month_services] {
        if map.is_empty() {
            continue;
        }
        for unit in ordered_units(configured, map) {
            if seen.insert(unit.clone()) {
                names.push(unit);
            }
        }
    }
    let configured_set: BTreeSet<&str> = configured.iter().map(String::as_str).collect();
    let rows = names
        .into_iter()
        .map(|unit| {
            let configured_unit = configured_set.contains(unit.as_str());
            ServiceStatusRow {
                today: period_count(today.is_some(), configured_unit, today_services, &unit),
                month: period_count(month.is_some(), configured_unit, month_services, &unit),
                unit,
            }
        })
        .collect();
    Ok((Some(rows), Some(UnattributedStatus { today, month })))
}

fn health_surface(data_dir: &Path) -> Option<HealthSurface> {
    if !collect::health_path(data_dir).exists() {
        return None;
    }
    match collect::read_health(data_dir) {
        Ok(health) => match health.bpf {
            BpfHealth::Ok => None,
            BpfHealth::Degraded => Some(HealthSurface {
                bpf: "degraded".to_string(),
                reason: health.reason,
            }),
            BpfHealth::Off => Some(HealthSurface {
                bpf: "off".to_string(),
                reason: health.reason,
            }),
        },
        Err(err) => Some(HealthSurface {
            bpf: "unreadable".to_string(),
            reason: err.to_string(),
        }),
    }
}

fn normalize_reason(reason: &str) -> String {
    reason.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn format_health_line(health: &HealthSurface) -> String {
    let reason = normalize_reason(&health.reason);
    if reason.is_empty() {
        format!("collect: {}", health.bpf)
    } else {
        format!("collect: {} ({reason})", health.bpf)
    }
}

fn format_compact_health(health: &HealthSurface) -> String {
    let reason = normalize_reason(&health.reason);
    if reason.is_empty() {
        format!("bpf={}", health.bpf)
    } else {
        format!("bpf={} ({reason})", health.bpf)
    }
}

fn period_count(
    period_active: bool,
    configured: bool,
    services: &BTreeMap<String, TrafficBytes>,
    unit: &str,
) -> Option<ByteCount> {
    if !period_active {
        return None;
    }
    if let Some(bytes) = services.get(unit) {
        return Some(ByteCount::from_traffic(*bytes));
    }
    if configured {
        return Some(ByteCount::from_traffic(TrafficBytes::ZERO));
    }
    None
}

fn period_rows(rows: &[ServiceStatusRow], today: bool) -> Vec<(&str, &ByteCount)> {
    rows.iter()
        .filter_map(|row| {
            let bytes = if today {
                row.today.as_ref()
            } else {
                row.month.as_ref()
            };
            bytes.map(|count| (row.unit.as_str(), count))
        })
        .collect()
}

fn service_label_width(rows: &[ServiceStatusRow]) -> usize {
    let mut width = "unattributed".len();
    for row in rows {
        if row.today.is_some() || row.month.is_some() {
            width = width.max(row.unit.len());
        }
    }
    width
}

fn append_period(
    out: &mut String,
    label: &str,
    rows: &[(&str, &ByteCount)],
    unattributed: SignedByteCount,
    width: usize,
) {
    let _ = writeln!(out, "  {label}:");
    for (name, bytes) in rows {
        let _ = writeln!(
            out,
            "    {name:<width$}  {:>11} / {:>11} / {:>11}",
            format_bytes(bytes.rx_bytes),
            format_bytes(bytes.tx_bytes),
            format_bytes(bytes.total_bytes),
        );
    }
    let _ = writeln!(
        out,
        "    {:<width$}  {:>11} / {:>11} / {:>11}",
        "unattributed",
        format_signed_bytes(unattributed.rx_bytes),
        format_signed_bytes(unattributed.tx_bytes),
        format_signed_bytes(unattributed.total_bytes),
    );
}

fn period_elapsed_secs(
    start: Timestamp,
    end: Timestamp,
    obs_ts: Option<Timestamp>,
) -> Option<(u64, u64)> {
    let total = u64::try_from((end.as_second() - start.as_second()).max(1)).unwrap_or(1);
    let obs = obs_ts?;
    if obs < start || obs >= end {
        return None;
    }
    let elapsed = u64::try_from(obs.as_second() - start.as_second()).ok()?;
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
    let projected = (u128::from(total_bytes) * u128::from(period_secs)) / u128::from(elapsed_secs);
    u64::try_from(projected.min(u128::from(u64::MAX))).ok()
}

fn subtract_months_to_first(today: Date, months_back: u32) -> Result<Date, ReportError> {
    let total_months = i32::from(today.year()) * 12 + i32::from(today.month() - 1);
    let months_back = i32::try_from(months_back)
        .map_err(|_| ReportError::new(format!("month offset {months_back} does not fit in i32")))?;
    let target = total_months.checked_sub(months_back).ok_or_else(|| {
        ReportError::new(format!("month window overflowed at offset {months_back}"))
    })?;
    let year = i16::try_from(target.div_euclid(12)).map_err(|_| {
        ReportError::new(format!(
            "history year out of range for offset {months_back}"
        ))
    })?;
    let month = i8::try_from(target.rem_euclid(12) + 1).map_err(|_| {
        ReportError::new(format!(
            "history month out of range for offset {months_back}"
        ))
    })?;
    Date::new(year, month, 1)
        .map_err(|err| ReportError::new(format!("invalid start month {year}-{month}: {err}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ledger::{CurrentState, DayBucket, EntityCursor};
    use crate::source::EntityKey;
    use crate::units::format_signed_bytes;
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
        assert!(json.get("services").is_none());
        assert!(json.get("unattributed").is_none());
        assert!(json.get("collect_health").is_none());
        assert!(
            !report
                .render_table(&cfg.timezone())
                .contains("services (primary")
        );
        assert!(!report.render_compact().contains("svc="));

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
        let daily =
            build_history(&cfg, None, HistoryGranularity::Daily, 7, now, &store, false).unwrap();
        assert_eq!(daily.rows.len(), 2);
        assert_eq!(daily.rows[0].period, "2025-12-31");
        assert_eq!(daily.rows[1].period, "2026-01-02");
        assert!(daily.render_table().contains("2025-12-31"));

        // Monthly last 3 months -> 2025-11, 2025-12 (merged 800/1000), 2026-01
        let monthly = build_history(
            &cfg,
            None,
            HistoryGranularity::Monthly,
            3,
            now,
            &store,
            false,
        )
        .unwrap();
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
        let empty_hist = build_history(
            &cfg,
            Some("wg0"),
            HistoryGranularity::Daily,
            7,
            now,
            &store,
            false,
        )
        .unwrap();
        assert!(empty_hist.rows.is_empty());
        assert!(empty_hist.render_table().contains("(no data)"));

        // Bounds validation
        assert!(
            build_history(&cfg, None, HistoryGranularity::Daily, 0, now, &store, false).is_err()
        );
        assert!(
            build_history(
                &cfg,
                None,
                HistoryGranularity::Monthly,
                999,
                now,
                &store,
                false,
            )
            .is_err()
        );

        let _ = fs::remove_dir_all(&dir);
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

            [[interfaces]]
            name = "wg0"
            primary = false

            [services]
            enabled = true
            units = ["app.service", "edge-proxy.service"]
            "#,
            dir.display()
        ))
        .unwrap()
    }

    #[test]
    fn reconciles_services_on_the_primary_nic_and_keeps_phase1_output_otherwise() {
        let dir = temp_dir("reconcile");
        let cfg = enabled_config(&dir);
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();

        let dec1 = Date::constant(2026, 12, 1);
        let dec4 = Date::constant(2026, 12, 4);
        let mut earlier = DayBucket::new(dec1);
        earlier.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(1_000, 2_000),
        );
        let mut active = DayBucket::new(dec4);
        active.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(5_000, 1_000),
        );
        active.add_traffic(
            &EntityKey::Service("app.service".to_string()),
            TrafficBytes::new(4_000, 1_500),
        );
        active.add_traffic(
            &EntityKey::Service("edge-proxy.service".to_string()),
            TrafficBytes::new(2_048, 100),
        );
        active.add_traffic(
            &EntityKey::Service("other.service".to_string()),
            TrafficBytes::new(10, 10),
        );
        let mut state = CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2026-12-04T12:00:00Z".to_string());
        state.active_day = Some(active);
        store
            .commit(&lock, &BTreeMap::from([(dec1, earlier)]), &state)
            .unwrap();
        drop(lock);

        let now: Timestamp = "2026-12-04T12:00:00Z".parse().unwrap();
        let report = build_status(&cfg, None, now, &store).unwrap();
        let json: serde_json::Value = serde_json::from_str(&report.render_json()).unwrap();
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["services"][0]["unit"], "app.service");
        assert_eq!(json["services"][0]["today"]["rx_bytes"], 4_000);
        assert_eq!(json["services"][0]["today"]["total_bytes"], 5_500);
        assert_eq!(json["services"][1]["unit"], "edge-proxy.service");
        assert_eq!(json["services"][1]["today"]["rx_bytes"], 2_048);
        assert_eq!(json["services"][2]["unit"], "other.service");
        assert_eq!(json["services"][2]["month"]["tx_bytes"], 10);
        assert_eq!(json["unattributed"]["today"]["rx_bytes"], -1_058);
        assert_eq!(json["unattributed"]["today"]["tx_bytes"], -610);
        assert_eq!(json["unattributed"]["today"]["total_bytes"], -1_668);
        assert_eq!(json["unattributed"]["month"]["rx_bytes"], -58);
        assert_eq!(json["unattributed"]["month"]["tx_bytes"], 1_390);
        assert_eq!(json["unattributed"]["month"]["total_bytes"], 1_332);
        assert!(json.get("collect_health").is_none());

        let table = report.render_table(&cfg.timezone());
        assert!(table.contains("services (primary eth0):"));
        assert!(table.contains("edge-proxy.service"));
        assert!(table.contains("other.service"));
        assert!(table.contains("-1.03 KiB"));
        assert!(table.contains("-610 B"));
        assert!(!table.contains("collect:"));
        let compact = report.render_compact();
        assert!(compact.contains("svc=3"));
        assert!(compact.contains("unattributed=-1.63 KiB"));
        assert!(!compact.contains("bpf="));

        let secondary = build_status(&cfg, Some("wg0"), now, &store).unwrap();
        let secondary_json: serde_json::Value =
            serde_json::from_str(&secondary.render_json()).unwrap();
        assert!(secondary_json.get("services").is_none());
        assert!(secondary_json.get("unattributed").is_none());
        assert!(
            !secondary
                .render_table(&cfg.timezone())
                .contains("services (primary")
        );
        assert!(!secondary.render_compact().contains("svc="));

        let disabled = test_config(&dir, "UTC");
        let disabled_report = build_status(&disabled, None, now, &store).unwrap();
        let disabled_raw = disabled_report.render_json();
        let disabled_json: serde_json::Value = serde_json::from_str(&disabled_raw).unwrap();
        assert!(disabled_json.get("services").is_none());
        assert!(disabled_json.get("unattributed").is_none());
        assert!(disabled_json.get("collect_health").is_none());
        let mut disabled_keys: Vec<&str> = disabled_json
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        disabled_keys.sort_unstable();
        assert_eq!(
            disabled_keys,
            [
                "anomalies",
                "interface",
                "missing",
                "month",
                "schema_version",
                "timezone",
                "today",
                "updated_at",
            ]
        );
        let key_at = |name: &str| disabled_raw.find(&format!("\"{name}\"")).unwrap();
        assert!(key_at("schema_version") < key_at("interface"));
        assert!(key_at("interface") < key_at("timezone"));
        assert!(key_at("timezone") < key_at("updated_at"));
        assert!(key_at("updated_at") < key_at("missing"));
        assert!(key_at("missing") < key_at("today"));
        assert!(key_at("today") < key_at("month"));
        assert!(key_at("month") < key_at("anomalies"));

        let plain =
            build_history(&cfg, None, HistoryGranularity::Daily, 7, now, &store, false).unwrap();
        let plain_json: serde_json::Value = serde_json::from_str(&plain.render_json()).unwrap();
        assert!(plain_json.get("collect_health").is_none());
        assert!(plain_json["rows"][0].get("services").is_none());
        assert!(plain_json["rows"][0].get("unattributed").is_none());
        let plain_table = plain.render_table();
        assert!(!plain_table.contains("unattributed"));
        assert!(plain_table.contains("-----------+-------------+-------------+------------"));
        assert!(plain_table.lines().all(|line| !line.starts_with("  ")));

        let daily =
            build_history(&cfg, None, HistoryGranularity::Daily, 7, now, &store, true).unwrap();
        assert_eq!(daily.rows.len(), 2);
        assert!(daily.rows[0].services.is_none());
        assert!(daily.rows[0].unattributed.is_none());
        assert_eq!(daily.rows[0].period, "2026-12-01");
        let today_row = &daily.rows[1];
        assert_eq!(today_row.period, "2026-12-04");
        assert_eq!(today_row.services.as_ref().unwrap().len(), 3);
        assert_eq!(today_row.services.as_ref().unwrap()[0].unit, "app.service");
        assert_eq!(today_row.unattributed.unwrap().rx_bytes, -1_058);
        assert_eq!(today_row.unattributed.unwrap().total_bytes, -1_668);
        let daily_table = daily.render_table();
        assert!(daily_table.contains("-1.03 KiB"));
        assert!(daily_table.contains("\n  app.service"));
        assert!(daily_table.contains("\n  unattributed"));
        let daily_json: serde_json::Value = serde_json::from_str(&daily.render_json()).unwrap();
        assert!(daily_json["rows"][0].get("services").is_none());
        assert_eq!(daily_json["rows"][1]["unattributed"]["rx_bytes"], -1_058);
        assert_eq!(daily_json["schema_version"], 1);

        let monthly = build_history(
            &cfg,
            None,
            HistoryGranularity::Monthly,
            1,
            now,
            &store,
            true,
        )
        .unwrap();
        assert_eq!(monthly.rows.len(), 1);
        assert_eq!(monthly.rows[0].period, "2026-12");
        assert_eq!(monthly.rows[0].rx_bytes, 6_000);
        assert_eq!(monthly.rows[0].unattributed.unwrap().rx_bytes, -58);
        assert_eq!(monthly.rows[0].unattributed.unwrap().tx_bytes, 1_390);
        assert_eq!(
            monthly.rows[0].services.as_ref().unwrap()[1].unit,
            "edge-proxy.service"
        );

        let disabled_hist = build_history(
            &disabled,
            None,
            HistoryGranularity::Daily,
            7,
            now,
            &store,
            true,
        )
        .unwrap_err();
        assert_eq!(disabled_hist.to_string(), "service attribution is disabled");
        let secondary_hist = build_history(
            &cfg,
            Some("wg0"),
            HistoryGranularity::Monthly,
            2,
            now,
            &store,
            true,
        )
        .unwrap_err();
        assert!(
            secondary_hist
                .to_string()
                .contains("primary interface 'eth0'")
        );

        crate::collect::write_health(
            &dir,
            &crate::collect::CollectHealth::new(
                crate::collect::BpfHealth::Degraded,
                "attach failed: clsact",
                "2026-12-04T12:00:00Z",
            ),
        )
        .unwrap();
        let degraded = build_status(&cfg, None, now, &store).unwrap();
        let degraded_json: serde_json::Value =
            serde_json::from_str(&degraded.render_json()).unwrap();
        assert_eq!(degraded_json["collect_health"]["bpf"], "degraded");
        assert_eq!(
            degraded_json["collect_health"]["reason"],
            "attach failed: clsact"
        );
        assert_eq!(
            degraded_json["unattributed"]["today"]["total_bytes"],
            -1_668
        );
        let degraded_table = degraded.render_table(&cfg.timezone());
        assert!(degraded_table.contains("collect: degraded (attach failed: clsact)"));
        assert!(degraded_table.contains("unattributed"));
        assert!(
            degraded
                .render_compact()
                .contains("bpf=degraded (attach failed: clsact)")
        );

        let empty_dir = temp_dir("degraded-empty");
        let empty_cfg = enabled_config(&empty_dir);
        crate::collect::write_health(
            &empty_dir,
            &crate::collect::CollectHealth::new(
                crate::collect::BpfHealth::Degraded,
                "  attach failed:\n\tclsact  ",
                "2026-12-04T12:00:00Z",
            ),
        )
        .unwrap();
        let empty_store = LedgerStore::new(&empty_dir);
        let empty = build_status(&empty_cfg, None, now, &empty_store).unwrap();
        let empty_json: serde_json::Value = serde_json::from_str(&empty.render_json()).unwrap();
        assert!(empty_json.get("services").is_none());
        assert!(empty_json.get("unattributed").is_none());
        assert_eq!(empty_json["collect_health"]["bpf"], "degraded");
        let empty_table = empty.render_table(&empty_cfg.timezone());
        assert!(empty_table.contains("collect: degraded (attach failed: clsact)"));
        assert!(!empty_table.contains("unattributed"));
        assert!(!empty_table.contains("app.service"));
        let empty_compact = empty.render_compact();
        assert!(empty_compact.contains("bpf=degraded (attach failed: clsact)"));
        assert!(!empty_compact.contains("svc="));
        assert_eq!(empty_compact.lines().count(), 1);
        let empty_hist = build_history(
            &empty_cfg,
            None,
            HistoryGranularity::Daily,
            7,
            now,
            &empty_store,
            true,
        )
        .unwrap();
        assert!(empty_hist.rows.is_empty());
        assert!(empty_hist.render_table().contains("collect: degraded"));
        assert!(!empty_hist.render_table().contains("unattributed"));

        crate::collect::write_health(
            &empty_dir,
            &crate::collect::CollectHealth::new(
                crate::collect::BpfHealth::Off,
                "   \n\t",
                "2026-12-04T12:00:00Z",
            ),
        )
        .unwrap();
        let blank = build_status(&empty_cfg, None, now, &empty_store).unwrap();
        let blank_compact = blank.render_compact();
        assert!(blank_compact.contains("bpf=off"));
        assert!(!blank_compact.contains("bpf=off ("));
        assert!(
            blank
                .render_table(&empty_cfg.timezone())
                .contains("collect: off\n")
        );
        assert!(
            !blank
                .render_table(&empty_cfg.timezone())
                .contains("collect: off (")
        );
        assert_eq!(blank_compact.lines().count(), 1);

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&empty_dir);
    }

    #[test]
    fn status_keeps_counters_above_i64_max() {
        let dir = temp_dir("huge");
        let cfg = enabled_config(&dir);
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();
        let today = Date::constant(2026, 12, 4);
        let mut bucket = DayBucket::new(today);
        let big = u64::MAX;
        bucket.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(big, big),
        );
        bucket.add_traffic(
            &EntityKey::Service("app.service".to_string()),
            TrafficBytes::new(1, 1),
        );
        let mut state = CurrentState::empty();
        state.seq = 1;
        state.active_day = Some(bucket);
        store.commit(&lock, &BTreeMap::new(), &state).unwrap();
        drop(lock);

        let now: Timestamp = "2026-12-04T12:00:00Z".parse().unwrap();
        let report = build_status(&cfg, None, now, &store).unwrap();
        let signed = report.unattributed.unwrap().today.unwrap();
        let rx = i128::from(big) - 1;
        assert_eq!(signed.rx_bytes, rx);
        assert_eq!(signed.tx_bytes, rx);
        assert_eq!(signed.total_bytes, rx.checked_add(rx).unwrap());
        let json = report.render_json();
        assert!(json.contains(&rx.to_string()));
        assert!(json.contains(&signed.total_bytes.to_string()));
        let table = report.render_table(&cfg.timezone());
        assert!(table.contains(&format_signed_bytes(rx)));
        assert!(table.contains("rx /"));
        let compact = report.render_compact();
        assert!(compact.contains(&format!(
            "unattributed={}",
            format_signed_bytes(signed.total_bytes)
        )));
        assert!(compact.contains("svc=2"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_does_not_invent_today_for_a_historical_unit() {
        let dir = temp_dir("historical-unit");
        let cfg = enabled_config(&dir);
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();
        let dec1 = Date::constant(2026, 12, 1);
        let dec4 = Date::constant(2026, 12, 4);
        let mut earlier = DayBucket::new(dec1);
        earlier.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(1_000, 0),
        );
        earlier.add_traffic(
            &EntityKey::Service("app.service".to_string()),
            TrafficBytes::new(10, 0),
        );
        earlier.add_traffic(
            &EntityKey::Service("legacy.service".to_string()),
            TrafficBytes::new(100, 0),
        );
        let mut active = DayBucket::new(dec4);
        active.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(500, 0),
        );
        active.add_traffic(
            &EntityKey::Service("app.service".to_string()),
            TrafficBytes::new(20, 0),
        );
        let mut state = CurrentState::empty();
        state.seq = 1;
        state.active_day = Some(active);
        store
            .commit(&lock, &BTreeMap::from([(dec1, earlier)]), &state)
            .unwrap();
        drop(lock);

        let now: Timestamp = "2026-12-04T12:00:00Z".parse().unwrap();
        let report = build_status(&cfg, None, now, &store).unwrap();
        let json: serde_json::Value = serde_json::from_str(&report.render_json()).unwrap();
        let services = json["services"].as_array().unwrap();
        let legacy = services
            .iter()
            .find(|row| row["unit"] == "legacy.service")
            .unwrap();
        assert!(legacy.get("today").is_none());
        assert_eq!(legacy["month"]["rx_bytes"], 100);
        let edge = services
            .iter()
            .find(|row| row["unit"] == "edge-proxy.service")
            .unwrap();
        assert_eq!(edge["today"]["rx_bytes"], 0);
        assert_eq!(edge["month"]["rx_bytes"], 0);
        let app = services
            .iter()
            .find(|row| row["unit"] == "app.service")
            .unwrap();
        assert_eq!(app["today"]["rx_bytes"], 20);
        assert_eq!(app["month"]["rx_bytes"], 30);
        assert_eq!(json["unattributed"]["today"]["rx_bytes"], 480);
        assert_eq!(json["unattributed"]["month"]["rx_bytes"], 1_370);
        let compact = report.render_compact();
        assert!(compact.contains("svc=2"));
        assert!(compact.contains("unattributed=480 B"));
        assert!(!compact.contains("1.34 KiB"));
        let table = report.render_table(&cfg.timezone());
        assert!(
            table.lines().any(|line| {
                line.trim_start().starts_with("rx /") && !line.contains("estimated")
            })
        );
        assert!(table.contains("\n  today:\n    app.service"));

        let next_day: Timestamp = "2026-12-05T00:30:00Z".parse().unwrap();
        crate::collect::write_health(
            &dir,
            &crate::collect::CollectHealth::new(
                crate::collect::BpfHealth::Degraded,
                "attach failed: clsact",
                "2026-12-05T00:30:00Z",
            ),
        )
        .unwrap();
        let midnight = build_status(&cfg, None, next_day, &store).unwrap();
        let midnight_json: serde_json::Value =
            serde_json::from_str(&midnight.render_json()).unwrap();
        assert!(midnight_json["unattributed"].get("today").is_none());
        assert!(
            midnight_json["services"]
                .as_array()
                .unwrap()
                .iter()
                .all(|row| row.get("today").is_none())
        );
        let midnight_compact = midnight.render_compact();
        assert!(!midnight_compact.contains("svc="));
        assert!(!midnight_compact.contains("unattributed="));
        assert!(midnight_compact.contains("bpf=degraded (attach failed: clsact)"));
        assert_eq!(midnight_compact.lines().count(), 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_rejects_invalid_cursor_wall_time() {
        let dir = temp_dir("bad-wall");
        let cfg = test_config(&dir, "UTC");
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();
        let mut state = CurrentState::empty();
        state.seq = 1;
        state.cursors.interfaces.insert(
            "eth0".to_string(),
            EntityCursor {
                boot_id: "b".to_string(),
                generation_id: 1,
                boot_time_ns: 1,
                wall_time: "not-a-timestamp".to_string(),
                rx_bytes: 0,
                tx_bytes: 0,
                missing: false,
            },
        );
        store.commit(&lock, &BTreeMap::new(), &state).unwrap();
        drop(lock);
        let now: Timestamp = "2026-12-04T00:00:00Z".parse().unwrap();
        let err = build_status(&cfg, None, now, &store).unwrap_err();
        assert!(
            err.to_string().contains("invalid cursor wall_time"),
            "{err}"
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn unreadable_collect_health_is_surfaced() {
        let dir = temp_dir("health-bad");
        let cfg = enabled_config(&dir);
        let store = LedgerStore::new(&dir);
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("collect-health.json"), b"{").unwrap();
        let now: Timestamp = "2026-12-04T00:00:00Z".parse().unwrap();
        let report = build_status(&cfg, None, now, &store).unwrap();
        let health = report.collect_health.as_ref().unwrap();
        assert_eq!(health.bpf, "unreadable");
        assert!(report.render_table(&cfg.timezone()).contains("unreadable"));
        assert!(report.render_compact().contains("bpf=unreadable"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn dst_day_length_and_estimate_clamp() {
        let ny = TimeZone::get("America/New_York").unwrap();
        let spring = Date::constant(2026, 3, 8);
        let spring_obs: Timestamp = "2026-03-08T06:00:00Z".parse().unwrap();
        let (elapsed, total) = day_elapsed_secs(spring, Some(spring_obs), &ny)
            .unwrap()
            .unwrap();
        assert_eq!(elapsed, 3_600);
        assert_eq!(total, 23 * 3_600);

        let fall = Date::constant(2026, 11, 1);
        let fall_obs: Timestamp = "2026-11-01T05:00:00Z".parse().unwrap();
        let (elapsed, total) = day_elapsed_secs(fall, Some(fall_obs), &ny)
            .unwrap()
            .unwrap();
        assert_eq!(elapsed, 3_600);
        assert_eq!(total, 25 * 3_600);

        assert_eq!(linear_estimate(u64::MAX, 1, 86_400), Some(u64::MAX));
        assert_eq!(linear_estimate(10, 0, 86_400), None);

        let dir = temp_dir("dst-estimate");
        let cfg = test_config(&dir, "America/New_York");
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();
        let mut bucket = DayBucket::new(spring);
        bucket.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(1_000, 0),
        );
        let mut state = CurrentState::empty();
        state.seq = 1;
        state.active_day = Some(bucket);
        state.cursors.interfaces.insert(
            "eth0".to_string(),
            EntityCursor {
                boot_id: "b".to_string(),
                generation_id: 2,
                boot_time_ns: 1,
                wall_time: "2026-03-08T06:00:00Z".to_string(),
                rx_bytes: 1_000,
                tx_bytes: 0,
                missing: false,
            },
        );
        store.commit(&lock, &BTreeMap::new(), &state).unwrap();
        drop(lock);
        let report = build_status(&cfg, None, spring_obs, &store).unwrap();
        // 1h into a 23h day, not a 24h day: 1000 * 23 = 23000.
        assert_eq!(report.today.estimated_bytes, Some(23_000));

        let clamp_dir = temp_dir("estimate-clamp");
        let clamp_cfg = test_config(&clamp_dir, "UTC");
        let clamp_store = LedgerStore::new(&clamp_dir);
        let lock = clamp_store.lock_exclusive().unwrap();
        let today = Date::constant(2026, 12, 4);
        let mut bucket = DayBucket::new(today);
        bucket.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(u64::MAX, 0),
        );
        let mut state = CurrentState::empty();
        state.seq = 1;
        state.active_day = Some(bucket);
        state.cursors.interfaces.insert(
            "eth0".to_string(),
            EntityCursor {
                boot_id: "b".to_string(),
                generation_id: 2,
                boot_time_ns: 1,
                wall_time: "2026-12-04T00:00:01Z".to_string(),
                rx_bytes: u64::MAX,
                tx_bytes: 0,
                missing: false,
            },
        );
        clamp_store.commit(&lock, &BTreeMap::new(), &state).unwrap();
        drop(lock);
        let now: Timestamp = "2026-12-04T00:00:01Z".parse().unwrap();
        let clamped = build_status(&clamp_cfg, None, now, &clamp_store).unwrap();
        assert_eq!(clamped.today.estimated_bytes, Some(u64::MAX));

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&clamp_dir);
    }

    #[test]
    fn history_accepts_exact_day_and_month_limits() {
        let dir = temp_dir("history-bounds");
        let cfg = test_config(&dir, "UTC");
        let store = LedgerStore::new(&dir);
        let now: Timestamp = "2026-06-15T12:00:00Z".parse().unwrap();

        let days = build_history(
            &cfg,
            None,
            HistoryGranularity::Daily,
            MAX_HISTORY_DAYS,
            now,
            &store,
            false,
        )
        .unwrap();
        assert!(days.rows.is_empty());
        let err = build_history(
            &cfg,
            None,
            HistoryGranularity::Daily,
            MAX_HISTORY_DAYS + 1,
            now,
            &store,
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("3650"), "{err}");

        let months = build_history(
            &cfg,
            None,
            HistoryGranularity::Monthly,
            MAX_HISTORY_MONTHS,
            now,
            &store,
            false,
        )
        .unwrap();
        assert!(months.rows.is_empty());
        let err = build_history(
            &cfg,
            None,
            HistoryGranularity::Monthly,
            MAX_HISTORY_MONTHS + 1,
            now,
            &store,
            false,
        )
        .unwrap_err();
        assert!(err.to_string().contains("120"), "{err}");

        let _ = fs::remove_dir_all(&dir);
    }
}

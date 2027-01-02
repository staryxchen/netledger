use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::path::Path;

use jiff::civil::Date;
use jiff::tz::TimeZone;
use jiff::{Timestamp, ToSpan};
use serde::Serialize;

use crate::cgroup::{self, SignedTraffic};
use crate::collect::{self, BpfHealth};
use crate::config::Config;
use crate::ledger::{AnomalyCounts, CurrentState, LedgerError, LedgerStore};
use crate::source::TrafficBytes;

pub const REPORT_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_HISTORY_DAYS: u32 = 7;
pub const MAX_HISTORY_DAYS: u32 = 3650;
pub const MAX_HISTORY_WEEKS: u32 = 520;
pub const MAX_HISTORY_MONTHS: u32 = 120;
pub const MAX_HISTORY_YEARS: u32 = 10;
pub const STALE_THRESHOLD_SECS: u64 = collect::FLUSH_INTERVAL.as_secs() * 3;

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

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct DayStatus {
    pub date: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub total_bytes: u64,
    pub avg_rate_bps: Option<f64>,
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
    pub avg_rate_bps: Option<f64>,
    pub estimated_bytes: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PreviousDayStatus {
    pub date: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub total_bytes: u64,
    pub avg_rate_bps: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct PreviousMonthStatus {
    pub month: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub total_bytes: u64,
    pub avg_rate_bps: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AllTimeStatus {
    pub since: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub total_bytes: u64,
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HistoryEstimate {
    pub period: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub total_bytes: u64,
}

impl HistoryEstimate {
    fn from_traffic(period: String, bytes: TrafficBytes) -> Self {
        Self {
            period,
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

/// Collector health shown by a query. Omitted when healthy and aligned with config
/// (`bpf = ok` with an empty reason when `services.enabled = true`, or `bpf = off` /
/// missing when `services.enabled = false`); reverse drift still surfaces `bpf = ok`
/// with a restart hint when `services.enabled = false`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HealthSurface {
    pub bpf: String,
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum QuotaLevel {
    Ok,
    Warning,
    Exceeded,
}

impl QuotaLevel {
    pub fn exit_code(self) -> u8 {
        match self {
            Self::Ok => 0,
            Self::Warning => 3,
            Self::Exceeded => 4,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Warning => "warning",
            Self::Exceeded => "exceeded",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct QuotaStatus {
    pub period: String,
    pub reset_day: u8,
    pub limit_gib: u64,
    pub limit_bytes: u64,
    pub warn_percent: u8,
    pub used_bytes: u64,
    pub used_percent: f64,
    pub remaining_bytes: u64,
    pub overage_bytes: u64,
    pub state: QuotaLevel,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estimated_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estimated_percent: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estimated_state: Option<QuotaLevel>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AlertMode {
    Actual,
    Estimate,
}

impl AlertMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Actual => "actual",
            Self::Estimate => "estimate",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AlertReport {
    pub schema_version: u32,
    pub interface: String,
    pub timezone: String,
    pub updated_at: Option<String>,
    pub missing: bool,
    pub period: String,
    pub reset_day: u8,
    pub mode: AlertMode,
    pub status: QuotaLevel,
    pub exit_code: u8,
    pub limit_gib: u64,
    pub limit_bytes: u64,
    pub warn_percent: u8,
    pub used_bytes: u64,
    pub used_percent: f64,
    pub estimated_bytes: Option<u64>,
    pub evaluated_bytes: u64,
    pub evaluated_percent: f64,
    pub remaining_bytes: u64,
    pub overage_bytes: u64,
    pub stale: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stale_age_seconds: Option<u64>,
}

impl AlertReport {
    pub fn is_unhealthy(&self) -> bool {
        self.missing || self.updated_at.is_none() || self.stale
    }

    pub fn apply_fail_on_unhealthy(&mut self) {
        if self.status == QuotaLevel::Ok && self.is_unhealthy() {
            self.exit_code = 1;
        }
    }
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub yesterday: Option<PreviousDayStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_month: Option<PreviousMonthStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub all_time: Option<AllTimeStatus>,
    pub anomalies: AnomalyCounts,
    pub stale: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stale_age_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quota: Option<QuotaStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub services: Option<Vec<ServiceStatusRow>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unattributed: Option<UnattributedStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collect_health: Option<HealthSurface>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AllStatusEntry {
    pub interface: String,
    pub primary: bool,
    pub missing: bool,
    pub today: DayStatus,
    pub month: MonthStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub yesterday: Option<PreviousDayStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub previous_month: Option<PreviousMonthStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub all_time: Option<AllTimeStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub quota: Option<QuotaStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub services: Option<Vec<ServiceStatusRow>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unattributed: Option<UnattributedStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collect_health: Option<HealthSurface>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AllStatusReport {
    pub schema_version: u32,
    pub timezone: String,
    pub updated_at: Option<String>,
    pub anomalies: AnomalyCounts,
    pub stale: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stale_age_seconds: Option<u64>,
    pub interfaces: Vec<AllStatusEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryGranularity {
    Daily,
    Weekly,
    Monthly,
    Yearly,
}

impl fmt::Display for HistoryGranularity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Daily => f.write_str("daily"),
            Self::Weekly => f.write_str("weekly"),
            Self::Monthly => f.write_str("monthly"),
            Self::Yearly => f.write_str("yearly"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HistoryServiceRow {
    pub unit: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub total_bytes: u64,
    pub avg_rate_bps: Option<f64>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HistoryRow {
    pub period: String,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub total_bytes: u64,
    pub avg_rate_bps: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub services: Option<Vec<HistoryServiceRow>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unattributed: Option<SignedByteCount>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HistoryQuery {
    pub granularity: HistoryGranularity,
    pub limit: u32,
    pub begin: Option<Date>,
    pub end: Option<Date>,
    pub top: Option<u32>,
    pub by_service: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct HistoryReport {
    pub schema_version: u32,
    pub interface: String,
    pub timezone: String,
    pub updated_at: Option<String>,
    pub missing: bool,
    pub granularity: HistoryGranularity,
    pub limit: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window_start: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window_end: Option<String>,
    pub total: ByteCount,
    pub avg_rate_bps: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estimated: Option<HistoryEstimate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub begin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top: Option<u32>,
    pub rows: Vec<HistoryRow>,
    pub stale: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stale_age_seconds: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collect_health: Option<HealthSurface>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AllHistoryEntry {
    pub interface: String,
    pub primary: bool,
    pub missing: bool,
    pub limit: u32,
    pub total: ByteCount,
    pub avg_rate_bps: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub estimated: Option<HistoryEstimate>,
    pub rows: Vec<HistoryRow>,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct AllHistoryReport {
    pub schema_version: u32,
    pub timezone: String,
    pub updated_at: Option<String>,
    pub granularity: HistoryGranularity,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window_start: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub window_end: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub begin: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub end: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub top: Option<u32>,
    pub stale: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stale_age_seconds: Option<u64>,
    pub interfaces: Vec<AllHistoryEntry>,
}

struct InterfaceSelection<'a> {
    label: String,
    interfaces: Vec<&'a str>,
}

impl InterfaceSelection<'_> {
    fn is_single_primary(&self, config: &Config) -> bool {
        is_primary_view(config, &self.interfaces)
    }
}

fn find_configured_interface<'a>(config: &'a Config, name: &str) -> Result<&'a str, ReportError> {
    if let Some(iface) = config.interfaces.iter().find(|iface| iface.name == name) {
        return Ok(iface.name.as_str());
    }
    let configured: Vec<&str> = config.interfaces.iter().map(|i| i.name.as_str()).collect();
    Err(ReportError::new(format!(
        "interface '{name}' is not configured (configured: {})",
        configured.join(", ")
    )))
}

fn resolve_interfaces<'a>(
    config: &'a Config,
    requested: Option<&str>,
) -> Result<InterfaceSelection<'a>, ReportError> {
    let Some(raw) = requested else {
        let primary = config.primary_interface().name.as_str();
        return Ok(InterfaceSelection {
            label: primary.to_string(),
            interfaces: vec![primary],
        });
    };

    if !raw.contains('+') {
        let name = find_configured_interface(config, raw)?;
        return Ok(InterfaceSelection {
            label: name.to_string(),
            interfaces: vec![name],
        });
    }

    if let Some(iface) = config.interfaces.iter().find(|iface| iface.name == raw) {
        return Ok(InterfaceSelection {
            label: iface.name.clone(),
            interfaces: vec![iface.name.as_str()],
        });
    }

    let parts = crate::config::split_merged_interfaces(raw).map_err(ReportError::new)?;
    let mut resolved = Vec::with_capacity(parts.len());
    for part in parts {
        resolved.push(find_configured_interface(config, part)?);
    }

    Ok(InterfaceSelection {
        label: raw.to_string(),
        interfaces: resolved,
    })
}

fn load_status_snapshot(
    period: CyclePeriod,
    today: Date,
    store: &LedgerStore,
) -> Result<crate::ledger::RangeSnapshot, ReportError> {
    let start = match store.earliest_stored_year()? {
        Some(earliest_year) if earliest_year <= today.year() => {
            let year_start = Date::new(earliest_year, 1, 1).map_err(|err| {
                ReportError::new(format!("invalid earliest year {earliest_year}: {err}"))
            })?;
            year_start.min(period.start)
        }
        _ => period.start,
    };
    Ok(store.read_range_with_state(start, today)?)
}

pub fn build_status(
    config: &Config,
    requested_iface: Option<&str>,
    now_ts: Timestamp,
    store: &LedgerStore,
) -> Result<StatusReport, ReportError> {
    let selection = resolve_interfaces(config, requested_iface)?;
    let tz = config.timezone();
    let today = now_ts.to_zoned_datetime(tz.clone()).date();

    let period = cycle_period_for_date(today, config.cycle.reset_day)?;
    let snapshot = load_status_snapshot(period, today, store)?;
    let updated_at = snapshot
        .state
        .as_ref()
        .and_then(|s| s.updated_at.as_deref());
    let (stale, stale_age_seconds) = compute_staleness(updated_at, now_ts)?;

    build_status_from_snapshot(
        config,
        &selection.label,
        &selection.interfaces,
        today,
        period,
        &tz,
        &snapshot,
        stale,
        stale_age_seconds,
    )
}

pub fn build_alert(
    config: &Config,
    requested_iface: Option<&str>,
    mode: AlertMode,
    now_ts: Timestamp,
    store: &LedgerStore,
) -> Result<AlertReport, ReportError> {
    if config.cycle.monthly_quota_gib.is_none() {
        return Err(ReportError::new(
            "billing.monthly_quota_gib is not configured (set [billing] monthly_quota_gib in config to enable quota alerts)",
        ));
    }
    let status = build_status(config, requested_iface, now_ts, store)?;
    let quota = status
        .quota
        .ok_or_else(|| ReportError::new("billing.monthly_quota_gib is not configured"))?;

    let (evaluated_bytes, evaluated_percent, level) = match mode {
        AlertMode::Actual => (quota.used_bytes, quota.used_percent, quota.state),
        AlertMode::Estimate => match quota.estimated_bytes {
            Some(est) => (
                est,
                quota
                    .estimated_percent
                    .unwrap_or_else(|| percent_of(est, quota.limit_bytes)),
                quota.estimated_state.unwrap_or_else(|| {
                    evaluate_quota_level(est, quota.limit_bytes, quota.warn_percent)
                }),
            ),
            None => (quota.used_bytes, quota.used_percent, quota.state),
        },
    };

    Ok(AlertReport {
        schema_version: REPORT_SCHEMA_VERSION,
        interface: status.interface,
        timezone: status.timezone,
        updated_at: status.updated_at,
        missing: status.missing,
        period: quota.period,
        reset_day: quota.reset_day,
        mode,
        status: level,
        exit_code: level.exit_code(),
        limit_gib: quota.limit_gib,
        limit_bytes: quota.limit_bytes,
        warn_percent: quota.warn_percent,
        used_bytes: quota.used_bytes,
        used_percent: quota.used_percent,
        estimated_bytes: quota.estimated_bytes,
        evaluated_bytes,
        evaluated_percent,
        remaining_bytes: quota.limit_bytes.saturating_sub(evaluated_bytes),
        overage_bytes: evaluated_bytes.saturating_sub(quota.limit_bytes),
        stale: status.stale,
        stale_age_seconds: status.stale_age_seconds,
    })
}

pub fn build_all_status(
    config: &Config,
    now_ts: Timestamp,
    store: &LedgerStore,
) -> Result<AllStatusReport, ReportError> {
    let tz = config.timezone();
    let today = now_ts.to_zoned_datetime(tz.clone()).date();

    let period = cycle_period_for_date(today, config.cycle.reset_day)?;
    let snapshot = load_status_snapshot(period, today, store)?;
    let updated_at = snapshot.state.as_ref().and_then(|s| s.updated_at.clone());
    let anomalies = snapshot
        .state
        .as_ref()
        .map(|s| s.anomalies.clone())
        .unwrap_or_default();
    let (stale, stale_age_seconds) = compute_staleness(updated_at.as_deref(), now_ts)?;

    let mut interfaces = Vec::with_capacity(config.interfaces.len());
    for iface in &config.interfaces {
        let single = [iface.name.as_str()];
        let status = build_status_from_snapshot(
            config,
            &iface.name,
            &single,
            today,
            period,
            &tz,
            &snapshot,
            stale,
            stale_age_seconds,
        )?;
        interfaces.push(AllStatusEntry {
            interface: status.interface,
            primary: iface.primary,
            missing: status.missing,
            today: status.today,
            month: status.month,
            yesterday: status.yesterday,
            previous_month: status.previous_month,
            all_time: status.all_time,
            quota: if iface.primary { status.quota } else { None },
            services: status.services,
            unattributed: status.unattributed,
            collect_health: status.collect_health,
        });
    }

    Ok(AllStatusReport {
        schema_version: REPORT_SCHEMA_VERSION,
        timezone: config.general.timezone.clone(),
        updated_at,
        anomalies,
        stale,
        stale_age_seconds,
        interfaces,
    })
}

#[allow(clippy::too_many_arguments)]
fn build_status_from_snapshot(
    config: &Config,
    label: &str,
    ifaces: &[&str],
    today: Date,
    period: CyclePeriod,
    tz: &TimeZone,
    snapshot: &crate::ledger::RangeSnapshot,
    stale: bool,
    stale_age_seconds: Option<u64>,
) -> Result<StatusReport, ReportError> {
    let primary_view = is_primary_view(config, ifaces);
    let show_services = service_view(config, ifaces);
    let yesterday_date = today
        .yesterday()
        .map_err(|err| ReportError::new(format!("date underflow before {today}: {err}")))?;
    let prev_period_anchor = period.start.yesterday().map_err(|err| {
        ReportError::new(format!("date underflow before {}: {err}", period.start))
    })?;
    let prev_period = cycle_period_for_date(prev_period_anchor, config.cycle.reset_day)?;

    let mut today_bytes = TrafficBytes::ZERO;
    let mut month_bytes = TrafficBytes::ZERO;
    let mut yesterday_bytes = TrafficBytes::ZERO;
    let mut has_yesterday = false;
    let mut previous_month_bytes = TrafficBytes::ZERO;
    let mut has_previous_month = false;
    let mut all_time_bytes = TrafficBytes::ZERO;
    let mut all_time_since: Option<Date> = None;
    let mut today_services: BTreeMap<String, TrafficBytes> = BTreeMap::new();
    let mut month_services: BTreeMap<String, TrafficBytes> = BTreeMap::new();
    for (date, bucket) in &snapshot.days {
        if *date > today {
            continue;
        }
        let in_current_period = *date >= period.start;
        let in_previous_period = *date >= prev_period.start && *date <= prev_period.end;
        let is_today = *date == today;
        let is_yesterday = *date == yesterday_date;

        for iface in ifaces {
            if let Some(bytes) = bucket.interfaces.get(*iface) {
                if all_time_since.is_none() {
                    all_time_since = Some(*date);
                }
                all_time_bytes.add_assign(*bytes);
                if in_current_period {
                    month_bytes.add_assign(*bytes);
                }
                if in_previous_period {
                    has_previous_month = true;
                    previous_month_bytes.add_assign(*bytes);
                }
                if is_today {
                    today_bytes.add_assign(*bytes);
                }
                if is_yesterday {
                    has_yesterday = true;
                    yesterday_bytes.add_assign(*bytes);
                }
            }
        }
        if show_services && in_current_period {
            add_service_map(&mut month_services, &bucket.services);
            if is_today {
                add_service_map(&mut today_services, &bucket.services);
            }
        }
    }

    let state = snapshot.state.as_ref();
    let updated_at = state.and_then(|s| s.updated_at.clone());
    let missing = any_interface_missing(state, ifaces);
    let anomalies = state.map(|s| s.anomalies.clone()).unwrap_or_default();
    let obs_ts = latest_obs_ts(state, ifaces)?;

    let day_elapsed = day_elapsed_secs(today, obs_ts, tz)?;
    let month_elapsed = month_elapsed_secs(period, obs_ts, tz)?;

    let today_avg_rate_bps = avg_rate_bps(today_bytes.total(), day_elapsed.map(|(e, _)| e));
    let month_avg_rate_bps = avg_rate_bps(month_bytes.total(), month_elapsed.map(|(e, _)| e));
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
    let collect_health = if primary_view {
        health_surface(&config.general.data_dir, config.services.enabled)
    } else {
        None
    };

    let period_label = period.label(config.cycle.reset_day);
    let day_of_month = period.day_of_period(today)?;
    let days_in_month = period.days_in_period()?;
    let quota = build_quota_status(config, &period_label, month_bytes.total(), month_est);
    let yesterday = if has_yesterday {
        let elapsed = date_range_elapsed_secs(yesterday_date, today, today, obs_ts, tz)?;
        Some(PreviousDayStatus {
            date: yesterday_date.to_string(),
            rx_bytes: yesterday_bytes.rx_bytes,
            tx_bytes: yesterday_bytes.tx_bytes,
            total_bytes: yesterday_bytes.total(),
            avg_rate_bps: avg_rate_bps(yesterday_bytes.total(), elapsed),
        })
    } else {
        None
    };
    let previous_month = if has_previous_month {
        let elapsed =
            date_range_elapsed_secs(prev_period.start, prev_period.next_start, today, obs_ts, tz)?;
        Some(PreviousMonthStatus {
            month: prev_period.label(config.cycle.reset_day),
            rx_bytes: previous_month_bytes.rx_bytes,
            tx_bytes: previous_month_bytes.tx_bytes,
            total_bytes: previous_month_bytes.total(),
            avg_rate_bps: avg_rate_bps(previous_month_bytes.total(), elapsed),
        })
    } else {
        None
    };
    let all_time = all_time_since.map(|since| AllTimeStatus {
        since: since.to_string(),
        rx_bytes: all_time_bytes.rx_bytes,
        tx_bytes: all_time_bytes.tx_bytes,
        total_bytes: all_time_bytes.total(),
    });

    Ok(StatusReport {
        schema_version: REPORT_SCHEMA_VERSION,
        interface: label.to_string(),
        timezone: config.general.timezone.clone(),
        updated_at,
        missing,
        today: DayStatus {
            date: today.to_string(),
            rx_bytes: today_bytes.rx_bytes,
            tx_bytes: today_bytes.tx_bytes,
            total_bytes: today_bytes.total(),
            avg_rate_bps: today_avg_rate_bps,
            estimated_bytes: today_est,
        },
        month: MonthStatus {
            month: period_label,
            day_of_month,
            days_in_month,
            rx_bytes: month_bytes.rx_bytes,
            tx_bytes: month_bytes.tx_bytes,
            total_bytes: month_bytes.total(),
            daily_avg_bytes,
            avg_rate_bps: month_avg_rate_bps,
            estimated_bytes: month_est,
        },
        yesterday,
        previous_month,
        all_time,
        anomalies,
        stale,
        stale_age_seconds,
        quota,
        services,
        unattributed,
        collect_health,
    })
}

#[cfg(test)]
pub fn build_history(
    config: &Config,
    requested_iface: Option<&str>,
    granularity: HistoryGranularity,
    limit: u32,
    now_ts: Timestamp,
    store: &LedgerStore,
    by_service: bool,
) -> Result<HistoryReport, ReportError> {
    build_history_with_query(
        config,
        requested_iface,
        HistoryQuery {
            granularity,
            limit,
            begin: None,
            end: None,
            top: None,
            by_service,
        },
        now_ts,
        store,
    )
}

struct HistoryWindowSnapshot {
    today: Date,
    window_start: Option<String>,
    window_end: Option<String>,
    snapshot: crate::ledger::RangeSnapshot,
    has_range_or_top: bool,
}

fn load_history_snapshot(
    config: &Config,
    query: HistoryQuery,
    now_ts: Timestamp,
    store: &LedgerStore,
) -> Result<HistoryWindowSnapshot, ReportError> {
    let tz = config.timezone();
    let today = now_ts.to_zoned_datetime(tz).date();
    let has_range_or_top = query.begin.is_some() || query.end.is_some() || query.top.is_some();

    if has_range_or_top {
        if query.granularity != HistoryGranularity::Daily {
            return Err(ReportError::new(
                "--begin, --end, and --top are only supported for daily history",
            ));
        }
        if let Some(top) = query.top {
            if top == 0 || top > MAX_HISTORY_DAYS {
                return Err(ReportError::new(format!(
                    "--top must be between 1 and {MAX_HISTORY_DAYS}"
                )));
            }
        }
        if let (Some(begin), Some(end)) = (query.begin, query.end) {
            if begin > end {
                return Err(ReportError::new(format!(
                    "--begin ({begin}) cannot be later than --end ({end})"
                )));
            }
        }
        if query.end.is_none() {
            if let Some(begin) = query.begin {
                if begin > today {
                    return Err(ReportError::new(format!(
                        "--begin ({begin}) cannot be later than today ({today})"
                    )));
                }
            }
        }

        let effective_end = query.end.unwrap_or(today);
        let snapshot = match query.begin {
            Some(begin) => store.read_range_with_state(begin, effective_end)?,
            None => match store.earliest_stored_year()? {
                Some(earliest_year) if earliest_year <= effective_end.year() => {
                    let start = Date::new(earliest_year, 1, 1).map_err(|err| {
                        ReportError::new(format!("invalid earliest year {earliest_year}: {err}"))
                    })?;
                    store.read_range_with_state(start, effective_end)?
                }
                _ => store.read_range_with_state(effective_end, effective_end)?,
            },
        };
        let (window_start, window_end) = match (query.begin, query.end) {
            (Some(begin), Some(end)) => (Some(begin.to_string()), Some(end.to_string())),
            (Some(begin), None) => (Some(begin.to_string()), Some(effective_end.to_string())),
            (None, Some(end)) => (None, Some(end.to_string())),
            (None, None) => (None, None),
        };
        Ok(HistoryWindowSnapshot {
            today,
            window_start,
            window_end,
            snapshot,
            has_range_or_top: true,
        })
    } else {
        match query.granularity {
            HistoryGranularity::Daily => {
                if query.limit == 0 || query.limit > MAX_HISTORY_DAYS {
                    return Err(ReportError::new(format!(
                        "--days must be between 1 and {MAX_HISTORY_DAYS}"
                    )));
                }
                let span = (i64::from(query.limit) - 1).days();
                let start = today
                    .checked_sub(span)
                    .map_err(|err| ReportError::new(format!("invalid day window: {err}")))?;
                let snapshot = store.read_range_with_state(start, today)?;
                Ok(HistoryWindowSnapshot {
                    today,
                    window_start: Some(start.to_string()),
                    window_end: Some(today.to_string()),
                    snapshot,
                    has_range_or_top: false,
                })
            }
            HistoryGranularity::Weekly => {
                if query.limit == 0 || query.limit > MAX_HISTORY_WEEKS {
                    return Err(ReportError::new(format!(
                        "--weeks must be between 1 and {MAX_HISTORY_WEEKS}"
                    )));
                }
                let current_week_monday = iso_week_monday(today)?;
                let span = ((i64::from(query.limit) - 1) * 7).days();
                let start = current_week_monday
                    .checked_sub(span)
                    .map_err(|err| ReportError::new(format!("invalid week window: {err}")))?;
                let snapshot = store.read_range_with_state(start, today)?;
                let start_iso = start.iso_week_date();
                let today_iso = today.iso_week_date();
                Ok(HistoryWindowSnapshot {
                    today,
                    window_start: Some(format_iso_week(start_iso.year(), start_iso.week())),
                    window_end: Some(format_iso_week(today_iso.year(), today_iso.week())),
                    snapshot,
                    has_range_or_top: false,
                })
            }
            HistoryGranularity::Monthly => {
                if query.limit == 0 || query.limit > MAX_HISTORY_MONTHS {
                    return Err(ReportError::new(format!(
                        "--months must be between 1 and {MAX_HISTORY_MONTHS}"
                    )));
                }
                let reset_day = config.cycle.reset_day;
                let current_period = cycle_period_for_date(today, reset_day)?;
                let start = subtract_months_preserving_day(current_period.start, query.limit - 1)?;
                let snapshot = store.read_range_with_state(start, today)?;
                let (window_start, window_end) = if reset_day == 1 {
                    (
                        Some(format!("{:04}-{:02}", start.year(), start.month())),
                        Some(format!("{:04}-{:02}", today.year(), today.month())),
                    )
                } else {
                    (
                        Some(start.to_string()),
                        Some(current_period.end.to_string()),
                    )
                };
                Ok(HistoryWindowSnapshot {
                    today,
                    window_start,
                    window_end,
                    snapshot,
                    has_range_or_top: false,
                })
            }
            HistoryGranularity::Yearly => {
                if query.limit == 0 || query.limit > MAX_HISTORY_YEARS {
                    return Err(ReportError::new(format!(
                        "--years must be between 1 and {MAX_HISTORY_YEARS}"
                    )));
                }
                let back_years = i16::try_from(query.limit - 1)
                    .map_err(|_| ReportError::new("invalid year window"))?;
                let start_year = today
                    .year()
                    .checked_sub(back_years)
                    .ok_or_else(|| ReportError::new("invalid year window"))?;
                let start = Date::new(start_year, 1, 1)
                    .map_err(|err| ReportError::new(format!("invalid year window: {err}")))?;
                let snapshot = store.read_range_with_state(start, today)?;
                Ok(HistoryWindowSnapshot {
                    today,
                    window_start: Some(format!("{start_year:04}")),
                    window_end: Some(format!("{:04}", today.year())),
                    snapshot,
                    has_range_or_top: false,
                })
            }
        }
    }
}

struct HistoryRateContext<'a> {
    today: Date,
    obs_ts: Option<Timestamp>,
    tz: &'a TimeZone,
}

struct BuiltHistoryRows {
    rows: Vec<HistoryRow>,
    total: ByteCount,
    avg_rate_bps: Option<f64>,
    report_limit: u32,
}

fn build_history_rows(
    days: &BTreeMap<Date, crate::ledger::DayBucket>,
    ifaces: &[&str],
    configured: &[String],
    query: HistoryQuery,
    reset_day: u8,
    has_range_or_top: bool,
    rate_ctx: &HistoryRateContext<'_>,
) -> Result<BuiltHistoryRows, ReportError> {
    let (rows_with_secs, report_limit) = if has_range_or_top {
        let mut out = collect_daily_rows(days, ifaces, configured, query.by_service, rate_ctx)?;
        if let Some(top) = query.top {
            out.sort_by(|(a, _), (b, _)| {
                b.total_bytes
                    .cmp(&a.total_bytes)
                    .then_with(|| b.period.cmp(&a.period))
            });
            out.truncate(top as usize);
        }
        let report_limit = query
            .top
            .unwrap_or_else(|| u32::try_from(out.len()).unwrap_or(u32::MAX));
        (out, report_limit)
    } else {
        let out = match query.granularity {
            HistoryGranularity::Daily => {
                collect_daily_rows(days, ifaces, configured, query.by_service, rate_ctx)?
            }
            HistoryGranularity::Weekly => {
                collect_weekly_rows(days, ifaces, configured, query.by_service, rate_ctx)?
            }
            HistoryGranularity::Monthly => collect_monthly_rows(
                days,
                ifaces,
                configured,
                reset_day,
                query.by_service,
                rate_ctx,
            )?,
            HistoryGranularity::Yearly => {
                collect_yearly_rows(days, ifaces, configured, query.by_service, rate_ctx)?
            }
        };
        (out, query.limit)
    };

    let mut total_traffic = TrafficBytes::ZERO;
    let mut rate_bytes: u64 = 0;
    let mut total_elapsed_secs: u64 = 0;
    let mut rows = Vec::with_capacity(rows_with_secs.len());
    for (row, elapsed_secs) in rows_with_secs {
        total_traffic.add_assign(TrafficBytes::new(row.rx_bytes, row.tx_bytes));
        if let Some(secs) = elapsed_secs {
            rate_bytes = rate_bytes.saturating_add(row.total_bytes);
            total_elapsed_secs = total_elapsed_secs.saturating_add(secs);
        }
        rows.push(row);
    }
    let total = ByteCount::from_traffic(total_traffic);
    let total_avg_rate_bps = avg_rate_bps(rate_bytes, Some(total_elapsed_secs));

    Ok(BuiltHistoryRows {
        rows,
        total,
        avg_rate_bps: total_avg_rate_bps,
        report_limit,
    })
}

fn latest_obs_ts(
    state: Option<&CurrentState>,
    ifaces: &[&str],
) -> Result<Option<Timestamp>, ReportError> {
    let Some(state) = state else {
        return Ok(None);
    };
    let mut obs_ts: Option<Timestamp> = None;
    for iface in ifaces {
        if let Some(c) = state.cursors.interfaces.get(*iface) {
            let ts = c.wall_time.parse::<Timestamp>().map_err(|err| {
                ReportError::new(format!("invalid cursor wall_time '{}': {err}", c.wall_time))
            })?;
            obs_ts = Some(match obs_ts {
                Some(prev) => prev.max(ts),
                None => ts,
            });
        }
    }
    Ok(obs_ts)
}

fn is_interface_missing(state: &CurrentState, iface: &str) -> bool {
    state.missing_interfaces.contains(iface)
        || state
            .cursors
            .interfaces
            .get(iface)
            .is_some_and(|c| c.missing)
}

fn any_interface_missing(state: Option<&CurrentState>, ifaces: &[&str]) -> bool {
    match state {
        Some(state) => ifaces
            .iter()
            .any(|iface| is_interface_missing(state, iface)),
        None => false,
    }
}

fn compute_history_estimate(
    rows: &[HistoryRow],
    query: HistoryQuery,
    reset_day: u8,
    rate_ctx: &HistoryRateContext<'_>,
) -> Result<Option<HistoryEstimate>, ReportError> {
    if query.end.is_some() || query.top.is_some() {
        return Ok(None);
    }

    let today = rate_ctx.today;
    let current_label = match query.granularity {
        HistoryGranularity::Daily => today.to_string(),
        HistoryGranularity::Weekly => {
            let iso = today.iso_week_date();
            format_iso_week(iso.year(), iso.week())
        }
        HistoryGranularity::Monthly => cycle_period_for_date(today, reset_day)?.label(reset_day),
        HistoryGranularity::Yearly => format!("{:04}", today.year()),
    };

    let Some(current_row) = rows.iter().find(|row| row.period == current_label) else {
        return Ok(None);
    };

    let elapsed_pair = match query.granularity {
        HistoryGranularity::Daily => day_elapsed_secs(today, rate_ctx.obs_ts, rate_ctx.tz)?,
        HistoryGranularity::Weekly => week_elapsed_secs(today, rate_ctx.obs_ts, rate_ctx.tz)?,
        HistoryGranularity::Monthly => {
            let period = cycle_period_for_date(today, reset_day)?;
            month_elapsed_secs(period, rate_ctx.obs_ts, rate_ctx.tz)?
        }
        HistoryGranularity::Yearly => year_elapsed_secs(today, rate_ctx.obs_ts, rate_ctx.tz)?,
    };

    let Some((elapsed_secs, period_secs)) = elapsed_pair else {
        return Ok(None);
    };
    let Some(est_rx) = linear_estimate(current_row.rx_bytes, elapsed_secs, period_secs) else {
        return Ok(None);
    };
    let Some(est_tx) = linear_estimate(current_row.tx_bytes, elapsed_secs, period_secs) else {
        return Ok(None);
    };
    Ok(Some(HistoryEstimate::from_traffic(
        current_label,
        TrafficBytes::new(est_rx, est_tx),
    )))
}

pub fn build_history_with_query(
    config: &Config,
    requested_iface: Option<&str>,
    query: HistoryQuery,
    now_ts: Timestamp,
    store: &LedgerStore,
) -> Result<HistoryReport, ReportError> {
    let by_service = query.by_service;
    if by_service && !config.services.enabled {
        return Err(ReportError::new(
            "service attribution is disabled (set [services] enabled = true in config to enable it)",
        ));
    }
    let selection = resolve_interfaces(config, requested_iface)?;
    if by_service && !selection.is_single_primary(config) {
        return Err(ReportError::new(format!(
            "service reconciliation is only available for the primary interface '{}'",
            config.primary_interface().name
        )));
    }

    let tz = config.timezone();
    let loaded = load_history_snapshot(config, query, now_ts, store)?;
    let state = loaded.snapshot.state.as_ref();
    let obs_ts = latest_obs_ts(state, &selection.interfaces)?;
    let rate_ctx = HistoryRateContext {
        today: loaded.today,
        obs_ts,
        tz: &tz,
    };
    let configured = config.services.units.as_slice();
    let built = build_history_rows(
        &loaded.snapshot.days,
        &selection.interfaces,
        configured,
        query,
        config.cycle.reset_day,
        loaded.has_range_or_top,
        &rate_ctx,
    )?;

    let estimated =
        compute_history_estimate(&built.rows, query, config.cycle.reset_day, &rate_ctx)?;
    let updated_at = state.and_then(|s| s.updated_at.clone());
    let missing = any_interface_missing(state, &selection.interfaces);
    let (stale, stale_age_seconds) = compute_staleness(updated_at.as_deref(), now_ts)?;

    let collect_health = if by_service {
        health_surface(&config.general.data_dir, config.services.enabled)
    } else {
        None
    };

    Ok(HistoryReport {
        schema_version: REPORT_SCHEMA_VERSION,
        interface: selection.label,
        timezone: config.general.timezone.clone(),
        updated_at,
        missing,
        granularity: query.granularity,
        limit: built.report_limit,
        window_start: loaded.window_start,
        window_end: loaded.window_end,
        total: built.total,
        avg_rate_bps: built.avg_rate_bps,
        estimated,
        begin: query.begin.map(|d| d.to_string()),
        end: query.end.map(|d| d.to_string()),
        top: query.top,
        rows: built.rows,
        stale,
        stale_age_seconds,
        collect_health,
    })
}

pub fn build_all_history_with_query(
    config: &Config,
    query: HistoryQuery,
    now_ts: Timestamp,
    store: &LedgerStore,
) -> Result<AllHistoryReport, ReportError> {
    if query.by_service {
        return Err(ReportError::new(
            "'--all' and '--by-service' cannot be used together",
        ));
    }

    let tz = config.timezone();
    let loaded = load_history_snapshot(config, query, now_ts, store)?;
    let state = loaded.snapshot.state.as_ref();
    let updated_at = state.and_then(|s| s.updated_at.clone());
    let (stale, stale_age_seconds) = compute_staleness(updated_at.as_deref(), now_ts)?;

    let mut interfaces = Vec::with_capacity(config.interfaces.len());
    for iface in &config.interfaces {
        let single = [iface.name.as_str()];
        let obs_ts = latest_obs_ts(state, &single)?;
        let rate_ctx = HistoryRateContext {
            today: loaded.today,
            obs_ts,
            tz: &tz,
        };
        let built = build_history_rows(
            &loaded.snapshot.days,
            &single,
            &[],
            query,
            config.cycle.reset_day,
            loaded.has_range_or_top,
            &rate_ctx,
        )?;
        let estimated =
            compute_history_estimate(&built.rows, query, config.cycle.reset_day, &rate_ctx)?;
        interfaces.push(AllHistoryEntry {
            interface: iface.name.clone(),
            primary: iface.primary,
            missing: any_interface_missing(state, &single),
            limit: built.report_limit,
            total: built.total,
            avg_rate_bps: built.avg_rate_bps,
            estimated,
            rows: built.rows,
        });
    }

    Ok(AllHistoryReport {
        schema_version: REPORT_SCHEMA_VERSION,
        timezone: config.general.timezone.clone(),
        updated_at,
        granularity: query.granularity,
        window_start: loaded.window_start,
        window_end: loaded.window_end,
        begin: query.begin.map(|d| d.to_string()),
        end: query.end.map(|d| d.to_string()),
        top: query.top,
        stale,
        stale_age_seconds,
        interfaces,
    })
}

fn collect_daily_rows(
    days: &BTreeMap<Date, crate::ledger::DayBucket>,
    ifaces: &[&str],
    configured: &[String],
    by_service: bool,
    rate_ctx: &HistoryRateContext<'_>,
) -> Result<Vec<(HistoryRow, Option<u64>)>, ReportError> {
    let mut out = Vec::new();
    for (date, bucket) in days {
        let mut sum = TrafficBytes::ZERO;
        let mut found = false;
        for iface in ifaces {
            if let Some(bytes) = bucket.interfaces.get(*iface) {
                sum.add_assign(*bytes);
                found = true;
            }
        }
        let iface_bytes = if found { Some(sum) } else { None };
        let tomorrow = date
            .tomorrow()
            .map_err(|err| ReportError::new(format!("date overflow after {date}: {err}")))?;
        let elapsed_secs = date_range_elapsed_secs(
            *date,
            tomorrow,
            rate_ctx.today,
            rate_ctx.obs_ts,
            rate_ctx.tz,
        )?;
        let breakdown = if by_service {
            history_breakdown(
                configured,
                iface_bytes.unwrap_or(TrafficBytes::ZERO),
                &bucket.services,
                elapsed_secs,
            )?
        } else {
            None
        };
        if iface_bytes.is_none() && breakdown.is_none() {
            continue;
        }
        let bytes = iface_bytes.unwrap_or(TrafficBytes::ZERO);
        out.push((
            history_row(date.to_string(), bytes, elapsed_secs, breakdown),
            elapsed_secs,
        ));
    }
    Ok(out)
}

fn format_iso_week(year: i16, week: i8) -> String {
    format!("{year:04}-W{week:02}")
}

fn iso_week_monday(date: Date) -> Result<Date, ReportError> {
    let monday_offset = i64::from(date.weekday().to_monday_zero_offset());
    date.checked_sub(monday_offset.days())
        .map_err(|err| ReportError::new(format!("invalid week start for {date}: {err}")))
}

fn collect_grouped_rows<K, KeyFn, MetaFn>(
    days: &BTreeMap<Date, crate::ledger::DayBucket>,
    ifaces: &[&str],
    configured: &[String],
    by_service: bool,
    rate_ctx: &HistoryRateContext<'_>,
    mut key_fn: KeyFn,
    mut meta_fn: MetaFn,
) -> Result<Vec<(HistoryRow, Option<u64>)>, ReportError>
where
    K: Ord + Copy,
    KeyFn: FnMut(Date) -> Result<K, ReportError>,
    MetaFn: FnMut(K) -> Result<(String, Date, Date), ReportError>,
{
    let mut by_group: BTreeMap<K, TrafficBytes> = BTreeMap::new();
    let mut by_group_services: BTreeMap<K, BTreeMap<String, TrafficBytes>> = BTreeMap::new();
    for (date, bucket) in days {
        let key = key_fn(*date)?;
        for iface in ifaces {
            if let Some(bytes) = bucket.interfaces.get(*iface) {
                by_group.entry(key).or_default().add_assign(*bytes);
            }
        }
        if by_service && !bucket.services.is_empty() {
            add_service_map(by_group_services.entry(key).or_default(), &bucket.services);
        }
    }
    let mut keys: BTreeSet<K> = by_group.keys().copied().collect();
    if by_service {
        keys.extend(by_group_services.keys().copied());
    }
    let empty_services = BTreeMap::new();
    keys.into_iter()
        .map(|key| {
            let bytes = by_group.get(&key).copied().unwrap_or_default();
            let services = by_group_services.get(&key);
            let (label, start_date, next_start_date) = meta_fn(key)?;
            let elapsed_secs = date_range_elapsed_secs(
                start_date,
                next_start_date,
                rate_ctx.today,
                rate_ctx.obs_ts,
                rate_ctx.tz,
            )?;
            let breakdown = if by_service {
                history_breakdown(
                    configured,
                    bytes,
                    services.unwrap_or(&empty_services),
                    elapsed_secs,
                )?
            } else {
                None
            };
            if !by_group.contains_key(&key) && breakdown.is_none() {
                return Ok(None);
            }
            Ok(Some((
                history_row(label, bytes, elapsed_secs, breakdown),
                elapsed_secs,
            )))
        })
        .collect::<Result<Vec<_>, ReportError>>()
        .map(|rows| rows.into_iter().flatten().collect())
}

fn collect_weekly_rows(
    days: &BTreeMap<Date, crate::ledger::DayBucket>,
    ifaces: &[&str],
    configured: &[String],
    by_service: bool,
    rate_ctx: &HistoryRateContext<'_>,
) -> Result<Vec<(HistoryRow, Option<u64>)>, ReportError> {
    collect_grouped_rows(
        days,
        ifaces,
        configured,
        by_service,
        rate_ctx,
        iso_week_monday,
        |monday| {
            let iso = monday.iso_week_date();
            let next_monday = monday
                .checked_add(7.days())
                .map_err(|err| ReportError::new(format!("invalid week end for {monday}: {err}")))?;
            Ok((format_iso_week(iso.year(), iso.week()), monday, next_monday))
        },
    )
}

fn collect_monthly_rows(
    days: &BTreeMap<Date, crate::ledger::DayBucket>,
    ifaces: &[&str],
    configured: &[String],
    reset_day: u8,
    by_service: bool,
    rate_ctx: &HistoryRateContext<'_>,
) -> Result<Vec<(HistoryRow, Option<u64>)>, ReportError> {
    collect_grouped_rows(
        days,
        ifaces,
        configured,
        by_service,
        rate_ctx,
        |date| cycle_period_for_date(date, reset_day),
        |period| Ok((period.label(reset_day), period.start, period.next_start)),
    )
}

fn collect_yearly_rows(
    days: &BTreeMap<Date, crate::ledger::DayBucket>,
    ifaces: &[&str],
    configured: &[String],
    by_service: bool,
    rate_ctx: &HistoryRateContext<'_>,
) -> Result<Vec<(HistoryRow, Option<u64>)>, ReportError> {
    collect_grouped_rows(
        days,
        ifaces,
        configured,
        by_service,
        rate_ctx,
        |date| Ok(date.year()),
        |year| {
            let start = Date::new(year, 1, 1)
                .map_err(|err| ReportError::new(format!("invalid year start {year}: {err}")))?;
            let next_year = year
                .checked_add(1)
                .ok_or_else(|| ReportError::new(format!("year overflow after {year}")))?;
            let next_start = Date::new(next_year, 1, 1).map_err(|err| {
                ReportError::new(format!("invalid next year start {next_year}: {err}"))
            })?;
            Ok((format!("{year:04}"), start, next_start))
        },
    )
}

fn is_primary_view(config: &Config, ifaces: &[&str]) -> bool {
    ifaces.len() == 1 && ifaces[0] == config.primary_interface().name
}

fn service_view(config: &Config, ifaces: &[&str]) -> bool {
    config.services.enabled && is_primary_view(config, ifaces)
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
    elapsed_secs: Option<u64>,
) -> Result<Option<HistoryBreakdown>, ReportError> {
    let Some(unattributed) = reconcile(primary, services)? else {
        return Ok(None);
    };
    let rows = ordered_units(configured, services)
        .into_iter()
        .map(|unit| {
            let bytes = services.get(&unit).copied().unwrap_or_default();
            let total_bytes = bytes.total();
            HistoryServiceRow {
                unit,
                rx_bytes: bytes.rx_bytes,
                tx_bytes: bytes.tx_bytes,
                total_bytes,
                avg_rate_bps: avg_rate_bps(total_bytes, elapsed_secs),
            }
        })
        .collect();
    Ok(Some(HistoryBreakdown { rows, unattributed }))
}

fn history_row(
    period: String,
    bytes: TrafficBytes,
    elapsed_secs: Option<u64>,
    breakdown: Option<HistoryBreakdown>,
) -> HistoryRow {
    let (services, unattributed) = match breakdown {
        Some(breakdown) => (Some(breakdown.rows), Some(breakdown.unattributed)),
        None => (None, None),
    };
    let total_bytes = bytes.total();
    HistoryRow {
        period,
        rx_bytes: bytes.rx_bytes,
        tx_bytes: bytes.tx_bytes,
        total_bytes,
        avg_rate_bps: avg_rate_bps(total_bytes, elapsed_secs),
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

fn compute_staleness(
    updated_at: Option<&str>,
    now_ts: Timestamp,
) -> Result<(bool, Option<u64>), ReportError> {
    let Some(updated_at) = updated_at else {
        return Ok((false, None));
    };
    let updated_ts = updated_at
        .parse::<Timestamp>()
        .map_err(|err| ReportError::new(format!("invalid updated_at '{updated_at}': {err}")))?;
    let elapsed_secs = now_ts.as_second().saturating_sub(updated_ts.as_second());
    let age_secs = u64::try_from(elapsed_secs.max(0)).unwrap_or(0);
    if age_secs > STALE_THRESHOLD_SECS {
        Ok((true, Some(age_secs)))
    } else {
        Ok((false, None))
    }
}

const SERVICES_RESTART_HINT: &str =
    "services enabled in config; run 'systemctl restart netledger.service'";
const SERVICES_DISABLE_RESTART_HINT: &str =
    "services disabled in config; run 'systemctl restart netledger.service'";

fn disable_drift_reason(reason: &str) -> String {
    let trimmed = reason.trim();
    if trimmed.is_empty() {
        SERVICES_DISABLE_RESTART_HINT.to_string()
    } else {
        format!("{SERVICES_DISABLE_RESTART_HINT}; {trimmed}")
    }
}

fn health_surface(data_dir: &Path, services_enabled: bool) -> Option<HealthSurface> {
    if !collect::health_path(data_dir).exists() {
        return None;
    }
    match collect::read_health(data_dir) {
        Ok(health) => match health.bpf {
            BpfHealth::Ok => {
                if !services_enabled {
                    Some(HealthSurface {
                        bpf: "ok".to_string(),
                        reason: disable_drift_reason(&health.reason),
                    })
                } else if health.reason.trim().is_empty() {
                    None
                } else {
                    Some(HealthSurface {
                        bpf: "ok".to_string(),
                        reason: health.reason,
                    })
                }
            }
            BpfHealth::Degraded => Some(HealthSurface {
                bpf: "degraded".to_string(),
                reason: if services_enabled {
                    health.reason
                } else {
                    disable_drift_reason(&health.reason)
                },
            }),
            BpfHealth::Off => {
                if services_enabled {
                    Some(HealthSurface {
                        bpf: "off".to_string(),
                        reason: SERVICES_RESTART_HINT.to_string(),
                    })
                } else {
                    None
                }
            }
        },
        Err(err) => Some(HealthSurface {
            bpf: "unreadable".to_string(),
            reason: err.to_string(),
        }),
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

fn avg_rate_bps(total_bytes: u64, elapsed_secs: Option<u64>) -> Option<f64> {
    let elapsed = elapsed_secs.filter(|&secs| secs > 0)?;
    Some((total_bytes as f64) / (elapsed as f64))
}

fn date_range_timestamps(
    start_date: Date,
    next_start_date: Date,
    tz: &TimeZone,
) -> Result<(Timestamp, Timestamp), ReportError> {
    let start = start_date
        .to_zoned_datetime(tz.clone())
        .map_err(|err| ReportError::new(format!("failed to resolve start of {start_date}: {err}")))?
        .timestamp();
    let end = next_start_date
        .to_zoned_datetime(tz.clone())
        .map_err(|err| {
            ReportError::new(format!(
                "failed to resolve start of {next_start_date}: {err}"
            ))
        })?
        .timestamp();
    Ok((start, end))
}

fn date_range_elapsed_secs(
    start_date: Date,
    next_start_date: Date,
    today: Date,
    obs_ts: Option<Timestamp>,
    tz: &TimeZone,
) -> Result<Option<u64>, ReportError> {
    let (start, end) = date_range_timestamps(start_date, next_start_date, tz)?;
    if today < start_date {
        return Ok(None);
    }
    if today < next_start_date {
        return Ok(period_elapsed_secs(start, end, obs_ts)
            .map(|(elapsed, _)| elapsed)
            .filter(|&secs| secs > 0));
    }
    let total = u64::try_from((end.as_second() - start.as_second()).max(1)).unwrap_or(1);
    Ok(Some(total))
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
    let tomorrow = today
        .tomorrow()
        .map_err(|err| ReportError::new(format!("date overflow after {today}: {err}")))?;
    let (start, end) = date_range_timestamps(today, tomorrow, tz)?;
    Ok(period_elapsed_secs(start, end, obs_ts))
}

fn week_elapsed_secs(
    today: Date,
    obs_ts: Option<Timestamp>,
    tz: &TimeZone,
) -> Result<Option<(u64, u64)>, ReportError> {
    let week_start = iso_week_monday(today)?;
    let next_week_start = week_start
        .checked_add(7.days())
        .map_err(|err| ReportError::new(format!("date overflow after {week_start}: {err}")))?;
    let (start, end) = date_range_timestamps(week_start, next_week_start, tz)?;
    Ok(period_elapsed_secs(start, end, obs_ts))
}

fn year_elapsed_secs(
    today: Date,
    obs_ts: Option<Timestamp>,
    tz: &TimeZone,
) -> Result<Option<(u64, u64)>, ReportError> {
    let year = today.year();
    let year_start = Date::new(year, 1, 1)
        .map_err(|err| ReportError::new(format!("invalid year start {year}: {err}")))?;
    let next_year = year
        .checked_add(1)
        .ok_or_else(|| ReportError::new(format!("year overflow after {year}")))?;
    let next_year_start = Date::new(next_year, 1, 1)
        .map_err(|err| ReportError::new(format!("invalid next year start {next_year}: {err}")))?;
    let (start, end) = date_range_timestamps(year_start, next_year_start, tz)?;
    Ok(period_elapsed_secs(start, end, obs_ts))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct CyclePeriod {
    start: Date,
    end: Date,
    next_start: Date,
}

impl CyclePeriod {
    fn label(self, reset_day: u8) -> String {
        if reset_day == 1 {
            format!("{:04}-{:02}", self.start.year(), self.start.month())
        } else {
            format!("{}..{}", self.start, self.end)
        }
    }

    fn day_of_period(self, date: Date) -> Result<i8, ReportError> {
        let span = self
            .start
            .until(date)
            .map_err(|err| ReportError::new(format!("invalid billing day offset: {err}")))?;
        let day = span
            .get_days()
            .checked_add(1)
            .ok_or_else(|| ReportError::new("billing day offset overflow"))?;
        i8::try_from(day)
            .map_err(|_| ReportError::new(format!("billing day offset {day} out of range")))
    }

    fn days_in_period(self) -> Result<i8, ReportError> {
        let span = self
            .start
            .until(self.next_start)
            .map_err(|err| ReportError::new(format!("invalid billing period span: {err}")))?;
        let days = span.get_days();
        i8::try_from(days)
            .map_err(|_| ReportError::new(format!("billing period length {days} out of range")))
    }
}

fn cycle_period_for_date(date: Date, reset_day: u8) -> Result<CyclePeriod, ReportError> {
    let reset_day_i8 = i8::try_from(reset_day)
        .map_err(|_| ReportError::new(format!("invalid billing reset_day {reset_day}")))?;
    let (start, next_start) = if date.day() >= reset_day_i8 {
        let start = Date::new(date.year(), date.month(), reset_day_i8)
            .map_err(|err| ReportError::new(format!("invalid billing period start: {err}")))?;
        let next_start = if date.month() == 12 {
            Date::new(date.year() + 1, 1, reset_day_i8)
        } else {
            Date::new(date.year(), date.month() + 1, reset_day_i8)
        }
        .map_err(|err| ReportError::new(format!("invalid next billing period start: {err}")))?;
        (start, next_start)
    } else {
        let start = if date.month() == 1 {
            Date::new(date.year() - 1, 12, reset_day_i8)
        } else {
            Date::new(date.year(), date.month() - 1, reset_day_i8)
        }
        .map_err(|err| ReportError::new(format!("invalid billing period start: {err}")))?;
        let next_start = Date::new(date.year(), date.month(), reset_day_i8)
            .map_err(|err| ReportError::new(format!("invalid next billing period start: {err}")))?;
        (start, next_start)
    };
    let end = next_start
        .yesterday()
        .map_err(|err| ReportError::new(format!("invalid billing period end: {err}")))?;
    Ok(CyclePeriod {
        start,
        end,
        next_start,
    })
}

fn percent_of(value: u64, limit: u64) -> f64 {
    if limit == 0 {
        return 0.0;
    }
    (value as f64) * 100.0 / (limit as f64)
}

fn evaluate_quota_level(used_bytes: u64, limit_bytes: u64, warn_percent: u8) -> QuotaLevel {
    if used_bytes >= limit_bytes {
        return QuotaLevel::Exceeded;
    }
    if u128::from(used_bytes) * 100 >= u128::from(limit_bytes) * u128::from(warn_percent) {
        return QuotaLevel::Warning;
    }
    QuotaLevel::Ok
}

fn build_quota_status(
    config: &Config,
    period_label: &str,
    used_bytes: u64,
    estimated_bytes: Option<u64>,
) -> Option<QuotaStatus> {
    let limit_gib = config.cycle.monthly_quota_gib?;
    let limit_bytes = config.cycle.monthly_quota_bytes()?;
    let warn_percent = config
        .cycle
        .warn_percent
        .unwrap_or(crate::config::DEFAULT_CYCLE_WARN_PERCENT);
    let used_percent = percent_of(used_bytes, limit_bytes);
    let state = evaluate_quota_level(used_bytes, limit_bytes, warn_percent);
    let estimated_percent = estimated_bytes.map(|est| percent_of(est, limit_bytes));
    let estimated_state =
        estimated_bytes.map(|est| evaluate_quota_level(est, limit_bytes, warn_percent));

    Some(QuotaStatus {
        period: period_label.to_string(),
        reset_day: config.cycle.reset_day,
        limit_gib,
        limit_bytes,
        warn_percent,
        used_bytes,
        used_percent,
        remaining_bytes: limit_bytes.saturating_sub(used_bytes),
        overage_bytes: used_bytes.saturating_sub(limit_bytes),
        state,
        estimated_bytes,
        estimated_percent,
        estimated_state,
    })
}

fn month_elapsed_secs(
    period: CyclePeriod,
    obs_ts: Option<Timestamp>,
    tz: &TimeZone,
) -> Result<Option<(u64, u64)>, ReportError> {
    let (start, end) = date_range_timestamps(period.start, period.next_start, tz)?;
    Ok(period_elapsed_secs(start, end, obs_ts))
}

fn linear_estimate(total_bytes: u64, elapsed_secs: u64, period_secs: u64) -> Option<u64> {
    if elapsed_secs == 0 {
        return None;
    }
    let projected = (u128::from(total_bytes) * u128::from(period_secs)) / u128::from(elapsed_secs);
    u64::try_from(projected.min(u128::from(u64::MAX))).ok()
}

fn subtract_months_preserving_day(anchor: Date, months_back: u32) -> Result<Date, ReportError> {
    let total_months = i32::from(anchor.year()) * 12 + i32::from(anchor.month() - 1);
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
    Date::new(year, month, anchor.day())
        .map_err(|err| ReportError::new(format!("invalid start month {year}-{month}: {err}")))
}

#[cfg(test)]
mod tests {
    use super::super::test_config;
    use super::*;
    use crate::ledger::{DayBucket, EntityCursor};
    use crate::source::EntityKey;
    use crate::test_support::temp_dir;
    use std::fs;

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
        assert!(
            (report.today.avg_rate_bps.unwrap() - (1_000.0 / 3_600.0)).abs() < 1e-9,
            "{:?}",
            report.today.avg_rate_bps
        );

        // Completed DST days (23h spring-forward and 25h fall-back) use exact timezone seconds.
        let dst_hist_dir = temp_dir("dst-history-rate");
        let dst_cfg = test_config(&dst_hist_dir, "America/New_York");
        let dst_store = LedgerStore::new(&dst_hist_dir);
        let lock = dst_store.lock_exclusive().unwrap();
        let mut b_spring = DayBucket::new(spring);
        b_spring.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(82_800 * 10, 0),
        );
        let mut b_fall = DayBucket::new(fall);
        b_fall.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(90_000 * 20, 0),
        );
        let mut dst_state = CurrentState::empty();
        dst_state.seq = 1;
        dst_state.updated_at = Some("2026-11-02T12:00:00Z".to_string());
        dst_store
            .commit(
                &lock,
                &BTreeMap::from([(spring, b_spring), (fall, b_fall)]),
                &dst_state,
            )
            .unwrap();
        drop(lock);
        let after_fall: Timestamp = "2026-11-02T12:00:00Z".parse().unwrap();
        let dst_hist = build_history_with_query(
            &dst_cfg,
            None,
            HistoryQuery {
                granularity: HistoryGranularity::Daily,
                limit: 365,
                begin: Some(spring),
                end: Some(fall),
                top: None,
                by_service: false,
            },
            after_fall,
            &dst_store,
        )
        .unwrap();
        assert_eq!(dst_hist.rows.len(), 2);
        // Spring-forward day has 23h = 82,800s -> 10 B/s
        assert!((dst_hist.rows[0].avg_rate_bps.unwrap() - 10.0).abs() < 1e-9);
        // Fall-back day has 25h = 90,000s -> 20 B/s
        assert!((dst_hist.rows[1].avg_rate_bps.unwrap() - 20.0).abs() < 1e-9);
        // Total spans 82,800 + 90,000 = 172,800s
        let expected_total_rate = (82_800.0 * 10.0 + 90_000.0 * 20.0) / 172_800.0;
        assert!((dst_hist.avg_rate_bps.unwrap() - expected_total_rate).abs() < 1e-9);
        let _ = fs::remove_dir_all(&dst_hist_dir);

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
    fn health_surface_infers_restart_hint_on_services_enabled_drift() {
        let dir = temp_dir("health-surface-drift");
        fs::create_dir_all(&dir).unwrap();

        collect::write_health(
            &dir,
            &collect::CollectHealth::new(
                BpfHealth::Off,
                "services disabled",
                "2026-12-04T12:00:00Z",
            ),
        )
        .unwrap();

        let drifted = health_surface(&dir, true).unwrap();
        assert_eq!(drifted.bpf, "off");
        assert!(
            drifted
                .reason
                .contains("systemctl restart netledger.service")
        );
        assert_eq!(drifted.reason, SERVICES_RESTART_HINT);

        assert!(health_surface(&dir, false).is_none());

        // BpfHealth::Ok and BpfHealth::Degraded are unchanged when services are enabled,
        // and surface a symmetric restart hint when services are disabled in config.
        collect::write_health(
            &dir,
            &collect::CollectHealth::new(BpfHealth::Ok, "", "2026-12-04T12:01:00Z"),
        )
        .unwrap();
        assert!(health_surface(&dir, true).is_none());
        let ok_disabled = health_surface(&dir, false).unwrap();
        assert_eq!(ok_disabled.bpf, "ok");
        assert!(
            ok_disabled
                .reason
                .contains("systemctl restart netledger.service")
        );
        assert_eq!(ok_disabled.reason, SERVICES_DISABLE_RESTART_HINT);

        collect::write_health(
            &dir,
            &collect::CollectHealth::new(
                BpfHealth::Ok,
                "cgroup map cap (256) exceeded (2 dropped): app.service",
                "2026-12-04T12:02:00Z",
            ),
        )
        .unwrap();
        let ok_warn = health_surface(&dir, true).unwrap();
        assert_eq!(ok_warn.bpf, "ok");
        assert_eq!(
            ok_warn.reason,
            "cgroup map cap (256) exceeded (2 dropped): app.service"
        );
        let ok_warn_disabled = health_surface(&dir, false).unwrap();
        assert_eq!(ok_warn_disabled.bpf, "ok");
        assert_eq!(
            ok_warn_disabled.reason,
            format!(
                "{SERVICES_DISABLE_RESTART_HINT}; cgroup map cap (256) exceeded (2 dropped): app.service"
            )
        );

        collect::write_health(
            &dir,
            &collect::CollectHealth::new(
                BpfHealth::Degraded,
                "attach failed: clsact",
                "2026-12-04T12:03:00Z",
            ),
        )
        .unwrap();
        let degraded = health_surface(&dir, true).unwrap();
        assert_eq!(degraded.bpf, "degraded");
        assert_eq!(degraded.reason, "attach failed: clsact");
        let degraded_disabled = health_surface(&dir, false).unwrap();
        assert_eq!(degraded_disabled.bpf, "degraded");
        assert_eq!(
            degraded_disabled.reason,
            format!("{SERVICES_DISABLE_RESTART_HINT}; attach failed: clsact")
        );

        collect::write_health(
            &dir,
            &collect::CollectHealth::new(BpfHealth::Degraded, "  ", "2026-12-04T12:04:00Z"),
        )
        .unwrap();
        let degraded_blank_disabled = health_surface(&dir, false).unwrap();
        assert_eq!(degraded_blank_disabled.bpf, "degraded");
        assert_eq!(
            degraded_blank_disabled.reason,
            SERVICES_DISABLE_RESTART_HINT
        );

        fs::write(collect::health_path(&dir), b"{").unwrap();
        let unreadable_disabled = health_surface(&dir, false).unwrap();
        assert_eq!(unreadable_disabled.bpf, "unreadable");

        fs::remove_file(collect::health_path(&dir)).unwrap();
        assert!(health_surface(&dir, false).is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn history_populates_updated_at_and_missing_across_single_merged_and_all_views() {
        let empty_dir = temp_dir("history-health-empty");
        let empty_cfg = test_config(&empty_dir, "UTC");
        let empty_store = LedgerStore::new(&empty_dir);
        let now: Timestamp = "2026-12-04T12:00:00Z".parse().unwrap();
        let default_query = HistoryQuery {
            granularity: HistoryGranularity::Daily,
            limit: DEFAULT_HISTORY_DAYS,
            begin: None,
            end: None,
            top: None,
            by_service: false,
        };

        let empty_single =
            build_history_with_query(&empty_cfg, None, default_query, now, &empty_store).unwrap();
        assert_eq!(empty_single.updated_at, None);
        assert!(!empty_single.missing);
        assert!(empty_single.rows.is_empty());

        let empty_all =
            build_all_history_with_query(&empty_cfg, default_query, now, &empty_store).unwrap();
        assert_eq!(empty_all.updated_at, None);
        assert_eq!(empty_all.interfaces.len(), 2);
        assert!(empty_all.interfaces.iter().all(|entry| !entry.missing));

        let dir = temp_dir("history-health-missing");
        let cfg = test_config(&dir, "UTC");
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();
        let today = Date::constant(2026, 12, 4);
        let mut active = DayBucket::new(today);
        active.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(1_024, 2_048),
        );
        let mut state = CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2026-12-04T12:00:00Z".to_string());
        state.active_day = Some(active);
        state.missing_interfaces.insert("wg0".to_string());
        store.commit(&lock, &BTreeMap::new(), &state).unwrap();
        drop(lock);

        let present_single =
            build_history_with_query(&cfg, Some("eth0"), default_query, now, &store).unwrap();
        assert_eq!(
            present_single.updated_at.as_deref(),
            Some("2026-12-04T12:00:00Z")
        );
        assert!(!present_single.missing);
        assert_eq!(present_single.rows.len(), 1);

        let empty_window = build_history_with_query(
            &cfg,
            Some("eth0"),
            HistoryQuery {
                granularity: HistoryGranularity::Daily,
                limit: DEFAULT_HISTORY_DAYS,
                begin: Some(Date::constant(2025, 1, 1)),
                end: Some(Date::constant(2025, 1, 7)),
                top: None,
                by_service: false,
            },
            now,
            &store,
        )
        .unwrap();
        assert_eq!(
            empty_window.updated_at.as_deref(),
            Some("2026-12-04T12:00:00Z")
        );
        assert!(!empty_window.missing);
        assert!(empty_window.rows.is_empty());

        let missing_no_rows =
            build_history_with_query(&cfg, Some("wg0"), default_query, now, &store).unwrap();
        assert_eq!(
            missing_no_rows.updated_at.as_deref(),
            Some("2026-12-04T12:00:00Z")
        );
        assert!(missing_no_rows.missing);
        assert!(missing_no_rows.rows.is_empty());

        let merged_missing =
            build_history_with_query(&cfg, Some("eth0+wg0"), default_query, now, &store).unwrap();
        assert_eq!(
            merged_missing.updated_at.as_deref(),
            Some("2026-12-04T12:00:00Z")
        );
        assert!(merged_missing.missing);
        assert_eq!(merged_missing.rows.len(), 1);

        let all_missing = build_all_history_with_query(&cfg, default_query, now, &store).unwrap();
        assert_eq!(
            all_missing.updated_at.as_deref(),
            Some("2026-12-04T12:00:00Z")
        );
        assert!(!all_missing.interfaces[0].missing);
        assert!(all_missing.interfaces[1].missing);

        // Cursor-only missing flag (without missing_interfaces set) is also detected.
        let lock = store.lock_exclusive().unwrap();
        let mut cursor_state = state;
        cursor_state.seq = 2;
        cursor_state.missing_interfaces.clear();
        cursor_state.active_day.as_mut().unwrap().add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(512, 256),
        );
        cursor_state.cursors.interfaces.insert(
            "wg0".to_string(),
            EntityCursor {
                boot_id: "b".to_string(),
                generation_id: 1,
                boot_time_ns: 1,
                wall_time: "2026-12-04T12:00:00Z".to_string(),
                rx_bytes: 512,
                tx_bytes: 256,
                missing: true,
            },
        );
        store
            .commit(&lock, &BTreeMap::new(), &cursor_state)
            .unwrap();
        drop(lock);

        let missing_with_rows =
            build_history_with_query(&cfg, Some("wg0"), default_query, now, &store).unwrap();
        assert!(missing_with_rows.missing);
        assert_eq!(missing_with_rows.rows.len(), 1);

        let all_cursor_missing =
            build_all_history_with_query(&cfg, default_query, now, &store).unwrap();
        assert!(!all_cursor_missing.interfaces[0].missing);
        assert!(all_cursor_missing.interfaces[1].missing);
        assert_eq!(all_cursor_missing.interfaces[1].rows.len(), 1);

        let _ = fs::remove_dir_all(&empty_dir);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn week_and_year_elapsed_secs_handle_dst_leap_years_and_boundaries() {
        let ny = TimeZone::get("America/New_York").unwrap();

        // Spring-forward week in 2026: Mon 2026-03-02 .. Mon 2026-03-09 (DST starts Sun Mar 8) -> 167h
        let spring_day = Date::constant(2026, 3, 8);
        let spring_obs: Timestamp = "2026-03-08T17:00:00Z".parse().unwrap(); // Sun 13:00 EDT (156h elapsed)
        let (elapsed, total) = week_elapsed_secs(spring_day, Some(spring_obs), &ny)
            .unwrap()
            .unwrap();
        assert_eq!(total, (7 * 24 - 1) * 3_600);
        assert_eq!(elapsed, (6 * 24 + 12) * 3_600);

        // Fall-back week in 2026: Mon 2026-10-26 .. Mon 2026-11-02 (DST ends Sun Nov 1) -> 169h
        let fall_day = Date::constant(2026, 11, 1);
        let fall_obs: Timestamp = "2026-11-01T17:00:00Z".parse().unwrap(); // Sun 12:00 EST (157h elapsed)
        let (elapsed, total) = week_elapsed_secs(fall_day, Some(fall_obs), &ny)
            .unwrap()
            .unwrap();
        assert_eq!(total, (7 * 24 + 1) * 3_600);
        assert_eq!(elapsed, (6 * 24 + 13) * 3_600);

        // Exact Monday 00:00 -> elapsed == 0; outside week -> None.
        let utc = TimeZone::UTC;
        let monday = Date::constant(2026, 12, 7);
        let mon_start: Timestamp = "2026-12-07T00:00:00Z".parse().unwrap();
        assert_eq!(
            week_elapsed_secs(monday, Some(mon_start), &utc).unwrap(),
            Some((0, 7 * 86_400))
        );
        let before_week: Timestamp = "2026-12-06T23:59:59Z".parse().unwrap();
        assert_eq!(
            week_elapsed_secs(monday, Some(before_week), &utc).unwrap(),
            None
        );
        let next_week: Timestamp = "2026-12-14T00:00:00Z".parse().unwrap();
        assert_eq!(
            week_elapsed_secs(monday, Some(next_week), &utc).unwrap(),
            None
        );

        // Non-leap year (2026 = 365 days) vs leap year (2024 = 366 days).
        let mid_2026 = Date::constant(2026, 7, 2);
        let obs_2026: Timestamp = "2026-07-02T12:00:00Z".parse().unwrap();
        let (elapsed_2026, total_2026) = year_elapsed_secs(mid_2026, Some(obs_2026), &utc)
            .unwrap()
            .unwrap();
        assert_eq!(total_2026, 365 * 86_400);
        assert_eq!(elapsed_2026, 182 * 86_400 + 12 * 3_600);

        let mid_2024 = Date::constant(2024, 7, 2);
        let obs_2024: Timestamp = "2024-07-02T00:00:00Z".parse().unwrap();
        let (elapsed_2024, total_2024) = year_elapsed_secs(mid_2024, Some(obs_2024), &utc)
            .unwrap()
            .unwrap();
        assert_eq!(total_2024, 366 * 86_400);
        assert_eq!(elapsed_2024, 183 * 86_400);

        // Exact Jan 1 00:00 -> elapsed == 0; previous/next year -> None.
        let jan1 = Date::constant(2026, 1, 1);
        let jan1_ts: Timestamp = "2026-01-01T00:00:00Z".parse().unwrap();
        assert_eq!(
            year_elapsed_secs(jan1, Some(jan1_ts), &utc).unwrap(),
            Some((0, 365 * 86_400))
        );
        let prev_year: Timestamp = "2025-12-31T23:59:59Z".parse().unwrap();
        assert_eq!(
            year_elapsed_secs(jan1, Some(prev_year), &utc).unwrap(),
            None
        );
        let next_year: Timestamp = "2027-01-01T00:00:00Z".parse().unwrap();
        assert_eq!(
            year_elapsed_secs(jan1, Some(next_year), &utc).unwrap(),
            None
        );
    }
}

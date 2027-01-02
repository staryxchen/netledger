use std::collections::BTreeMap;
use std::fmt::{Display, Write as _};
use std::path::Path;

use jiff::Timestamp;

use super::aggregate::{
    AllStatusReport, AllTimeStatus, DayStatus, HealthSurface, MonthStatus, QuotaLevel, QuotaStatus,
    ServiceStatusRow, StatusReport, UnattributedStatus,
};
use crate::collect;
use crate::config::Config;

const QUOTA_STATES: [(QuotaLevel, &str); 3] = [
    (QuotaLevel::Ok, "ok"),
    (QuotaLevel::Warning, "warning"),
    (QuotaLevel::Exceeded, "exceeded"),
];

const BPF_STATES: [&str; 5] = ["ok", "degraded", "off", "unreadable", "unknown"];

struct InterfaceMetrics<'a> {
    interface: &'a str,
    primary: bool,
    missing: bool,
    today: &'a DayStatus,
    month: &'a MonthStatus,
    all_time: Option<&'a AllTimeStatus>,
    quota: Option<&'a QuotaStatus>,
    services: Option<&'a [ServiceStatusRow]>,
    unattributed: Option<UnattributedStatus>,
    collect_health: Option<&'a HealthSurface>,
}

struct MetricsView<'a> {
    updated_at: Option<&'a str>,
    stale: bool,
    stale_age_seconds: Option<u64>,
    interfaces: Vec<InterfaceMetrics<'a>>,
}

impl StatusReport {
    pub fn render_prometheus(&self, config: &Config) -> String {
        let primary = self.interface == config.primary_interface().name;
        let view = MetricsView {
            updated_at: self.updated_at.as_deref(),
            stale: self.stale,
            stale_age_seconds: self.stale_age_seconds,
            interfaces: vec![InterfaceMetrics {
                interface: &self.interface,
                primary,
                missing: self.missing,
                today: &self.today,
                month: &self.month,
                all_time: self.all_time.as_ref(),
                quota: self.quota.as_ref(),
                services: self.services.as_deref(),
                unattributed: self.unattributed,
                collect_health: self.collect_health.as_ref(),
            }],
        };
        render_metrics_view(&view, config)
    }
}

impl AllStatusReport {
    pub fn render_prometheus(&self, config: &Config) -> String {
        let interfaces = self
            .interfaces
            .iter()
            .map(|entry| InterfaceMetrics {
                interface: &entry.interface,
                primary: entry.primary,
                missing: entry.missing,
                today: &entry.today,
                month: &entry.month,
                all_time: entry.all_time.as_ref(),
                quota: entry.quota.as_ref(),
                services: entry.services.as_deref(),
                unattributed: entry.unattributed,
                collect_health: entry.collect_health.as_ref(),
            })
            .collect();
        let view = MetricsView {
            updated_at: self.updated_at.as_deref(),
            stale: self.stale,
            stale_age_seconds: self.stale_age_seconds,
            interfaces,
        };
        render_metrics_view(&view, config)
    }
}

fn escape_label_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out
}

#[derive(Clone, Copy)]
enum MetricKind {
    Gauge,
    Counter,
}

impl MetricKind {
    fn as_str(self) -> &'static str {
        match self {
            Self::Gauge => "gauge",
            Self::Counter => "counter",
        }
    }
}

struct ConfiguredServiceMetrics {
    unit: String,
    today: Option<(u64, u64)>,
    month: Option<(u64, u64)>,
}

struct TrafficMetricSpec {
    rx_name: &'static str,
    rx_help: &'static str,
    tx_name: &'static str,
    tx_help: &'static str,
}

fn write_metric_header(out: &mut String, kind: MetricKind, name: &str, help: &str) {
    let _ = writeln!(out, "# HELP {name} {help}");
    let _ = writeln!(out, "# TYPE {name} {}", kind.as_str());
}

fn write_scalar_gauge<V: Display>(out: &mut String, name: &str, help: &str, value: V) {
    write_metric_header(out, MetricKind::Gauge, name, help);
    let _ = writeln!(out, "{name} {value}");
}

fn write_interface_metric_family<V, F>(
    out: &mut String,
    kind: MetricKind,
    name: &str,
    help: &str,
    interfaces: &[InterfaceMetrics<'_>],
    escaped_ifaces: &[String],
    value_fn: F,
) where
    V: Display,
    F: Fn(&InterfaceMetrics<'_>) -> V,
{
    write_metric_header(out, kind, name, help);
    for (entry, iface) in interfaces.iter().zip(escaped_ifaces) {
        let _ = writeln!(out, "{name}{{interface=\"{iface}\"}} {}", value_fn(entry));
    }
}

fn write_quota_gauge_family<V, F>(
    out: &mut String,
    name: &str,
    help: &str,
    quota_entries: &[(&str, &QuotaStatus)],
    value_fn: F,
) where
    V: Display,
    F: Fn(&QuotaStatus) -> V,
{
    write_metric_header(out, MetricKind::Gauge, name, help);
    for &(iface, quota) in quota_entries {
        let _ = writeln!(out, "{name}{{interface=\"{iface}\"}} {}", value_fn(quota));
    }
}

fn write_service_window_metrics<F>(
    out: &mut String,
    iface: &str,
    rows: &[ConfiguredServiceMetrics],
    spec: &TrafficMetricSpec,
    select_window: F,
) where
    F: Fn(&ConfiguredServiceMetrics) -> Option<(u64, u64)>,
{
    if !rows.iter().any(|row| select_window(row).is_some()) {
        return;
    }

    write_metric_header(out, MetricKind::Gauge, spec.rx_name, spec.rx_help);
    for row in rows {
        if let Some((rx_bytes, _)) = select_window(row) {
            let _ = writeln!(
                out,
                "{}{{interface=\"{iface}\",unit=\"{}\"}} {rx_bytes}",
                spec.rx_name, row.unit
            );
        }
    }

    write_metric_header(out, MetricKind::Gauge, spec.tx_name, spec.tx_help);
    for row in rows {
        if let Some((_, tx_bytes)) = select_window(row) {
            let _ = writeln!(
                out,
                "{}{{interface=\"{iface}\",unit=\"{}\"}} {tx_bytes}",
                spec.tx_name, row.unit
            );
        }
    }
}

fn write_unattributed_window_metrics(
    out: &mut String,
    iface: &str,
    spec: &TrafficMetricSpec,
    unattributed: Option<(i128, i128)>,
    fallback: (u64, u64),
    can_backfill_zero: bool,
) {
    let values = unattributed.or_else(|| {
        if can_backfill_zero {
            Some((i128::from(fallback.0), i128::from(fallback.1)))
        } else {
            None
        }
    });
    if let Some((rx_bytes, tx_bytes)) = values {
        write_metric_header(out, MetricKind::Gauge, spec.rx_name, spec.rx_help);
        let _ = writeln!(out, "{}{{interface=\"{iface}\"}} {rx_bytes}", spec.rx_name);

        write_metric_header(out, MetricKind::Gauge, spec.tx_name, spec.tx_help);
        let _ = writeln!(out, "{}{{interface=\"{iface}\"}} {tx_bytes}", spec.tx_name);
    }
}

fn bool_metric(flag: bool) -> u8 {
    if flag { 1 } else { 0 }
}

fn parse_updated_timestamp_secs(updated_at: Option<&str>) -> i64 {
    match updated_at {
        Some(raw) => raw
            .parse::<Timestamp>()
            .map(|ts| ts.as_second())
            .unwrap_or(0),
        None => 0,
    }
}

fn resolve_bpf_status(data_dir: &Path, collect_health: Option<&HealthSurface>) -> &'static str {
    if let Some(health) = collect_health {
        match health.bpf.as_str() {
            "ok" => "ok",
            "degraded" => "degraded",
            "off" => "off",
            "unreadable" => "unreadable",
            _ => "unknown",
        }
    } else if collect::health_path(data_dir).exists() {
        "ok"
    } else {
        "unknown"
    }
}

fn quota_used_ratio(quota: &QuotaStatus) -> f64 {
    if quota.limit_bytes == 0 {
        return 0.0;
    }
    let ratio = (quota.used_bytes as f64) / (quota.limit_bytes as f64);
    if ratio.is_finite() { ratio } else { 0.0 }
}

fn render_metrics_view(view: &MetricsView<'_>, config: &Config) -> String {
    let mut out = String::new();

    // 1. Ledger freshness and staleness metrics.
    write_scalar_gauge(
        &mut out,
        "netledger_ledger_updated_timestamp_seconds",
        "Unix timestamp in seconds when persisted statistics were last updated (0 if no samples yet).",
        parse_updated_timestamp_secs(view.updated_at),
    );
    write_scalar_gauge(
        &mut out,
        "netledger_ledger_stale",
        "Whether persisted statistics are stale (1 if stale, 0 otherwise).",
        bool_metric(view.stale),
    );
    write_scalar_gauge(
        &mut out,
        "netledger_ledger_stale_age_seconds",
        "Age in seconds since the last update when stale (0 when not stale).",
        view.stale_age_seconds.unwrap_or(0),
    );

    // Pre-escape interface labels once.
    let escaped_ifaces: Vec<String> = view
        .interfaces
        .iter()
        .map(|entry| escape_label_value(entry.interface))
        .collect();

    // 2. Interface missing & traffic metrics.
    if !view.interfaces.is_empty() {
        write_interface_metric_family(
            &mut out,
            MetricKind::Gauge,
            "netledger_interface_missing",
            "Whether the configured network interface is currently missing (1 if missing, 0 otherwise).",
            &view.interfaces,
            &escaped_ifaces,
            |entry| bool_metric(entry.missing),
        );
        write_interface_metric_family(
            &mut out,
            MetricKind::Gauge,
            "netledger_interface_today_rx_bytes",
            "Received bytes on the interface for the current day.",
            &view.interfaces,
            &escaped_ifaces,
            |entry| entry.today.rx_bytes,
        );
        write_interface_metric_family(
            &mut out,
            MetricKind::Gauge,
            "netledger_interface_today_tx_bytes",
            "Transmitted bytes on the interface for the current day.",
            &view.interfaces,
            &escaped_ifaces,
            |entry| entry.today.tx_bytes,
        );
        write_interface_metric_family(
            &mut out,
            MetricKind::Gauge,
            "netledger_interface_today_total_bytes",
            "Total received and transmitted bytes on the interface for the current day.",
            &view.interfaces,
            &escaped_ifaces,
            |entry| entry.today.total_bytes,
        );
        write_interface_metric_family(
            &mut out,
            MetricKind::Gauge,
            "netledger_interface_cycle_rx_bytes",
            "Received bytes on the interface for the current cycle or calendar month.",
            &view.interfaces,
            &escaped_ifaces,
            |entry| entry.month.rx_bytes,
        );
        write_interface_metric_family(
            &mut out,
            MetricKind::Gauge,
            "netledger_interface_cycle_tx_bytes",
            "Transmitted bytes on the interface for the current cycle or calendar month.",
            &view.interfaces,
            &escaped_ifaces,
            |entry| entry.month.tx_bytes,
        );
        write_interface_metric_family(
            &mut out,
            MetricKind::Gauge,
            "netledger_interface_cycle_total_bytes",
            "Total received and transmitted bytes on the interface for the current cycle or calendar month.",
            &view.interfaces,
            &escaped_ifaces,
            |entry| entry.month.total_bytes,
        );
        write_interface_metric_family(
            &mut out,
            MetricKind::Counter,
            "netledger_interface_rx_bytes_total",
            "Cumulative received bytes on the interface since tracking started.",
            &view.interfaces,
            &escaped_ifaces,
            |entry| entry.all_time.map_or(0, |a| a.rx_bytes),
        );
        write_interface_metric_family(
            &mut out,
            MetricKind::Counter,
            "netledger_interface_tx_bytes_total",
            "Cumulative transmitted bytes on the interface since tracking started.",
            &view.interfaces,
            &escaped_ifaces,
            |entry| entry.all_time.map_or(0, |a| a.tx_bytes),
        );
        write_interface_metric_family(
            &mut out,
            MetricKind::Counter,
            "netledger_interface_bytes_total",
            "Cumulative total received and transmitted bytes on the interface since tracking started.",
            &view.interfaces,
            &escaped_ifaces,
            |entry| entry.all_time.map_or(0, |a| a.total_bytes),
        );
    }

    // 3. Optional quota metrics.
    let quota_entries: Vec<(&str, &QuotaStatus)> = view
        .interfaces
        .iter()
        .zip(&escaped_ifaces)
        .filter_map(|(entry, iface)| entry.quota.map(|q| (iface.as_str(), q)))
        .collect();
    if !quota_entries.is_empty() {
        write_quota_gauge_family(
            &mut out,
            "netledger_quota_limit_bytes",
            "Configured monthly quota limit in bytes.",
            &quota_entries,
            |quota| quota.limit_bytes,
        );
        write_quota_gauge_family(
            &mut out,
            "netledger_quota_used_bytes",
            "Current cycle traffic used against the configured monthly quota in bytes.",
            &quota_entries,
            |quota| quota.used_bytes,
        );
        write_quota_gauge_family(
            &mut out,
            "netledger_quota_used_ratio",
            "Ratio of current cycle traffic used to the configured monthly quota.",
            &quota_entries,
            quota_used_ratio,
        );

        let quota_status_metric = "netledger_quota_status";
        write_metric_header(
            &mut out,
            MetricKind::Gauge,
            quota_status_metric,
            "Current monthly quota status (1 for active state, 0 otherwise).",
        );
        for &(iface, quota) in &quota_entries {
            for &(level, state_label) in &QUOTA_STATES {
                let _ = writeln!(
                    out,
                    "{quota_status_metric}{{interface=\"{iface}\",status=\"{state_label}\"}} {}",
                    bool_metric(quota.state == level)
                );
            }
        }
    }

    // 4. Optional service attribution and collector eBPF health metrics (primary interface only).
    if config.services.enabled {
        let primary_entry = view
            .interfaces
            .iter()
            .zip(&escaped_ifaces)
            .find(|(entry, _)| entry.primary);

        if let Some((entry, iface)) = primary_entry {
            let bpf_status = resolve_bpf_status(&config.general.data_dir, entry.collect_health);
            let bpf_status_metric = "netledger_collect_bpf_status";
            write_metric_header(
                &mut out,
                MetricKind::Gauge,
                bpf_status_metric,
                "Resident collector eBPF service accounting health status (1 for active state, 0 otherwise).",
            );
            for state_label in BPF_STATES {
                let _ = writeln!(
                    out,
                    "{bpf_status_metric}{{status=\"{state_label}\"}} {}",
                    bool_metric(bpf_status == state_label)
                );
            }

            let can_backfill_zero = view.updated_at.is_some()
                && bpf_status == "ok"
                && !config.services.units.is_empty();

            let existing_rows: BTreeMap<&str, &ServiceStatusRow> = entry
                .services
                .unwrap_or(&[])
                .iter()
                .map(|row| (row.unit.as_str(), row))
                .collect();

            let configured_rows: Vec<ConfiguredServiceMetrics> = config
                .services
                .units
                .iter()
                .map(|unit| {
                    let row = existing_rows.get(unit.as_str()).copied();
                    let today = row
                        .and_then(|r| r.today.as_ref())
                        .map(|c| (c.rx_bytes, c.tx_bytes))
                        .or(if can_backfill_zero {
                            Some((0, 0))
                        } else {
                            None
                        });
                    let month = row
                        .and_then(|r| r.month.as_ref())
                        .map(|c| (c.rx_bytes, c.tx_bytes))
                        .or(if can_backfill_zero {
                            Some((0, 0))
                        } else {
                            None
                        });
                    ConfiguredServiceMetrics {
                        unit: escape_label_value(unit),
                        today,
                        month,
                    }
                })
                .collect();

            write_service_window_metrics(
                &mut out,
                iface,
                &configured_rows,
                &TrafficMetricSpec {
                    rx_name: "netledger_service_today_rx_bytes",
                    rx_help: "Received bytes attributed to a configured systemd unit on the primary interface for the current day.",
                    tx_name: "netledger_service_today_tx_bytes",
                    tx_help: "Transmitted bytes attributed to a configured systemd unit on the primary interface for the current day.",
                },
                |row| row.today,
            );
            write_service_window_metrics(
                &mut out,
                iface,
                &configured_rows,
                &TrafficMetricSpec {
                    rx_name: "netledger_service_cycle_rx_bytes",
                    rx_help: "Received bytes attributed to a configured systemd unit on the primary interface for the current cycle or calendar month.",
                    tx_name: "netledger_service_cycle_tx_bytes",
                    tx_help: "Transmitted bytes attributed to a configured systemd unit on the primary interface for the current cycle or calendar month.",
                },
                |row| row.month,
            );

            write_unattributed_window_metrics(
                &mut out,
                iface,
                &TrafficMetricSpec {
                    rx_name: "netledger_service_unattributed_today_rx_bytes",
                    rx_help: "Signed unattributed received bytes on the primary interface for the current day.",
                    tx_name: "netledger_service_unattributed_today_tx_bytes",
                    tx_help: "Signed unattributed transmitted bytes on the primary interface for the current day.",
                },
                entry
                    .unattributed
                    .and_then(|u| u.today)
                    .map(|c| (c.rx_bytes, c.tx_bytes)),
                (entry.today.rx_bytes, entry.today.tx_bytes),
                can_backfill_zero,
            );
            write_unattributed_window_metrics(
                &mut out,
                iface,
                &TrafficMetricSpec {
                    rx_name: "netledger_service_unattributed_cycle_rx_bytes",
                    rx_help: "Signed unattributed received bytes on the primary interface for the current cycle or calendar month.",
                    tx_name: "netledger_service_unattributed_cycle_tx_bytes",
                    tx_help: "Signed unattributed transmitted bytes on the primary interface for the current cycle or calendar month.",
                },
                entry
                    .unattributed
                    .and_then(|u| u.month)
                    .map(|c| (c.rx_bytes, c.tx_bytes)),
                (entry.month.rx_bytes, entry.month.tx_bytes),
                can_backfill_zero,
            );
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collect::{BpfHealth, CollectHealth, write_health};
    use crate::ledger::{CurrentState, DayBucket, EntityCursor, LedgerStore};
    use crate::report::{build_all_status, build_status, test_config};
    use crate::source::{EntityKey, TrafficBytes};
    use crate::test_support::temp_dir;
    use jiff::civil::Date;
    use std::collections::{BTreeMap, HashSet};
    use std::fs;

    /// Validates Prometheus 0.0.4 text exposition invariants:
    /// - Every metric family has `# HELP` and `# TYPE` declared once (no duplicates).
    /// - No sample line includes a trailing timestamp (required by node_exporter textfile collector).
    /// - Every sample value parses as a finite float.
    fn assert_valid_prometheus_text(text: &str) {
        assert!(text.ends_with('\n'), "output must end with newline");
        let mut seen_help = HashSet::new();
        let mut seen_type = HashSet::new();
        let mut current_family: Option<&str> = None;

        for (idx, line) in text.lines().enumerate() {
            let line_no = idx + 1;
            assert!(!line.is_empty(), "unexpected empty line at {line_no}");
            if let Some(rest) = line.strip_prefix("# HELP ") {
                let (name, help) = rest
                    .split_once(' ')
                    .unwrap_or_else(|| panic!("invalid HELP line {line_no}: {line}"));
                assert!(!help.trim().is_empty(), "empty HELP at {line_no}");
                assert!(
                    seen_help.insert(name),
                    "duplicate HELP for metric '{name}' at line {line_no}"
                );
                current_family = Some(name);
            } else if let Some(rest) = line.strip_prefix("# TYPE ") {
                let (name, kind) = rest
                    .split_once(' ')
                    .unwrap_or_else(|| panic!("invalid TYPE line {line_no}: {line}"));
                assert!(
                    matches!(kind, "gauge" | "counter"),
                    "unexpected TYPE '{kind}' at line {line_no}"
                );
                if kind == "counter" {
                    assert!(
                        name.ends_with("_total"),
                        "counter metric '{name}' must end with '_total' at line {line_no}"
                    );
                }
                assert!(
                    seen_type.insert(name),
                    "duplicate TYPE for metric '{name}' at line {line_no}"
                );
                assert_eq!(
                    current_family,
                    Some(name),
                    "TYPE '{name}' does not match preceding HELP at line {line_no}"
                );
            } else {
                assert!(
                    !line.starts_with('#'),
                    "unexpected comment line {line_no}: {line}"
                );
                // Split sample into metric[labels] and value (no timestamp allowed).
                let (head, tail) = if let Some(brace_end) = line.find('}') {
                    let after = &line[brace_end + 1..];
                    assert!(
                        after.starts_with(' '),
                        "missing space after labels at line {line_no}: {line}"
                    );
                    (&line[..=brace_end], &after[1..])
                } else {
                    line.split_once(' ')
                        .unwrap_or_else(|| panic!("invalid sample at line {line_no}: {line}"))
                };
                assert!(
                    !tail.contains(' '),
                    "sample must not contain timestamp or extra tokens at line {line_no}: {line}"
                );
                let parsed: f64 = tail
                    .parse()
                    .unwrap_or_else(|_| panic!("invalid numeric value '{tail}' at line {line_no}"));
                assert!(
                    parsed.is_finite(),
                    "non-finite value '{tail}' at line {line_no}"
                );
                let metric_name = head.split('{').next().unwrap();
                assert_eq!(
                    current_family,
                    Some(metric_name),
                    "sample '{metric_name}' not grouped under active family at line {line_no}"
                );
                assert!(
                    seen_help.contains(metric_name) && seen_type.contains(metric_name),
                    "sample '{metric_name}' missing HELP/TYPE at line {line_no}"
                );
            }
        }
        assert_eq!(seen_help, seen_type, "HELP and TYPE family sets must match");
    }

    #[test]
    fn escapes_prometheus_label_values() {
        assert_eq!(escape_label_value("eth0"), "eth0");
        assert_eq!(escape_label_value("a\\b\"c\nd"), "a\\\\b\\\"c\\nd");
    }

    #[test]
    fn renders_empty_ledger_and_missing_and_stale_states() {
        let dir = temp_dir("prom-empty-stale");
        let cfg = test_config(&dir, "UTC");
        let store = LedgerStore::new(&dir);
        let now: Timestamp = "2026-12-04T12:00:00Z".parse().unwrap();

        // Empty ledger: all interfaces exported, updated_timestamp == 0, stale == 0.
        let empty = build_all_status(&cfg, now, &store).unwrap();
        let text = empty.render_prometheus(&cfg);
        assert_valid_prometheus_text(&text);
        assert!(text.contains("netledger_ledger_updated_timestamp_seconds 0\n"));
        assert!(text.contains("netledger_ledger_stale 0\n"));
        assert!(text.contains("netledger_ledger_stale_age_seconds 0\n"));
        assert!(text.contains("netledger_interface_missing{interface=\"eth0\"} 0\n"));
        assert!(text.contains("netledger_interface_missing{interface=\"wg0\"} 0\n"));
        assert!(text.contains("netledger_interface_today_total_bytes{interface=\"eth0\"} 0\n"));
        assert!(!text.contains("netledger_quota_"));
        assert!(!text.contains("netledger_service_"));
        assert!(!text.contains("netledger_collect_bpf_status"));

        // Stale ledger with missing secondary interface wg0.
        let lock = store.lock_exclusive().unwrap();
        let mut bucket = DayBucket::new(Date::constant(2026, 12, 4));
        bucket.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(1_000, 2_000),
        );
        let mut state = CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2026-12-04T11:50:00Z".to_string());
        state.active_day = Some(bucket);
        state.missing_interfaces.insert("wg0".to_string());
        state.cursors.interfaces.insert(
            "eth0".to_string(),
            EntityCursor {
                boot_id: "b1".to_string(),
                generation_id: 2,
                boot_time_ns: 100,
                wall_time: "2026-12-04T11:50:00Z".to_string(),
                rx_bytes: 1_000,
                tx_bytes: 2_000,
                missing: false,
            },
        );
        store.commit(&lock, &BTreeMap::new(), &state).unwrap();
        drop(lock);

        let stale_report = build_all_status(&cfg, now, &store).unwrap();
        let stale_text = stale_report.render_prometheus(&cfg);
        assert_valid_prometheus_text(&stale_text);
        let expected_ts: Timestamp = "2026-12-04T11:50:00Z".parse().unwrap();
        assert!(stale_text.contains(&format!(
            "netledger_ledger_updated_timestamp_seconds {}\n",
            expected_ts.as_second()
        )));
        assert!(stale_text.contains("netledger_ledger_stale 1\n"));
        assert!(stale_text.contains("netledger_ledger_stale_age_seconds 600\n"));
        assert!(stale_text.contains("netledger_interface_missing{interface=\"eth0\"} 0\n"));
        assert!(stale_text.contains("netledger_interface_missing{interface=\"wg0\"} 1\n"));
        assert!(
            stale_text.contains("netledger_interface_today_rx_bytes{interface=\"eth0\"} 1000\n")
        );
        assert!(
            stale_text.contains("netledger_interface_today_tx_bytes{interface=\"eth0\"} 2000\n")
        );
        assert!(
            stale_text.contains("netledger_interface_today_total_bytes{interface=\"eth0\"} 3000\n")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn renders_quota_metrics_across_ok_warning_and_exceeded_states() {
        let dir = temp_dir("prom-quota");
        let cfg = Config::from_toml_str(&format!(
            r#"
            [general]
            data_dir = "{}"
            timezone = "UTC"

            [[interfaces]]
            name = "eth0"
            primary = true

            [billing]
            monthly_quota_gib = 10
            warn_percent = 80
            "#,
            dir.display()
        ))
        .unwrap();
        let store = LedgerStore::new(&dir);
        let gib = 1024_u64.pow(3);
        let now: Timestamp = "2026-12-04T12:00:00Z".parse().unwrap();

        for (used_gib, expected_state, expected_ratio) in [
            (5, "ok", "0.5"),
            (8, "warning", "0.8"),
            (12, "exceeded", "1.2"),
        ] {
            let lock = store.lock_exclusive().unwrap();
            let mut bucket = DayBucket::new(Date::constant(2026, 12, 4));
            bucket.add_traffic(
                &EntityKey::Interface("eth0".to_string()),
                TrafficBytes::new(used_gib * gib, 0),
            );
            let mut state = CurrentState::empty();
            state.seq = 1;
            state.updated_at = Some("2026-12-04T12:00:00Z".to_string());
            state.active_day = Some(bucket);
            store.commit(&lock, &BTreeMap::new(), &state).unwrap();
            drop(lock);

            let report = build_status(&cfg, Some("eth0"), now, &store).unwrap();
            let text = report.render_prometheus(&cfg);
            assert_valid_prometheus_text(&text);
            assert!(text.contains(&format!(
                "netledger_quota_limit_bytes{{interface=\"eth0\"}} {}\n",
                10 * gib
            )));
            assert!(text.contains(&format!(
                "netledger_quota_used_bytes{{interface=\"eth0\"}} {}\n",
                used_gib * gib
            )));
            assert!(text.contains(&format!(
                "netledger_quota_used_ratio{{interface=\"eth0\"}} {expected_ratio}\n"
            )));
            for &(_, state_label) in &QUOTA_STATES {
                let val = if state_label == expected_state { 1 } else { 0 };
                assert!(
                    text.contains(&format!(
                        "netledger_quota_status{{interface=\"eth0\",status=\"{state_label}\"}} {val}\n"
                    )),
                    "missing state {state_label}={val} in:\n{text}"
                );
            }
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn renders_configured_services_negative_unattributed_and_bpf_health() {
        let dir = temp_dir("prom-services");
        let cfg = Config::from_toml_str(&format!(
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
            units = ["app.service"]
            "#,
            dir.display()
        ))
        .unwrap();
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();
        let mut bucket = DayBucket::new(Date::constant(2026, 12, 4));
        bucket.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(1_000, 500),
        );
        bucket.add_traffic(
            &EntityKey::Service("app.service".to_string()),
            TrafficBytes::new(1_200, 300),
        );
        // Historical unconfigured unit: must NOT be exported as a Prometheus label.
        bucket.add_traffic(
            &EntityKey::Service("legacy.service".to_string()),
            TrafficBytes::new(50, 10),
        );
        let mut state = CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2026-12-04T12:00:00Z".to_string());
        state.active_day = Some(bucket);
        store.commit(&lock, &BTreeMap::new(), &state).unwrap();
        drop(lock);

        let now: Timestamp = "2026-12-04T12:00:00Z".parse().unwrap();

        // Without collect-health.json -> bpf status is "unknown".
        let unknown_report = build_all_status(&cfg, now, &store).unwrap();
        let unknown_text = unknown_report.render_prometheus(&cfg);
        assert_valid_prometheus_text(&unknown_text);
        assert!(unknown_text.contains("netledger_collect_bpf_status{status=\"unknown\"} 1\n"));
        assert!(unknown_text.contains("netledger_collect_bpf_status{status=\"ok\"} 0\n"));
        assert!(unknown_text.contains(
            "netledger_service_today_rx_bytes{interface=\"eth0\",unit=\"app.service\"} 1200\n"
        ));
        assert!(unknown_text.contains(
            "netledger_service_today_tx_bytes{interface=\"eth0\",unit=\"app.service\"} 300\n"
        ));
        assert!(!unknown_text.contains("legacy.service"));
        // Unattributed: rx = 1000 - (1200 + 50) = -250; tx = 500 - (300 + 10) = 190.
        assert!(
            unknown_text.contains(
                "netledger_service_unattributed_today_rx_bytes{interface=\"eth0\"} -250\n"
            )
        );
        assert!(
            unknown_text.contains(
                "netledger_service_unattributed_today_tx_bytes{interface=\"eth0\"} 190\n"
            )
        );
        assert!(
            unknown_text.contains(
                "netledger_service_unattributed_cycle_rx_bytes{interface=\"eth0\"} -250\n"
            )
        );
        assert!(
            unknown_text.contains(
                "netledger_service_unattributed_cycle_tx_bytes{interface=\"eth0\"} 190\n"
            )
        );

        // Healthy collect-health.json -> bpf status is "ok".
        write_health(
            &dir,
            &CollectHealth::new(BpfHealth::Ok, "", "2026-12-04T12:00:00Z"),
        )
        .unwrap();
        let ok_text = build_status(&cfg, Some("eth0"), now, &store)
            .unwrap()
            .render_prometheus(&cfg);
        assert_valid_prometheus_text(&ok_text);
        assert!(ok_text.contains("netledger_collect_bpf_status{status=\"ok\"} 1\n"));
        assert!(ok_text.contains("netledger_collect_bpf_status{status=\"unknown\"} 0\n"));

        // Degraded collect-health.json -> bpf status is "degraded".
        write_health(
            &dir,
            &CollectHealth::new(BpfHealth::Degraded, "attach failed", "2026-12-04T12:00:00Z"),
        )
        .unwrap();
        let degraded_text = build_status(&cfg, Some("eth0"), now, &store)
            .unwrap()
            .render_prometheus(&cfg);
        assert_valid_prometheus_text(&degraded_text);
        assert!(degraded_text.contains("netledger_collect_bpf_status{status=\"degraded\"} 1\n"));

        // Secondary interface filter omits service and bpf metrics.
        let secondary_text = build_status(&cfg, Some("wg0"), now, &store)
            .unwrap()
            .render_prometheus(&cfg);
        assert_valid_prometheus_text(&secondary_text);
        assert!(!secondary_text.contains("netledger_service_"));
        assert!(!secondary_text.contains("netledger_collect_bpf_status"));

        let _ = fs::remove_dir_all(&dir);
    }

    fn service_test_config(dir: &Path, units: &[&str]) -> Config {
        let units_toml = units
            .iter()
            .map(|u| format!("\"{u}\""))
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
            units = [{units_toml}]
            "#,
            dir.display()
        ))
        .unwrap()
    }

    #[test]
    fn backfills_zero_service_metrics_after_day_rollover() {
        let dir = temp_dir("prom-day-rollover-zero");
        let cfg = service_test_config(&dir, &["zeta.service", "alpha.service"]);
        let store = LedgerStore::new(&dir);

        // Previous day in the same month had service traffic for zeta.service.
        let mut prev_day = DayBucket::new(Date::constant(2026, 12, 3));
        prev_day.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(5_000, 3_000),
        );
        prev_day.add_traffic(
            &EntityKey::Service("zeta.service".to_string()),
            TrafficBytes::new(2_000, 1_000),
        );

        // After midnight rollover, today has non-service primary traffic only.
        let mut today_bucket = DayBucket::new(Date::constant(2026, 12, 4));
        today_bucket.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(400, 150),
        );

        let mut archives = BTreeMap::new();
        archives.insert(Date::constant(2026, 12, 3), prev_day);

        let mut state = CurrentState::empty();
        state.seq = 2;
        state.updated_at = Some("2026-12-04T00:05:00Z".to_string());
        state.active_day = Some(today_bucket);

        let lock = store.lock_exclusive().unwrap();
        store.commit(&lock, &archives, &state).unwrap();
        drop(lock);

        write_health(
            &dir,
            &CollectHealth::new(BpfHealth::Ok, "", "2026-12-04T00:05:00Z"),
        )
        .unwrap();

        let now: Timestamp = "2026-12-04T00:05:00Z".parse().unwrap();
        let text = build_all_status(&cfg, now, &store)
            .unwrap()
            .render_prometheus(&cfg);
        assert_valid_prometheus_text(&text);

        // Configured order (zeta.service before alpha.service) is preserved and today is backfilled to 0.
        let zeta_today_pos = text
            .find("netledger_service_today_rx_bytes{interface=\"eth0\",unit=\"zeta.service\"} 0\n")
            .expect("missing zeta.service today rx");
        let alpha_today_pos = text
            .find("netledger_service_today_rx_bytes{interface=\"eth0\",unit=\"alpha.service\"} 0\n")
            .expect("missing alpha.service today rx");
        assert!(zeta_today_pos < alpha_today_pos);
        assert!(text.contains(
            "netledger_service_today_tx_bytes{interface=\"eth0\",unit=\"zeta.service\"} 0\n"
        ));
        assert!(text.contains(
            "netledger_service_today_tx_bytes{interface=\"eth0\",unit=\"alpha.service\"} 0\n"
        ));

        // Cycle retains previous day's traffic for zeta.service and 0 for alpha.service.
        assert!(text.contains(
            "netledger_service_cycle_rx_bytes{interface=\"eth0\",unit=\"zeta.service\"} 2000\n"
        ));
        assert!(text.contains(
            "netledger_service_cycle_tx_bytes{interface=\"eth0\",unit=\"zeta.service\"} 1000\n"
        ));
        assert!(text.contains(
            "netledger_service_cycle_rx_bytes{interface=\"eth0\",unit=\"alpha.service\"} 0\n"
        ));
        assert!(text.contains(
            "netledger_service_cycle_tx_bytes{interface=\"eth0\",unit=\"alpha.service\"} 0\n"
        ));

        // Unattributed today equals primary today traffic; cycle equals (5000+400-2000, 3000+150-1000).
        assert!(
            text.contains(
                "netledger_service_unattributed_today_rx_bytes{interface=\"eth0\"} 400\n"
            )
        );
        assert!(
            text.contains(
                "netledger_service_unattributed_today_tx_bytes{interface=\"eth0\"} 150\n"
            )
        );
        assert!(
            text.contains(
                "netledger_service_unattributed_cycle_rx_bytes{interface=\"eth0\"} 3400\n"
            )
        );
        assert!(
            text.contains(
                "netledger_service_unattributed_cycle_tx_bytes{interface=\"eth0\"} 2150\n"
            )
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn backfills_all_zero_service_metrics_after_cycle_reset() {
        let dir = temp_dir("prom-cycle-reset-zero");
        let cfg = service_test_config(&dir, &["app.service"]);
        let store = LedgerStore::new(&dir);

        // Fresh cycle with valid sample timestamp and zero interface/service traffic.
        let mut state = CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2026-12-01T00:01:00Z".to_string());
        state.active_day = Some(DayBucket::new(Date::constant(2026, 12, 1)));

        let lock = store.lock_exclusive().unwrap();
        store.commit(&lock, &BTreeMap::new(), &state).unwrap();
        drop(lock);

        write_health(
            &dir,
            &CollectHealth::new(BpfHealth::Ok, "", "2026-12-01T00:01:00Z"),
        )
        .unwrap();

        let now: Timestamp = "2026-12-01T00:01:00Z".parse().unwrap();
        let text = build_status(&cfg, Some("eth0"), now, &store)
            .unwrap()
            .render_prometheus(&cfg);
        assert_valid_prometheus_text(&text);

        assert!(text.contains("netledger_collect_bpf_status{status=\"ok\"} 1\n"));
        assert!(text.contains(
            "netledger_service_today_rx_bytes{interface=\"eth0\",unit=\"app.service\"} 0\n"
        ));
        assert!(text.contains(
            "netledger_service_today_tx_bytes{interface=\"eth0\",unit=\"app.service\"} 0\n"
        ));
        assert!(text.contains(
            "netledger_service_cycle_rx_bytes{interface=\"eth0\",unit=\"app.service\"} 0\n"
        ));
        assert!(text.contains(
            "netledger_service_cycle_tx_bytes{interface=\"eth0\",unit=\"app.service\"} 0\n"
        ));
        assert!(
            text.contains("netledger_service_unattributed_today_rx_bytes{interface=\"eth0\"} 0\n")
        );
        assert!(
            text.contains("netledger_service_unattributed_today_tx_bytes{interface=\"eth0\"} 0\n")
        );
        assert!(
            text.contains("netledger_service_unattributed_cycle_rx_bytes{interface=\"eth0\"} 0\n")
        );
        assert!(
            text.contains("netledger_service_unattributed_cycle_tx_bytes{interface=\"eth0\"} 0\n")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn omits_zero_service_backfill_when_unready_unhealthy_or_units_empty() {
        let now: Timestamp = "2026-12-04T12:00:00Z".parse().unwrap();

        // 1. Empty ledger (updated_at == None) even when collect-health.json is ok.
        let empty_dir = temp_dir("prom-empty-services");
        let empty_cfg = service_test_config(&empty_dir, &["app.service"]);
        let empty_store = LedgerStore::new(&empty_dir);
        write_health(
            &empty_dir,
            &CollectHealth::new(BpfHealth::Ok, "", "2026-12-04T12:00:00Z"),
        )
        .unwrap();
        let empty_text = build_all_status(&empty_cfg, now, &empty_store)
            .unwrap()
            .render_prometheus(&empty_cfg);
        assert_valid_prometheus_text(&empty_text);
        assert!(empty_text.contains("netledger_collect_bpf_status{status=\"ok\"} 1\n"));
        assert!(!empty_text.contains("netledger_service_"));
        let _ = fs::remove_dir_all(&empty_dir);

        // 2. Non-ok bpf statuses (unknown, degraded, off) with updated_at present and zero service bytes.
        let health_dir = temp_dir("prom-non-ok-bpf-zero");
        let health_cfg = service_test_config(&health_dir, &["app.service"]);
        let health_store = LedgerStore::new(&health_dir);
        let mut bucket = DayBucket::new(Date::constant(2026, 12, 4));
        bucket.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(1_000, 500),
        );
        let mut state = CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2026-12-04T12:00:00Z".to_string());
        state.active_day = Some(bucket);
        let lock = health_store.lock_exclusive().unwrap();
        health_store
            .commit(&lock, &BTreeMap::new(), &state)
            .unwrap();
        drop(lock);

        // Missing collect-health.json -> unknown.
        let unknown_text = build_all_status(&health_cfg, now, &health_store)
            .unwrap()
            .render_prometheus(&health_cfg);
        assert_valid_prometheus_text(&unknown_text);
        assert!(unknown_text.contains("netledger_collect_bpf_status{status=\"unknown\"} 1\n"));
        assert!(!unknown_text.contains("netledger_service_"));

        for (health, label) in [
            (
                CollectHealth::new(BpfHealth::Degraded, "attach failed", "2026-12-04T12:00:00Z"),
                "degraded",
            ),
            (
                CollectHealth::new(BpfHealth::Off, "disabled", "2026-12-04T12:00:00Z"),
                "off",
            ),
        ] {
            write_health(&health_dir, &health).unwrap();
            let text = build_all_status(&health_cfg, now, &health_store)
                .unwrap()
                .render_prometheus(&health_cfg);
            assert_valid_prometheus_text(&text);
            assert!(text.contains(&format!(
                "netledger_collect_bpf_status{{status=\"{label}\"}} 1\n"
            )));
            assert!(!text.contains("netledger_service_"));
        }
        let _ = fs::remove_dir_all(&health_dir);

        // 3. services.units = [] with updated_at present and bpf_status == ok.
        let no_units_dir = temp_dir("prom-empty-units");
        let no_units_cfg = service_test_config(&no_units_dir, &[]);
        let no_units_store = LedgerStore::new(&no_units_dir);
        let lock = no_units_store.lock_exclusive().unwrap();
        no_units_store
            .commit(&lock, &BTreeMap::new(), &state)
            .unwrap();
        drop(lock);
        write_health(
            &no_units_dir,
            &CollectHealth::new(BpfHealth::Ok, "", "2026-12-04T12:00:00Z"),
        )
        .unwrap();
        let no_units_text = build_all_status(&no_units_cfg, now, &no_units_store)
            .unwrap()
            .render_prometheus(&no_units_cfg);
        assert_valid_prometheus_text(&no_units_text);
        assert!(no_units_text.contains("netledger_collect_bpf_status{status=\"ok\"} 1\n"));
        assert!(!no_units_text.contains("netledger_service_"));
        let _ = fs::remove_dir_all(&no_units_dir);
    }

    #[test]
    fn preserves_reconciled_unattributed_when_only_legacy_unit_has_traffic() {
        let dir = temp_dir("prom-legacy-only-unattributed");
        let cfg = service_test_config(&dir, &["app.service"]);
        let store = LedgerStore::new(&dir);

        let mut bucket = DayBucket::new(Date::constant(2026, 12, 4));
        bucket.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(1_000, 500),
        );
        // Only historical unconfigured unit has traffic; configured app.service has 0 bytes.
        bucket.add_traffic(
            &EntityKey::Service("legacy.service".to_string()),
            TrafficBytes::new(300, 100),
        );

        let mut state = CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2026-12-04T12:00:00Z".to_string());
        state.active_day = Some(bucket);
        let lock = store.lock_exclusive().unwrap();
        store.commit(&lock, &BTreeMap::new(), &state).unwrap();
        drop(lock);

        write_health(
            &dir,
            &CollectHealth::new(BpfHealth::Ok, "", "2026-12-04T12:00:00Z"),
        )
        .unwrap();

        let now: Timestamp = "2026-12-04T12:00:00Z".parse().unwrap();
        let text = build_status(&cfg, Some("eth0"), now, &store)
            .unwrap()
            .render_prometheus(&cfg);
        assert_valid_prometheus_text(&text);
        assert!(!text.contains("legacy.service"));
        assert!(text.contains(
            "netledger_service_today_rx_bytes{interface=\"eth0\",unit=\"app.service\"} 0\n"
        ));
        // Must preserve deducted unattributed (1000 - 300 = 700, 500 - 100 = 400).
        assert!(
            text.contains(
                "netledger_service_unattributed_today_rx_bytes{interface=\"eth0\"} 700\n"
            )
        );
        assert!(
            text.contains(
                "netledger_service_unattributed_today_tx_bytes{interface=\"eth0\"} 400\n"
            )
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn renders_all_time_byte_counters_with_zero_backfill_on_empty_ledger() {
        let dir = temp_dir("prom-all-time-empty");
        let cfg = test_config(&dir, "UTC");
        let store = LedgerStore::new(&dir);
        let now: Timestamp = "2026-12-04T12:00:00Z".parse().unwrap();

        let all_text = build_all_status(&cfg, now, &store)
            .unwrap()
            .render_prometheus(&cfg);
        assert_valid_prometheus_text(&all_text);
        assert!(all_text.contains("# TYPE netledger_interface_rx_bytes_total counter\n"));
        assert!(all_text.contains("# TYPE netledger_interface_tx_bytes_total counter\n"));
        assert!(all_text.contains("# TYPE netledger_interface_bytes_total counter\n"));
        for iface in ["eth0", "wg0"] {
            assert!(all_text.contains(&format!(
                "netledger_interface_rx_bytes_total{{interface=\"{iface}\"}} 0\n"
            )));
            assert!(all_text.contains(&format!(
                "netledger_interface_tx_bytes_total{{interface=\"{iface}\"}} 0\n"
            )));
            assert!(all_text.contains(&format!(
                "netledger_interface_bytes_total{{interface=\"{iface}\"}} 0\n"
            )));
        }

        let single_text = build_status(&cfg, Some("eth0"), now, &store)
            .unwrap()
            .render_prometheus(&cfg);
        assert_valid_prometheus_text(&single_text);
        assert!(single_text.contains("netledger_interface_rx_bytes_total{interface=\"eth0\"} 0\n"));
        assert!(single_text.contains("netledger_interface_tx_bytes_total{interface=\"eth0\"} 0\n"));
        assert!(single_text.contains("netledger_interface_bytes_total{interface=\"eth0\"} 0\n"));
        assert!(!single_text.contains("interface=\"wg0\""));

        let merged_text = build_status(&cfg, Some("eth0+wg0"), now, &store)
            .unwrap()
            .render_prometheus(&cfg);
        assert_valid_prometheus_text(&merged_text);
        assert!(
            merged_text.contains("netledger_interface_rx_bytes_total{interface=\"eth0+wg0\"} 0\n")
        );
        assert!(
            merged_text.contains("netledger_interface_tx_bytes_total{interface=\"eth0+wg0\"} 0\n")
        );
        assert!(
            merged_text.contains("netledger_interface_bytes_total{interface=\"eth0+wg0\"} 0\n")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn renders_monotonic_all_time_byte_counters_across_day_and_cycle_rollover() {
        let dir = temp_dir("prom-all-time-rollover");
        let cfg = test_config(&dir, "UTC");
        let store = LedgerStore::new(&dir);

        // Previous year/month and previous day archived traffic.
        let mut prev_year_day = DayBucket::new(Date::constant(2025, 11, 20));
        prev_year_day.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(10_000, 20_000),
        );
        prev_year_day.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(1_000, 2_000),
        );

        let mut prev_month_day = DayBucket::new(Date::constant(2026, 11, 30));
        prev_month_day.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(3_000, 4_000),
        );

        let mut archives = BTreeMap::new();
        archives.insert(Date::constant(2025, 11, 20), prev_year_day);
        archives.insert(Date::constant(2026, 11, 30), prev_month_day);

        // Cycle reset on 2026-12-01 with no new traffic yet: today and cycle gauges are 0,
        // while all-time counters preserve cumulative history.
        let mut reset_state = CurrentState::empty();
        reset_state.seq = 2;
        reset_state.updated_at = Some("2026-12-01T00:05:00Z".to_string());
        reset_state.active_day = Some(DayBucket::new(Date::constant(2026, 12, 1)));

        let lock = store.lock_exclusive().unwrap();
        store.commit(&lock, &archives, &reset_state).unwrap();
        drop(lock);

        let reset_now: Timestamp = "2026-12-01T00:05:00Z".parse().unwrap();
        let reset_text = build_all_status(&cfg, reset_now, &store)
            .unwrap()
            .render_prometheus(&cfg);
        assert_valid_prometheus_text(&reset_text);
        assert!(
            reset_text.contains("netledger_interface_today_total_bytes{interface=\"eth0\"} 0\n")
        );
        assert!(
            reset_text.contains("netledger_interface_cycle_total_bytes{interface=\"eth0\"} 0\n")
        );
        assert!(
            reset_text.contains("netledger_interface_rx_bytes_total{interface=\"eth0\"} 13000\n")
        );
        assert!(
            reset_text.contains("netledger_interface_tx_bytes_total{interface=\"eth0\"} 24000\n")
        );
        assert!(reset_text.contains("netledger_interface_bytes_total{interface=\"eth0\"} 37000\n"));
        assert!(
            reset_text.contains("netledger_interface_rx_bytes_total{interface=\"wg0\"} 1000\n")
        );
        assert!(
            reset_text.contains("netledger_interface_tx_bytes_total{interface=\"wg0\"} 2000\n")
        );
        assert!(reset_text.contains("netledger_interface_bytes_total{interface=\"wg0\"} 3000\n"));

        // After another day rollover with new traffic on 2026-12-01 (archived) and 2026-12-02 (active).
        let mut dec1 = DayBucket::new(Date::constant(2026, 12, 1));
        dec1.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(500, 600),
        );
        let mut next_archives = BTreeMap::new();
        next_archives.insert(Date::constant(2026, 12, 1), dec1);

        let mut dec2 = DayBucket::new(Date::constant(2026, 12, 2));
        dec2.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(700, 800),
        );
        dec2.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(250, 350),
        );

        let mut next_state = CurrentState::empty();
        next_state.seq = 3;
        next_state.updated_at = Some("2026-12-02T01:00:00Z".to_string());
        next_state.active_day = Some(dec2);

        let lock = store.lock_exclusive().unwrap();
        store.commit(&lock, &next_archives, &next_state).unwrap();
        drop(lock);

        let next_now: Timestamp = "2026-12-02T01:00:00Z".parse().unwrap();

        // Single interface view: eth0 all-time = (14200, 25400, 39600).
        let single_text = build_status(&cfg, Some("eth0"), next_now, &store)
            .unwrap()
            .render_prometheus(&cfg);
        assert_valid_prometheus_text(&single_text);
        assert!(
            single_text
                .contains("netledger_interface_today_total_bytes{interface=\"eth0\"} 1500\n")
        );
        assert!(
            single_text
                .contains("netledger_interface_cycle_total_bytes{interface=\"eth0\"} 2600\n")
        );
        assert!(
            single_text.contains("netledger_interface_rx_bytes_total{interface=\"eth0\"} 14200\n")
        );
        assert!(
            single_text.contains("netledger_interface_tx_bytes_total{interface=\"eth0\"} 25400\n")
        );
        assert!(
            single_text.contains("netledger_interface_bytes_total{interface=\"eth0\"} 39600\n")
        );

        // Merged interface view: eth0+wg0 all-time = (14200+1250, 25400+2350, 39600+3600).
        let merged_text = build_status(&cfg, Some("eth0+wg0"), next_now, &store)
            .unwrap()
            .render_prometheus(&cfg);
        assert_valid_prometheus_text(&merged_text);
        assert!(
            merged_text
                .contains("netledger_interface_rx_bytes_total{interface=\"eth0+wg0\"} 15450\n")
        );
        assert!(
            merged_text
                .contains("netledger_interface_tx_bytes_total{interface=\"eth0+wg0\"} 27750\n")
        );
        assert!(
            merged_text.contains("netledger_interface_bytes_total{interface=\"eth0+wg0\"} 43200\n")
        );

        // All interfaces view contains both eth0 and wg0.
        let all_text = build_all_status(&cfg, next_now, &store)
            .unwrap()
            .render_prometheus(&cfg);
        assert_valid_prometheus_text(&all_text);
        assert!(all_text.contains("netledger_interface_bytes_total{interface=\"eth0\"} 39600\n"));
        assert!(all_text.contains("netledger_interface_rx_bytes_total{interface=\"wg0\"} 1250\n"));
        assert!(all_text.contains("netledger_interface_tx_bytes_total{interface=\"wg0\"} 2350\n"));
        assert!(all_text.contains("netledger_interface_bytes_total{interface=\"wg0\"} 3600\n"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn preserves_all_time_byte_counters_when_interface_is_missing() {
        let dir = temp_dir("prom-all-time-missing");
        let cfg = test_config(&dir, "UTC");
        let store = LedgerStore::new(&dir);

        let mut prev_day = DayBucket::new(Date::constant(2026, 12, 3));
        prev_day.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(4_096, 8_192),
        );
        let mut archives = BTreeMap::new();
        archives.insert(Date::constant(2026, 12, 3), prev_day);

        let mut state = CurrentState::empty();
        state.seq = 2;
        state.updated_at = Some("2026-12-04T12:00:00Z".to_string());
        state.active_day = Some(DayBucket::new(Date::constant(2026, 12, 4)));
        state.missing_interfaces.insert("wg0".to_string());

        let lock = store.lock_exclusive().unwrap();
        store.commit(&lock, &archives, &state).unwrap();
        drop(lock);

        let now: Timestamp = "2026-12-04T12:00:00Z".parse().unwrap();
        let text = build_all_status(&cfg, now, &store)
            .unwrap()
            .render_prometheus(&cfg);
        assert_valid_prometheus_text(&text);
        assert!(text.contains("netledger_interface_missing{interface=\"wg0\"} 1\n"));
        assert!(text.contains("netledger_interface_today_total_bytes{interface=\"wg0\"} 0\n"));
        assert!(text.contains("netledger_interface_rx_bytes_total{interface=\"wg0\"} 4096\n"));
        assert!(text.contains("netledger_interface_tx_bytes_total{interface=\"wg0\"} 8192\n"));
        assert!(text.contains("netledger_interface_bytes_total{interface=\"wg0\"} 12288\n"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn renders_all_26_metric_families_in_exact_order_and_format() {
        let dir = temp_dir("prom-all-26-families");
        let gib = 1024_u64.pow(3);
        let cfg = Config::from_toml_str(&format!(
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

            [billing]
            monthly_quota_gib = 10
            warn_percent = 80

            [services]
            enabled = true
            units = ["zeta.service", "alpha.service"]
            "#,
            dir.display()
        ))
        .unwrap();
        let store = LedgerStore::new(&dir);

        let mut prev_day = DayBucket::new(Date::constant(2026, 12, 3));
        prev_day.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(2 * gib, gib),
        );
        prev_day.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(500, 250),
        );
        prev_day.add_traffic(
            &EntityKey::Service("zeta.service".to_string()),
            TrafficBytes::new(1_000, 400),
        );

        let mut today_bucket = DayBucket::new(Date::constant(2026, 12, 4));
        today_bucket.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(gib, gib),
        );
        today_bucket.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(100, 200),
        );
        today_bucket.add_traffic(
            &EntityKey::Service("zeta.service".to_string()),
            TrafficBytes::new(600, 300),
        );

        let mut archives = BTreeMap::new();
        archives.insert(Date::constant(2026, 12, 3), prev_day);

        let mut state = CurrentState::empty();
        state.seq = 2;
        state.updated_at = Some("2026-12-04T12:00:00Z".to_string());
        state.active_day = Some(today_bucket);

        let lock = store.lock_exclusive().unwrap();
        store.commit(&lock, &archives, &state).unwrap();
        drop(lock);

        write_health(
            &dir,
            &CollectHealth::new(BpfHealth::Ok, "", "2026-12-04T12:00:00Z"),
        )
        .unwrap();

        let now: Timestamp = "2026-12-04T12:00:00Z".parse().unwrap();
        let text = build_all_status(&cfg, now, &store)
            .unwrap()
            .render_prometheus(&cfg);
        assert_valid_prometheus_text(&text);

        let emitted_families: Vec<(&str, &str)> = text
            .lines()
            .filter_map(|line| line.strip_prefix("# TYPE "))
            .map(|rest| rest.split_once(' ').unwrap())
            .collect();
        let expected_families: [(&str, &str); 26] = [
            ("netledger_ledger_updated_timestamp_seconds", "gauge"),
            ("netledger_ledger_stale", "gauge"),
            ("netledger_ledger_stale_age_seconds", "gauge"),
            ("netledger_interface_missing", "gauge"),
            ("netledger_interface_today_rx_bytes", "gauge"),
            ("netledger_interface_today_tx_bytes", "gauge"),
            ("netledger_interface_today_total_bytes", "gauge"),
            ("netledger_interface_cycle_rx_bytes", "gauge"),
            ("netledger_interface_cycle_tx_bytes", "gauge"),
            ("netledger_interface_cycle_total_bytes", "gauge"),
            ("netledger_interface_rx_bytes_total", "counter"),
            ("netledger_interface_tx_bytes_total", "counter"),
            ("netledger_interface_bytes_total", "counter"),
            ("netledger_quota_limit_bytes", "gauge"),
            ("netledger_quota_used_bytes", "gauge"),
            ("netledger_quota_used_ratio", "gauge"),
            ("netledger_quota_status", "gauge"),
            ("netledger_collect_bpf_status", "gauge"),
            ("netledger_service_today_rx_bytes", "gauge"),
            ("netledger_service_today_tx_bytes", "gauge"),
            ("netledger_service_cycle_rx_bytes", "gauge"),
            ("netledger_service_cycle_tx_bytes", "gauge"),
            ("netledger_service_unattributed_today_rx_bytes", "gauge"),
            ("netledger_service_unattributed_today_tx_bytes", "gauge"),
            ("netledger_service_unattributed_cycle_rx_bytes", "gauge"),
            ("netledger_service_unattributed_cycle_tx_bytes", "gauge"),
        ];
        assert_eq!(emitted_families, expected_families);

        let expected_ts = now.as_second();
        let eth0_today_rx = gib;
        let eth0_today_tx = gib;
        let eth0_today_total = 2 * gib;
        let eth0_cycle_rx = 3 * gib;
        let eth0_cycle_tx = 2 * gib;
        let eth0_cycle_total = 5 * gib;
        let quota_limit = 10 * gib;
        let unattr_today_rx = i128::from(eth0_today_rx) - 600;
        let unattr_today_tx = i128::from(eth0_today_tx) - 300;
        let unattr_cycle_rx = i128::from(eth0_cycle_rx) - 1_600;
        let unattr_cycle_tx = i128::from(eth0_cycle_tx) - 700;

        let expected = format!(
            "\
# HELP netledger_ledger_updated_timestamp_seconds Unix timestamp in seconds when persisted statistics were last updated (0 if no samples yet).
# TYPE netledger_ledger_updated_timestamp_seconds gauge
netledger_ledger_updated_timestamp_seconds {expected_ts}
# HELP netledger_ledger_stale Whether persisted statistics are stale (1 if stale, 0 otherwise).
# TYPE netledger_ledger_stale gauge
netledger_ledger_stale 0
# HELP netledger_ledger_stale_age_seconds Age in seconds since the last update when stale (0 when not stale).
# TYPE netledger_ledger_stale_age_seconds gauge
netledger_ledger_stale_age_seconds 0
# HELP netledger_interface_missing Whether the configured network interface is currently missing (1 if missing, 0 otherwise).
# TYPE netledger_interface_missing gauge
netledger_interface_missing{{interface=\"eth0\"}} 0
netledger_interface_missing{{interface=\"wg0\"}} 0
# HELP netledger_interface_today_rx_bytes Received bytes on the interface for the current day.
# TYPE netledger_interface_today_rx_bytes gauge
netledger_interface_today_rx_bytes{{interface=\"eth0\"}} {eth0_today_rx}
netledger_interface_today_rx_bytes{{interface=\"wg0\"}} 100
# HELP netledger_interface_today_tx_bytes Transmitted bytes on the interface for the current day.
# TYPE netledger_interface_today_tx_bytes gauge
netledger_interface_today_tx_bytes{{interface=\"eth0\"}} {eth0_today_tx}
netledger_interface_today_tx_bytes{{interface=\"wg0\"}} 200
# HELP netledger_interface_today_total_bytes Total received and transmitted bytes on the interface for the current day.
# TYPE netledger_interface_today_total_bytes gauge
netledger_interface_today_total_bytes{{interface=\"eth0\"}} {eth0_today_total}
netledger_interface_today_total_bytes{{interface=\"wg0\"}} 300
# HELP netledger_interface_cycle_rx_bytes Received bytes on the interface for the current cycle or calendar month.
# TYPE netledger_interface_cycle_rx_bytes gauge
netledger_interface_cycle_rx_bytes{{interface=\"eth0\"}} {eth0_cycle_rx}
netledger_interface_cycle_rx_bytes{{interface=\"wg0\"}} 600
# HELP netledger_interface_cycle_tx_bytes Transmitted bytes on the interface for the current cycle or calendar month.
# TYPE netledger_interface_cycle_tx_bytes gauge
netledger_interface_cycle_tx_bytes{{interface=\"eth0\"}} {eth0_cycle_tx}
netledger_interface_cycle_tx_bytes{{interface=\"wg0\"}} 450
# HELP netledger_interface_cycle_total_bytes Total received and transmitted bytes on the interface for the current cycle or calendar month.
# TYPE netledger_interface_cycle_total_bytes gauge
netledger_interface_cycle_total_bytes{{interface=\"eth0\"}} {eth0_cycle_total}
netledger_interface_cycle_total_bytes{{interface=\"wg0\"}} 1050
# HELP netledger_interface_rx_bytes_total Cumulative received bytes on the interface since tracking started.
# TYPE netledger_interface_rx_bytes_total counter
netledger_interface_rx_bytes_total{{interface=\"eth0\"}} {eth0_cycle_rx}
netledger_interface_rx_bytes_total{{interface=\"wg0\"}} 600
# HELP netledger_interface_tx_bytes_total Cumulative transmitted bytes on the interface since tracking started.
# TYPE netledger_interface_tx_bytes_total counter
netledger_interface_tx_bytes_total{{interface=\"eth0\"}} {eth0_cycle_tx}
netledger_interface_tx_bytes_total{{interface=\"wg0\"}} 450
# HELP netledger_interface_bytes_total Cumulative total received and transmitted bytes on the interface since tracking started.
# TYPE netledger_interface_bytes_total counter
netledger_interface_bytes_total{{interface=\"eth0\"}} {eth0_cycle_total}
netledger_interface_bytes_total{{interface=\"wg0\"}} 1050
# HELP netledger_quota_limit_bytes Configured monthly quota limit in bytes.
# TYPE netledger_quota_limit_bytes gauge
netledger_quota_limit_bytes{{interface=\"eth0\"}} {quota_limit}
# HELP netledger_quota_used_bytes Current cycle traffic used against the configured monthly quota in bytes.
# TYPE netledger_quota_used_bytes gauge
netledger_quota_used_bytes{{interface=\"eth0\"}} {eth0_cycle_total}
# HELP netledger_quota_used_ratio Ratio of current cycle traffic used to the configured monthly quota.
# TYPE netledger_quota_used_ratio gauge
netledger_quota_used_ratio{{interface=\"eth0\"}} 0.5
# HELP netledger_quota_status Current monthly quota status (1 for active state, 0 otherwise).
# TYPE netledger_quota_status gauge
netledger_quota_status{{interface=\"eth0\",status=\"ok\"}} 1
netledger_quota_status{{interface=\"eth0\",status=\"warning\"}} 0
netledger_quota_status{{interface=\"eth0\",status=\"exceeded\"}} 0
# HELP netledger_collect_bpf_status Resident collector eBPF service accounting health status (1 for active state, 0 otherwise).
# TYPE netledger_collect_bpf_status gauge
netledger_collect_bpf_status{{status=\"ok\"}} 1
netledger_collect_bpf_status{{status=\"degraded\"}} 0
netledger_collect_bpf_status{{status=\"off\"}} 0
netledger_collect_bpf_status{{status=\"unreadable\"}} 0
netledger_collect_bpf_status{{status=\"unknown\"}} 0
# HELP netledger_service_today_rx_bytes Received bytes attributed to a configured systemd unit on the primary interface for the current day.
# TYPE netledger_service_today_rx_bytes gauge
netledger_service_today_rx_bytes{{interface=\"eth0\",unit=\"zeta.service\"}} 600
netledger_service_today_rx_bytes{{interface=\"eth0\",unit=\"alpha.service\"}} 0
# HELP netledger_service_today_tx_bytes Transmitted bytes attributed to a configured systemd unit on the primary interface for the current day.
# TYPE netledger_service_today_tx_bytes gauge
netledger_service_today_tx_bytes{{interface=\"eth0\",unit=\"zeta.service\"}} 300
netledger_service_today_tx_bytes{{interface=\"eth0\",unit=\"alpha.service\"}} 0
# HELP netledger_service_cycle_rx_bytes Received bytes attributed to a configured systemd unit on the primary interface for the current cycle or calendar month.
# TYPE netledger_service_cycle_rx_bytes gauge
netledger_service_cycle_rx_bytes{{interface=\"eth0\",unit=\"zeta.service\"}} 1600
netledger_service_cycle_rx_bytes{{interface=\"eth0\",unit=\"alpha.service\"}} 0
# HELP netledger_service_cycle_tx_bytes Transmitted bytes attributed to a configured systemd unit on the primary interface for the current cycle or calendar month.
# TYPE netledger_service_cycle_tx_bytes gauge
netledger_service_cycle_tx_bytes{{interface=\"eth0\",unit=\"zeta.service\"}} 700
netledger_service_cycle_tx_bytes{{interface=\"eth0\",unit=\"alpha.service\"}} 0
# HELP netledger_service_unattributed_today_rx_bytes Signed unattributed received bytes on the primary interface for the current day.
# TYPE netledger_service_unattributed_today_rx_bytes gauge
netledger_service_unattributed_today_rx_bytes{{interface=\"eth0\"}} {unattr_today_rx}
# HELP netledger_service_unattributed_today_tx_bytes Signed unattributed transmitted bytes on the primary interface for the current day.
# TYPE netledger_service_unattributed_today_tx_bytes gauge
netledger_service_unattributed_today_tx_bytes{{interface=\"eth0\"}} {unattr_today_tx}
# HELP netledger_service_unattributed_cycle_rx_bytes Signed unattributed received bytes on the primary interface for the current cycle or calendar month.
# TYPE netledger_service_unattributed_cycle_rx_bytes gauge
netledger_service_unattributed_cycle_rx_bytes{{interface=\"eth0\"}} {unattr_cycle_rx}
# HELP netledger_service_unattributed_cycle_tx_bytes Signed unattributed transmitted bytes on the primary interface for the current cycle or calendar month.
# TYPE netledger_service_unattributed_cycle_tx_bytes gauge
netledger_service_unattributed_cycle_tx_bytes{{interface=\"eth0\"}} {unattr_cycle_tx}
"
        );
        assert_eq!(text, expected);

        let _ = fs::remove_dir_all(&dir);
    }
}

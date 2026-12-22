use std::fmt::Write as _;

use jiff::Timestamp;
use jiff::tz::TimeZone;

use super::aggregate::{
    ByteCount, HealthSurface, HistoryGranularity, HistoryReport, ServiceStatusRow, SignedByteCount,
    StatusReport,
};
use crate::ledger::AnomalyCounts;
use crate::units::{format_bytes, format_rate_per_day, format_signed_bytes};

impl StatusReport {
    pub fn render_table(&self, tz: &TimeZone) -> String {
        let updated_label = match &self.updated_at {
            Some(ts) if self.stale => match self.stale_age_seconds {
                Some(age) => format!(
                    "updated {}, stale {}",
                    format_local_minute(ts, tz),
                    format_stale_age(age)
                ),
                None => format!("updated {}, stale", format_local_minute(ts, tz)),
            },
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
        if self.stale {
            match self.stale_age_seconds {
                Some(age) => {
                    let _ = write!(line, " [stale {}]", format_stale_age(age));
                }
                None => line.push_str(" [stale]"),
            }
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
        if self.stale {
            match self.stale_age_seconds {
                Some(age) => {
                    let _ = writeln!(
                        out,
                        "warning: ledger is stale ({} since last update)",
                        format_stale_age(age)
                    );
                }
                None => {
                    let _ = writeln!(out, "warning: ledger is stale");
                }
            }
        }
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

pub fn format_stale_age(age_secs: u64) -> String {
    if age_secs < 60 {
        return format!("{age_secs}s");
    }
    if age_secs < 3_600 {
        let mins = age_secs / 60;
        let secs = age_secs % 60;
        return if secs == 0 {
            format!("{mins}m")
        } else {
            format!("{mins}m{secs}s")
        };
    }
    if age_secs < 86_400 {
        let hours = age_secs / 3_600;
        let mins = (age_secs % 3_600) / 60;
        return if mins == 0 {
            format!("{hours}h")
        } else {
            format!("{hours}h{mins}m")
        };
    }
    let days = age_secs / 86_400;
    let hours = (age_secs % 86_400) / 3_600;
    if hours == 0 {
        format!("{days}d")
    } else {
        format!("{days}d{hours}h")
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

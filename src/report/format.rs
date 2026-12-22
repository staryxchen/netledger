use std::fmt;
use std::io;

use jiff::Timestamp;
use jiff::tz::TimeZone;

use super::aggregate::{
    ByteCount, HealthSurface, HistoryGranularity, HistoryReport, ServiceStatusRow, SignedByteCount,
    StatusReport,
};
use crate::ledger::AnomalyCounts;
use crate::units::{display_bytes, display_signed_bytes, format_rate_per_day};

impl StatusReport {
    pub fn write_table(&self, tz: &TimeZone, out: &mut impl io::Write) -> io::Result<()> {
        let updated_label = match &self.updated_at {
            Some(ts) => format!("updated {}", format_local_minute(ts, tz)),
            None => "no samples yet".to_string(),
        };

        writeln!(
            out,
            "{} ({}, {updated_label})",
            self.interface, self.timezone
        )?;
        writeln!(
            out,
            "{:<10} {:>11} / {:>11} / {:>11} / {:>11}",
            "", "rx", "tx", "total", "estimated"
        )?;
        writeln!(
            out,
            "  {:<8} {:>11} / {:>11} / {:>11} / {:>11}",
            "today:",
            display_bytes(self.today.rx_bytes),
            display_bytes(self.today.tx_bytes),
            display_bytes(self.today.total_bytes),
            display_optional_bytes(self.today.estimated_bytes),
        )?;
        writeln!(
            out,
            "  {:<8} {:>11} / {:>11} / {:>11} / {:>11}",
            format!("{}:", self.month.month),
            display_bytes(self.month.rx_bytes),
            display_bytes(self.month.tx_bytes),
            display_bytes(self.month.total_bytes),
            display_optional_bytes(self.month.estimated_bytes),
        )?;

        self.write_services(out)?;
        if self.missing {
            writeln!(
                out,
                "note: interface '{}' is currently missing",
                self.interface
            )?;
        }
        if let Some(summary) = format_anomalies(&self.anomalies) {
            writeln!(out, "anomalies: {summary}")?;
        }
        Ok(())
    }

    pub fn render_table(&self, tz: &TimeZone) -> String {
        let mut buf = Vec::new();
        let _ = self.write_table(tz, &mut buf);
        String::from_utf8(buf).unwrap_or_default()
    }

    pub fn render_compact(&self) -> String {
        let mut line = format!(
            "{} today={} (rx={} tx={}) month={} avg={} est={}",
            self.interface,
            display_bytes(self.today.total_bytes),
            display_bytes(self.today.rx_bytes),
            display_bytes(self.today.tx_bytes),
            display_bytes(self.month.total_bytes),
            format_rate_per_day(self.month.daily_avg_bytes),
            display_optional_bytes(self.month.estimated_bytes),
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

    pub fn write_json(&self, out: &mut impl io::Write) -> io::Result<()> {
        serde_json::to_writer_pretty(&mut *out, self)?;
        out.write_all(b"\n")
    }

    pub fn render_json(&self) -> String {
        let mut buf = Vec::new();
        let _ = self.write_json(&mut buf);
        if buf.last() == Some(&b'\n') {
            buf.pop();
        }
        String::from_utf8(buf).unwrap_or_default()
    }

    fn write_services(&self, out: &mut impl io::Write) -> io::Result<()> {
        let has_rows = self.services.as_ref().is_some_and(|rows| !rows.is_empty());
        if !has_rows && self.collect_health.is_none() {
            return Ok(());
        }
        writeln!(out)?;
        writeln!(out, "services (primary {}):", self.interface)?;
        if let Some(health) = &self.collect_health {
            writeln!(out, "  {}", format_health_line(health))?;
        }
        let Some(rows) = &self.services else {
            return Ok(());
        };
        let Some(unattributed) = &self.unattributed else {
            return Ok(());
        };
        if unattributed.today.is_none() && unattributed.month.is_none() {
            return Ok(());
        }
        let width = service_label_width(rows);
        writeln!(
            out,
            "    {:<width$}  {:>11} / {:>11} / {:>11}",
            "", "rx", "tx", "total"
        )?;
        if let Some(signed) = unattributed.today {
            let period_rows = period_rows(rows, true);
            write_period(out, "today", &period_rows, signed, width)?;
        }
        if let Some(signed) = unattributed.month {
            let period_rows = period_rows(rows, false);
            write_period(out, &self.month.month, &period_rows, signed, width)?;
        }
        Ok(())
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
                display_signed_bytes(today.total_bytes)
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
    pub fn write_table(&self, out: &mut impl io::Write) -> io::Result<()> {
        let header_col = match self.granularity {
            HistoryGranularity::Daily => "date",
            HistoryGranularity::Monthly => "month",
        };
        let width = self.label_width(header_col);
        let child_width = width.saturating_sub(2);
        writeln!(
            out,
            "{} {} ({})",
            self.interface, self.granularity, self.timezone
        )?;
        if let Some(health) = &self.collect_health {
            writeln!(out, "{}", format_health_line(health))?;
        }
        if self.rows.is_empty() {
            writeln!(out, "(no data)")?;
            return Ok(());
        }
        writeln!(
            out,
            "{:<width$} {:>11} | {:>11} | {:>11}",
            header_col, "rx", "tx", "total"
        )?;
        for _ in 0..=width {
            out.write_all(b"-")?;
        }
        writeln!(out, "+-------------+-------------+------------")?;
        for row in &self.rows {
            writeln!(
                out,
                "{:<width$} {:>11} | {:>11} | {:>11}",
                row.period,
                display_bytes(row.rx_bytes),
                display_bytes(row.tx_bytes),
                display_bytes(row.total_bytes),
            )?;
            if let Some(services) = &row.services {
                for svc in services {
                    writeln!(
                        out,
                        "  {:<child_width$} {:>11} | {:>11} | {:>11}",
                        svc.unit,
                        display_bytes(svc.rx_bytes),
                        display_bytes(svc.tx_bytes),
                        display_bytes(svc.total_bytes),
                    )?;
                }
            }
            if let Some(unattributed) = &row.unattributed {
                writeln!(
                    out,
                    "  {:<child_width$} {:>11} | {:>11} | {:>11}",
                    "unattributed",
                    display_signed_bytes(unattributed.rx_bytes),
                    display_signed_bytes(unattributed.tx_bytes),
                    display_signed_bytes(unattributed.total_bytes),
                )?;
            }
        }
        Ok(())
    }

    pub fn render_table(&self) -> String {
        let mut buf = Vec::new();
        let _ = self.write_table(&mut buf);
        String::from_utf8(buf).unwrap_or_default()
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

    pub fn write_json(&self, out: &mut impl io::Write) -> io::Result<()> {
        serde_json::to_writer_pretty(&mut *out, self)?;
        out.write_all(b"\n")
    }

    pub fn render_json(&self) -> String {
        let mut buf = Vec::new();
        let _ = self.write_json(&mut buf);
        if buf.last() == Some(&b'\n') {
            buf.pop();
        }
        String::from_utf8(buf).unwrap_or_default()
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

struct DisplayOptionalBytes(Option<u64>);

impl fmt::Display for DisplayOptionalBytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(v) => display_bytes(v).fmt(f),
            None => f.pad("--"),
        }
    }
}

fn display_optional_bytes(bytes: Option<u64>) -> impl fmt::Display {
    DisplayOptionalBytes(bytes)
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

fn write_period(
    out: &mut impl io::Write,
    label: &str,
    rows: &[(&str, &ByteCount)],
    unattributed: SignedByteCount,
    width: usize,
) -> io::Result<()> {
    writeln!(out, "  {label}:")?;
    for (name, bytes) in rows {
        writeln!(
            out,
            "    {name:<width$}  {:>11} / {:>11} / {:>11}",
            display_bytes(bytes.rx_bytes),
            display_bytes(bytes.tx_bytes),
            display_bytes(bytes.total_bytes),
        )?;
    }
    writeln!(
        out,
        "    {:<width$}  {:>11} / {:>11} / {:>11}",
        "unattributed",
        display_signed_bytes(unattributed.rx_bytes),
        display_signed_bytes(unattributed.tx_bytes),
        display_signed_bytes(unattributed.total_bytes),
    )
}

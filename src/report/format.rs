use std::borrow::Cow;
use std::fmt::Write as _;

use jiff::Timestamp;
use jiff::tz::TimeZone;

use super::aggregate::{
    AlertMode, AlertReport, AllHistoryEntry, AllHistoryReport, AllStatusEntry, AllStatusReport,
    AllTimeStatus, ByteCount, DayStatus, HealthSurface, HistoryGranularity, HistoryReport,
    HistoryRow, MonthStatus, PreviousDayStatus, PreviousMonthStatus, QuotaStatus,
    REPORT_SCHEMA_VERSION, ServiceStatusRow, SignedByteCount, StatusReport, UnattributedStatus,
};
use crate::ledger::AnomalyCounts;
use crate::units::{format_bytes, format_rate_per_day, format_rate_per_sec, format_signed_bytes};

const MIN_NUMERIC_COL_WIDTH: usize = 12;
const STATUS_COL_HEADERS: [&str; 5] = ["rx", "tx", "total", "avg rate", "estimated"];
const HISTORY_COL_HEADERS: [&str; 4] = ["rx", "tx", "total", "avg rate"];
const STATUS_CSV_HEADER: &str = "interface,timezone,updated_at,missing,stale,today_date,today_rx_bytes,today_tx_bytes,today_total_bytes,today_estimated_bytes,month_period,month_rx_bytes,month_tx_bytes,month_total_bytes,month_daily_avg_bytes,month_estimated_bytes\n";
const HISTORY_CSV_HEADER: &str = "interface,granularity,period,rx_bytes,tx_bytes,total_bytes\n";
const HISTORY_BY_SERVICE_CSV_HEADER: &str =
    "interface,granularity,period,unit,rx_bytes,tx_bytes,total_bytes\n";

struct StatusSection<'a> {
    interface: &'a str,
    timezone: &'a str,
    updated_at: Option<&'a str>,
    missing: bool,
    stale: bool,
    stale_age_seconds: Option<u64>,
    today: &'a DayStatus,
    month: &'a MonthStatus,
    yesterday: Option<&'a PreviousDayStatus>,
    previous_month: Option<&'a PreviousMonthStatus>,
    all_time: Option<&'a AllTimeStatus>,
    quota: Option<&'a QuotaStatus>,
    services: Option<&'a [ServiceStatusRow]>,
    unattributed: Option<UnattributedStatus>,
    collect_health: Option<&'a HealthSurface>,
}

impl StatusSection<'_> {
    fn formatted_summary_cells(&self) -> StatusSummaryCells {
        StatusSummaryCells {
            yesterday: self.yesterday.map(|day| {
                [
                    format_bytes(day.rx_bytes),
                    format_bytes(day.tx_bytes),
                    format_bytes(day.total_bytes),
                    format_optional_rate_per_sec(day.avg_rate_bps),
                    "--".to_string(),
                ]
            }),
            today: [
                format_bytes(self.today.rx_bytes),
                format_bytes(self.today.tx_bytes),
                format_bytes(self.today.total_bytes),
                format_optional_rate_per_sec(self.today.avg_rate_bps),
                format_optional_bytes(self.today.estimated_bytes),
            ],
            previous_month: self.previous_month.map(|month| {
                [
                    format_bytes(month.rx_bytes),
                    format_bytes(month.tx_bytes),
                    format_bytes(month.total_bytes),
                    format_optional_rate_per_sec(month.avg_rate_bps),
                    "--".to_string(),
                ]
            }),
            month: [
                format_bytes(self.month.rx_bytes),
                format_bytes(self.month.tx_bytes),
                format_bytes(self.month.total_bytes),
                format_optional_rate_per_sec(self.month.avg_rate_bps),
                format_optional_bytes(self.month.estimated_bytes),
            ],
            all_time: self.all_time.map(|total| {
                [
                    format_bytes(total.rx_bytes),
                    format_bytes(total.tx_bytes),
                    format_bytes(total.total_bytes),
                    "--".to_string(),
                    "--".to_string(),
                ]
            }),
        }
    }

    fn is_custom_cycle(&self) -> bool {
        self.month.month.contains("..")
    }

    fn month_summary_label(&self) -> Cow<'static, str> {
        if self.is_custom_cycle() {
            Cow::Borrowed("cycle:")
        } else {
            Cow::Owned(format!("{}:", self.month.month))
        }
    }

    fn previous_month_summary_label(&self) -> Option<Cow<'static, str>> {
        self.previous_month.map(|prev| {
            if self.is_custom_cycle() || prev.month.contains("..") {
                Cow::Borrowed("prev cycle:")
            } else {
                Cow::Owned(format!("{}:", prev.month))
            }
        })
    }

    fn summary_label_width(&self) -> usize {
        let mut width = 8.max(self.month_summary_label().len());
        if self.yesterday.is_some() {
            width = width.max("yesterday:".len());
        }
        if let Some(prev_label) = self.previous_month_summary_label() {
            width = width.max(prev_label.len());
        }
        if self.all_time.is_some() {
            width = width.max("all-time:".len());
        }
        width
    }

    fn append_summary_section(
        &self,
        out: &mut String,
        tz: &TimeZone,
        mark_primary: bool,
        label_width: usize,
        col_widths: [usize; 5],
        cells: &StatusSummaryCells,
    ) {
        let updated_label =
            format_updated_label(self.updated_at, self.stale, self.stale_age_seconds, tz);
        if mark_primary {
            let _ = writeln!(
                out,
                "{} [primary] ({}, {updated_label})",
                self.interface, self.timezone
            );
        } else {
            let _ = writeln!(
                out,
                "{} ({}, {updated_label})",
                self.interface, self.timezone
            );
        }
        if self.is_custom_cycle() {
            let _ = writeln!(out, "  period: {}", self.month.month);
        }
        if let Some(all_time) = self.all_time {
            let _ = writeln!(out, "  since: {}", all_time.since);
        }
        let month_label = self.month_summary_label();
        append_status_summary_row(out, "", label_width, col_widths, &STATUS_COL_HEADERS);
        if let Some(yesterday) = &cells.yesterday {
            append_status_summary_row(out, "yesterday:", label_width, col_widths, yesterday);
        }
        append_status_summary_row(out, "today:", label_width, col_widths, &cells.today);
        if let (Some(prev_label), Some(prev_cells)) =
            (self.previous_month_summary_label(), &cells.previous_month)
        {
            append_status_summary_row(out, &prev_label, label_width, col_widths, prev_cells);
        }
        append_status_summary_row(out, &month_label, label_width, col_widths, &cells.month);
        if let Some(all_time) = &cells.all_time {
            append_status_summary_row(out, "all-time:", label_width, col_widths, all_time);
        }

        if let Some(quota) = self.quota {
            append_quota_table_lines(out, quota);
        }

        self.append_services(out);
        if self.missing {
            let _ = writeln!(
                out,
                "note: interface '{}' is currently missing",
                self.interface
            );
        }
    }

    fn render_compact(&self) -> String {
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
        if let Some(quota) = self.quota {
            let _ = write!(line, " {}", format_quota_compact(quota));
        } else if self.month.month.contains("..") {
            let _ = write!(line, " period={}", self.month.month);
        }
        if let Some(suffix) = self.service_compact_suffix() {
            line.push(' ');
            line.push_str(&suffix);
        }
        append_health_tags(
            &mut line,
            self.missing,
            self.updated_at,
            self.stale,
            self.stale_age_seconds,
        );
        line.push('\n');
        line
    }

    fn append_oneline(&self, out: &mut String) {
        let today_est = format_optional_raw_bytes(self.today.estimated_bytes);
        let month_avg = round_non_negative_u64(self.month.daily_avg_bytes);
        let month_est = format_optional_raw_bytes(self.month.estimated_bytes);
        let _ = writeln!(
            out,
            "{};{};{};{};{};{};{};{};{};{};{};{};{};{};{}",
            REPORT_SCHEMA_VERSION,
            self.interface,
            self.today.date,
            self.today.rx_bytes,
            self.today.tx_bytes,
            self.today.total_bytes,
            today_est,
            self.month.month,
            self.month.rx_bytes,
            self.month.tx_bytes,
            self.month.total_bytes,
            month_avg,
            month_est,
            u8::from(self.missing),
            u8::from(self.stale),
        );
    }

    fn append_csv_row(&self, out: &mut String) {
        let missing = if self.missing { "1" } else { "0" };
        let stale = if self.stale { "1" } else { "0" };
        let today_rx = self.today.rx_bytes.to_string();
        let today_tx = self.today.tx_bytes.to_string();
        let today_total = self.today.total_bytes.to_string();
        let today_est = format_optional_raw_bytes(self.today.estimated_bytes);
        let month_rx = self.month.rx_bytes.to_string();
        let month_tx = self.month.tx_bytes.to_string();
        let month_total = self.month.total_bytes.to_string();
        let month_avg = round_non_negative_u64(self.month.daily_avg_bytes).to_string();
        let month_est = format_optional_raw_bytes(self.month.estimated_bytes);
        append_csv_row(
            out,
            &[
                self.interface,
                self.timezone,
                self.updated_at.unwrap_or(""),
                missing,
                stale,
                &self.today.date,
                &today_rx,
                &today_tx,
                &today_total,
                &today_est,
                &self.month.month,
                &month_rx,
                &month_tx,
                &month_total,
                &month_avg,
                &month_est,
            ],
        );
    }

    fn append_services(&self, out: &mut String) {
        let has_rows = self.services.is_some_and(|rows| !rows.is_empty());
        if !has_rows && self.collect_health.is_none() {
            return;
        }
        let _ = writeln!(out);
        let _ = writeln!(out, "services (primary {}):", self.interface);
        if let Some(health) = self.collect_health {
            let _ = writeln!(out, "  {}", format_health_line(health));
        }
        let Some(rows) = self.services else {
            return;
        };
        let Some(unattributed) = &self.unattributed else {
            return;
        };
        if unattributed.today.is_none() && unattributed.month.is_none() {
            return;
        }
        let width = service_label_width(rows);
        let today_period = unattributed
            .today
            .map(|signed| format_period_rows("today", &period_rows(rows, true), signed));
        let month_period = unattributed
            .month
            .map(|signed| format_period_rows(&self.month.month, &period_rows(rows, false), signed));
        let col_width = today_period
            .iter()
            .chain(month_period.iter())
            .flat_map(|period| period.rows.iter())
            .flat_map(|row| [row.rx.len(), row.tx.len(), row.total.len()])
            .fold(MIN_NUMERIC_COL_WIDTH, usize::max);
        let _ = writeln!(
            out,
            "    {:<width$}  {:>col_width$} / {:>col_width$} / {:>col_width$}",
            "", "rx", "tx", "total"
        );
        if let Some(period) = &today_period {
            append_period(out, period, width, col_width);
        }
        if let Some(period) = &month_period {
            append_period(out, period, width, col_width);
        }
    }

    fn service_compact_suffix(&self) -> Option<String> {
        let mut parts = Vec::new();
        if let Some(today) = self.unattributed.and_then(|item| item.today) {
            let count = self
                .services
                .map(|rows| rows.iter().filter(|row| row.today.is_some()).count())
                .unwrap_or(0);
            parts.push(format!("svc={count}"));
            parts.push(format!(
                "unattributed={}",
                format_signed_bytes(today.total_bytes)
            ));
        }
        if let Some(health) = self.collect_health {
            parts.push(format_compact_health(health));
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(" "))
        }
    }
}

impl StatusReport {
    fn as_section(&self) -> StatusSection<'_> {
        StatusSection {
            interface: &self.interface,
            timezone: &self.timezone,
            updated_at: self.updated_at.as_deref(),
            missing: self.missing,
            stale: self.stale,
            stale_age_seconds: self.stale_age_seconds,
            today: &self.today,
            month: &self.month,
            yesterday: self.yesterday.as_ref(),
            previous_month: self.previous_month.as_ref(),
            all_time: self.all_time.as_ref(),
            quota: self.quota.as_ref(),
            services: self.services.as_deref(),
            unattributed: self.unattributed,
            collect_health: self.collect_health.as_ref(),
        }
    }

    pub fn render_table(&self, tz: &TimeZone) -> String {
        let section = self.as_section();
        let cells = section.formatted_summary_cells();
        let label_width = section.summary_label_width();
        let col_widths = cells.col_widths();

        let mut out = String::new();
        section.append_summary_section(&mut out, tz, false, label_width, col_widths, &cells);
        if let Some(summary) = format_anomalies(&self.anomalies) {
            let _ = writeln!(out, "anomalies: {summary}");
        }
        out
    }

    pub fn render_compact(&self) -> String {
        self.as_section().render_compact()
    }

    pub fn render_oneline(&self) -> String {
        let mut out = String::new();
        self.as_section().append_oneline(&mut out);
        out
    }

    pub fn render_csv(&self) -> String {
        let mut out = String::from(STATUS_CSV_HEADER);
        self.as_section().append_csv_row(&mut out);
        out
    }

    pub fn render_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("StatusReport serialization never fails")
    }
}

impl AllStatusReport {
    fn entry_section<'a>(&'a self, entry: &'a AllStatusEntry) -> StatusSection<'a> {
        StatusSection {
            interface: &entry.interface,
            timezone: &self.timezone,
            updated_at: self.updated_at.as_deref(),
            missing: entry.missing,
            stale: self.stale,
            stale_age_seconds: self.stale_age_seconds,
            today: &entry.today,
            month: &entry.month,
            yesterday: entry.yesterday.as_ref(),
            previous_month: entry.previous_month.as_ref(),
            all_time: entry.all_time.as_ref(),
            quota: entry.quota.as_ref(),
            services: entry.services.as_deref(),
            unattributed: entry.unattributed,
            collect_health: entry.collect_health.as_ref(),
        }
    }

    pub fn render_table(&self, tz: &TimeZone) -> String {
        let sections: Vec<StatusSection<'_>> = self
            .interfaces
            .iter()
            .map(|entry| self.entry_section(entry))
            .collect();
        let all_cells: Vec<StatusSummaryCells> = sections
            .iter()
            .map(StatusSection::formatted_summary_cells)
            .collect();
        let label_width = sections
            .iter()
            .map(StatusSection::summary_label_width)
            .fold(8, usize::max);
        let mut col_widths = STATUS_COL_HEADERS.map(str::len);
        for cells in &all_cells {
            for (width, cell_width) in col_widths.iter_mut().zip(cells.col_widths()) {
                *width = (*width).max(cell_width);
            }
        }

        let mut out = String::new();
        for (idx, ((entry, section), cells)) in self
            .interfaces
            .iter()
            .zip(sections.iter())
            .zip(all_cells.iter())
            .enumerate()
        {
            if idx > 0 {
                let _ = writeln!(out);
            }
            section.append_summary_section(
                &mut out,
                tz,
                entry.primary,
                label_width,
                col_widths,
                cells,
            );
        }
        if let Some(summary) = format_anomalies(&self.anomalies) {
            let _ = writeln!(out, "anomalies: {summary}");
        }
        out
    }

    pub fn render_compact(&self) -> String {
        let mut out = String::new();
        for entry in &self.interfaces {
            out.push_str(&self.entry_section(entry).render_compact());
        }
        out
    }

    pub fn render_oneline(&self) -> String {
        let mut out = String::new();
        for entry in &self.interfaces {
            self.entry_section(entry).append_oneline(&mut out);
        }
        out
    }

    pub fn render_csv(&self) -> String {
        let mut out = String::from(STATUS_CSV_HEADER);
        for entry in &self.interfaces {
            self.entry_section(entry).append_csv_row(&mut out);
        }
        out
    }

    pub fn render_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("AllStatusReport serialization never fails")
    }
}

impl AlertReport {
    pub fn render_text(&self) -> String {
        let status_upper = self.status.as_str().to_ascii_uppercase();
        let mut line = match (self.mode, self.estimated_bytes) {
            (AlertMode::Estimate, None) => format!(
                "{} {} estimate: unavailable (actual {} / {}, {:.1}%, warn {}%) -> {status_upper}",
                self.interface,
                self.period,
                format_bytes(self.used_bytes),
                format_bytes(self.limit_bytes),
                self.used_percent,
                self.warn_percent,
            ),
            _ => format!(
                "{} {} {}: {} / {} ({:.1}%, warn {}%) -> {status_upper}",
                self.interface,
                self.period,
                self.mode.as_str(),
                format_bytes(self.evaluated_bytes),
                format_bytes(self.limit_bytes),
                self.evaluated_percent,
                self.warn_percent,
            ),
        };
        append_health_tags(
            &mut line,
            self.missing,
            self.updated_at.as_deref(),
            self.stale,
            self.stale_age_seconds,
        );
        line.push('\n');
        line
    }

    pub fn render_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("AlertReport serialization never fails")
    }
}

fn append_health_tags(
    out: &mut String,
    missing: bool,
    updated_at: Option<&str>,
    stale: bool,
    stale_age_seconds: Option<u64>,
) {
    if missing {
        out.push_str(" [missing]");
    }
    if updated_at.is_none() {
        out.push_str(" [no samples]");
    }
    if stale {
        match stale_age_seconds {
            Some(age) => {
                let _ = write!(out, " [stale {}]", format_stale_age(age));
            }
            None => out.push_str(" [stale]"),
        }
    }
}

fn append_quota_table_lines(out: &mut String, quota: &QuotaStatus) {
    let delta = if quota.overage_bytes > 0 {
        format!("{} over", format_bytes(quota.overage_bytes))
    } else {
        format!("{} remaining", format_bytes(quota.remaining_bytes))
    };
    let _ = writeln!(
        out,
        "  quota: {} / {} ({:.1}%, {delta})",
        format_bytes(quota.used_bytes),
        format_bytes(quota.limit_bytes),
        quota.used_percent,
    );
    match (quota.estimated_percent, quota.estimated_state) {
        (Some(est_pct), Some(est_state)) => {
            let _ = writeln!(
                out,
                "         status: {}, est: {est_pct:.1}% ({})",
                quota.state.as_str(),
                est_state.as_str(),
            );
        }
        _ => {
            let _ = writeln!(out, "         status: {}", quota.state.as_str());
        }
    }
}

fn format_quota_compact(quota: &QuotaStatus) -> String {
    let delta = if quota.overage_bytes > 0 {
        format!("over={}", format_bytes(quota.overage_bytes))
    } else {
        format!("rem={}", format_bytes(quota.remaining_bytes))
    };
    let mut out = format!(
        "period={} quota={}/{} ({:.1}%, {}) {delta}",
        quota.period,
        format_bytes(quota.used_bytes),
        format_bytes(quota.limit_bytes),
        quota.used_percent,
        quota.state.as_str(),
    );
    if let (Some(est_pct), Some(est_state)) = (quota.estimated_percent, quota.estimated_state) {
        let _ = write!(out, " est_quota={est_pct:.1}% ({})", est_state.as_str());
    }
    out
}

fn append_status_summary_row<S: AsRef<str>>(
    out: &mut String,
    label: &str,
    label_width: usize,
    col_widths: [usize; 5],
    cells: &[S; 5],
) {
    let [w0, w1, w2, w3, w4] = col_widths;
    let _ = writeln!(
        out,
        "  {:<label_width$} {:>w0$} / {:>w1$} / {:>w2$} / {:>w3$} / {:>w4$}",
        label,
        cells[0].as_ref(),
        cells[1].as_ref(),
        cells[2].as_ref(),
        cells[3].as_ref(),
        cells[4].as_ref(),
    );
}

struct StatusSummaryCells {
    yesterday: Option<[String; 5]>,
    today: [String; 5],
    previous_month: Option<[String; 5]>,
    month: [String; 5],
    all_time: Option<[String; 5]>,
}

impl StatusSummaryCells {
    fn col_widths(&self) -> [usize; 5] {
        let mut widths = STATUS_COL_HEADERS.map(str::len);
        let rows = self
            .yesterday
            .iter()
            .chain(std::iter::once(&self.today))
            .chain(self.previous_month.iter())
            .chain(std::iter::once(&self.month))
            .chain(self.all_time.iter());
        for row in rows {
            for (width, cell) in widths.iter_mut().zip(row.iter()) {
                *width = (*width).max(cell.len());
            }
        }
        widths
    }
}

fn format_updated_label(
    updated_at: Option<&str>,
    stale: bool,
    stale_age_seconds: Option<u64>,
    tz: &TimeZone,
) -> String {
    match updated_at {
        Some(ts) if stale => match stale_age_seconds {
            Some(age) => format!(
                "updated {}, stale {}",
                format_local_minute(ts, tz),
                format_stale_age(age)
            ),
            None => format!("updated {}, stale", format_local_minute(ts, tz)),
        },
        Some(ts) => format!("updated {}", format_local_minute(ts, tz)),
        None => "no samples yet".to_string(),
    }
}

struct HistorySection<'a> {
    interface: &'a str,
    timezone: &'a str,
    updated_at: Option<&'a str>,
    missing: bool,
    granularity: HistoryGranularity,
    window_start: Option<&'a str>,
    window_end: Option<&'a str>,
    top: Option<u32>,
    total: &'a ByteCount,
    total_avg_rate_bps: Option<f64>,
    estimated: Option<&'a ByteCount>,
    rows: &'a [HistoryRow],
    stale: bool,
    stale_age_seconds: Option<u64>,
    collect_health: Option<&'a HealthSurface>,
}

impl HistorySection<'_> {
    fn append_table(&self, out: &mut String, mark_primary: bool) {
        let header_col = match self.granularity {
            HistoryGranularity::Daily => "date",
            HistoryGranularity::Weekly => "week",
            HistoryGranularity::Monthly => {
                if self.rows.iter().any(|row| row.period.contains("..")) {
                    "cycle"
                } else {
                    "month"
                }
            }
            HistoryGranularity::Yearly => "year",
        };
        let width = self.label_width(header_col);
        let child_width = width.saturating_sub(2);
        let mut meta = vec![self.timezone.to_string()];
        if let Some(top) = self.top {
            meta.push(format!("top {top}"));
        }
        let iface_label = if mark_primary {
            format!("{} [primary]", self.interface)
        } else {
            self.interface.to_string()
        };
        match (self.window_start, self.window_end) {
            (Some(start), Some(end)) => {
                let _ = writeln!(
                    out,
                    "{iface_label} {} {start}..{end} ({})",
                    self.granularity,
                    meta.join(", ")
                );
            }
            (Some(start), None) => {
                let _ = writeln!(
                    out,
                    "{iface_label} {} from {start} ({})",
                    self.granularity,
                    meta.join(", ")
                );
            }
            (None, Some(end)) => {
                let _ = writeln!(
                    out,
                    "{iface_label} {} through {end} ({})",
                    self.granularity,
                    meta.join(", ")
                );
            }
            (None, None) => {
                let _ = writeln!(
                    out,
                    "{iface_label} {} ({})",
                    self.granularity,
                    meta.join(", ")
                );
            }
        }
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
        if let Some(health) = self.collect_health {
            let _ = writeln!(out, "{}", format_health_line(health));
        }
        if self.rows.is_empty() {
            if self.updated_at.is_none() {
                let _ = writeln!(out, "(no samples yet)");
            } else {
                let _ = writeln!(out, "(no data)");
            }
            if self.missing {
                let _ = writeln!(
                    out,
                    "note: interface '{}' is currently missing",
                    self.interface
                );
            }
            return;
        }
        let mut rendered_rows = Vec::with_capacity(self.rows.len());
        let mut col_widths = HISTORY_COL_HEADERS.map(str::len);
        let mut update_widths = |cells: &[String; 4]| {
            for (col_w, cell) in col_widths.iter_mut().zip(cells.iter()) {
                *col_w = (*col_w).max(cell.len());
            }
        };
        for row in self.rows {
            let cells = [
                format_bytes(row.rx_bytes),
                format_bytes(row.tx_bytes),
                format_bytes(row.total_bytes),
                format_optional_rate_per_sec(row.avg_rate_bps),
            ];
            update_widths(&cells);
            rendered_rows.push((row.period.as_str(), false, cells));
            if let Some(services) = &row.services {
                for svc in services {
                    let cells = [
                        format_bytes(svc.rx_bytes),
                        format_bytes(svc.tx_bytes),
                        format_bytes(svc.total_bytes),
                        format_optional_rate_per_sec(svc.avg_rate_bps),
                    ];
                    update_widths(&cells);
                    rendered_rows.push((svc.unit.as_str(), true, cells));
                }
            }
            if let Some(unattributed) = &row.unattributed {
                let cells = [
                    format_signed_bytes(unattributed.rx_bytes),
                    format_signed_bytes(unattributed.tx_bytes),
                    format_signed_bytes(unattributed.total_bytes),
                    "--".to_string(),
                ];
                update_widths(&cells);
                rendered_rows.push(("unattributed", true, cells));
            }
        }
        let total_cells = [
            format_bytes(self.total.rx_bytes),
            format_bytes(self.total.tx_bytes),
            format_bytes(self.total.total_bytes),
            format_optional_rate_per_sec(self.total_avg_rate_bps),
        ];
        update_widths(&total_cells);
        let estimated_cells = self.estimated.map(|est| {
            let cells = [
                format_bytes(est.rx_bytes),
                format_bytes(est.tx_bytes),
                format_bytes(est.total_bytes),
                "--".to_string(),
            ];
            update_widths(&cells);
            cells
        });

        let [w0, w1, w2, w3] = col_widths;
        let divider = format!(
            "{}+{}+{}+{}",
            "-".repeat(width + w0 + 2),
            "-".repeat(w1 + 2),
            "-".repeat(w2 + 2),
            "-".repeat(w3 + 1),
        );
        append_history_table_row(
            out,
            header_col,
            false,
            width,
            child_width,
            col_widths,
            &HISTORY_COL_HEADERS,
        );
        let _ = writeln!(out, "{divider}");
        for (label, indented, cells) in rendered_rows {
            append_history_table_row(out, label, indented, width, child_width, col_widths, &cells);
        }
        let _ = writeln!(out, "{divider}");
        append_history_table_row(
            out,
            "total",
            false,
            width,
            child_width,
            col_widths,
            &total_cells,
        );
        if let Some(est_cells) = estimated_cells {
            append_history_table_row(
                out,
                "estimated",
                false,
                width,
                child_width,
                col_widths,
                &est_cells,
            );
        }
        if self.missing {
            let _ = writeln!(
                out,
                "note: interface '{}' is currently missing",
                self.interface
            );
        }
    }

    fn append_csv_rows(&self, out: &mut String, include_unit: bool) {
        let granularity = self.granularity.to_string();
        for row in self.rows {
            if include_unit {
                append_history_csv_row(
                    out,
                    self.interface,
                    &granularity,
                    &row.period,
                    Some(""),
                    [row.rx_bytes, row.tx_bytes, row.total_bytes],
                );
                if let Some(services) = &row.services {
                    for svc in services {
                        append_history_csv_row(
                            out,
                            self.interface,
                            &granularity,
                            &row.period,
                            Some(&svc.unit),
                            [svc.rx_bytes, svc.tx_bytes, svc.total_bytes],
                        );
                    }
                }
                if let Some(unattributed) = &row.unattributed {
                    append_history_csv_row(
                        out,
                        self.interface,
                        &granularity,
                        &row.period,
                        Some("unattributed"),
                        [
                            unattributed.rx_bytes,
                            unattributed.tx_bytes,
                            unattributed.total_bytes,
                        ],
                    );
                }
            } else {
                append_history_csv_row(
                    out,
                    self.interface,
                    &granularity,
                    &row.period,
                    None,
                    [row.rx_bytes, row.tx_bytes, row.total_bytes],
                );
            }
        }
    }

    fn label_width(&self, header_col: &str) -> usize {
        let mut width = header_col.len().max(10);
        for row in self.rows {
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
}

fn append_history_table_row<S: AsRef<str>>(
    out: &mut String,
    label: &str,
    indented: bool,
    width: usize,
    child_width: usize,
    col_widths: [usize; 4],
    cells: &[S; 4],
) {
    let [w0, w1, w2, w3] = col_widths;
    let (prefix, label_width) = if indented {
        ("  ", child_width)
    } else {
        ("", width)
    };
    let _ = writeln!(
        out,
        "{prefix}{:<label_width$} {:>w0$} | {:>w1$} | {:>w2$} | {:>w3$}",
        label,
        cells[0].as_ref(),
        cells[1].as_ref(),
        cells[2].as_ref(),
        cells[3].as_ref(),
    );
}

fn append_history_csv_row<T: std::fmt::Display>(
    out: &mut String,
    interface: &str,
    granularity: &str,
    period: &str,
    unit: Option<&str>,
    [rx_bytes, tx_bytes, total_bytes]: [T; 3],
) {
    let rx = rx_bytes.to_string();
    let tx = tx_bytes.to_string();
    let total = total_bytes.to_string();
    if let Some(unit) = unit {
        append_csv_row(
            out,
            &[interface, granularity, period, unit, &rx, &tx, &total],
        );
    } else {
        append_csv_row(out, &[interface, granularity, period, &rx, &tx, &total]);
    }
}

impl HistoryReport {
    fn as_section(&self) -> HistorySection<'_> {
        HistorySection {
            interface: &self.interface,
            timezone: &self.timezone,
            updated_at: self.updated_at.as_deref(),
            missing: self.missing,
            granularity: self.granularity,
            window_start: self.window_start.as_deref(),
            window_end: self.window_end.as_deref(),
            top: self.top,
            total: &self.total,
            total_avg_rate_bps: self.avg_rate_bps,
            estimated: self.estimated.as_ref(),
            rows: &self.rows,
            stale: self.stale,
            stale_age_seconds: self.stale_age_seconds,
            collect_health: self.collect_health.as_ref(),
        }
    }

    pub fn render_table(&self) -> String {
        let mut out = String::new();
        self.as_section().append_table(&mut out, false);
        out
    }

    pub fn render_csv(&self, by_service: bool) -> String {
        let include_unit = by_service
            || self
                .rows
                .iter()
                .any(|row| row.services.is_some() || row.unattributed.is_some());
        let mut out = String::from(if include_unit {
            HISTORY_BY_SERVICE_CSV_HEADER
        } else {
            HISTORY_CSV_HEADER
        });
        self.as_section().append_csv_rows(&mut out, include_unit);
        out
    }

    pub fn render_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("HistoryReport serialization never fails")
    }
}

impl AllHistoryReport {
    fn entry_section<'a>(&'a self, entry: &'a AllHistoryEntry) -> HistorySection<'a> {
        HistorySection {
            interface: &entry.interface,
            timezone: &self.timezone,
            updated_at: self.updated_at.as_deref(),
            missing: entry.missing,
            granularity: self.granularity,
            window_start: self.window_start.as_deref(),
            window_end: self.window_end.as_deref(),
            top: self.top,
            total: &entry.total,
            total_avg_rate_bps: entry.avg_rate_bps,
            estimated: entry.estimated.as_ref(),
            rows: &entry.rows,
            stale: self.stale,
            stale_age_seconds: self.stale_age_seconds,
            collect_health: None,
        }
    }

    pub fn render_table(&self) -> String {
        let mut out = String::new();
        for (idx, entry) in self.interfaces.iter().enumerate() {
            if idx > 0 {
                let _ = writeln!(out);
            }
            self.entry_section(entry)
                .append_table(&mut out, entry.primary);
        }
        out
    }

    pub fn render_csv(&self) -> String {
        let mut out = String::from(HISTORY_CSV_HEADER);
        for entry in &self.interfaces {
            self.entry_section(entry).append_csv_rows(&mut out, false);
        }
        out
    }

    pub fn render_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("AllHistoryReport serialization never fails")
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
            let z = ts.to_zoned_datetime(tz.clone());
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

fn format_optional_rate_per_sec(rate_bps: Option<f64>) -> String {
    match rate_bps {
        Some(v) => format_rate_per_sec(v),
        None => "--".to_string(),
    }
}

fn format_optional_raw_bytes(bytes: Option<u64>) -> String {
    match bytes {
        Some(v) => v.to_string(),
        None => String::new(),
    }
}

#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
fn round_non_negative_u64(value: f64) -> u64 {
    if !value.is_finite() || value <= 0.0 {
        return 0;
    }
    let rounded = value.round();
    if rounded >= u64::MAX as f64 {
        u64::MAX
    } else {
        rounded as u64
    }
}

fn write_csv_field(out: &mut String, value: &str) {
    if value.contains([',', '"', '\n', '\r']) {
        out.push('"');
        for ch in value.chars() {
            if ch == '"' {
                out.push('"');
            }
            out.push(ch);
        }
        out.push('"');
    } else {
        out.push_str(value);
    }
}

fn append_csv_row(out: &mut String, fields: &[&str]) {
    for (idx, field) in fields.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        write_csv_field(out, field);
    }
    out.push('\n');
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

struct FormattedServiceRow<'a> {
    name: &'a str,
    rx: String,
    tx: String,
    total: String,
}

struct FormattedPeriod<'a> {
    label: &'a str,
    rows: Vec<FormattedServiceRow<'a>>,
}

fn format_period_rows<'a>(
    label: &'a str,
    rows: &[(&'a str, &ByteCount)],
    unattributed: SignedByteCount,
) -> FormattedPeriod<'a> {
    let mut formatted = Vec::with_capacity(rows.len() + 1);
    for &(name, bytes) in rows {
        formatted.push(FormattedServiceRow {
            name,
            rx: format_bytes(bytes.rx_bytes),
            tx: format_bytes(bytes.tx_bytes),
            total: format_bytes(bytes.total_bytes),
        });
    }
    formatted.push(FormattedServiceRow {
        name: "unattributed",
        rx: format_signed_bytes(unattributed.rx_bytes),
        tx: format_signed_bytes(unattributed.tx_bytes),
        total: format_signed_bytes(unattributed.total_bytes),
    });
    FormattedPeriod {
        label,
        rows: formatted,
    }
}

fn append_period(out: &mut String, period: &FormattedPeriod<'_>, width: usize, col_width: usize) {
    let _ = writeln!(out, "  {}:", period.label);
    for row in &period.rows {
        let _ = writeln!(
            out,
            "    {:<width$}  {:>col_width$} / {:>col_width$} / {:>col_width$}",
            row.name, row.rx, row.tx, row.total,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_health_lines_for_drift_degraded_ok_and_blank_reasons() {
        let drift = HealthSurface {
            bpf: "off".to_string(),
            reason: "services enabled in config; run 'systemctl restart netledger.service'"
                .to_string(),
        };
        assert_eq!(
            format_health_line(&drift),
            "collect: off (services enabled in config; run 'systemctl restart netledger.service')"
        );
        assert_eq!(
            format_compact_health(&drift),
            "bpf=off (services enabled in config; run 'systemctl restart netledger.service')"
        );

        let degraded = HealthSurface {
            bpf: "degraded".to_string(),
            reason: "  attach failed:\n\tclsact  ".to_string(),
        };
        assert_eq!(
            format_health_line(&degraded),
            "collect: degraded (attach failed: clsact)"
        );
        assert_eq!(
            format_compact_health(&degraded),
            "bpf=degraded (attach failed: clsact)"
        );

        let blank = HealthSurface {
            bpf: "off".to_string(),
            reason: "   \n\t".to_string(),
        };
        assert_eq!(format_health_line(&blank), "collect: off");
        assert_eq!(format_compact_health(&blank), "bpf=off");
    }

    #[test]
    fn renders_history_no_samples_empty_window_and_missing_notes() {
        let zero = ByteCount {
            rx_bytes: 0,
            tx_bytes: 0,
            total_bytes: 0,
        };
        let sample_row = HistoryRow {
            period: "2026-12-04".to_string(),
            rx_bytes: 1_024,
            tx_bytes: 2_048,
            total_bytes: 3_072,
            avg_rate_bps: None,
            services: None,
            unattributed: None,
        };

        // 1. No samples yet (updated_at == None, rows empty).
        let no_samples = HistoryReport {
            schema_version: 1,
            interface: "eth0".to_string(),
            timezone: "UTC".to_string(),
            updated_at: None,
            missing: false,
            granularity: HistoryGranularity::Daily,
            limit: 7,
            window_start: Some("2026-11-28".to_string()),
            window_end: Some("2026-12-04".to_string()),
            total: zero.clone(),
            avg_rate_bps: None,
            estimated: None,
            begin: None,
            end: None,
            top: None,
            rows: Vec::new(),
            stale: false,
            stale_age_seconds: None,
            collect_health: None,
        };
        let no_samples_table = no_samples.render_table();
        assert!(no_samples_table.contains("(no samples yet)\n"));
        assert!(!no_samples_table.contains("(no data)"));
        assert!(!no_samples_table.contains("is currently missing"));
        let no_samples_json: serde_json::Value =
            serde_json::from_str(&no_samples.render_json()).unwrap();
        assert!(no_samples_json["updated_at"].is_null());
        assert_eq!(no_samples_json["missing"], false);

        // 2. Sampled ledger with empty window (updated_at == Some, rows empty).
        let empty_window = HistoryReport {
            updated_at: Some("2026-12-04T12:00:00Z".to_string()),
            ..no_samples.clone()
        };
        let empty_window_table = empty_window.render_table();
        assert!(empty_window_table.contains("(no data)\n"));
        assert!(!empty_window_table.contains("(no samples yet)"));
        assert!(!empty_window_table.contains("is currently missing"));
        let empty_window_json: serde_json::Value =
            serde_json::from_str(&empty_window.render_json()).unwrap();
        assert_eq!(empty_window_json["updated_at"], "2026-12-04T12:00:00Z");
        assert_eq!(empty_window_json["missing"], false);

        // 3. Missing interface with no rows.
        let missing_empty = HistoryReport {
            interface: "wg0".to_string(),
            updated_at: Some("2026-12-04T12:00:00Z".to_string()),
            missing: true,
            ..no_samples.clone()
        };
        let missing_empty_table = missing_empty.render_table();
        assert!(
            missing_empty_table
                .ends_with("(no data)\nnote: interface 'wg0' is currently missing\n")
        );
        let missing_empty_json: serde_json::Value =
            serde_json::from_str(&missing_empty.render_json()).unwrap();
        assert_eq!(missing_empty_json["missing"], true);

        // 4. Missing merged interface with rows.
        let missing_merged = HistoryReport {
            interface: "eth0+wg0".to_string(),
            updated_at: Some("2026-12-04T12:00:00Z".to_string()),
            missing: true,
            total: ByteCount {
                rx_bytes: 1_024,
                tx_bytes: 2_048,
                total_bytes: 3_072,
            },
            rows: vec![sample_row.clone()],
            ..no_samples.clone()
        };
        let missing_merged_table = missing_merged.render_table();
        assert!(missing_merged_table.contains("\ntotal "));
        assert!(
            missing_merged_table.ends_with("note: interface 'eth0+wg0' is currently missing\n")
        );

        // 5. AllHistoryReport: no samples yet vs mixed present/missing entries.
        let all_no_samples = AllHistoryReport {
            schema_version: 1,
            timezone: "UTC".to_string(),
            updated_at: None,
            granularity: HistoryGranularity::Daily,
            window_start: Some("2026-11-28".to_string()),
            window_end: Some("2026-12-04".to_string()),
            begin: None,
            end: None,
            top: None,
            stale: false,
            stale_age_seconds: None,
            interfaces: vec![
                AllHistoryEntry {
                    interface: "eth0".to_string(),
                    primary: true,
                    missing: false,
                    limit: 7,
                    total: zero.clone(),
                    avg_rate_bps: None,
                    estimated: None,
                    rows: Vec::new(),
                },
                AllHistoryEntry {
                    interface: "wg0".to_string(),
                    primary: false,
                    missing: false,
                    limit: 7,
                    total: zero.clone(),
                    avg_rate_bps: None,
                    estimated: None,
                    rows: Vec::new(),
                },
            ],
        };
        let all_no_samples_table = all_no_samples.render_table();
        assert_eq!(all_no_samples_table.matches("(no samples yet)").count(), 2);
        assert!(!all_no_samples_table.contains("(no data)"));
        let all_no_samples_json: serde_json::Value =
            serde_json::from_str(&all_no_samples.render_json()).unwrap();
        assert!(all_no_samples_json["updated_at"].is_null());
        assert_eq!(all_no_samples_json["interfaces"][0]["missing"], false);
        assert_eq!(all_no_samples_json["interfaces"][1]["missing"], false);

        let all_missing = AllHistoryReport {
            updated_at: Some("2026-12-04T12:00:00Z".to_string()),
            interfaces: vec![
                AllHistoryEntry {
                    interface: "eth0".to_string(),
                    primary: true,
                    missing: false,
                    limit: 7,
                    total: ByteCount {
                        rx_bytes: 1_024,
                        tx_bytes: 2_048,
                        total_bytes: 3_072,
                    },
                    avg_rate_bps: None,
                    estimated: None,
                    rows: vec![sample_row],
                },
                AllHistoryEntry {
                    interface: "wg0".to_string(),
                    primary: false,
                    missing: true,
                    limit: 7,
                    total: zero,
                    avg_rate_bps: None,
                    estimated: None,
                    rows: Vec::new(),
                },
            ],
            ..all_no_samples
        };
        let all_missing_table = all_missing.render_table();
        assert!(!all_missing_table.contains("note: interface 'eth0' is currently missing"));
        assert!(
            all_missing_table.ends_with("(no data)\nnote: interface 'wg0' is currently missing\n")
        );
        let all_missing_json: serde_json::Value =
            serde_json::from_str(&all_missing.render_json()).unwrap();
        assert_eq!(all_missing_json["updated_at"], "2026-12-04T12:00:00Z");
        assert_eq!(all_missing_json["interfaces"][0]["missing"], false);
        assert_eq!(all_missing_json["interfaces"][1]["missing"], true);
    }

    #[test]
    fn renders_status_table_for_regular_month_and_custom_cycle() {
        let tz = TimeZone::UTC;
        let regular = StatusReport {
            schema_version: REPORT_SCHEMA_VERSION,
            interface: "eth0".to_string(),
            timezone: "UTC".to_string(),
            updated_at: Some("2026-12-04T12:34:00Z".to_string()),
            missing: false,
            today: DayStatus {
                date: "2026-12-04".to_string(),
                rx_bytes: 4_096,
                tx_bytes: 8_192,
                total_bytes: 12_288,
                avg_rate_bps: Some(2_048.0),
                estimated_bytes: Some(24_576),
            },
            month: MonthStatus {
                month: "2026-12".to_string(),
                day_of_month: 4,
                days_in_month: 31,
                rx_bytes: 512 * 1_024,
                tx_bytes: 1_048_576,
                total_bytes: 1_572_864,
                daily_avg_bytes: 393_216.0,
                avg_rate_bps: Some(512.0),
                estimated_bytes: Some(4_194_304),
            },
            yesterday: Some(PreviousDayStatus {
                date: "2026-12-03".to_string(),
                rx_bytes: 1_024,
                tx_bytes: 2_048,
                total_bytes: 3_072,
                avg_rate_bps: Some(128.0),
            }),
            previous_month: Some(PreviousMonthStatus {
                month: "2026-11".to_string(),
                rx_bytes: 1_048_576,
                tx_bytes: 2_097_152,
                total_bytes: 3_145_728,
                avg_rate_bps: Some(1_024.0),
            }),
            all_time: Some(AllTimeStatus {
                since: "2026-01-01".to_string(),
                rx_bytes: 10 * 1_048_576,
                tx_bytes: 20 * 1_048_576,
                total_bytes: 30 * 1_048_576,
            }),
            anomalies: AnomalyCounts::default(),
            stale: false,
            stale_age_seconds: None,
            quota: None,
            services: None,
            unattributed: None,
            collect_health: None,
        };

        let expected_regular = concat!(
            "eth0 (UTC, updated 2026-12-04 12:34)\n",
            "  since: 2026-01-01\n",
            "                     rx /        tx /     total /   avg rate / estimated\n",
            "  yesterday:   1.00 KiB /  2.00 KiB /  3.00 KiB /    128 B/s /        --\n",
            "  today:       4.00 KiB /  8.00 KiB / 12.00 KiB / 2.00 KiB/s / 24.00 KiB\n",
            "  2026-11:     1.00 MiB /  2.00 MiB /  3.00 MiB / 1.00 KiB/s /        --\n",
            "  2026-12:   512.00 KiB /  1.00 MiB /  1.50 MiB /    512 B/s /  4.00 MiB\n",
            "  all-time:   10.00 MiB / 20.00 MiB / 30.00 MiB /         -- /        --\n",
        );
        assert_eq!(regular.render_table(&tz), expected_regular);

        let custom_cycle = StatusReport {
            month: MonthStatus {
                month: "2026-11-15..2026-12-14".to_string(),
                ..regular.month.clone()
            },
            yesterday: None,
            previous_month: Some(PreviousMonthStatus {
                month: "2026-10-15..2026-11-14".to_string(),
                rx_bytes: 1_048_576,
                tx_bytes: 2_097_152,
                total_bytes: 3_145_728,
                avg_rate_bps: Some(1_024.0),
            }),
            all_time: None,
            ..regular
        };

        let expected_custom = concat!(
            "eth0 (UTC, updated 2026-12-04 12:34)\n",
            "  period: 2026-11-15..2026-12-14\n",
            "                      rx /       tx /     total /   avg rate / estimated\n",
            "  today:        4.00 KiB / 8.00 KiB / 12.00 KiB / 2.00 KiB/s / 24.00 KiB\n",
            "  prev cycle:   1.00 MiB / 2.00 MiB /  3.00 MiB / 1.00 KiB/s /        --\n",
            "  cycle:      512.00 KiB / 1.00 MiB /  1.50 MiB /    512 B/s /  4.00 MiB\n",
        );
        assert_eq!(custom_cycle.render_table(&tz), expected_custom);
    }

    #[test]
    fn renders_all_status_table_with_shared_widths_and_custom_cycle() {
        let tz = TimeZone::UTC;
        let report = AllStatusReport {
            schema_version: REPORT_SCHEMA_VERSION,
            timezone: "UTC".to_string(),
            updated_at: Some("2026-12-04T12:34:00Z".to_string()),
            anomalies: AnomalyCounts::default(),
            stale: false,
            stale_age_seconds: None,
            interfaces: vec![
                AllStatusEntry {
                    interface: "eth0".to_string(),
                    primary: true,
                    missing: false,
                    today: DayStatus {
                        date: "2026-12-04".to_string(),
                        rx_bytes: 4_096,
                        tx_bytes: 8_192,
                        total_bytes: 12_288,
                        avg_rate_bps: Some(2_048.0),
                        estimated_bytes: Some(24_576),
                    },
                    month: MonthStatus {
                        month: "2026-11-15..2026-12-14".to_string(),
                        day_of_month: 20,
                        days_in_month: 30,
                        rx_bytes: 512 * 1_024,
                        tx_bytes: 1_048_576,
                        total_bytes: 1_572_864,
                        daily_avg_bytes: 78_643.2,
                        avg_rate_bps: Some(512.0),
                        estimated_bytes: Some(4_194_304),
                    },
                    yesterday: Some(PreviousDayStatus {
                        date: "2026-12-03".to_string(),
                        rx_bytes: 1_024,
                        tx_bytes: 2_048,
                        total_bytes: 3_072,
                        avg_rate_bps: Some(128.0),
                    }),
                    previous_month: Some(PreviousMonthStatus {
                        month: "2026-10-15..2026-11-14".to_string(),
                        rx_bytes: 1_048_576,
                        tx_bytes: 2_097_152,
                        total_bytes: 3_145_728,
                        avg_rate_bps: Some(1_024.0),
                    }),
                    all_time: Some(AllTimeStatus {
                        since: "2026-01-01".to_string(),
                        rx_bytes: 10 * 1_048_576,
                        tx_bytes: 20 * 1_048_576,
                        total_bytes: 30 * 1_048_576,
                    }),
                    quota: None,
                    services: None,
                    unattributed: None,
                    collect_health: None,
                },
                AllStatusEntry {
                    interface: "wg0".to_string(),
                    primary: false,
                    missing: false,
                    today: DayStatus {
                        date: "2026-12-04".to_string(),
                        rx_bytes: 512,
                        tx_bytes: 256,
                        total_bytes: 768,
                        avg_rate_bps: None,
                        estimated_bytes: None,
                    },
                    month: MonthStatus {
                        month: "2026-12".to_string(),
                        day_of_month: 4,
                        days_in_month: 31,
                        rx_bytes: 1_024,
                        tx_bytes: 2_048,
                        total_bytes: 3_072,
                        daily_avg_bytes: 768.0,
                        avg_rate_bps: Some(64.0),
                        estimated_bytes: None,
                    },
                    yesterday: None,
                    previous_month: None,
                    all_time: None,
                    quota: None,
                    services: None,
                    unattributed: None,
                    collect_health: None,
                },
            ],
        };

        let expected = concat!(
            "eth0 [primary] (UTC, updated 2026-12-04 12:34)\n",
            "  period: 2026-11-15..2026-12-14\n",
            "  since: 2026-01-01\n",
            "                      rx /        tx /     total /   avg rate / estimated\n",
            "  yesterday:    1.00 KiB /  2.00 KiB /  3.00 KiB /    128 B/s /        --\n",
            "  today:        4.00 KiB /  8.00 KiB / 12.00 KiB / 2.00 KiB/s / 24.00 KiB\n",
            "  prev cycle:   1.00 MiB /  2.00 MiB /  3.00 MiB / 1.00 KiB/s /        --\n",
            "  cycle:      512.00 KiB /  1.00 MiB /  1.50 MiB /    512 B/s /  4.00 MiB\n",
            "  all-time:    10.00 MiB / 20.00 MiB / 30.00 MiB /         -- /        --\n",
            "\n",
            "wg0 (UTC, updated 2026-12-04 12:34)\n",
            "                      rx /        tx /     total /   avg rate / estimated\n",
            "  today:           512 B /     256 B /     768 B /         -- /        --\n",
            "  2026-12:      1.00 KiB /  2.00 KiB /  3.00 KiB /     64 B/s /        --\n",
        );
        assert_eq!(report.render_table(&tz), expected);
    }

    #[test]
    fn renders_history_table_with_indented_services_unattributed_total_and_estimated() {
        use super::super::aggregate::HistoryServiceRow;

        let report = HistoryReport {
            schema_version: REPORT_SCHEMA_VERSION,
            interface: "eth0".to_string(),
            timezone: "UTC".to_string(),
            updated_at: Some("2026-12-04T12:00:00Z".to_string()),
            missing: false,
            granularity: HistoryGranularity::Daily,
            limit: 7,
            window_start: Some("2026-12-04".to_string()),
            window_end: Some("2026-12-04".to_string()),
            total: ByteCount {
                rx_bytes: 4_096,
                tx_bytes: 8_192,
                total_bytes: 12_288,
            },
            avg_rate_bps: Some(1_024.0),
            estimated: Some(ByteCount {
                rx_bytes: 8_192,
                tx_bytes: 16_384,
                total_bytes: 24_576,
            }),
            begin: None,
            end: None,
            top: None,
            rows: vec![HistoryRow {
                period: "2026-12-04".to_string(),
                rx_bytes: 4_096,
                tx_bytes: 8_192,
                total_bytes: 12_288,
                avg_rate_bps: Some(1_024.0),
                services: Some(vec![
                    HistoryServiceRow {
                        unit: "nginx.service".to_string(),
                        rx_bytes: 3_072,
                        tx_bytes: 5_120,
                        total_bytes: 8_192,
                        avg_rate_bps: Some(512.0),
                    },
                    HistoryServiceRow {
                        unit: "ssh.service".to_string(),
                        rx_bytes: 1_536,
                        tx_bytes: 2_048,
                        total_bytes: 3_584,
                        avg_rate_bps: None,
                    },
                ]),
                unattributed: Some(SignedByteCount {
                    rx_bytes: -512,
                    tx_bytes: 1_024,
                    total_bytes: 512,
                }),
            }],
            stale: false,
            stale_age_seconds: None,
            collect_health: None,
        };

        let expected = concat!(
            "eth0 daily 2026-12-04..2026-12-04 (UTC)\n",
            "date                  rx |        tx |     total |   avg rate\n",
            "-------------------------+-----------+-----------+-----------\n",
            "2026-12-04      4.00 KiB |  8.00 KiB | 12.00 KiB | 1.00 KiB/s\n",
            "  nginx.service 3.00 KiB |  5.00 KiB |  8.00 KiB |    512 B/s\n",
            "  ssh.service   1.50 KiB |  2.00 KiB |  3.50 KiB |         --\n",
            "  unattributed    -512 B |  1.00 KiB |     512 B |         --\n",
            "-------------------------+-----------+-----------+-----------\n",
            "total           4.00 KiB |  8.00 KiB | 12.00 KiB | 1.00 KiB/s\n",
            "estimated       8.00 KiB | 16.00 KiB | 24.00 KiB |         --\n",
        );
        assert_eq!(report.render_table(), expected);
    }

    #[test]
    fn renders_history_csv_with_and_without_unit_and_negative_unattributed() {
        use super::super::aggregate::HistoryServiceRow;

        let plain = HistoryReport {
            schema_version: REPORT_SCHEMA_VERSION,
            interface: "eth0".to_string(),
            timezone: "UTC".to_string(),
            updated_at: Some("2026-12-04T12:00:00Z".to_string()),
            missing: false,
            granularity: HistoryGranularity::Daily,
            limit: 7,
            window_start: Some("2026-12-04".to_string()),
            window_end: Some("2026-12-04".to_string()),
            total: ByteCount {
                rx_bytes: 1_024,
                tx_bytes: 2_048,
                total_bytes: 3_072,
            },
            avg_rate_bps: None,
            estimated: None,
            begin: None,
            end: None,
            top: None,
            rows: vec![HistoryRow {
                period: "2026-12-04".to_string(),
                rx_bytes: 1_024,
                tx_bytes: 2_048,
                total_bytes: 3_072,
                avg_rate_bps: None,
                services: None,
                unattributed: None,
            }],
            stale: false,
            stale_age_seconds: None,
            collect_health: None,
        };
        assert_eq!(
            plain.render_csv(false),
            concat!(
                "interface,granularity,period,rx_bytes,tx_bytes,total_bytes\n",
                "eth0,daily,2026-12-04,1024,2048,3072\n",
            )
        );

        let with_services = HistoryReport {
            rows: vec![HistoryRow {
                period: "2026-12-04".to_string(),
                rx_bytes: 1_024,
                tx_bytes: 2_048,
                total_bytes: 3_072,
                avg_rate_bps: None,
                services: Some(vec![HistoryServiceRow {
                    unit: "nginx.service".to_string(),
                    rx_bytes: 1_536,
                    tx_bytes: 3_072,
                    total_bytes: 4_608,
                    avg_rate_bps: None,
                }]),
                unattributed: Some(SignedByteCount {
                    rx_bytes: -512,
                    tx_bytes: -1_024,
                    total_bytes: -1_536,
                }),
            }],
            ..plain
        };
        assert_eq!(
            with_services.render_csv(true),
            concat!(
                "interface,granularity,period,unit,rx_bytes,tx_bytes,total_bytes\n",
                "eth0,daily,2026-12-04,,1024,2048,3072\n",
                "eth0,daily,2026-12-04,nginx.service,1536,3072,4608\n",
                "eth0,daily,2026-12-04,unattributed,-512,-1024,-1536\n",
            )
        );
    }
}

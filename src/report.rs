//! Status and history reports for configured interfaces.
//!
//! Aggregation reads the ledger into [`StatusReport`] and [`HistoryReport`].
//! Rendering prints those reports as text or JSON.

mod aggregate;
mod format;
mod prometheus;

#[cfg(test)]
pub use aggregate::build_history;
pub use aggregate::{
    AlertMode, AlertReport, AllHistoryEntry, AllHistoryReport, AllStatusEntry, AllStatusReport,
    AllTimeStatus, ByteCount, DEFAULT_HISTORY_DAYS, DayStatus, HealthSurface, HistoryEstimate,
    HistoryGranularity, HistoryQuery, HistoryReport, HistoryRow, HistoryServiceRow,
    MAX_HISTORY_DAYS, MAX_HISTORY_MONTHS, MAX_HISTORY_WEEKS, MAX_HISTORY_YEARS, MonthStatus,
    PreviousDayStatus, PreviousMonthStatus, QuotaLevel, QuotaStatus, REPORT_SCHEMA_VERSION,
    ReportError, STALE_THRESHOLD_SECS, ServiceStatusRow, SignedByteCount, StatusReport,
    UnattributedStatus, build_alert, build_all_history_with_query, build_all_status,
    build_history_with_query, build_status,
};
pub use format::{format_local_minute, format_stale_age};

#[cfg(test)]
pub(super) fn test_config(dir: &std::path::Path, tz: &str) -> crate::config::Config {
    crate::config::Config::from_toml_str(&format!(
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Config;
    use crate::ledger::{CurrentState, DayBucket, EntityCursor, LedgerStore};
    use crate::source::{EntityKey, TrafficBytes};
    use crate::test_support::temp_dir;
    use crate::units::format_signed_bytes;
    use jiff::Timestamp;
    use jiff::civil::Date;
    use std::collections::BTreeMap;
    use std::fs;
    use std::path::Path;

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
        // Exactly 12h elapsed out of 24h -> estimated today = 12 GiB, avg rate = 6 GiB / 43200s
        assert_eq!(report.today.estimated_bytes, Some(12 * 1024_u64.pow(3)));
        assert!(
            (report.today.avg_rate_bps.unwrap() - (6.0 * 1024.0_f64.powi(3) / 43_200.0)).abs()
                < 1e-6
        );
        assert_eq!(report.month.total_bytes, 36 * 1024_u64.pow(3));
        assert_eq!(report.month.day_of_month, 4);
        assert_eq!(report.month.days_in_month, 31);
        // 3.5 days elapsed (302400s) -> 36 * (31 / 3.5) = 318.857... GiB
        assert!(report.month.estimated_bytes.unwrap() > 318 * 1024_u64.pow(3));
        assert!(
            (report.month.avg_rate_bps.unwrap() - (36.0 * 1024.0_f64.powi(3) / 302_400.0)).abs()
                < 1e-6
        );

        let table = report.render_table(&cfg.timezone());
        assert!(table.contains("eth0 (Asia/Shanghai, updated 2026-12-04 12:00)"));
        assert!(table.contains("avg rate"), "{table}");
        assert!(table.contains("145.64 KiB/s"), "{table}");
        assert!(table.contains("124.83 KiB/s"), "{table}");
        assert!(table.contains("today:"));
        assert!(table.contains("2026-12:"));
        assert!(table.contains("12.00 GiB"));
        assert!(table.contains("anomalies: reboots=1"));
        for line in table.lines() {
            assert!(
                line.len() <= 80,
                "status line exceeded 80 columns ({} chars): {line:?}\n{table}",
                line.len()
            );
        }

        let compact = report.render_compact();
        assert!(compact.starts_with("eth0 today=6.00 GiB"));
        assert!(compact.contains("month=36.00 GiB"));

        let json: serde_json::Value = serde_json::from_str(&report.render_json()).unwrap();
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["today"]["total_bytes"], 6 * 1024_u64.pow(3));
        assert!(json["today"]["avg_rate_bps"].as_f64().is_some());
        assert_eq!(json["month"]["month"], "2026-12");
        assert!(json["month"]["avg_rate_bps"].as_f64().is_some());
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
        // projection (12 GiB, not 8 GiB) and avg_rate_bps.
        let later_same_day: Timestamp = "2026-12-04T10:00:00Z".parse().unwrap();
        let later_report = build_status(&cfg, None, later_same_day, &store).unwrap();
        assert_eq!(
            later_report.today.estimated_bytes,
            Some(12 * 1024_u64.pow(3))
        );
        assert_eq!(later_report.today.avg_rate_bps, report.today.avg_rate_bps);
        assert_eq!(
            later_report.month.estimated_bytes,
            report.month.estimated_bytes
        );
        assert_eq!(
            later_report.month.daily_avg_bytes,
            report.month.daily_avg_bytes
        );
        assert_eq!(later_report.month.avg_rate_bps, report.month.avg_rate_bps);

        // Next day (no observation on Dec 5): today estimate and avg_rate_bps unavailable,
        // month estimate and avg_rate_bps still anchored to Dec 4 12:00 observation.
        let next_day: Timestamp = "2026-12-05T04:00:00Z".parse().unwrap();
        let next_day_report = build_status(&cfg, None, next_day, &store).unwrap();
        assert_eq!(next_day_report.today.total_bytes, 0);
        assert_eq!(next_day_report.today.estimated_bytes, None);
        assert_eq!(next_day_report.today.avg_rate_bps, None);
        assert_eq!(
            next_day_report.month.estimated_bytes,
            report.month.estimated_bytes
        );
        assert_eq!(
            next_day_report.month.avg_rate_bps,
            report.month.avg_rate_bps
        );

        // Next month (no observation in Jan 2027): both estimates and avg_rate_bps unavailable,
        // daily_avg is 0.
        let next_month: Timestamp = "2027-01-10T04:00:00Z".parse().unwrap();
        let next_month_report = build_status(&cfg, None, next_month, &store).unwrap();
        assert_eq!(next_month_report.today.estimated_bytes, None);
        assert_eq!(next_month_report.today.avg_rate_bps, None);
        assert_eq!(next_month_report.month.estimated_bytes, None);
        assert_eq!(next_month_report.month.avg_rate_bps, None);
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
        assert_eq!(report.today.avg_rate_bps, None);
        assert_eq!(report.month.estimated_bytes, None);
        assert_eq!(report.month.avg_rate_bps, None);
        assert_eq!(report.month.daily_avg_bytes, 0.0);
        let table = report.render_table(&cfg.timezone());
        assert!(table.contains("no samples yet"));
        assert!(table.contains("--"));
        let compact = report.render_compact();
        assert_eq!(compact.lines().count(), 1, "{compact}");
        assert!(compact.ends_with(" [no samples]\n"), "{compact}");
        assert!(!compact.contains("[stale"), "{compact}");

        // Missing interface note rendered in table and compact output
        let mut missing_report = report.clone();
        missing_report.missing = true;
        assert!(
            missing_report
                .render_table(&cfg.timezone())
                .contains("is currently missing")
        );
        let missing_compact = missing_report.render_compact();
        assert_eq!(missing_compact.lines().count(), 1, "{missing_compact}");
        assert!(
            missing_compact.ends_with(" [missing] [no samples]\n"),
            "{missing_compact}"
        );

        // Unknown interface rejected clearly
        let err = build_status(&cfg, Some("eth9"), midnight, &store).unwrap_err();
        assert!(err.to_string().contains("not configured"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn compact_status_unifies_no_samples_missing_health_and_sampled_zero_traffic() {
        let dir = temp_dir("compact-health-tags");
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
        let midnight: Timestamp = "2026-12-01T00:00:00Z".parse().unwrap();

        // 1. Empty ledger: status --all --compact marks every interface with [no samples]
        //    and never [stale], preserving [missing] before [no samples].
        let mut all_empty = build_all_status(&cfg, midnight, &store).unwrap();
        all_empty.interfaces[1].missing = true;
        let all_empty_compact = all_empty.render_compact();
        let lines: Vec<&str> = all_empty_compact.lines().collect();
        assert_eq!(lines.len(), 2, "{all_empty_compact}");
        assert!(lines[0].starts_with("eth0 "), "{}", lines[0]);
        assert!(lines[0].ends_with(" [no samples]"), "{}", lines[0]);
        assert!(!lines[0].contains("[stale"), "{}", lines[0]);
        assert!(lines[1].starts_with("wg0 "), "{}", lines[1]);
        assert!(
            lines[1].ends_with(" [missing] [no samples]"),
            "{}",
            lines[1]
        );
        assert!(!lines[1].contains("[stale"), "{}", lines[1]);

        // 2. Empty ledger with collect_health (multi-line reason) and missing=true on primary:
        //    service_compact_suffix (bpf=...) appears before [missing] [no samples], single line.
        crate::collect::write_health(
            &dir,
            &crate::collect::CollectHealth::new(
                crate::collect::BpfHealth::Degraded,
                "attach failed:\nclsact",
                "2026-12-01T00:00:00Z",
            ),
        )
        .unwrap();
        let mut degraded_empty = build_status(&cfg, None, midnight, &store).unwrap();
        degraded_empty.missing = true;
        let degraded_compact = degraded_empty.render_compact();
        assert_eq!(degraded_compact.lines().count(), 1, "{degraded_compact}");
        assert!(
            degraded_compact
                .ends_with(" bpf=degraded (attach failed: clsact) [missing] [no samples]\n"),
            "{degraded_compact}"
        );

        let mut all_degraded_empty = build_all_status(&cfg, midnight, &store).unwrap();
        all_degraded_empty.interfaces[0].missing = true;
        let all_degraded_compact = all_degraded_empty.render_compact();
        let all_degraded_lines: Vec<&str> = all_degraded_compact.lines().collect();
        assert_eq!(all_degraded_lines.len(), 2, "{all_degraded_compact}");
        assert!(
            all_degraded_lines[0]
                .ends_with(" bpf=degraded (attach failed: clsact) [missing] [no samples]"),
            "{}",
            all_degraded_lines[0]
        );
        assert!(
            all_degraded_lines[1].ends_with(" [no samples]"),
            "{}",
            all_degraded_lines[1]
        );
        assert!(
            !all_degraded_lines[1].contains("bpf="),
            "{}",
            all_degraded_lines[1]
        );

        // 3. Normal sampled zero-traffic ledger (updated_at = Some, est = --):
        //    never emits [no samples] or [stale] in status --compact or status --all --compact.
        let lock = store.lock_exclusive().unwrap();
        let mut state = CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2026-12-01T00:00:00Z".to_string());
        state.active_day = Some(DayBucket::new(Date::constant(2026, 12, 1)));
        store.commit(&lock, &BTreeMap::new(), &state).unwrap();
        drop(lock);

        let zero_status = build_status(&cfg, None, midnight, &store).unwrap();
        let zero_compact = zero_status.render_compact();
        assert_eq!(zero_compact.lines().count(), 1, "{zero_compact}");
        assert!(
            zero_compact.contains("today=0 B (rx=0 B tx=0 B) month=0 B avg=0 B/d est=--"),
            "{zero_compact}"
        );
        assert!(!zero_compact.contains("[no samples]"), "{zero_compact}");
        assert!(!zero_compact.contains("[stale"), "{zero_compact}");

        let all_zero = build_all_status(&cfg, midnight, &store).unwrap();
        let all_zero_compact = all_zero.render_compact();
        let all_zero_lines: Vec<&str> = all_zero_compact.lines().collect();
        assert_eq!(all_zero_lines.len(), 2, "{all_zero_compact}");
        for line in all_zero_lines {
            assert!(
                line.contains("today=0 B (rx=0 B tx=0 B) month=0 B avg=0 B/d est=--"),
                "{line}"
            );
            assert!(!line.contains("[no samples]"), "{line}");
            assert!(!line.contains("[stale"), "{line}");
        }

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
        state.updated_at = Some("2026-01-02T12:00:00Z".to_string());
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
        assert_eq!(daily.window_start.as_deref(), Some("2025-12-27"));
        assert_eq!(daily.window_end.as_deref(), Some("2026-01-02"));
        assert_eq!(daily.total.rx_bytes, 1_200);
        assert_eq!(daily.total.tx_bytes, 1_400);
        assert_eq!(daily.total.total_bytes, 2_600);
        assert_eq!(daily.rows.len(), 2);
        assert_eq!(daily.rows[0].period, "2025-12-31");
        assert_eq!(daily.rows[1].period, "2026-01-02");
        let daily_table = daily.render_table();
        assert!(daily_table.contains("eth0 daily 2025-12-27..2026-01-02 (UTC)"));
        assert!(daily_table.contains("2025-12-31"));
        assert!(daily_table.contains("\ntotal "));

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
        assert_eq!(monthly.window_start.as_deref(), Some("2025-11"));
        assert_eq!(monthly.window_end.as_deref(), Some("2026-01"));
        assert_eq!(monthly.total.rx_bytes, 1_600);
        assert_eq!(monthly.total.tx_bytes, 2_000);
        assert_eq!(monthly.total.total_bytes, 3_600);
        assert_eq!(monthly.rows.len(), 3);
        assert_eq!(monthly.rows[0].period, "2025-11");
        assert_eq!(monthly.rows[1].period, "2025-12");
        assert_eq!(monthly.rows[1].rx_bytes, 800);
        assert_eq!(monthly.rows[1].tx_bytes, 1000);
        assert_eq!(monthly.rows[2].period, "2026-01");
        let monthly_table = monthly.render_table();
        assert!(monthly_table.contains("eth0 monthly 2025-11..2026-01 (UTC)"));
        assert!(monthly_table.contains("2025-12"));
        assert!(monthly_table.contains("\ntotal "));

        // Empty interface wg0 renders window header and "(no data)" without total row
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
        assert_eq!(empty_hist.window_start.as_deref(), Some("2025-12-27"));
        assert_eq!(empty_hist.window_end.as_deref(), Some("2026-01-02"));
        assert_eq!(empty_hist.total.rx_bytes, 0);
        assert_eq!(empty_hist.total.tx_bytes, 0);
        assert_eq!(empty_hist.total.total_bytes, 0);
        assert!(empty_hist.rows.is_empty());
        let empty_table = empty_hist.render_table();
        assert!(empty_table.contains("wg0 daily 2025-12-27..2026-01-02 (UTC)"));
        assert!(empty_table.contains("(no data)"));
        assert!(!empty_table.contains("\ntotal "));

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
                "all_time",
                "anomalies",
                "interface",
                "missing",
                "month",
                "schema_version",
                "stale",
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
        assert!(plain_table.contains("avg rate"), "{plain_table}");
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
        assert_eq!(
            disabled_hist.to_string(),
            "service attribution is disabled (set [services] enabled = true in config to enable it)"
        );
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
                crate::collect::BpfHealth::Degraded,
                "   \n\t",
                "2026-12-04T12:00:00Z",
            ),
        )
        .unwrap();
        let blank = build_status(&empty_cfg, None, now, &empty_store).unwrap();
        let blank_compact = blank.render_compact();
        assert!(blank_compact.contains("bpf=degraded"));
        assert!(!blank_compact.contains("bpf=degraded ("));
        assert!(
            blank
                .render_table(&empty_cfg.timezone())
                .contains("collect: degraded\n")
        );
        assert!(
            !blank
                .render_table(&empty_cfg.timezone())
                .contains("collect: degraded (")
        );
        assert_eq!(blank_compact.lines().count(), 1);

        // Config drift: services.enabled = true while collect-health.json still reports BpfHealth::Off.
        crate::collect::write_health(
            &empty_dir,
            &crate::collect::CollectHealth::new(
                crate::collect::BpfHealth::Off,
                "services disabled",
                "2026-12-04T12:00:00Z",
            ),
        )
        .unwrap();
        let drifted = build_status(&empty_cfg, None, now, &empty_store).unwrap();
        let drifted_table = drifted.render_table(&empty_cfg.timezone());
        assert!(drifted_table.contains(
            "collect: off (services enabled in config; run 'systemctl restart netledger.service')"
        ));
        let drifted_compact = drifted.render_compact();
        assert!(drifted_compact.contains(
            "bpf=off (services enabled in config; run 'systemctl restart netledger.service')"
        ));
        assert_eq!(drifted_compact.lines().count(), 1);
        let drifted_json: serde_json::Value = serde_json::from_str(&drifted.render_json()).unwrap();
        assert_eq!(drifted_json["collect_health"]["bpf"], "off");
        assert_eq!(
            drifted_json["collect_health"]["reason"],
            "services enabled in config; run 'systemctl restart netledger.service'"
        );
        let drifted_hist = build_history(
            &empty_cfg,
            None,
            HistoryGranularity::Daily,
            7,
            now,
            &empty_store,
            true,
        )
        .unwrap();
        assert!(drifted_hist.render_table().contains(
            "collect: off (services enabled in config; run 'systemctl restart netledger.service')"
        ));
        let drifted_hist_json: serde_json::Value =
            serde_json::from_str(&drifted_hist.render_json()).unwrap();
        assert_eq!(drifted_hist_json["collect_health"]["bpf"], "off");
        assert_eq!(
            drifted_hist_json["collect_health"]["reason"],
            "services enabled in config; run 'systemctl restart netledger.service'"
        );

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

    #[test]
    fn surfaces_bpf_ok_warning_only_when_reason_is_non_empty() {
        let dir = temp_dir("health-ok-warning");
        let cfg = enabled_config(&dir);
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();
        let today = Date::constant(2026, 12, 4);
        let mut active = DayBucket::new(today);
        active.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(2_000, 1_000),
        );
        active.add_traffic(
            &EntityKey::Service("app.service".to_string()),
            TrafficBytes::new(500, 250),
        );
        let mut state = CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2026-12-04T12:00:00Z".to_string());
        state.active_day = Some(active);
        store.commit(&lock, &BTreeMap::new(), &state).unwrap();
        drop(lock);

        let now: Timestamp = "2026-12-04T12:00:00Z".parse().unwrap();

        // Non-empty reason under BpfHealth::Ok (e.g. search_limited_reason) is surfaced everywhere.
        let warning_reason = "cgroup search limit reached for: app.service";
        crate::collect::write_health(
            &dir,
            &crate::collect::CollectHealth::new(
                crate::collect::BpfHealth::Ok,
                warning_reason,
                "2026-12-04T12:00:00Z",
            ),
        )
        .unwrap();

        let status = build_status(&cfg, None, now, &store).unwrap();
        assert_eq!(
            status.collect_health,
            Some(HealthSurface {
                bpf: "ok".to_string(),
                reason: warning_reason.to_string(),
            })
        );
        let status_table = status.render_table(&cfg.timezone());
        assert!(status_table.contains(&format!("collect: ok ({warning_reason})")));
        let status_compact = status.render_compact();
        assert!(status_compact.contains(&format!("bpf=ok ({warning_reason})")));
        assert_eq!(status_compact.lines().count(), 1);
        let status_json: serde_json::Value = serde_json::from_str(&status.render_json()).unwrap();
        assert_eq!(status_json["collect_health"]["bpf"], "ok");
        assert_eq!(status_json["collect_health"]["reason"], warning_reason);

        let history =
            build_history(&cfg, None, HistoryGranularity::Daily, 7, now, &store, true).unwrap();
        assert_eq!(history.collect_health, status.collect_health);
        let history_table = history.render_table();
        assert!(history_table.contains(&format!("collect: ok ({warning_reason})")));
        let history_json: serde_json::Value = serde_json::from_str(&history.render_json()).unwrap();
        assert_eq!(history_json["collect_health"]["bpf"], "ok");
        assert_eq!(history_json["collect_health"]["reason"], warning_reason);

        // Empty or whitespace-only reason under BpfHealth::Ok stays omitted everywhere.
        for empty_reason in ["", "   \n\t  "] {
            crate::collect::write_health(
                &dir,
                &crate::collect::CollectHealth::new(
                    crate::collect::BpfHealth::Ok,
                    empty_reason,
                    "2026-12-04T12:00:00Z",
                ),
            )
            .unwrap();

            let ok_status = build_status(&cfg, None, now, &store).unwrap();
            assert!(ok_status.collect_health.is_none());
            assert!(!ok_status.render_table(&cfg.timezone()).contains("collect:"));
            assert!(!ok_status.render_compact().contains("bpf="));
            let ok_status_json: serde_json::Value =
                serde_json::from_str(&ok_status.render_json()).unwrap();
            assert!(ok_status_json.get("collect_health").is_none());

            let ok_history =
                build_history(&cfg, None, HistoryGranularity::Daily, 7, now, &store, true).unwrap();
            assert!(ok_history.collect_health.is_none());
            assert!(!ok_history.render_table().contains("collect:"));
            let ok_history_json: serde_json::Value =
                serde_json::from_str(&ok_history.render_json()).unwrap();
            assert!(ok_history_json.get("collect_health").is_none());
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn flags_stale_ledgers_and_handles_fresh_missing_and_clock_skew() {
        assert_eq!(STALE_THRESHOLD_SECS, 180);
        assert_eq!(format_stale_age(0), "0s");
        assert_eq!(format_stale_age(45), "45s");
        assert_eq!(format_stale_age(180), "3m");
        assert_eq!(format_stale_age(181), "3m1s");
        assert_eq!(format_stale_age(3_600), "1h");
        assert_eq!(format_stale_age(3_660), "1h1m");
        assert_eq!(format_stale_age(86_400), "1d");
        assert_eq!(format_stale_age(3 * 86_400 + 17 * 3_600), "3d17h");

        let dir = temp_dir("staleness");
        let cfg = test_config(&dir, "UTC");
        let store = LedgerStore::new(&dir);

        // Missing updated_at ("no samples yet") is not stale.
        let base: Timestamp = "2026-12-04T12:00:00Z".parse().unwrap();
        let empty_status = build_status(&cfg, None, base, &store).unwrap();
        assert!(!empty_status.stale);
        assert_eq!(empty_status.stale_age_seconds, None);
        assert!(!empty_status.render_table(&cfg.timezone()).contains("stale"));
        let empty_compact = empty_status.render_compact();
        assert_eq!(empty_compact.lines().count(), 1, "{empty_compact}");
        assert!(empty_compact.contains("[no samples]"), "{empty_compact}");
        assert!(!empty_compact.contains("[stale"), "{empty_compact}");
        let empty_status_json: serde_json::Value =
            serde_json::from_str(&empty_status.render_json()).unwrap();
        assert_eq!(empty_status_json["stale"], false);
        assert!(empty_status_json.get("stale_age_seconds").is_none());

        let empty_history = build_history(
            &cfg,
            None,
            HistoryGranularity::Daily,
            7,
            base,
            &store,
            false,
        )
        .unwrap();
        assert!(!empty_history.stale);
        assert_eq!(empty_history.stale_age_seconds, None);
        assert!(!empty_history.render_table().contains("stale"));
        let empty_history_json: serde_json::Value =
            serde_json::from_str(&empty_history.render_json()).unwrap();
        assert_eq!(empty_history_json["stale"], false);
        assert!(empty_history_json.get("stale_age_seconds").is_none());

        // Write a sample at 2026-12-04T12:00:00Z.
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
        store.commit(&lock, &BTreeMap::new(), &state).unwrap();
        drop(lock);

        // Backward clock jump (updated_at ahead of now_ts): clamped to 0, not stale.
        let earlier: Timestamp = "2026-12-04T11:50:00Z".parse().unwrap();
        let skewed_status = build_status(&cfg, None, earlier, &store).unwrap();
        assert!(!skewed_status.stale);
        assert_eq!(skewed_status.stale_age_seconds, None);
        let skewed_history = build_history(
            &cfg,
            None,
            HistoryGranularity::Daily,
            7,
            earlier,
            &store,
            false,
        )
        .unwrap();
        assert!(!skewed_history.stale);
        assert_eq!(skewed_history.stale_age_seconds, None);

        // Exactly at threshold (180s): still fresh.
        let at_threshold: Timestamp = "2026-12-04T12:03:00Z".parse().unwrap();
        let fresh_status = build_status(&cfg, None, at_threshold, &store).unwrap();
        assert!(!fresh_status.stale);
        assert_eq!(fresh_status.stale_age_seconds, None);
        assert!(!fresh_status.render_table(&cfg.timezone()).contains("stale"));
        let fresh_compact = fresh_status.render_compact();
        assert!(!fresh_compact.contains("[stale"), "{fresh_compact}");
        assert!(!fresh_compact.contains("[no samples]"), "{fresh_compact}");
        let fresh_history = build_history(
            &cfg,
            None,
            HistoryGranularity::Monthly,
            3,
            at_threshold,
            &store,
            false,
        )
        .unwrap();
        assert!(!fresh_history.stale);
        assert_eq!(fresh_history.stale_age_seconds, None);
        assert!(!fresh_history.render_table().contains("stale"));

        // 1 second past threshold (181s): stale with age 3m1s.
        let just_stale: Timestamp = "2026-12-04T12:03:01Z".parse().unwrap();
        let just_stale_status = build_status(&cfg, None, just_stale, &store).unwrap();
        assert!(just_stale_status.stale);
        assert_eq!(just_stale_status.stale_age_seconds, Some(181));
        assert!(
            just_stale_status
                .render_table(&cfg.timezone())
                .contains("eth0 (UTC, updated 2026-12-04 12:00, stale 3m1s)")
        );
        assert!(just_stale_status.render_compact().contains("[stale 3m1s]"));

        // 3 days and 17 hours stale: flagged across status and history (daily + monthly) formats.
        let days_later: Timestamp = "2026-12-08T05:00:00Z".parse().unwrap();
        let expected_age = 3 * 86_400 + 17 * 3_600;
        let stale_status = build_status(&cfg, None, days_later, &store).unwrap();
        assert!(stale_status.stale);
        assert_eq!(stale_status.stale_age_seconds, Some(expected_age));
        assert!(
            stale_status
                .render_table(&cfg.timezone())
                .contains("eth0 (UTC, updated 2026-12-04 12:00, stale 3d17h)")
        );
        let stale_compact = stale_status.render_compact();
        assert!(stale_compact.contains("[stale 3d17h]"));
        assert_eq!(stale_compact.lines().count(), 1);
        let stale_status_json: serde_json::Value =
            serde_json::from_str(&stale_status.render_json()).unwrap();
        assert_eq!(stale_status_json["schema_version"], 1);
        assert_eq!(stale_status_json["stale"], true);
        assert_eq!(stale_status_json["stale_age_seconds"], expected_age);

        for granularity in [HistoryGranularity::Daily, HistoryGranularity::Monthly] {
            let stale_history =
                build_history(&cfg, None, granularity, 7, days_later, &store, false).unwrap();
            assert!(stale_history.stale);
            assert_eq!(stale_history.stale_age_seconds, Some(expected_age));
            let hist_table = stale_history.render_table();
            assert!(hist_table.contains("warning: ledger is stale (3d17h since last update)"));
            let hist_json: serde_json::Value =
                serde_json::from_str(&stale_history.render_json()).unwrap();
            assert_eq!(hist_json["schema_version"], 1);
            assert_eq!(hist_json["stale"], true);
            assert_eq!(hist_json["stale_age_seconds"], expected_age);
        }

        // Corrupt updated_at fails fast.
        let lock = store.lock_exclusive().unwrap();
        let mut bad_state = CurrentState::empty();
        bad_state.seq = 2;
        bad_state.updated_at = Some("not-a-timestamp".to_string());
        store.commit(&lock, &BTreeMap::new(), &bad_state).unwrap();
        drop(lock);
        let err = build_status(&cfg, None, days_later, &store).unwrap_err();
        assert!(err.to_string().contains("invalid updated_at"), "{err}");
        let hist_err = build_history(
            &cfg,
            None,
            HistoryGranularity::Daily,
            7,
            days_later,
            &store,
            false,
        )
        .unwrap_err();
        assert!(
            hist_err.to_string().contains("invalid updated_at"),
            "{hist_err}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_surfaces_unified_truncation_and_map_cap_warning_on_bpf_ok() {
        let dir = temp_dir("status-trunc-cap");
        let cfg = enabled_config(&dir);
        let store = LedgerStore::new(&dir);
        let reason = "cgroup ids truncated (5 dropped): app.service (5); cgroup map cap (256) exceeded (12 dropped): edge-proxy.service";
        crate::collect::write_health(
            &dir,
            &crate::collect::CollectHealth::new(
                crate::collect::BpfHealth::Ok,
                reason,
                "2026-12-04T12:00:00Z",
            ),
        )
        .unwrap();

        let now: Timestamp = "2026-12-04T12:00:00Z".parse().unwrap();
        let report = build_status(&cfg, None, now, &store).unwrap();
        let table = report.render_table(&cfg.timezone());
        assert!(table.contains(&format!("collect: ok ({reason})")));
        let compact = report.render_compact();
        assert_eq!(compact.lines().count(), 1);
        assert!(compact.contains(&format!("bpf=ok ({reason})")));
        let json: serde_json::Value = serde_json::from_str(&report.render_json()).unwrap();
        assert_eq!(json["collect_health"]["bpf"], "ok");
        assert_eq!(json["collect_health"]["reason"], reason);

        let _ = fs::remove_dir_all(&dir);
    }

    fn char_positions(line: &str, needle: char) -> Vec<usize> {
        line.char_indices()
            .filter_map(|(idx, ch)| (ch == needle).then_some(idx))
            .collect()
    }

    fn slash_separator_positions(line: &str) -> Vec<usize> {
        line.match_indices(" / ").map(|(idx, _)| idx + 1).collect()
    }

    #[test]
    fn history_and_status_tables_align_dividers_with_negative_values_and_rounded_iec_units() {
        let dir = temp_dir("table-alignment");
        let cfg = enabled_config(&dir);
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();

        let dec4 = Date::constant(2026, 12, 4);
        let mut active = DayBucket::new(dec4);
        // 1_048_575 bytes rounds to 1024.00 KiB before promotion -> should render as 1.00 MiB.
        active.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(1_048_575, 1_048_575),
        );
        // Make unattributed rx = 1_048_575 - 2_097_145 = -1_048_570 -> "-1023.99 KiB" (12 chars).
        // Make unattributed tx = 1_048_575 - 2_097_150 = -1_048_575 -> "-1.00 MiB".
        active.add_traffic(
            &EntityKey::Service("app.service".to_string()),
            TrafficBytes::new(2_097_145, 2_097_150),
        );
        let mut state = CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2026-12-04T12:00:00Z".to_string());
        state.active_day = Some(active);
        store.commit(&lock, &BTreeMap::new(), &state).unwrap();
        drop(lock);

        let now: Timestamp = "2026-12-04T12:00:00Z".parse().unwrap();

        let status = build_status(&cfg, None, now, &store).unwrap();
        let status_table = status.render_table(&cfg.timezone());
        assert!(status_table.contains("1.00 MiB"), "{status_table}");
        assert!(!status_table.contains("1024.00 KiB"), "{status_table}");
        assert!(status_table.contains("-1023.99 KiB"), "{status_table}");
        assert!(status_table.contains("-1.00 MiB"), "{status_table}");

        let status_lines: Vec<&str> = status_table.lines().collect();
        assert_eq!(status_lines[1], "  since: 2026-12-04", "{status_table}");
        let summary_slashes = slash_separator_positions(status_lines[2]);
        assert_eq!(summary_slashes.len(), 4, "{status_table}");
        assert_eq!(slash_separator_positions(status_lines[3]), summary_slashes);
        assert_eq!(slash_separator_positions(status_lines[4]), summary_slashes);
        assert_eq!(slash_separator_positions(status_lines[5]), summary_slashes);

        let svc_header_idx = status_lines
            .iter()
            .position(|line| line.trim_start().starts_with("rx /") && !line.contains("estimated"))
            .expect("services header present");
        let svc_slashes = char_positions(status_lines[svc_header_idx], '/');
        assert_eq!(svc_slashes.len(), 2, "{status_table}");
        for line in &status_lines[svc_header_idx + 1..] {
            if line.contains('/') {
                assert_eq!(
                    char_positions(line, '/'),
                    svc_slashes,
                    "misaligned service row: {line}\n{status_table}"
                );
            }
        }

        let compact = status.render_compact();
        assert!(compact.contains("rx=1.00 MiB tx=1.00 MiB"), "{compact}");
        assert!(!compact.contains("1024.00 KiB"), "{compact}");

        let history =
            build_history(&cfg, None, HistoryGranularity::Daily, 7, now, &store, true).unwrap();
        let history_table = history.render_table();
        assert!(history_table.contains("1.00 MiB"), "{history_table}");
        assert!(!history_table.contains("1024.00 KiB"), "{history_table}");
        assert!(history_table.contains("-1023.99 KiB"), "{history_table}");
        assert!(history_table.contains("-1.00 MiB"), "{history_table}");

        let hist_lines: Vec<&str> = history_table.lines().collect();
        let header_pipes = char_positions(hist_lines[1], '|');
        assert_eq!(header_pipes.len(), 3, "{history_table}");
        let sep_pluses = char_positions(hist_lines[2], '+');
        assert_eq!(sep_pluses, header_pipes, "{history_table}");
        assert_eq!(hist_lines[2].len(), hist_lines[1].len(), "{history_table}");
        let footer_sep_idx = hist_lines.len() - 2;
        assert_eq!(
            char_positions(hist_lines[footer_sep_idx], '+'),
            header_pipes,
            "{history_table}"
        );
        assert_eq!(
            hist_lines[footer_sep_idx].len(),
            hist_lines[1].len(),
            "{history_table}"
        );
        for (idx, line) in hist_lines.iter().enumerate().skip(3) {
            if idx == footer_sep_idx {
                continue;
            }
            assert_eq!(
                char_positions(line, '|'),
                header_pipes,
                "misaligned history row: {line}\n{history_table}"
            );
            assert_eq!(line.len(), hist_lines[1].len(), "{history_table}");
        }
        assert!(hist_lines[hist_lines.len() - 1].starts_with("total "));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn tables_expand_columns_cleanly_beyond_twelve_chars() {
        let wide_signed = SignedByteCount {
            rx_bytes: -1024_i128.pow(7),               // "-1024.00 EiB" -> 12 chars
            tx_bytes: -10_240_i128 * 1024_i128.pow(6), // "-10240.00 EiB" -> 13 chars
            total_bytes: -11_264_i128 * 1024_i128.pow(6), // "-11264.00 EiB" -> 13 chars
        };
        let history = HistoryReport {
            schema_version: REPORT_SCHEMA_VERSION,
            interface: "eth0".to_string(),
            timezone: "UTC".to_string(),
            updated_at: Some("2026-12-04T12:00:00Z".to_string()),
            missing: false,
            granularity: HistoryGranularity::Daily,
            limit: 7,
            window_start: Some("2026-11-28".to_string()),
            window_end: Some("2026-12-04".to_string()),
            total: ByteCount {
                rx_bytes: 1_048_575,
                tx_bytes: 0,
                total_bytes: 1_048_575,
            },
            avg_rate_bps: None,
            estimated: None,
            begin: None,
            end: None,
            top: None,
            stale: false,
            stale_age_seconds: None,
            collect_health: None,
            rows: vec![HistoryRow {
                period: "2026-12-04".to_string(),
                rx_bytes: 1_048_575,
                tx_bytes: 0,
                total_bytes: 1_048_575,
                avg_rate_bps: None,
                services: None,
                unattributed: Some(wide_signed),
            }],
        };
        let table = history.render_table();
        let lines: Vec<&str> = table.lines().collect();
        let header_pipes = char_positions(lines[1], '|');
        assert_eq!(header_pipes.len(), 3, "{table}");
        assert_eq!(char_positions(lines[2], '+'), header_pipes, "{table}");
        assert_eq!(lines[2].len(), lines[1].len(), "{table}");
        let footer_sep_idx = lines.len() - 2;
        assert_eq!(
            char_positions(lines[footer_sep_idx], '+'),
            header_pipes,
            "{table}"
        );
        assert_eq!(lines[footer_sep_idx].len(), lines[1].len(), "{table}");
        for (idx, line) in lines.iter().enumerate().skip(3) {
            if idx == footer_sep_idx {
                continue;
            }
            assert_eq!(char_positions(line, '|'), header_pipes, "{table}");
            assert_eq!(line.len(), lines[1].len(), "{table}");
        }
    }

    #[test]
    fn builds_and_renders_all_status_preserving_config_order_primary_services_and_missing() {
        let dir = temp_dir("status-all");
        let cfg = Config::from_toml_str(&format!(
            r#"
            [general]
            data_dir = "{}"
            timezone = "UTC"

            [[interfaces]]
            name = "wg0"
            primary = false

            [[interfaces]]
            name = "eth0"
            primary = true

            [[interfaces]]
            name = "eth1"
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

        let dec1 = Date::constant(2026, 12, 1);
        let dec4 = Date::constant(2026, 12, 4);
        let mut earlier = DayBucket::new(dec1);
        earlier.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(10 * 1024_u64.pow(3), 20 * 1024_u64.pow(3)),
        );
        earlier.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(1024_u64.pow(2), 2 * 1024_u64.pow(2)),
        );

        let mut active = DayBucket::new(dec4);
        active.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(2_000, 1_000),
        );
        active.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(500, 250),
        );
        active.add_traffic(
            &EntityKey::Service("app.service".to_string()),
            TrafficBytes::new(2_500, 400),
        );

        let mut state = CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2026-12-04T12:00:00Z".to_string());
        state.active_day = Some(active);
        state.anomalies.reboots = 2;
        state.missing_interfaces.insert("eth1".to_string());
        for iface in ["eth0", "wg0"] {
            state.cursors.interfaces.insert(
                iface.to_string(),
                EntityCursor {
                    boot_id: "b1".to_string(),
                    generation_id: 2,
                    boot_time_ns: 100,
                    wall_time: "2026-12-04T12:00:00Z".to_string(),
                    rx_bytes: 0,
                    tx_bytes: 0,
                    missing: false,
                },
            );
        }
        store
            .commit(&lock, &BTreeMap::from([(dec1, earlier)]), &state)
            .unwrap();
        drop(lock);

        crate::collect::write_health(
            &dir,
            &crate::collect::CollectHealth::new(
                crate::collect::BpfHealth::Degraded,
                "attach failed: clsact",
                "2026-12-04T12:00:00Z",
            ),
        )
        .unwrap();

        let now: Timestamp = "2026-12-04T12:00:00Z".parse().unwrap();
        let report = build_all_status(&cfg, now, &store).unwrap();
        assert_eq!(report.schema_version, 1);
        assert_eq!(report.timezone, "UTC");
        assert_eq!(report.updated_at.as_deref(), Some("2026-12-04T12:00:00Z"));
        assert_eq!(report.anomalies.reboots, 2);
        assert!(!report.stale);
        assert_eq!(report.interfaces.len(), 3);
        assert_eq!(report.interfaces[0].interface, "wg0");
        assert!(!report.interfaces[0].primary);
        assert!(report.interfaces[0].services.is_none());
        assert!(report.interfaces[0].collect_health.is_none());
        assert_eq!(report.interfaces[1].interface, "eth0");
        assert!(report.interfaces[1].primary);
        assert!(report.interfaces[1].services.is_some());
        assert!(report.interfaces[1].unattributed.is_some());
        assert!(report.interfaces[1].collect_health.is_some());
        assert_eq!(report.interfaces[2].interface, "eth1");
        assert!(!report.interfaces[2].primary);
        assert!(report.interfaces[2].missing);
        assert!(report.interfaces[2].services.is_none());
        assert!(report.interfaces[2].collect_health.is_none());

        // Table preserves config order, primary tag, shared column alignment, services only on primary,
        // missing note on eth1, and single global anomalies line.
        let table = report.render_table(&cfg.timezone());
        let wg0_pos = table.find("wg0 (UTC, updated 2026-12-04 12:00)").unwrap();
        let eth0_pos = table
            .find("eth0 [primary] (UTC, updated 2026-12-04 12:00)")
            .unwrap();
        let eth1_pos = table.find("eth1 (UTC, updated 2026-12-04 12:00)").unwrap();
        assert!(wg0_pos < eth0_pos && eth0_pos < eth1_pos, "{table}");
        assert!(table.contains("services (primary eth0):"), "{table}");
        assert!(
            table.contains("collect: degraded (attach failed: clsact)"),
            "{table}"
        );
        assert!(!table.contains("services (primary wg0):"), "{table}");
        assert!(!table.contains("services (primary eth1):"), "{table}");
        assert!(
            table.contains("note: interface 'eth1' is currently missing"),
            "{table}"
        );
        assert_eq!(table.matches("anomalies: reboots=2").count(), 1, "{table}");

        let slash_lines: Vec<Vec<usize>> = table
            .lines()
            .filter(|line| {
                line.contains(" / ")
                    && (line.contains("estimated")
                        || line.trim_start().starts_with("today:")
                        || line.trim_start().starts_with("2026-12:"))
            })
            .map(slash_separator_positions)
            .collect();
        assert_eq!(slash_lines.len(), 9, "{table}");
        for positions in &slash_lines {
            assert_eq!(positions, &slash_lines[0], "{table}");
        }

        // Compact renders one line per interface in config order.
        let compact = report.render_compact();
        let compact_lines: Vec<&str> = compact.lines().collect();
        assert_eq!(compact_lines.len(), 3, "{compact}");
        assert!(compact_lines[0].starts_with("wg0 today=750 B"));
        assert!(!compact_lines[0].contains("svc="));
        assert!(!compact_lines[0].contains("bpf="));
        assert!(compact_lines[1].starts_with("eth0 today=2.93 KiB"));
        assert!(compact_lines[1].contains("svc=1"));
        assert!(compact_lines[1].contains("unattributed="));
        assert!(compact_lines[1].contains("bpf=degraded (attach failed: clsact)"));
        assert!(compact_lines[2].starts_with("eth1 today=0 B"));
        assert!(compact_lines[2].contains("[missing]"));
        assert!(!compact_lines[2].contains("svc="));

        // JSON serializes cleanly with global top-level anomalies (not duplicated per interface)
        // and negative i128 unattributed values on primary.
        let json: serde_json::Value = serde_json::from_str(&report.render_json()).unwrap();
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["timezone"], "UTC");
        assert_eq!(json["updated_at"], "2026-12-04T12:00:00Z");
        assert_eq!(json["anomalies"]["reboots"], 2);
        assert_eq!(json["stale"], false);
        assert!(json.get("stale_age_seconds").is_none());
        let ifaces = json["interfaces"].as_array().unwrap();
        assert_eq!(ifaces.len(), 3);
        assert_eq!(ifaces[0]["interface"], "wg0");
        assert_eq!(ifaces[0]["primary"], false);
        assert!(ifaces[0].get("anomalies").is_none());
        assert!(ifaces[0].get("services").is_none());
        assert!(ifaces[0].get("collect_health").is_none());
        assert_eq!(ifaces[1]["interface"], "eth0");
        assert_eq!(ifaces[1]["primary"], true);
        assert!(ifaces[1].get("anomalies").is_none());
        assert_eq!(ifaces[1]["services"][0]["unit"], "app.service");
        assert_eq!(ifaces[1]["unattributed"]["today"]["rx_bytes"], -500);
        assert_eq!(ifaces[1]["collect_health"]["bpf"], "degraded");
        assert_eq!(ifaces[2]["interface"], "eth1");
        assert_eq!(ifaces[2]["primary"], false);
        assert_eq!(ifaces[2]["missing"], true);
        assert!(ifaces[2].get("anomalies").is_none());
        assert!(ifaces[2].get("services").is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn history_totals_exclude_nested_service_rows_and_saturate_on_overflow() {
        let dir = temp_dir("history-totals");
        let cfg = enabled_config(&dir);
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();

        let dec1 = Date::constant(2026, 12, 1);
        let dec3 = Date::constant(2026, 12, 3);
        let mut b1 = DayBucket::new(dec1);
        b1.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(1_000, 2_000),
        );
        b1.add_traffic(
            &EntityKey::Service("app.service".to_string()),
            TrafficBytes::new(900, 1_500),
        );

        let mut b3 = DayBucket::new(dec3);
        b3.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(3_000, 4_000),
        );
        b3.add_traffic(
            &EntityKey::Service("app.service".to_string()),
            TrafficBytes::new(2_500, 3_500),
        );
        b3.add_traffic(
            &EntityKey::Service("edge-proxy.service".to_string()),
            TrafficBytes::new(500, 500),
        );

        let mut state = CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2026-12-04T12:00:00Z".to_string());
        store
            .commit(&lock, &BTreeMap::from([(dec1, b1), (dec3, b3)]), &state)
            .unwrap();
        drop(lock);

        let now: Timestamp = "2026-12-04T12:00:00Z".parse().unwrap();
        let plain =
            build_history(&cfg, None, HistoryGranularity::Daily, 7, now, &store, false).unwrap();
        let by_svc =
            build_history(&cfg, None, HistoryGranularity::Daily, 7, now, &store, true).unwrap();

        assert_eq!(plain.window_start.as_deref(), Some("2026-11-28"));
        assert_eq!(plain.window_end.as_deref(), Some("2026-12-04"));
        assert_eq!(by_svc.window_start.as_deref(), Some("2026-11-28"));
        assert_eq!(by_svc.window_end.as_deref(), Some("2026-12-04"));
        assert_eq!(plain.total.rx_bytes, 4_000);
        assert_eq!(plain.total.tx_bytes, 6_000);
        assert_eq!(plain.total.total_bytes, 10_000);
        // --by-service must not double-count nested service rows into total.
        assert_eq!(by_svc.total, plain.total);

        let by_svc_json: serde_json::Value = serde_json::from_str(&by_svc.render_json()).unwrap();
        assert_eq!(by_svc_json["schema_version"], 1);
        assert_eq!(by_svc_json["window_start"], "2026-11-28");
        assert_eq!(by_svc_json["window_end"], "2026-12-04");
        assert_eq!(by_svc_json["total"]["rx_bytes"], 4_000);
        assert_eq!(by_svc_json["total"]["tx_bytes"], 6_000);
        assert_eq!(by_svc_json["total"]["total_bytes"], 10_000);

        // Overflow saturation across multi-day u64::MAX values must not panic.
        let ovf_dir = temp_dir("history-overflow");
        let ovf_cfg = test_config(&ovf_dir, "UTC");
        let ovf_store = LedgerStore::new(&ovf_dir);
        let lock = ovf_store.lock_exclusive().unwrap();
        let mut ob1 = DayBucket::new(dec1);
        ob1.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(u64::MAX - 5, u64::MAX - 10),
        );
        let mut ob3 = DayBucket::new(dec3);
        ob3.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(100, 200),
        );
        let mut ovf_state = CurrentState::empty();
        ovf_state.seq = 1;
        ovf_store
            .commit(
                &lock,
                &BTreeMap::from([(dec1, ob1), (dec3, ob3)]),
                &ovf_state,
            )
            .unwrap();
        drop(lock);

        let ovf = build_history(
            &ovf_cfg,
            None,
            HistoryGranularity::Daily,
            7,
            now,
            &ovf_store,
            false,
        )
        .unwrap();
        assert_eq!(ovf.total.rx_bytes, u64::MAX);
        assert_eq!(ovf.total.tx_bytes, u64::MAX);
        assert_eq!(ovf.total.total_bytes, u64::MAX);

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&ovf_dir);
    }

    #[test]
    fn history_supports_begin_end_top_with_by_service_and_json() {
        let dir = temp_dir("history-range-top");
        let cfg = enabled_config(&dir);
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();

        let d1 = Date::constant(2025, 12, 30);
        let d2 = Date::constant(2025, 12, 31);
        let d3 = Date::constant(2026, 1, 1);
        let d4 = Date::constant(2026, 1, 2);

        let mut flushed = BTreeMap::new();
        for (date, rx, tx, svc_rx, svc_tx) in [
            (d1, 1_000, 1_000, 400, 400),     // total 2000
            (d2, 2_000, 3_000, 1_000, 1_000), // total 5000 (tie with d4)
            (d3, 4_000, 6_000, 2_000, 2_000), // total 10000 (peak)
        ] {
            let mut b = DayBucket::new(date);
            b.add_traffic(
                &EntityKey::Interface("eth0".to_string()),
                TrafficBytes::new(rx, tx),
            );
            b.add_traffic(
                &EntityKey::Service("app.service".to_string()),
                TrafficBytes::new(svc_rx, svc_tx),
            );
            flushed.insert(date, b);
        }

        let mut state = CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2026-01-02T12:00:00Z".to_string());
        let mut active = DayBucket::new(d4);
        active.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(2_500, 2_500), // total 5000 (tie with d2, newer period)
        );
        active.add_traffic(
            &EntityKey::Service("app.service".to_string()),
            TrafficBytes::new(1_500, 500),
        );
        state.active_day = Some(active);
        store.commit(&lock, &flushed, &state).unwrap();
        drop(lock);

        let now: Timestamp = "2026-01-02T12:00:00Z".parse().unwrap();

        // 1. Existing rolling --days query keeps begin/end/top omitted in JSON and shows window range.
        let rolling =
            build_history(&cfg, None, HistoryGranularity::Daily, 7, now, &store, false).unwrap();
        let rolling_json: serde_json::Value = serde_json::from_str(&rolling.render_json()).unwrap();
        assert_eq!(rolling_json["schema_version"], 1);
        assert_eq!(rolling_json["window_start"], "2025-12-27");
        assert_eq!(rolling_json["window_end"], "2026-01-02");
        assert_eq!(rolling_json["total"]["total_bytes"], 22_000);
        assert!(rolling_json.get("begin").is_none());
        assert!(rolling_json.get("end").is_none());
        assert!(rolling_json.get("top").is_none());
        assert!(
            rolling
                .render_table()
                .starts_with("eth0 daily 2025-12-27..2026-01-02 (UTC)\n")
        );

        // 2. Bounded --begin / --end window across year boundary.
        let bounded = build_history_with_query(
            &cfg,
            None,
            HistoryQuery {
                granularity: HistoryGranularity::Daily,
                limit: DEFAULT_HISTORY_DAYS,
                begin: Some(d2),
                end: Some(d3),
                top: None,
                by_service: false,
            },
            now,
            &store,
        )
        .unwrap();
        assert_eq!(bounded.rows.len(), 2);
        assert_eq!(bounded.rows[0].period, "2025-12-31");
        assert_eq!(bounded.rows[1].period, "2026-01-01");
        assert_eq!(bounded.window_start.as_deref(), Some("2025-12-31"));
        assert_eq!(bounded.window_end.as_deref(), Some("2026-01-01"));
        assert_eq!(bounded.total.rx_bytes, 6_000);
        assert_eq!(bounded.total.tx_bytes, 9_000);
        assert_eq!(bounded.total.total_bytes, 15_000);
        assert_eq!(bounded.begin.as_deref(), Some("2025-12-31"));
        assert_eq!(bounded.end.as_deref(), Some("2026-01-01"));
        assert_eq!(bounded.top, None);
        assert!(
            bounded
                .render_table()
                .starts_with("eth0 daily 2025-12-31..2026-01-01 (UTC)\n")
        );
        let bounded_json: serde_json::Value = serde_json::from_str(&bounded.render_json()).unwrap();
        assert_eq!(bounded_json["schema_version"], 1);
        assert_eq!(bounded_json["window_start"], "2025-12-31");
        assert_eq!(bounded_json["window_end"], "2026-01-01");
        assert_eq!(bounded_json["total"]["total_bytes"], 15_000);
        assert_eq!(bounded_json["begin"], "2025-12-31");
        assert_eq!(bounded_json["end"], "2026-01-01");
        assert!(bounded_json.get("top").is_none());

        // 3. --top without --begin/--end discovers earliest archive year internally, sorts by total
        //    desc then period desc, omits synthetic window_start/window_end, preserves --by-service
        //    breakdown, and sums only returned interface-level rows into total.
        let top2 = build_history_with_query(
            &cfg,
            None,
            HistoryQuery {
                granularity: HistoryGranularity::Daily,
                limit: DEFAULT_HISTORY_DAYS,
                begin: None,
                end: None,
                top: Some(2),
                by_service: true,
            },
            now,
            &store,
        )
        .unwrap();
        assert_eq!(top2.rows.len(), 2);
        assert_eq!(top2.rows[0].period, "2026-01-01");
        assert_eq!(top2.rows[0].total_bytes, 10_000);
        // Tie at 5000 bytes: 2026-01-02 ranks ahead of 2025-12-31.
        assert_eq!(top2.rows[1].period, "2026-01-02");
        assert_eq!(top2.rows[1].total_bytes, 5_000);
        assert_eq!(top2.window_start, None);
        assert_eq!(top2.window_end, None);
        assert_eq!(top2.total.rx_bytes, 6_500);
        assert_eq!(top2.total.tx_bytes, 8_500);
        assert_eq!(top2.total.total_bytes, 15_000);
        assert_eq!(
            top2.rows[0].services.as_ref().unwrap()[0].unit,
            "app.service"
        );
        assert_eq!(top2.rows[0].unattributed.unwrap().total_bytes, 6_000);
        assert_eq!(top2.rows[1].unattributed.unwrap().total_bytes, 3_000);
        assert!(top2.render_table().starts_with("eth0 daily (UTC, top 2)\n"));
        let top2_json: serde_json::Value = serde_json::from_str(&top2.render_json()).unwrap();
        assert!(top2_json.get("window_start").is_none());
        assert!(top2_json.get("window_end").is_none());
        assert_eq!(top2_json["total"]["total_bytes"], 15_000);
        assert_eq!(top2_json["top"], 2);
        assert_eq!(top2_json["limit"], 2);
        assert!(top2_json.get("begin").is_none());
        assert!(top2_json.get("end").is_none());

        // 4. Combined --begin + --end + --top.
        let combo = build_history_with_query(
            &cfg,
            None,
            HistoryQuery {
                granularity: HistoryGranularity::Daily,
                limit: DEFAULT_HISTORY_DAYS,
                begin: Some(d1),
                end: Some(d2),
                top: Some(1),
                by_service: false,
            },
            now,
            &store,
        )
        .unwrap();
        assert_eq!(combo.rows.len(), 1);
        assert_eq!(combo.rows[0].period, "2025-12-31");
        assert_eq!(combo.window_start.as_deref(), Some("2025-12-30"));
        assert_eq!(combo.window_end.as_deref(), Some("2025-12-31"));
        assert_eq!(combo.total.total_bytes, 5_000);
        assert!(
            combo
                .render_table()
                .starts_with("eth0 daily 2025-12-30..2025-12-31 (UTC, top 1)\n")
        );

        // 5. --end alone omits window_start, sets window_end, and renders "through <end>".
        let earlier_end = build_history_with_query(
            &cfg,
            None,
            HistoryQuery {
                granularity: HistoryGranularity::Daily,
                limit: DEFAULT_HISTORY_DAYS,
                begin: None,
                end: Some(Date::constant(2024, 12, 31)),
                top: None,
                by_service: false,
            },
            now,
            &store,
        )
        .unwrap();
        assert!(earlier_end.rows.is_empty());
        assert_eq!(earlier_end.window_start, None);
        assert_eq!(earlier_end.window_end.as_deref(), Some("2024-12-31"));
        assert_eq!(earlier_end.total.total_bytes, 0);
        let earlier_table = earlier_end.render_table();
        assert!(earlier_table.starts_with("eth0 daily through 2024-12-31 (UTC)\n"));
        assert!(earlier_table.contains("(no data)"));
        let earlier_json: serde_json::Value =
            serde_json::from_str(&earlier_end.render_json()).unwrap();
        assert!(earlier_json.get("window_start").is_none());
        assert_eq!(earlier_json["window_end"], "2024-12-31");

        // 6. --begin alone (with end omitted) anchors end to today.
        let from_only = build_history_with_query(
            &cfg,
            None,
            HistoryQuery {
                granularity: HistoryGranularity::Daily,
                limit: DEFAULT_HISTORY_DAYS,
                begin: Some(d3),
                end: None,
                top: None,
                by_service: false,
            },
            now,
            &store,
        )
        .unwrap();
        assert_eq!(from_only.rows.len(), 2);
        assert_eq!(from_only.window_start.as_deref(), Some("2026-01-01"));
        assert_eq!(from_only.window_end.as_deref(), Some("2026-01-02"));
        assert_eq!(from_only.total.total_bytes, 15_000);
        assert!(
            from_only
                .render_table()
                .starts_with("eth0 daily 2026-01-01..2026-01-02 (UTC)\n")
        );

        // 7. Validation errors: begin > end, begin > today (when end omitted), top == 0.
        let err_order = build_history_with_query(
            &cfg,
            None,
            HistoryQuery {
                granularity: HistoryGranularity::Daily,
                limit: DEFAULT_HISTORY_DAYS,
                begin: Some(d3),
                end: Some(d2),
                top: None,
                by_service: false,
            },
            now,
            &store,
        )
        .unwrap_err();
        assert!(err_order.to_string().contains("cannot be later than"));

        let err_future = build_history_with_query(
            &cfg,
            None,
            HistoryQuery {
                granularity: HistoryGranularity::Daily,
                limit: DEFAULT_HISTORY_DAYS,
                begin: Some(Date::constant(2026, 1, 5)),
                end: None,
                top: None,
                by_service: false,
            },
            now,
            &store,
        )
        .unwrap_err();
        assert!(err_future.to_string().contains("today"));

        let err_top0 = build_history_with_query(
            &cfg,
            None,
            HistoryQuery {
                granularity: HistoryGranularity::Daily,
                limit: DEFAULT_HISTORY_DAYS,
                begin: None,
                end: None,
                top: Some(0),
                by_service: false,
            },
            now,
            &store,
        )
        .unwrap_err();
        assert!(err_top0.to_string().contains("--top"));

        // 8. Empty data directory with --top returns empty rows and "(no samples yet)".
        let empty_dir = temp_dir("history-top-empty");
        let empty_cfg = test_config(&empty_dir, "UTC");
        let empty_store = LedgerStore::new(&empty_dir);
        let empty_top = build_history_with_query(
            &empty_cfg,
            None,
            HistoryQuery {
                granularity: HistoryGranularity::Daily,
                limit: DEFAULT_HISTORY_DAYS,
                begin: None,
                end: None,
                top: Some(5),
                by_service: false,
            },
            now,
            &empty_store,
        )
        .unwrap();
        assert!(empty_top.rows.is_empty());
        assert_eq!(empty_top.updated_at, None);
        assert!(!empty_top.missing);
        assert_eq!(empty_top.window_start, None);
        assert_eq!(empty_top.window_end, None);
        assert_eq!(empty_top.total.total_bytes, 0);
        let empty_top_table = empty_top.render_table();
        assert!(empty_top_table.starts_with("eth0 daily (UTC, top 5)\n"));
        assert!(empty_top_table.contains("(no samples yet)"));
        assert!(!empty_top_table.contains("(no data)"));
        let empty_top_json: serde_json::Value =
            serde_json::from_str(&empty_top.render_json()).unwrap();
        assert!(empty_top_json["updated_at"].is_null());
        assert_eq!(empty_top_json["missing"], false);
        assert!(empty_top_json.get("window_start").is_none());
        assert!(empty_top_json.get("window_end").is_none());

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&empty_dir);
    }

    #[test]
    fn merged_status_sums_counters_propagates_missing_uses_latest_cursor_and_skips_services() {
        let dir = temp_dir("merged-status");
        let cfg = enabled_config(&dir);
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();

        let dec1 = Date::constant(2026, 12, 1);
        let dec4 = Date::constant(2026, 12, 4);

        let mut b1 = DayBucket::new(dec1);
        b1.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(1_000, 2_000),
        );
        b1.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(300, 400),
        );

        let mut b4 = DayBucket::new(dec4);
        b4.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(2_000, 4_000),
        );
        b4.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(1_000, 1_000),
        );
        b4.add_traffic(
            &EntityKey::Service("app.service".to_string()),
            TrafficBytes::new(500, 500),
        );

        let mut state = CurrentState::empty();
        state.seq = 3;
        state.updated_at = Some("2026-12-04T12:00:00Z".to_string());
        state.active_day = Some(b4);
        state.cursors.interfaces.insert(
            "eth0".to_string(),
            EntityCursor {
                boot_id: "b1".to_string(),
                generation_id: 2,
                boot_time_ns: 100,
                wall_time: "2026-12-04T06:00:00Z".to_string(),
                rx_bytes: 0,
                tx_bytes: 0,
                missing: false,
            },
        );
        state.cursors.interfaces.insert(
            "wg0".to_string(),
            EntityCursor {
                boot_id: "b1".to_string(),
                generation_id: 3,
                boot_time_ns: 200,
                wall_time: "2026-12-04T12:00:00Z".to_string(),
                rx_bytes: 0,
                tx_bytes: 0,
                missing: true,
            },
        );
        store
            .commit(&lock, &BTreeMap::from([(dec1, b1)]), &state)
            .unwrap();
        drop(lock);

        let now: Timestamp = "2026-12-04T12:00:00Z".parse().unwrap();
        let merged = build_status(&cfg, Some("eth0+wg0"), now, &store).unwrap();
        assert_eq!(merged.interface, "eth0+wg0");
        assert!(merged.missing);
        assert_eq!(merged.today.rx_bytes, 3_000);
        assert_eq!(merged.today.tx_bytes, 5_000);
        assert_eq!(merged.today.total_bytes, 8_000);
        // Latest cursor is 12:00Z (half of UTC day) -> estimated today = 16_000 (not 32_000 from 06:00Z).
        assert_eq!(merged.today.estimated_bytes, Some(16_000));
        assert_eq!(merged.month.rx_bytes, 4_300);
        assert_eq!(merged.month.tx_bytes, 7_400);
        assert_eq!(merged.month.total_bytes, 11_700);
        // Service attribution is restricted to single primary interface only.
        assert!(merged.services.is_none());
        assert!(merged.unattributed.is_none());
        assert!(merged.collect_health.is_none());

        // Exact match takes precedence over '+' splitting when an interface name contains '+'.
        let literal_dir = temp_dir("literal-plus");
        let literal_cfg = Config::from_toml_str(&format!(
            r#"
            [general]
            data_dir = "{}"
            timezone = "UTC"

            [[interfaces]]
            name = "eth0+wg0"
            primary = true

            [[interfaces]]
            name = "eth0"
            primary = false

            [[interfaces]]
            name = "wg0"
            primary = false

            [services]
            enabled = true
            units = ["app.service"]
            "#,
            literal_dir.display()
        ))
        .unwrap();
        let literal_store = LedgerStore::new(&literal_dir);
        let lock = literal_store.lock_exclusive().unwrap();
        let mut lb = DayBucket::new(dec4);
        lb.add_traffic(
            &EntityKey::Interface("eth0+wg0".to_string()),
            TrafficBytes::new(900, 100),
        );
        lb.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(5_000, 5_000),
        );
        lb.add_traffic(
            &EntityKey::Service("app.service".to_string()),
            TrafficBytes::new(400, 50),
        );
        let mut lstate = CurrentState::empty();
        lstate.seq = 1;
        lstate.active_day = Some(lb);
        literal_store
            .commit(&lock, &BTreeMap::new(), &lstate)
            .unwrap();
        drop(lock);

        let literal_report =
            build_status(&literal_cfg, Some("eth0+wg0"), now, &literal_store).unwrap();
        assert_eq!(literal_report.interface, "eth0+wg0");
        assert_eq!(literal_report.today.rx_bytes, 900);
        assert_eq!(literal_report.today.tx_bytes, 100);
        // Matched as single primary interface, so service reconciliation stays enabled.
        assert!(literal_report.services.is_some());

        // Invalid merged interface expressions are rejected clearly.
        for bad in ["+", "+eth0", "eth0+", "eth0++wg0"] {
            let err = build_status(&cfg, Some(bad), now, &store).unwrap_err();
            assert!(err.to_string().contains("empty interface name"), "{err}");
        }
        let dup_err = build_status(&cfg, Some("eth0+eth0"), now, &store).unwrap_err();
        assert!(dup_err.to_string().contains("duplicate interface"));
        let unknown_err = build_status(&cfg, Some("eth0+eth9"), now, &store).unwrap_err();
        assert!(unknown_err.to_string().contains("not configured"));

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&literal_dir);
    }

    #[test]
    fn merged_history_and_all_history_aggregate_daily_monthly_and_range_queries() {
        let dir = temp_dir("merged-all-history");
        let cfg = Config::from_toml_str(&format!(
            r#"
            [general]
            data_dir = "{}"
            timezone = "UTC"

            [[interfaces]]
            name = "wg0"
            primary = false

            [[interfaces]]
            name = "eth0"
            primary = true

            [services]
            enabled = true
            units = ["app.service"]
            "#,
            dir.display()
        ))
        .unwrap();
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();

        let d_nov = Date::constant(2025, 11, 20);
        let d_dec1 = Date::constant(2025, 12, 30);
        let d_dec2 = Date::constant(2025, 12, 31);
        let d_jan = Date::constant(2026, 1, 2);

        let mut b_nov = DayBucket::new(d_nov);
        b_nov.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(100, 200),
        );

        let mut b_dec1 = DayBucket::new(d_dec1);
        b_dec1.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(300, 400),
        );
        b_dec1.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(50, 60),
        );

        // Day with only wg0 data (no eth0).
        let mut b_dec2 = DayBucket::new(d_dec2);
        b_dec2.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(500, 600),
        );

        let mut b_jan = DayBucket::new(d_jan);
        b_jan.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(700, 800),
        );
        b_jan.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(100, 200),
        );

        let mut state = CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2026-01-02T12:00:00Z".to_string());
        state.active_day = Some(b_jan);
        store
            .commit(
                &lock,
                &BTreeMap::from([(d_nov, b_nov), (d_dec1, b_dec1), (d_dec2, b_dec2)]),
                &state,
            )
            .unwrap();
        drop(lock);

        let now: Timestamp = "2026-01-02T12:00:00Z".parse().unwrap();

        // 1. Merged daily history sums overlapping days and includes single-NIC days.
        let merged_daily = build_history(
            &cfg,
            Some("eth0+wg0"),
            HistoryGranularity::Daily,
            7,
            now,
            &store,
            false,
        )
        .unwrap();
        assert_eq!(merged_daily.interface, "eth0+wg0");
        assert_eq!(merged_daily.rows.len(), 3);
        assert_eq!(merged_daily.rows[0].period, "2025-12-30");
        assert_eq!(merged_daily.rows[0].rx_bytes, 350);
        assert_eq!(merged_daily.rows[0].tx_bytes, 460);
        assert_eq!(merged_daily.rows[1].period, "2025-12-31");
        assert_eq!(merged_daily.rows[1].rx_bytes, 500);
        assert_eq!(merged_daily.rows[1].tx_bytes, 600);
        assert_eq!(merged_daily.rows[2].period, "2026-01-02");
        assert_eq!(merged_daily.rows[2].rx_bytes, 800);
        assert_eq!(merged_daily.rows[2].tx_bytes, 1_000);
        assert_eq!(merged_daily.total.rx_bytes, 1_650);
        assert_eq!(merged_daily.total.tx_bytes, 2_060);

        // 2. Merged monthly history sums both interfaces across months.
        let merged_monthly = build_history(
            &cfg,
            Some("eth0+wg0"),
            HistoryGranularity::Monthly,
            3,
            now,
            &store,
            false,
        )
        .unwrap();
        assert_eq!(merged_monthly.rows.len(), 3);
        assert_eq!(merged_monthly.rows[0].period, "2025-11");
        assert_eq!(merged_monthly.rows[0].total_bytes, 300);
        assert_eq!(merged_monthly.rows[1].period, "2025-12");
        assert_eq!(merged_monthly.rows[1].rx_bytes, 850);
        assert_eq!(merged_monthly.rows[1].tx_bytes, 1_060);
        assert_eq!(merged_monthly.rows[2].period, "2026-01");
        assert_eq!(merged_monthly.rows[2].total_bytes, 1_800);

        // 3. Merged history rejects --by-service.
        let err = build_history(
            &cfg,
            Some("eth0+wg0"),
            HistoryGranularity::Daily,
            7,
            now,
            &store,
            true,
        )
        .unwrap_err();
        assert!(err.to_string().contains("primary interface 'eth0'"));

        // 4. All-interface history preserves config order (wg0 then eth0), renders blank-line-separated
        //    blocks with [primary] marker, and serializes clean JSON with schema_version = 1.
        let all_daily = build_all_history_with_query(
            &cfg,
            HistoryQuery {
                granularity: HistoryGranularity::Daily,
                limit: 7,
                begin: None,
                end: None,
                top: None,
                by_service: false,
            },
            now,
            &store,
        )
        .unwrap();
        assert_eq!(all_daily.interfaces.len(), 2);
        assert_eq!(all_daily.interfaces[0].interface, "wg0");
        assert!(!all_daily.interfaces[0].primary);
        assert_eq!(all_daily.interfaces[0].rows.len(), 3);
        assert_eq!(all_daily.interfaces[0].total.total_bytes, 1_510);
        assert_eq!(all_daily.interfaces[1].interface, "eth0");
        assert!(all_daily.interfaces[1].primary);
        assert_eq!(all_daily.interfaces[1].rows.len(), 2);
        assert_eq!(all_daily.interfaces[1].total.total_bytes, 2_200);

        let table = all_daily.render_table();
        let wg0_pos = table
            .find("wg0 daily 2025-12-27..2026-01-02 (UTC)\n")
            .unwrap();
        let eth0_pos = table
            .find("\n\neth0 [primary] daily 2025-12-27..2026-01-02 (UTC)\n")
            .unwrap();
        assert!(wg0_pos < eth0_pos, "{table}");

        let json: serde_json::Value = serde_json::from_str(&all_daily.render_json()).unwrap();
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["timezone"], "UTC");
        assert_eq!(json["granularity"], "daily");
        assert_eq!(json["window_start"], "2025-12-27");
        assert_eq!(json["window_end"], "2026-01-02");
        assert_eq!(json["stale"], false);
        assert_eq!(json["interfaces"][0]["interface"], "wg0");
        assert_eq!(json["interfaces"][0]["primary"], false);
        assert_eq!(json["interfaces"][1]["interface"], "eth0");
        assert_eq!(json["interfaces"][1]["primary"], true);

        // 5. All-interface history rejects by_service = true in library API.
        let err_all_svc = build_all_history_with_query(
            &cfg,
            HistoryQuery {
                granularity: HistoryGranularity::Daily,
                limit: 7,
                begin: None,
                end: None,
                top: None,
                by_service: true,
            },
            now,
            &store,
        )
        .unwrap_err();
        assert!(err_all_svc.to_string().contains("--by-service"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn billing_status_handles_cross_year_dst_and_quota_rendering() {
        let dir = temp_dir("billing-status");
        let cfg = Config::from_toml_str(&format!(
            r#"
            [general]
            data_dir = "{}"
            timezone = "UTC"

            [[interfaces]]
            name = "eth0"
            primary = true

            [billing]
            reset_day = 14
            monthly_quota_gib = 100
            warn_percent = 80
            "#,
            dir.display()
        ))
        .unwrap();

        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();
        let gib = crate::config::BYTES_PER_GIB;

        // Dec 13 belongs to previous cycle (2026-11-14..2026-12-13) and must be excluded.
        let mut dec13 = DayBucket::new(Date::constant(2026, 12, 13));
        dec13.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(50 * gib, 0),
        );
        // Dec 14 and Jan 5 belong to active cross-year cycle (2026-12-14..2027-01-13).
        let mut dec14 = DayBucket::new(Date::constant(2026, 12, 14));
        dec14.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(30 * gib, 30 * gib),
        );
        let mut jan5 = DayBucket::new(Date::constant(2027, 1, 5));
        jan5.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(10 * gib, 10 * gib),
        );

        let mut state = CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2027-01-05T12:00:00Z".to_string());
        state.active_day = Some(jan5);
        state.cursors.interfaces.insert(
            "eth0".to_string(),
            EntityCursor {
                boot_id: "b1".to_string(),
                generation_id: 2,
                boot_time_ns: 10,
                wall_time: "2027-01-05T12:00:00Z".to_string(),
                rx_bytes: 0,
                tx_bytes: 0,
                missing: false,
            },
        );
        store
            .commit(
                &lock,
                &BTreeMap::from([
                    (Date::constant(2026, 12, 13), dec13),
                    (Date::constant(2026, 12, 14), dec14),
                ]),
                &state,
            )
            .unwrap();
        drop(lock);

        let now: Timestamp = "2027-01-05T12:00:00Z".parse().unwrap();
        let report = build_status(&cfg, None, now, &store).unwrap();
        assert_eq!(report.month.month, "2026-12-14..2027-01-13");
        // Dec 14..31 = 18 days, Jan 1..5 = 5 days -> day 23 of 31
        assert_eq!(report.month.day_of_month, 23);
        assert_eq!(report.month.days_in_month, 31);
        // 60 GiB (Dec 14) + 20 GiB (Jan 5) = 80 GiB (Dec 13's 50 GiB excluded)
        assert_eq!(report.month.total_bytes, 80 * gib);

        let quota = report.quota.as_ref().unwrap();
        assert_eq!(quota.period, "2026-12-14..2027-01-13");
        assert_eq!(quota.reset_day, 14);
        assert_eq!(quota.limit_gib, 100);
        assert_eq!(quota.limit_bytes, 100 * gib);
        assert_eq!(quota.warn_percent, 80);
        assert_eq!(quota.used_bytes, 80 * gib);
        assert_eq!(quota.remaining_bytes, 20 * gib);
        assert_eq!(quota.overage_bytes, 0);
        assert_eq!(quota.state, QuotaLevel::Warning);
        // 80 GiB over 22.5 days of 31 -> ~110.22 GiB estimated -> Exceeded
        assert_eq!(quota.estimated_state, Some(QuotaLevel::Exceeded));

        let table = report.render_table(&cfg.timezone());
        assert!(
            table.contains("  period: 2026-12-14..2027-01-13\n"),
            "{table}"
        );
        assert!(table.contains("  cycle:   "), "{table}");
        assert!(!table.contains("2026-12-14..2027-01-13:"), "{table}");
        assert!(
            table.contains("  quota: 80.00 GiB / 100.00 GiB (80.0%, 20.00 GiB remaining)\n"),
            "{table}"
        );
        assert!(
            table.contains("         status: warning, est: 110.2% (exceeded)\n"),
            "{table}"
        );
        for line in table.lines() {
            assert!(
                line.len() <= 80,
                "status table line exceeded 80 columns ({} chars): {line:?}\n{table}",
                line.len()
            );
        }

        let compact = report.render_compact();
        assert!(
            compact.contains("period=2026-12-14..2027-01-13"),
            "{compact}"
        );
        assert!(
            compact.contains("quota=80.00 GiB/100.00 GiB (80.0%, warning)"),
            "{compact}"
        );
        assert!(compact.contains("rem=20.00 GiB"), "{compact}");

        let json: serde_json::Value = serde_json::from_str(&report.render_json()).unwrap();
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["month"]["month"], "2026-12-14..2027-01-13");
        assert_eq!(json["quota"]["state"], "warning");
        assert_eq!(json["quota"]["estimated_state"], "exceeded");
        assert_eq!(json["quota"]["limit_gib"], 100);

        // Actual alert -> Warning (exit 3), Estimate alert -> Exceeded (exit 4)
        let actual_alert = build_alert(&cfg, None, AlertMode::Actual, now, &store).unwrap();
        assert_eq!(actual_alert.status, QuotaLevel::Warning);
        assert_eq!(actual_alert.exit_code, 3);
        assert!(actual_alert.render_text().contains("actual:"));
        assert!(actual_alert.render_text().contains("-> WARNING"));

        let est_alert = build_alert(&cfg, None, AlertMode::Estimate, now, &store).unwrap();
        assert_eq!(est_alert.status, QuotaLevel::Exceeded);
        assert_eq!(est_alert.exit_code, 4);
        assert!(est_alert.render_text().contains("estimate:"));
        assert!(est_alert.render_text().contains("-> EXCEEDED"));

        // DST spring-forward in America/New_York across 2026-02-14..2026-03-13 (28 days - 1h)
        let dst_dir = temp_dir("billing-dst");
        let dst_cfg = Config::from_toml_str(&format!(
            r#"
            [general]
            data_dir = "{}"
            timezone = "America/New_York"

            [[interfaces]]
            name = "eth0"
            primary = true

            [billing]
            reset_day = 14
            "#,
            dst_dir.display()
        ))
        .unwrap();
        let dst_store = LedgerStore::new(&dst_dir);
        let lock = dst_store.lock_exclusive().unwrap();
        let mut mar10 = DayBucket::new(Date::constant(2026, 3, 10));
        mar10.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(1_000_000, 0),
        );
        let mut dst_state = CurrentState::empty();
        dst_state.seq = 1;
        dst_state.active_day = Some(mar10);
        // 2026-03-10 00:00:00 EDT = 2026-03-10T04:00:00Z (24 days - 1h since Feb 14 00:00 EST)
        dst_state.cursors.interfaces.insert(
            "eth0".to_string(),
            EntityCursor {
                boot_id: "b1".to_string(),
                generation_id: 2,
                boot_time_ns: 10,
                wall_time: "2026-03-10T04:00:00Z".to_string(),
                rx_bytes: 0,
                tx_bytes: 0,
                missing: false,
            },
        );
        dst_store
            .commit(&lock, &BTreeMap::new(), &dst_state)
            .unwrap();
        drop(lock);

        let dst_now: Timestamp = "2026-03-10T04:00:00Z".parse().unwrap();
        let dst_report = build_status(&dst_cfg, None, dst_now, &dst_store).unwrap();
        assert_eq!(dst_report.month.month, "2026-02-14..2026-03-13");
        assert_eq!(dst_report.month.days_in_month, 28);
        assert_eq!(dst_report.month.day_of_month, 25);
        // Elapsed = 24 * 86400 - 3600 = 2_070_000; Total = 28 * 86400 - 3600 = 2_415_600
        let expected_est = (1_000_000_u128 * 2_415_600_u128 / 2_070_000_u128) as u64;
        assert_eq!(dst_report.month.estimated_bytes, Some(expected_est));
        assert!(dst_report.quota.is_none());
        // No quota configured -> build_alert returns error
        let alert_err =
            build_alert(&dst_cfg, None, AlertMode::Actual, dst_now, &dst_store).unwrap_err();
        assert!(alert_err.to_string().contains("monthly_quota_gib"));

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dst_dir);
    }

    #[test]
    fn billing_history_groups_months_by_reset_day_and_preserves_calendar_months() {
        let dir = temp_dir("billing-history");
        let cfg_custom = Config::from_toml_str(&format!(
            r#"
            [general]
            data_dir = "{}"
            timezone = "UTC"

            [[interfaces]]
            name = "eth0"
            primary = true

            [billing]
            reset_day = 14
            "#,
            dir.display()
        ))
        .unwrap();
        let cfg_default = test_config(&dir, "UTC");

        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();
        let mut flushed = BTreeMap::new();
        for (date, rx, tx) in [
            (Date::constant(2026, 11, 20), 100, 50),
            (Date::constant(2026, 12, 13), 200, 100),
            (Date::constant(2026, 12, 14), 300, 150),
        ] {
            let mut b = DayBucket::new(date);
            b.add_traffic(
                &EntityKey::Interface("eth0".to_string()),
                TrafficBytes::new(rx, tx),
            );
            flushed.insert(date, b);
        }
        let mut active = DayBucket::new(Date::constant(2027, 1, 5));
        active.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(400, 200),
        );
        let mut state = CurrentState::empty();
        state.seq = 1;
        state.active_day = Some(active);
        store.commit(&lock, &flushed, &state).unwrap();
        drop(lock);

        let now: Timestamp = "2027-01-05T12:00:00Z".parse().unwrap();

        // reset_day = 14: 2 billing cycles
        let custom_hist = build_history(
            &cfg_custom,
            None,
            HistoryGranularity::Monthly,
            2,
            now,
            &store,
            false,
        )
        .unwrap();
        assert_eq!(custom_hist.window_start.as_deref(), Some("2026-11-14"));
        assert_eq!(custom_hist.window_end.as_deref(), Some("2027-01-13"));
        assert_eq!(custom_hist.rows.len(), 2);
        assert_eq!(custom_hist.rows[0].period, "2026-11-14..2026-12-13");
        assert_eq!(custom_hist.rows[0].rx_bytes, 300);
        assert_eq!(custom_hist.rows[0].tx_bytes, 150);
        assert_eq!(custom_hist.rows[1].period, "2026-12-14..2027-01-13");
        assert_eq!(custom_hist.rows[1].rx_bytes, 700);
        assert_eq!(custom_hist.rows[1].tx_bytes, 350);
        let custom_table = custom_hist.render_table();
        assert!(custom_table.contains("cycle "), "{custom_table}");
        assert!(!custom_table.contains("\nmonth "), "{custom_table}");

        // reset_day = 1: calendar months YYYY-MM
        let default_hist = build_history(
            &cfg_default,
            None,
            HistoryGranularity::Monthly,
            3,
            now,
            &store,
            false,
        )
        .unwrap();
        assert_eq!(default_hist.window_start.as_deref(), Some("2026-11"));
        assert_eq!(default_hist.window_end.as_deref(), Some("2027-01"));
        assert_eq!(default_hist.rows.len(), 3);
        assert_eq!(default_hist.rows[0].period, "2026-11");
        assert_eq!(default_hist.rows[1].period, "2026-12");
        assert_eq!(default_hist.rows[1].rx_bytes, 500);
        assert_eq!(default_hist.rows[2].period, "2027-01");
        let default_table = default_hist.render_table();
        assert!(default_table.contains("\nmonth "), "{default_table}");
        assert!(!default_table.contains("\ncycle "), "{default_table}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn billing_status_all_and_boundary_quota_fit_within_80_columns() {
        let dir = temp_dir("billing-80col");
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
            reset_day = 14
            monthly_quota_gib = 1000
            warn_percent = 80
            "#,
            dir.display()
        ))
        .unwrap();

        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();
        let gib = crate::config::BYTES_PER_GIB;

        let mut dec14 = DayBucket::new(Date::constant(2026, 12, 14));
        dec14.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(500 * gib, 550 * gib),
        );
        dec14.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(100 * gib, 50 * gib),
        );
        let mut jan5 = DayBucket::new(Date::constant(2027, 1, 5));
        jan5.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(25 * gib, 25 * gib),
        );

        let mut state = CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2027-01-05T12:00:00Z".to_string());
        state.active_day = Some(jan5);
        state.cursors.interfaces.insert(
            "eth0".to_string(),
            EntityCursor {
                boot_id: "b1".to_string(),
                generation_id: 2,
                boot_time_ns: 10,
                wall_time: "2027-01-05T12:00:00Z".to_string(),
                rx_bytes: 0,
                tx_bytes: 0,
                missing: false,
            },
        );
        // wg0 has no cursor -> no estimated value, exercising single-field status line.
        store
            .commit(
                &lock,
                &BTreeMap::from([(Date::constant(2026, 12, 14), dec14)]),
                &state,
            )
            .unwrap();
        drop(lock);

        let now: Timestamp = "2027-01-05T12:00:00Z".parse().unwrap();
        let all_report = build_all_status(&cfg, now, &store).unwrap();
        let all_table = all_report.render_table(&cfg.timezone());

        for line in all_table.lines() {
            assert!(
                line.len() <= 80,
                "status --all line exceeded 80 columns ({} chars): {line:?}\n{all_table}",
                line.len()
            );
        }
        assert!(
            all_table.contains("  period: 2026-12-14..2027-01-13\n"),
            "{all_table}"
        );
        assert!(all_table.contains("  today:   "), "{all_table}");
        assert!(all_table.contains("  cycle:   "), "{all_table}");
        // Boundary 1000.00 GiB quota with overage + exceeded estimate (eth0: 1100 GiB = 1.07 TiB)
        assert!(all_report.interfaces[0].primary);
        assert!(all_report.interfaces[0].quota.is_some());
        assert!(!all_report.interfaces[1].primary);
        assert!(all_report.interfaces[1].quota.is_none());
        assert!(
            all_table.contains("  quota: 1.07 TiB / 1000.00 GiB (110.0%, 100.00 GiB over)\n"),
            "{all_table}"
        );
        assert!(
            all_table.contains("         status: exceeded, est: 151.6% (exceeded)\n"),
            "{all_table}"
        );
        assert_eq!(all_table.matches("  quota: ").count(), 1, "{all_table}");
        assert!(!all_table.contains("         status: ok\n"), "{all_table}");

        // Explicit secondary query (-i wg0, no cursor -> no estimate) still renders status-only second line within 80 columns.
        let wg0_report = build_status(&cfg, Some("wg0"), now, &store).unwrap();
        let wg0_table = wg0_report.render_table(&cfg.timezone());
        for line in wg0_table.lines() {
            assert!(
                line.len() <= 80,
                "status -i wg0 line exceeded 80 columns ({} chars): {line:?}\n{wg0_table}",
                line.len()
            );
        }
        assert!(
            wg0_table.contains("  quota: 150.00 GiB / 1000.00 GiB (15.0%, 850.00 GiB remaining)\n"),
            "{wg0_table}"
        );
        assert!(wg0_table.contains("         status: ok\n"), "{wg0_table}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_all_scopes_quota_to_primary_interface_only() {
        let dir = temp_dir("status-all-primary-quota");
        let gib = crate::config::BYTES_PER_GIB;
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();

        let dec14 = Date::constant(2026, 12, 14);
        let mut earlier = DayBucket::new(dec14);
        earlier.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(500 * gib, 400 * gib),
        );
        earlier.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(10 * gib, 5 * gib),
        );

        let jan5 = Date::constant(2027, 1, 5);
        let mut active = DayBucket::new(jan5);
        active.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(20 * gib, 10 * gib),
        );
        active.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(2 * gib, 3 * gib),
        );

        let mut state = CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2027-01-05T12:00:00Z".to_string());
        state.active_day = Some(active);
        for iface in ["eth0", "wg0"] {
            state.cursors.interfaces.insert(
                iface.to_string(),
                EntityCursor {
                    boot_id: "b1".to_string(),
                    generation_id: 2,
                    boot_time_ns: 100,
                    wall_time: "2027-01-05T12:00:00Z".to_string(),
                    rx_bytes: 0,
                    tx_bytes: 0,
                    missing: false,
                },
            );
        }
        store
            .commit(&lock, &BTreeMap::from([(dec14, earlier)]), &state)
            .unwrap();
        drop(lock);

        let now: Timestamp = "2027-01-05T12:00:00Z".parse().unwrap();

        // 1. Custom reset_day > 1 with secondary listed before primary to verify config-order independence.
        let custom_cfg = Config::from_toml_str(&format!(
            r#"
[general]
data_dir = "{}"
timezone = "UTC"

[[interfaces]]
name = "wg0"
primary = false

[[interfaces]]
name = "eth0"
primary = true

[billing]
reset_day = 14
monthly_quota_gib = 1000
warn_percent = 80
"#,
            dir.display()
        ))
        .unwrap();

        let report = build_all_status(&custom_cfg, now, &store).unwrap();
        assert_eq!(report.interfaces.len(), 2);
        assert_eq!(report.interfaces[0].interface, "wg0");
        assert!(!report.interfaces[0].primary);
        assert!(report.interfaces[0].quota.is_none());
        assert_eq!(report.interfaces[1].interface, "eth0");
        assert!(report.interfaces[1].primary);
        let primary_quota = report.interfaces[1].quota.as_ref().unwrap();
        assert_eq!(primary_quota.used_bytes, 930 * gib);
        assert_eq!(primary_quota.state, QuotaLevel::Warning);

        // Table: quota lines appear only under eth0 [primary], never under wg0.
        let table = report.render_table(&custom_cfg.timezone());
        let eth0_pos = table.find("eth0 [primary]").unwrap();
        let (wg0_section, eth0_section) = table.split_at(eth0_pos);
        assert!(!wg0_section.contains("quota:"), "{table}");
        assert!(!wg0_section.contains("status:"), "{table}");
        assert!(
            wg0_section.contains("  period: 2026-12-14..2027-01-13\n"),
            "{table}"
        );
        assert!(
            eth0_section
                .contains("  quota: 930.00 GiB / 1000.00 GiB (93.0%, 70.00 GiB remaining)\n"),
            "{table}"
        );
        assert!(
            eth0_section.contains("         status: warning,"),
            "{table}"
        );

        // Compact: wg0 omits quota=/rem=/over= and keeps period=...; eth0 includes quota= and rem=.
        let compact = report.render_compact();
        let lines: Vec<&str> = compact.lines().collect();
        assert_eq!(lines.len(), 2, "{compact}");
        assert!(lines[0].starts_with("wg0 "), "{compact}");
        assert!(!lines[0].contains("quota="), "{compact}");
        assert!(!lines[0].contains("rem="), "{compact}");
        assert!(!lines[0].contains("over="), "{compact}");
        assert!(
            lines[0].contains("period=2026-12-14..2027-01-13"),
            "{compact}"
        );
        assert!(lines[1].starts_with("eth0 "), "{compact}");
        assert!(
            lines[1].contains("quota=930.00 GiB/1000.00 GiB (93.0%, warning)"),
            "{compact}"
        );
        assert!(lines[1].contains("rem=70.00 GiB"), "{compact}");

        // JSON: schema_version stays 1, wg0 omits "quota" key, eth0 includes "quota" object.
        let json: serde_json::Value = serde_json::from_str(&report.render_json()).unwrap();
        assert_eq!(json["schema_version"], 1);
        let ifaces = json["interfaces"].as_array().unwrap();
        assert_eq!(ifaces.len(), 2);
        assert_eq!(ifaces[0]["interface"], "wg0");
        assert!(ifaces[0].get("quota").is_none(), "{json}");
        assert_eq!(ifaces[1]["interface"], "eth0");
        assert_eq!(ifaces[1]["quota"]["used_bytes"], 930 * gib);
        assert_eq!(ifaces[1]["quota"]["state"], "warning");

        // 2. Default reset_day = 1: secondary omits quota= and period= in compact mode.
        let default_cfg = Config::from_toml_str(&format!(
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
monthly_quota_gib = 100
warn_percent = 80
"#,
            dir.display()
        ))
        .unwrap();

        let default_report = build_all_status(&default_cfg, now, &store).unwrap();
        assert!(default_report.interfaces[0].quota.is_some());
        assert!(default_report.interfaces[1].quota.is_none());
        let default_compact = default_report.render_compact();
        let default_lines: Vec<&str> = default_compact.lines().collect();
        assert_eq!(default_lines.len(), 2, "{default_compact}");
        assert!(
            default_lines[0].contains("quota=30.00 GiB/100.00 GiB"),
            "{default_compact}"
        );
        assert!(
            default_lines[0].contains("rem=70.00 GiB"),
            "{default_compact}"
        );
        assert!(default_lines[1].starts_with("wg0 "), "{default_compact}");
        assert!(!default_lines[1].contains("quota="), "{default_compact}");
        assert!(!default_lines[1].contains("rem="), "{default_compact}");
        assert!(!default_lines[1].contains("period="), "{default_compact}");

        // 3. Explicit single-target queries (-i wg0, -i eth0+wg0) and alert keep quota calculation.
        let wg0_status = build_status(&custom_cfg, Some("wg0"), now, &store).unwrap();
        assert_eq!(wg0_status.quota.as_ref().unwrap().used_bytes, 20 * gib);
        let merged_status = build_status(&custom_cfg, Some("eth0+wg0"), now, &store).unwrap();
        assert_eq!(merged_status.quota.as_ref().unwrap().used_bytes, 950 * gib);
        let merged_alert = build_alert(
            &custom_cfg,
            Some("eth0+wg0"),
            AlertMode::Actual,
            now,
            &store,
        )
        .unwrap();
        assert_eq!(merged_alert.used_bytes, 950 * gib);
        assert_eq!(merged_alert.status, QuotaLevel::Warning);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn disabled_services_surfaces_ebpf_drift_only_on_primary_status() {
        let dir = temp_dir("disabled-drift");
        let cfg = Config::from_toml_str(&format!(
            r#"
[general]
data_dir = "{}"
timezone = "UTC"

[[interfaces]]
name = "wg0"
primary = false

[[interfaces]]
name = "eth0"
primary = true

[services]
enabled = false
units = ["app.service"]
"#,
            dir.display()
        ))
        .unwrap();
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();
        let today = Date::constant(2026, 12, 4);
        let mut bucket = DayBucket::new(today);
        bucket.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes {
                rx_bytes: 2_048,
                tx_bytes: 1_024,
            },
        );
        bucket.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes {
                rx_bytes: 512,
                tx_bytes: 256,
            },
        );
        // Existing historical service bytes should still stay hidden when services.enabled = false.
        bucket.add_traffic(
            &EntityKey::Service("app.service".to_string()),
            TrafficBytes {
                rx_bytes: 500,
                tx_bytes: 200,
            },
        );
        let mut state = CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2026-12-04T12:00:00Z".to_string());
        state.active_day = Some(bucket);
        for iface in ["eth0", "wg0"] {
            state.cursors.interfaces.insert(
                iface.to_string(),
                EntityCursor {
                    boot_id: "b1".to_string(),
                    generation_id: 2,
                    boot_time_ns: 10,
                    wall_time: "2026-12-04T12:00:00Z".to_string(),
                    rx_bytes: 0,
                    tx_bytes: 0,
                    missing: false,
                },
            );
        }
        store.commit(&lock, &BTreeMap::new(), &state).unwrap();
        drop(lock);

        let now: Timestamp = "2026-12-04T12:00:00Z".parse().unwrap();
        let hint = "services disabled in config; run 'systemctl restart netledger.service'";

        // 1. Missing collect-health.json: clean pure-interface output everywhere.
        let missing = build_status(&cfg, None, now, &store).unwrap();
        assert!(missing.collect_health.is_none());
        assert!(missing.services.is_none());
        assert!(missing.unattributed.is_none());
        let missing_table = missing.render_table(&cfg.timezone());
        assert!(!missing_table.contains("services (primary"));
        assert!(!missing_table.contains("collect:"));
        let missing_compact = missing.render_compact();
        assert_eq!(missing_compact.lines().count(), 1);
        assert!(!missing_compact.contains("bpf="));
        assert!(!missing_compact.contains("svc="));
        let missing_json: serde_json::Value = serde_json::from_str(&missing.render_json()).unwrap();
        assert_eq!(missing_json["schema_version"], 1);
        assert!(missing_json.get("collect_health").is_none());
        assert!(missing_json.get("services").is_none());
        assert!(missing_json.get("unattributed").is_none());

        // 2. Normal disabled state (BpfHealth::Off): clean pure-interface output everywhere.
        crate::collect::write_health(
            &dir,
            &crate::collect::CollectHealth::new(
                crate::collect::BpfHealth::Off,
                "services disabled",
                "2026-12-04T12:00:00Z",
            ),
        )
        .unwrap();
        let off = build_status(&cfg, None, now, &store).unwrap();
        assert!(off.collect_health.is_none());
        assert!(off.services.is_none());
        assert!(off.unattributed.is_none());
        assert!(!off.render_table(&cfg.timezone()).contains("collect:"));
        assert!(!off.render_compact().contains("bpf="));
        let off_json: serde_json::Value = serde_json::from_str(&off.render_json()).unwrap();
        assert!(off_json.get("collect_health").is_none());
        assert!(off_json.get("services").is_none());
        assert!(off_json.get("unattributed").is_none());
        let off_all = build_all_status(&cfg, now, &store).unwrap();
        assert!(
            off_all
                .interfaces
                .iter()
                .all(|e| e.collect_health.is_none())
        );

        // 3. Reverse drift with BpfHealth::Ok (empty reason): surfaces hint without service rows.
        crate::collect::write_health(
            &dir,
            &crate::collect::CollectHealth::new(
                crate::collect::BpfHealth::Ok,
                "",
                "2026-12-04T12:00:00Z",
            ),
        )
        .unwrap();
        let ok_drift = build_status(&cfg, None, now, &store).unwrap();
        assert!(ok_drift.services.is_none());
        assert!(ok_drift.unattributed.is_none());
        let ok_table = ok_drift.render_table(&cfg.timezone());
        assert!(ok_table.contains("services (primary eth0):"), "{ok_table}");
        assert!(
            ok_table.contains(&format!("collect: ok ({hint})")),
            "{ok_table}"
        );
        assert!(!ok_table.contains("unattributed"), "{ok_table}");
        assert!(!ok_table.contains("app.service"), "{ok_table}");
        let ok_compact = ok_drift.render_compact();
        assert_eq!(ok_compact.lines().count(), 1, "{ok_compact}");
        assert!(
            ok_compact.contains(&format!("bpf=ok ({hint})")),
            "{ok_compact}"
        );
        assert!(!ok_compact.contains("svc="), "{ok_compact}");
        let ok_json: serde_json::Value = serde_json::from_str(&ok_drift.render_json()).unwrap();
        assert_eq!(ok_json["schema_version"], 1);
        assert_eq!(ok_json["collect_health"]["bpf"], "ok");
        assert_eq!(ok_json["collect_health"]["reason"], hint);
        assert!(ok_json.get("services").is_none());
        assert!(ok_json.get("unattributed").is_none());

        // status --all surfaces drift only on the primary interface entry.
        let all_ok = build_all_status(&cfg, now, &store).unwrap();
        assert!(all_ok.interfaces[0].collect_health.is_none());
        assert_eq!(
            all_ok.interfaces[1].collect_health.as_ref().unwrap().bpf,
            "ok"
        );
        assert_eq!(
            all_ok.interfaces[1].collect_health.as_ref().unwrap().reason,
            hint
        );
        let all_ok_table = all_ok.render_table(&cfg.timezone());
        assert!(all_ok_table.contains("services (primary eth0):"));
        assert!(!all_ok_table.contains("services (primary wg0):"));
        let all_ok_compact = all_ok.render_compact();
        let all_ok_lines: Vec<&str> = all_ok_compact.lines().collect();
        assert_eq!(all_ok_lines.len(), 2, "{all_ok_compact}");
        assert!(!all_ok_lines[0].contains("bpf="));
        assert!(all_ok_lines[1].contains(&format!("bpf=ok ({hint})")));
        let all_ok_json: serde_json::Value = serde_json::from_str(&all_ok.render_json()).unwrap();
        assert!(all_ok_json["interfaces"][0].get("collect_health").is_none());
        assert_eq!(all_ok_json["interfaces"][1]["collect_health"]["bpf"], "ok");
        assert_eq!(
            all_ok_json["interfaces"][1]["collect_health"]["reason"],
            hint
        );
        assert!(all_ok_json["interfaces"][1].get("services").is_none());
        assert!(all_ok_json["interfaces"][1].get("unattributed").is_none());

        // Secondary interface and merged interface queries do not surface primary health drift.
        let secondary = build_status(&cfg, Some("wg0"), now, &store).unwrap();
        assert!(secondary.collect_health.is_none());
        let merged = build_status(&cfg, Some("eth0+wg0"), now, &store).unwrap();
        assert!(merged.collect_health.is_none());

        // 4. Reverse drift with BpfHealth::Ok (non-empty warning) & BpfHealth::Degraded (multi-line reason):
        // preserves original diagnostic after "; " and folds whitespace to keep --compact single-line.
        crate::collect::write_health(
            &dir,
            &crate::collect::CollectHealth::new(
                crate::collect::BpfHealth::Ok,
                "cgroup map cap (256) exceeded\n(2 dropped): app.service",
                "2026-12-04T12:00:00Z",
            ),
        )
        .unwrap();
        let ok_warn = build_status(&cfg, None, now, &store).unwrap();
        let ok_warn_compact = ok_warn.render_compact();
        assert_eq!(ok_warn_compact.lines().count(), 1, "{ok_warn_compact}");
        assert!(
            ok_warn_compact.contains(&format!(
                "bpf=ok ({hint}; cgroup map cap (256) exceeded (2 dropped): app.service)"
            )),
            "{ok_warn_compact}"
        );

        crate::collect::write_health(
            &dir,
            &crate::collect::CollectHealth::new(
                crate::collect::BpfHealth::Degraded,
                "attach failed:\nclsact",
                "2026-12-04T12:00:00Z",
            ),
        )
        .unwrap();
        let degraded = build_status(&cfg, None, now, &store).unwrap();
        let degraded_table = degraded.render_table(&cfg.timezone());
        assert!(
            degraded_table.contains(&format!(
                "collect: degraded ({hint}; attach failed: clsact)"
            )),
            "{degraded_table}"
        );
        let degraded_compact = degraded.render_compact();
        assert_eq!(degraded_compact.lines().count(), 1, "{degraded_compact}");
        assert!(
            degraded_compact.contains(&format!("bpf=degraded ({hint}; attach failed: clsact)")),
            "{degraded_compact}"
        );
        let degraded_json: serde_json::Value =
            serde_json::from_str(&degraded.render_json()).unwrap();
        assert_eq!(degraded_json["collect_health"]["bpf"], "degraded");
        assert_eq!(
            degraded_json["collect_health"]["reason"],
            format!("{hint}; attach failed:\nclsact")
        );

        // 5. Corrupted collect-health.json under services.enabled = false surfaces bpf: "unreadable".
        fs::write(crate::collect::health_path(&dir), b"{").unwrap();
        let unreadable = build_status(&cfg, None, now, &store).unwrap();
        assert_eq!(
            unreadable.collect_health.as_ref().unwrap().bpf,
            "unreadable"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn alert_propagates_health_fields_renders_tags_in_order_and_applies_strict_mode() {
        use crate::config::BYTES_PER_GIB;
        use std::collections::BTreeSet;

        let dir = temp_dir("alert-health");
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
            monthly_quota_gib = 100
            warn_percent = 80
            "#,
            dir.display()
        ))
        .unwrap();
        let store = LedgerStore::new(&dir);
        let now: Timestamp = "2026-12-24T12:00:00Z".parse().unwrap();

        // 1. Empty data_dir -> updated_at = None, missing = false, stale = false, [no samples]
        let mut empty_actual = build_alert(&cfg, None, AlertMode::Actual, now, &store).unwrap();
        assert_eq!(empty_actual.updated_at, None);
        assert!(!empty_actual.missing);
        assert!(!empty_actual.stale);
        assert_eq!(empty_actual.stale_age_seconds, None);
        assert_eq!(empty_actual.status, QuotaLevel::Ok);
        assert_eq!(empty_actual.exit_code, 0);
        assert!(empty_actual.is_unhealthy());
        assert!(
            empty_actual.render_text().ends_with("-> OK [no samples]\n"),
            "{}",
            empty_actual.render_text()
        );
        let empty_json: serde_json::Value =
            serde_json::from_str(&empty_actual.render_json()).unwrap();
        assert_eq!(empty_json["schema_version"], 1);
        assert!(empty_json["updated_at"].is_null());
        assert_eq!(empty_json["missing"], false);
        assert_eq!(empty_json["stale"], false);
        assert_eq!(empty_json["exit_code"], 0);

        empty_actual.apply_fail_on_unhealthy();
        assert_eq!(empty_actual.exit_code, 1);
        let strict_empty_json: serde_json::Value =
            serde_json::from_str(&empty_actual.render_json()).unwrap();
        assert_eq!(strict_empty_json["exit_code"], 1);

        let empty_est = build_alert(&cfg, None, AlertMode::Estimate, now, &store).unwrap();
        assert!(
            empty_est.render_text().ends_with("-> OK [no samples]\n"),
            "{}",
            empty_est.render_text()
        );

        // 2. Seed healthy eth0 + missing wg0 at 12:00:00Z
        let lock = store.lock_exclusive().unwrap();
        let today = Date::constant(2026, 12, 24);
        let mut bucket = DayBucket::new(today);
        bucket.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(10 * BYTES_PER_GIB, 10 * BYTES_PER_GIB),
        );
        let mut state = CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2026-12-24T12:00:00Z".to_string());
        state.active_day = Some(bucket);
        state.cursors.interfaces.insert(
            "eth0".to_string(),
            EntityCursor {
                boot_id: "b1".to_string(),
                generation_id: 2,
                boot_time_ns: 10,
                wall_time: "2026-12-24T12:00:00Z".to_string(),
                rx_bytes: 0,
                tx_bytes: 0,
                missing: false,
            },
        );
        state.cursors.interfaces.insert(
            "wg0".to_string(),
            EntityCursor {
                boot_id: "b1".to_string(),
                generation_id: 3,
                boot_time_ns: 10,
                wall_time: "2026-12-24T12:00:00Z".to_string(),
                rx_bytes: 0,
                tx_bytes: 0,
                missing: true,
            },
        );
        state.missing_interfaces = BTreeSet::from(["wg0".to_string()]);
        store.commit(&lock, &BTreeMap::new(), &state).unwrap();
        drop(lock);

        // Healthy eth0 -> exit 0 even with apply_fail_on_unhealthy
        let mut healthy = build_alert(&cfg, None, AlertMode::Actual, now, &store).unwrap();
        assert_eq!(healthy.updated_at.as_deref(), Some("2026-12-24T12:00:00Z"));
        assert!(!healthy.missing);
        assert!(!healthy.stale);
        assert!(!healthy.is_unhealthy());
        assert!(healthy.render_text().ends_with("-> OK\n"));
        healthy.apply_fail_on_unhealthy();
        assert_eq!(healthy.exit_code, 0);

        // Single missing interface wg0 -> [missing], strict exit 1
        let mut missing_single =
            build_alert(&cfg, Some("wg0"), AlertMode::Actual, now, &store).unwrap();
        assert!(missing_single.missing);
        assert_eq!(
            missing_single.updated_at.as_deref(),
            Some("2026-12-24T12:00:00Z")
        );
        assert!(
            missing_single.render_text().ends_with("-> OK [missing]\n"),
            "{}",
            missing_single.render_text()
        );
        let missing_json: serde_json::Value =
            serde_json::from_str(&missing_single.render_json()).unwrap();
        assert_eq!(missing_json["schema_version"], 1);
        assert_eq!(missing_json["missing"], true);
        assert_eq!(missing_json["updated_at"], "2026-12-24T12:00:00Z");
        missing_single.apply_fail_on_unhealthy();
        assert_eq!(missing_single.exit_code, 1);

        // Merged interface eth0+wg0 with partial missing -> [missing], strict exit 1
        let mut missing_merged =
            build_alert(&cfg, Some("eth0+wg0"), AlertMode::Actual, now, &store).unwrap();
        assert!(missing_merged.missing);
        assert!(
            missing_merged.render_text().ends_with("-> OK [missing]\n"),
            "{}",
            missing_merged.render_text()
        );
        missing_merged.apply_fail_on_unhealthy();
        assert_eq!(missing_merged.exit_code, 1);

        // 3. Stale + missing tag ordering: [missing] before [stale 10m]
        let stale_now: Timestamp = "2026-12-24T12:10:00Z".parse().unwrap();
        let mut stale_missing =
            build_alert(&cfg, Some("eth0+wg0"), AlertMode::Actual, stale_now, &store).unwrap();
        assert!(stale_missing.missing);
        assert!(stale_missing.stale);
        assert_eq!(stale_missing.stale_age_seconds, Some(600));
        assert!(
            stale_missing
                .render_text()
                .ends_with("-> OK [missing] [stale 10m]\n"),
            "{}",
            stale_missing.render_text()
        );
        stale_missing.apply_fail_on_unhealthy();
        assert_eq!(stale_missing.exit_code, 1);

        // 4. Warning (3) and Exceeded (4) keep quota exit code even when missing + stale
        let lock = store.lock_exclusive().unwrap();
        let mut warn_bucket = DayBucket::new(today);
        warn_bucket.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(40 * BYTES_PER_GIB, 45 * BYTES_PER_GIB),
        );
        warn_bucket.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(60 * BYTES_PER_GIB, 45 * BYTES_PER_GIB),
        );
        state.seq = 2;
        state.active_day = Some(warn_bucket);
        state.missing_interfaces.insert("eth0".to_string());
        store.commit(&lock, &BTreeMap::new(), &state).unwrap();
        drop(lock);

        let mut warn_alert =
            build_alert(&cfg, Some("eth0"), AlertMode::Actual, stale_now, &store).unwrap();
        assert_eq!(warn_alert.status, QuotaLevel::Warning);
        assert_eq!(warn_alert.exit_code, 3);
        assert!(warn_alert.missing && warn_alert.stale);
        warn_alert.apply_fail_on_unhealthy();
        assert_eq!(warn_alert.exit_code, 3);
        assert!(
            warn_alert
                .render_text()
                .ends_with("-> WARNING [missing] [stale 10m]\n"),
            "{}",
            warn_alert.render_text()
        );

        let mut exceeded_alert =
            build_alert(&cfg, Some("wg0"), AlertMode::Actual, stale_now, &store).unwrap();
        assert_eq!(exceeded_alert.status, QuotaLevel::Exceeded);
        assert_eq!(exceeded_alert.exit_code, 4);
        exceeded_alert.apply_fail_on_unhealthy();
        assert_eq!(exceeded_alert.exit_code, 4);
        assert!(
            exceeded_alert
                .render_text()
                .ends_with("-> EXCEEDED [missing] [stale 10m]\n"),
            "{}",
            exceeded_alert.render_text()
        );

        // 5. Tag order when missing and no samples are both set on AlertReport
        let mut synthetic = empty_actual;
        synthetic.missing = true;
        assert!(
            synthetic
                .render_text()
                .ends_with("-> OK [missing] [no samples]\n"),
            "{}",
            synthetic.render_text()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn builds_weekly_and_yearly_history_with_cross_year_iso_week_services_all_and_json() {
        let dir = temp_dir("history-weekly-yearly");
        let cfg = enabled_config(&dir);
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();

        // Dates spanning 2024, 2025, and 2026:
        // - 2024-06-15 -> year 2024
        // - 2025-12-28 (Sun) -> ISO week 2025-W52, year 2025
        // - 2025-12-29 (Mon) -> ISO week 2026-W01, year 2025
        // - 2025-12-31 (Wed) -> ISO week 2026-W01, year 2025
        // - 2026-01-02 (Fri, active day in current.json) -> ISO week 2026-W01, year 2026
        let d_2024 = Date::constant(2024, 6, 15);
        let d_w52 = Date::constant(2025, 12, 28);
        let d_w01_a = Date::constant(2025, 12, 29);
        let d_w01_b = Date::constant(2025, 12, 31);
        let d_w01_c = Date::constant(2026, 1, 2);

        let mut flushed = BTreeMap::new();

        let mut b_2024 = DayBucket::new(d_2024);
        b_2024.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(1_000, 2_000),
        );
        b_2024.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(50, 60),
        );
        flushed.insert(d_2024, b_2024);

        let mut b_w52 = DayBucket::new(d_w52);
        b_w52.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(100, 200),
        );
        b_w52.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(10, 20),
        );
        b_w52.add_traffic(
            &EntityKey::Service("app.service".to_string()),
            TrafficBytes::new(40, 50),
        );
        flushed.insert(d_w52, b_w52);

        let mut b_w01_a = DayBucket::new(d_w01_a);
        b_w01_a.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(300, 400),
        );
        b_w01_a.add_traffic(
            &EntityKey::Service("app.service".to_string()),
            TrafficBytes::new(250, 100),
        );
        flushed.insert(d_w01_a, b_w01_a);

        let mut b_w01_b = DayBucket::new(d_w01_b);
        b_w01_b.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(500, 600),
        );
        b_w01_b.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(30, 40),
        );
        b_w01_b.add_traffic(
            &EntityKey::Service("edge-proxy.service".to_string()),
            TrafficBytes::new(600, 200),
        );
        flushed.insert(d_w01_b, b_w01_b);

        let mut active = DayBucket::new(d_w01_c);
        active.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(700, 800),
        );
        active.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(70, 80),
        );
        active.add_traffic(
            &EntityKey::Service("app.service".to_string()),
            TrafficBytes::new(800, 100),
        );

        let mut state = CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2026-01-02T12:00:00Z".to_string());
        state.active_day = Some(active);
        store.commit(&lock, &flushed, &state).unwrap();
        drop(lock);

        let now: Timestamp = "2026-01-02T12:00:00Z".parse().unwrap();

        // 1. Weekly (2 weeks): 2025-W52 and cross-year 2026-W01 (Dec 29 + Dec 31 + Jan 2)
        let weekly = build_history(
            &cfg,
            None,
            HistoryGranularity::Weekly,
            2,
            now,
            &store,
            false,
        )
        .unwrap();
        assert_eq!(weekly.granularity, HistoryGranularity::Weekly);
        assert_eq!(weekly.limit, 2);
        assert_eq!(weekly.window_start.as_deref(), Some("2025-W52"));
        assert_eq!(weekly.window_end.as_deref(), Some("2026-W01"));
        assert_eq!(weekly.rows.len(), 2);
        assert_eq!(weekly.rows[0].period, "2025-W52");
        assert_eq!(weekly.rows[0].rx_bytes, 100);
        assert_eq!(weekly.rows[0].tx_bytes, 200);
        assert_eq!(weekly.rows[1].period, "2026-W01");
        assert_eq!(weekly.rows[1].rx_bytes, 1_500);
        assert_eq!(weekly.rows[1].tx_bytes, 1_800);
        assert_eq!(weekly.rows[1].total_bytes, 3_300);
        assert_eq!(weekly.total.rx_bytes, 1_600);
        assert_eq!(weekly.total.tx_bytes, 2_000);
        assert_eq!(weekly.total.total_bytes, 3_600);
        let weekly_table = weekly.render_table();
        assert!(weekly_table.contains("eth0 weekly 2025-W52..2026-W01 (UTC)"));
        assert!(weekly_table.contains("\nweek "));
        assert!(weekly_table.contains("2025-W52"));
        assert!(weekly_table.contains("2026-W01"));
        assert!(weekly_table.contains("\ntotal "));
        let weekly_json: serde_json::Value = serde_json::from_str(&weekly.render_json()).unwrap();
        assert_eq!(weekly_json["schema_version"], 1);
        assert_eq!(weekly_json["granularity"], "weekly");
        assert_eq!(weekly_json["window_start"], "2025-W52");
        assert_eq!(weekly_json["window_end"], "2026-W01");
        assert_eq!(weekly_json["rows"][1]["period"], "2026-W01");
        assert_eq!(weekly_json["rows"][1]["total_bytes"], 3_300);

        // 2. Weekly with --by-service (includes negative unattributed rx on 2026-W01: 1500 - 1050 - 600 = -150)
        let weekly_svc =
            build_history(&cfg, None, HistoryGranularity::Weekly, 2, now, &store, true).unwrap();
        assert_eq!(weekly_svc.total.total_bytes, 3_600);
        let w01_svcs = weekly_svc.rows[1].services.as_ref().unwrap();
        assert_eq!(w01_svcs[0].unit, "app.service");
        assert_eq!(w01_svcs[0].rx_bytes, 1_050);
        assert_eq!(w01_svcs[0].tx_bytes, 200);
        assert_eq!(w01_svcs[1].unit, "edge-proxy.service");
        assert_eq!(w01_svcs[1].rx_bytes, 600);
        assert_eq!(w01_svcs[1].tx_bytes, 200);
        let w01_unattr = weekly_svc.rows[1].unattributed.unwrap();
        assert_eq!(w01_unattr.rx_bytes, -150);
        assert_eq!(w01_unattr.tx_bytes, 1_400);
        assert_eq!(w01_unattr.total_bytes, 1_250);

        // 3. Yearly across multiple ledger-YYYY.json + active day, plus missing earlier years (5 years -> 2022..2026)
        let yearly = build_history(
            &cfg,
            None,
            HistoryGranularity::Yearly,
            5,
            now,
            &store,
            false,
        )
        .unwrap();
        assert_eq!(yearly.granularity, HistoryGranularity::Yearly);
        assert_eq!(yearly.limit, 5);
        assert_eq!(yearly.window_start.as_deref(), Some("2022"));
        assert_eq!(yearly.window_end.as_deref(), Some("2026"));
        assert_eq!(yearly.rows.len(), 3);
        assert_eq!(yearly.rows[0].period, "2024");
        assert_eq!(yearly.rows[0].rx_bytes, 1_000);
        assert_eq!(yearly.rows[0].tx_bytes, 2_000);
        assert_eq!(yearly.rows[1].period, "2025");
        assert_eq!(yearly.rows[1].rx_bytes, 900);
        assert_eq!(yearly.rows[1].tx_bytes, 1_200);
        assert_eq!(yearly.rows[2].period, "2026");
        assert_eq!(yearly.rows[2].rx_bytes, 700);
        assert_eq!(yearly.rows[2].tx_bytes, 800);
        assert_eq!(yearly.total.rx_bytes, 2_600);
        assert_eq!(yearly.total.tx_bytes, 4_000);
        assert_eq!(yearly.total.total_bytes, 6_600);
        let yearly_table = yearly.render_table();
        assert!(yearly_table.contains("eth0 yearly 2022..2026 (UTC)"));
        assert!(yearly_table.contains("\nyear "));
        assert!(yearly_table.contains("2024"));
        assert!(yearly_table.contains("2025"));
        assert!(yearly_table.contains("2026"));
        let yearly_json: serde_json::Value = serde_json::from_str(&yearly.render_json()).unwrap();
        assert_eq!(yearly_json["schema_version"], 1);
        assert_eq!(yearly_json["granularity"], "yearly");
        assert_eq!(yearly_json["window_start"], "2022");
        assert_eq!(yearly_json["window_end"], "2026");

        // 4. Yearly with --by-service (2024 has no services, 2025 and 2026 have services)
        let yearly_svc =
            build_history(&cfg, None, HistoryGranularity::Yearly, 3, now, &store, true).unwrap();
        assert!(yearly_svc.rows[0].services.is_none());
        assert!(yearly_svc.rows[0].unattributed.is_none());
        let y2025_svcs = yearly_svc.rows[1].services.as_ref().unwrap();
        assert_eq!(y2025_svcs[0].unit, "app.service");
        assert_eq!(y2025_svcs[0].rx_bytes, 290);
        assert_eq!(y2025_svcs[0].tx_bytes, 150);
        assert_eq!(y2025_svcs[1].unit, "edge-proxy.service");
        assert_eq!(y2025_svcs[1].rx_bytes, 600);
        assert_eq!(y2025_svcs[1].tx_bytes, 200);
        assert_eq!(yearly_svc.rows[1].unattributed.unwrap().rx_bytes, 10);
        assert_eq!(yearly_svc.rows[1].unattributed.unwrap().tx_bytes, 850);
        assert_eq!(yearly_svc.rows[2].unattributed.unwrap().rx_bytes, -100);
        assert_eq!(yearly_svc.rows[2].unattributed.unwrap().tx_bytes, 700);

        // 5. --all for both weekly and yearly
        let all_weekly = build_all_history_with_query(
            &cfg,
            HistoryQuery {
                granularity: HistoryGranularity::Weekly,
                limit: 2,
                begin: None,
                end: None,
                top: None,
                by_service: false,
            },
            now,
            &store,
        )
        .unwrap();
        assert_eq!(all_weekly.granularity, HistoryGranularity::Weekly);
        assert_eq!(all_weekly.window_start.as_deref(), Some("2025-W52"));
        assert_eq!(all_weekly.window_end.as_deref(), Some("2026-W01"));
        assert_eq!(all_weekly.interfaces.len(), 2);
        assert_eq!(all_weekly.interfaces[0].interface, "eth0");
        assert_eq!(all_weekly.interfaces[0].total.total_bytes, 3_600);
        assert_eq!(all_weekly.interfaces[1].interface, "wg0");
        assert_eq!(all_weekly.interfaces[1].rows.len(), 2);
        assert_eq!(all_weekly.interfaces[1].rows[0].period, "2025-W52");
        assert_eq!(all_weekly.interfaces[1].rows[1].period, "2026-W01");
        assert_eq!(all_weekly.interfaces[1].rows[1].rx_bytes, 100);
        assert_eq!(all_weekly.interfaces[1].rows[1].tx_bytes, 120);
        let all_weekly_json: serde_json::Value =
            serde_json::from_str(&all_weekly.render_json()).unwrap();
        assert_eq!(all_weekly_json["granularity"], "weekly");
        assert!(
            all_weekly
                .render_table()
                .contains("eth0 [primary] weekly 2025-W52..2026-W01 (UTC)")
        );

        let all_yearly = build_all_history_with_query(
            &cfg,
            HistoryQuery {
                granularity: HistoryGranularity::Yearly,
                limit: 3,
                begin: None,
                end: None,
                top: None,
                by_service: false,
            },
            now,
            &store,
        )
        .unwrap();
        assert_eq!(all_yearly.granularity, HistoryGranularity::Yearly);
        assert_eq!(all_yearly.interfaces[1].rows.len(), 3);
        assert_eq!(all_yearly.interfaces[1].total.rx_bytes, 160);
        assert_eq!(all_yearly.interfaces[1].total.tx_bytes, 200);
        let all_yearly_json: serde_json::Value =
            serde_json::from_str(&all_yearly.render_json()).unwrap();
        assert_eq!(all_yearly_json["granularity"], "yearly");

        // 6. Empty data directory renders "(no samples yet)" without total row
        let empty_dir = temp_dir("history-weekly-yearly-empty");
        let empty_cfg = test_config(&empty_dir, "UTC");
        let empty_store = LedgerStore::new(&empty_dir);
        let empty_weekly = build_history(
            &empty_cfg,
            None,
            HistoryGranularity::Weekly,
            4,
            now,
            &empty_store,
            false,
        )
        .unwrap();
        assert!(empty_weekly.rows.is_empty());
        assert_eq!(empty_weekly.updated_at, None);
        assert!(!empty_weekly.missing);
        assert!(empty_weekly.render_table().contains("(no samples yet)"));
        assert!(!empty_weekly.render_table().contains("\ntotal "));
        let empty_yearly = build_history(
            &empty_cfg,
            None,
            HistoryGranularity::Yearly,
            2,
            now,
            &empty_store,
            false,
        )
        .unwrap();
        assert!(empty_yearly.rows.is_empty());
        assert_eq!(empty_yearly.updated_at, None);
        assert!(!empty_yearly.missing);
        assert!(empty_yearly.render_table().contains("(no samples yet)"));
        assert!(!empty_yearly.render_table().contains("\ntotal "));

        // 7. Bounds validation and rejecting --begin/--end/--top on Weekly/Yearly
        assert!(
            build_history(
                &cfg,
                None,
                HistoryGranularity::Weekly,
                0,
                now,
                &store,
                false
            )
            .is_err()
        );
        assert!(
            build_history(
                &cfg,
                None,
                HistoryGranularity::Weekly,
                MAX_HISTORY_WEEKS + 1,
                now,
                &store,
                false,
            )
            .is_err()
        );
        assert!(
            build_history(
                &cfg,
                None,
                HistoryGranularity::Yearly,
                0,
                now,
                &store,
                false
            )
            .is_err()
        );
        assert!(
            build_history(
                &cfg,
                None,
                HistoryGranularity::Yearly,
                MAX_HISTORY_YEARS + 1,
                now,
                &store,
                false,
            )
            .is_err()
        );
        for granularity in [HistoryGranularity::Weekly, HistoryGranularity::Yearly] {
            assert!(
                build_history_with_query(
                    &cfg,
                    None,
                    HistoryQuery {
                        granularity,
                        limit: 2,
                        begin: Some(Date::constant(2025, 12, 1)),
                        end: None,
                        top: None,
                        by_service: false,
                    },
                    now,
                    &store,
                )
                .is_err()
            );
        }

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&empty_dir);
    }

    #[test]
    fn status_historical_summary_cross_month_and_new_years_day() {
        let dir = temp_dir("status-history-new-year");
        let cfg = test_config(&dir, "UTC");
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();

        let gib = 1024_u64.pow(3);
        let d_2025 = Date::constant(2025, 6, 15);
        let d_2026_11 = Date::constant(2026, 11, 20);
        let d_2026_12_01 = Date::constant(2026, 12, 1);
        let d_2026_12_31 = Date::constant(2026, 12, 31);
        let d_2027_01_01 = Date::constant(2027, 1, 1);

        let mut b_2025 = DayBucket::new(d_2025);
        b_2025.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(100 * gib, 200 * gib),
        );

        let mut b_2026_11 = DayBucket::new(d_2026_11);
        b_2026_11.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(50 * gib, 60 * gib),
        );

        let mut b_2026_12_01 = DayBucket::new(d_2026_12_01);
        b_2026_12_01.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(10 * gib, 20 * gib),
        );

        let mut b_2026_12_31 = DayBucket::new(d_2026_12_31);
        b_2026_12_31.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(3 * gib, 4 * gib),
        );

        let mut b_2027_01_01 = DayBucket::new(d_2027_01_01);
        b_2027_01_01.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(gib, 2 * gib),
        );

        let mut state = CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2027-01-01T12:00:00Z".to_string());
        state.active_day = Some(b_2027_01_01);
        state.cursors.interfaces.insert(
            "eth0".to_string(),
            EntityCursor {
                boot_id: "b1".to_string(),
                generation_id: 1,
                boot_time_ns: 100,
                wall_time: "2027-01-01T12:00:00Z".to_string(),
                rx_bytes: 0,
                tx_bytes: 0,
                missing: false,
            },
        );
        store
            .commit(
                &lock,
                &BTreeMap::from([
                    (d_2025, b_2025),
                    (d_2026_11, b_2026_11),
                    (d_2026_12_01, b_2026_12_01),
                    (d_2026_12_31, b_2026_12_31),
                ]),
                &state,
            )
            .unwrap();
        drop(lock);

        let now: Timestamp = "2027-01-01T12:00:00Z".parse().unwrap();
        let report = build_status(&cfg, None, now, &store).unwrap();

        assert_eq!(
            report.yesterday,
            Some(PreviousDayStatus {
                date: "2026-12-31".to_string(),
                rx_bytes: 3 * gib,
                tx_bytes: 4 * gib,
                total_bytes: 7 * gib,
                avg_rate_bps: Some((7 * gib) as f64 / 86_400.0),
            })
        );
        assert_eq!(
            report.previous_month,
            Some(PreviousMonthStatus {
                month: "2026-12".to_string(),
                rx_bytes: 13 * gib,
                tx_bytes: 24 * gib,
                total_bytes: 37 * gib,
                avg_rate_bps: Some((37 * gib) as f64 / (31.0 * 86_400.0)),
            })
        );
        assert_eq!(report.today.total_bytes, 3 * gib);
        assert_eq!(report.month.month, "2027-01");
        assert_eq!(report.month.total_bytes, 3 * gib);
        assert_eq!(
            report.all_time,
            Some(AllTimeStatus {
                since: "2025-06-15".to_string(),
                rx_bytes: 164 * gib,
                tx_bytes: 286 * gib,
                total_bytes: 450 * gib,
            })
        );

        let table = report.render_table(&cfg.timezone());
        assert!(table.contains("  since: 2025-06-15\n"), "{table}");
        let pos_yesterday = table.find("  yesterday:").unwrap();
        let pos_today = table.find("  today:").unwrap();
        let pos_prev_month = table.find("  2026-12:").unwrap();
        let pos_curr_month = table.find("  2027-01:").unwrap();
        let pos_all_time = table.find("  all-time:").unwrap();
        assert!(
            pos_yesterday < pos_today
                && pos_today < pos_prev_month
                && pos_prev_month < pos_curr_month
                && pos_curr_month < pos_all_time,
            "{table}"
        );
        let slash_lines: Vec<Vec<usize>> = table
            .lines()
            .filter(|line| line.contains(" / "))
            .map(slash_separator_positions)
            .collect();
        assert_eq!(slash_lines.len(), 6, "{table}");
        for positions in &slash_lines {
            assert_eq!(positions, &slash_lines[0], "{table}");
        }
        for line in table.lines() {
            assert!(
                line.len() <= 80,
                "status line exceeded 80 columns ({} chars): {line:?}\n{table}",
                line.len()
            );
        }

        // Compact output stays single-line and backward compatible.
        let compact = report.render_compact();
        assert_eq!(compact.lines().count(), 1, "{compact}");
        assert!(compact.starts_with("eth0 today=3.00 GiB"), "{compact}");
        assert!(compact.contains("month=3.00 GiB"), "{compact}");

        // JSON includes optional fields with expected schema_version = 1.
        let json: serde_json::Value = serde_json::from_str(&report.render_json()).unwrap();
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["yesterday"]["date"], "2026-12-31");
        assert_eq!(json["yesterday"]["total_bytes"], 7 * gib);
        assert!(json["yesterday"]["avg_rate_bps"].as_f64().is_some());
        assert_eq!(json["previous_month"]["month"], "2026-12");
        assert_eq!(json["previous_month"]["total_bytes"], 37 * gib);
        assert!(json["previous_month"]["avg_rate_bps"].as_f64().is_some());
        assert_eq!(json["all_time"]["since"], "2025-06-15");
        assert_eq!(json["all_time"]["total_bytes"], 450 * gib);
        assert!(json["all_time"].get("avg_rate_bps").is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_custom_cycle_previous_period_and_80_col_layout() {
        let dir = temp_dir("status-custom-cycle-prev");
        let cfg = Config::from_toml_str(&format!(
            r#"
                [general]
                data_dir = "{}"
                timezone = "UTC"

                [billing]
                reset_day = 15

                [[interfaces]]
                name = "eth0"
                primary = true
            "#,
            dir.display()
        ))
        .unwrap();
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();

        let gib = 1024_u64.pow(3);
        let d_older = Date::constant(2026, 12, 14);
        let d_prev_start = Date::constant(2026, 12, 15);
        let d_prev_end = Date::constant(2027, 1, 14);
        let d_curr_start = Date::constant(2027, 1, 15);

        let mut b_older = DayBucket::new(d_older);
        b_older.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(10 * gib, 10 * gib),
        );
        let mut b_prev_start = DayBucket::new(d_prev_start);
        b_prev_start.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(20 * gib, 30 * gib),
        );
        let mut b_prev_end = DayBucket::new(d_prev_end);
        b_prev_end.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(5 * gib, 6 * gib),
        );
        let mut b_curr_start = DayBucket::new(d_curr_start);
        b_curr_start.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(2 * gib, 3 * gib),
        );

        let mut state = CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2027-01-15T12:00:00Z".to_string());
        state.active_day = Some(b_curr_start);
        state.cursors.interfaces.insert(
            "eth0".to_string(),
            EntityCursor {
                boot_id: "b1".to_string(),
                generation_id: 1,
                boot_time_ns: 100,
                wall_time: "2027-01-15T12:00:00Z".to_string(),
                rx_bytes: 0,
                tx_bytes: 0,
                missing: false,
            },
        );
        store
            .commit(
                &lock,
                &BTreeMap::from([
                    (d_older, b_older),
                    (d_prev_start, b_prev_start),
                    (d_prev_end, b_prev_end),
                ]),
                &state,
            )
            .unwrap();
        drop(lock);

        let now: Timestamp = "2027-01-15T12:00:00Z".parse().unwrap();
        let report = build_status(&cfg, None, now, &store).unwrap();

        assert_eq!(report.month.month, "2027-01-15..2027-02-14");
        assert_eq!(report.month.total_bytes, 5 * gib);
        assert_eq!(
            report.yesterday,
            Some(PreviousDayStatus {
                date: "2027-01-14".to_string(),
                rx_bytes: 5 * gib,
                tx_bytes: 6 * gib,
                total_bytes: 11 * gib,
                avg_rate_bps: Some((11 * gib) as f64 / 86_400.0),
            })
        );
        assert_eq!(
            report.previous_month,
            Some(PreviousMonthStatus {
                month: "2026-12-15..2027-01-14".to_string(),
                rx_bytes: 25 * gib,
                tx_bytes: 36 * gib,
                total_bytes: 61 * gib,
                avg_rate_bps: Some((61 * gib) as f64 / (31.0 * 86_400.0)),
            })
        );
        assert_eq!(
            report.all_time,
            Some(AllTimeStatus {
                since: "2026-12-14".to_string(),
                rx_bytes: 37 * gib,
                tx_bytes: 49 * gib,
                total_bytes: 86 * gib,
            })
        );

        let table = report.render_table(&cfg.timezone());
        assert!(
            table.contains("  period: 2027-01-15..2027-02-14\n"),
            "{table}"
        );
        assert!(table.contains("  since: 2026-12-14\n"), "{table}");
        assert!(table.contains("  prev cycle: "), "{table}");
        assert!(table.contains("  cycle:      "), "{table}");
        assert!(table.contains("  all-time:   "), "{table}");
        let slash_lines: Vec<Vec<usize>> = table
            .lines()
            .filter(|line| line.contains(" / "))
            .map(slash_separator_positions)
            .collect();
        assert_eq!(slash_lines.len(), 6, "{table}");
        for positions in &slash_lines {
            assert_eq!(positions, &slash_lines[0], "{table}");
        }
        for line in table.lines() {
            assert!(
                line.len() <= 80,
                "custom-cycle line exceeded 80 columns ({} chars): {line:?}\n{table}",
                line.len()
            );
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_merged_all_secondary_since_and_clock_rollback() {
        let dir = temp_dir("status-merged-all-rollback");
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

                [[interfaces]]
                name = "eth1"
                primary = false
            "#,
            dir.display()
        ))
        .unwrap();
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();

        let mib = 1024_u64.pow(2);
        let d_2025 = Date::constant(2025, 3, 10);
        let d_2026_12_30 = Date::constant(2026, 12, 30);
        let d_2026_12_31 = Date::constant(2026, 12, 31);
        let d_2027_01_01 = Date::constant(2027, 1, 1);
        let d_future = Date::constant(2028, 2, 1);

        let mut b_2025 = DayBucket::new(d_2025);
        b_2025.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(100 * mib, 100 * mib),
        );

        let mut b_dec30 = DayBucket::new(d_2026_12_30);
        b_dec30.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(10 * mib, 20 * mib),
        );

        let mut b_dec31 = DayBucket::new(d_2026_12_31);
        b_dec31.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(5 * mib, 6 * mib),
        );
        b_dec31.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(7 * mib, 8 * mib),
        );

        let mut b_jan1 = DayBucket::new(d_2027_01_01);
        b_jan1.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(mib, 2 * mib),
        );

        // Simulate a future bucket left behind before a clock rollback.
        let mut b_future = DayBucket::new(d_future);
        b_future.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(999 * mib, 999 * mib),
        );

        let mut state = CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2027-01-01T12:00:00Z".to_string());
        state.active_day = Some(b_jan1);
        store
            .commit(
                &lock,
                &BTreeMap::from([
                    (d_2025, b_2025),
                    (d_2026_12_30, b_dec30),
                    (d_2026_12_31, b_dec31),
                    (d_future, b_future),
                ]),
                &state,
            )
            .unwrap();
        drop(lock);

        let now: Timestamp = "2027-01-01T12:00:00Z".parse().unwrap();

        // Secondary interface wg0 uses its own earliest date (2026-12-30), not eth0's (2025-03-10).
        let wg0 = build_status(&cfg, Some("wg0"), now, &store).unwrap();
        assert_eq!(
            wg0.all_time,
            Some(AllTimeStatus {
                since: "2026-12-30".to_string(),
                rx_bytes: 17 * mib,
                tx_bytes: 28 * mib,
                total_bytes: 45 * mib,
            })
        );
        assert_eq!(
            wg0.yesterday,
            Some(PreviousDayStatus {
                date: "2026-12-31".to_string(),
                rx_bytes: 7 * mib,
                tx_bytes: 8 * mib,
                total_bytes: 15 * mib,
                avg_rate_bps: Some((15 * mib) as f64 / 86_400.0),
            })
        );

        // Merged eth0+wg0 sums both interfaces and excludes future 2028-02-01 bucket.
        let merged = build_status(&cfg, Some("eth0+wg0"), now, &store).unwrap();
        assert_eq!(
            merged.yesterday,
            Some(PreviousDayStatus {
                date: "2026-12-31".to_string(),
                rx_bytes: 12 * mib,
                tx_bytes: 14 * mib,
                total_bytes: 26 * mib,
                avg_rate_bps: Some((26 * mib) as f64 / 86_400.0),
            })
        );
        assert_eq!(
            merged.previous_month,
            Some(PreviousMonthStatus {
                month: "2026-12".to_string(),
                rx_bytes: 22 * mib,
                tx_bytes: 34 * mib,
                total_bytes: 56 * mib,
                avg_rate_bps: Some((56 * mib) as f64 / (31.0 * 86_400.0)),
            })
        );
        assert_eq!(
            merged.all_time,
            Some(AllTimeStatus {
                since: "2025-03-10".to_string(),
                rx_bytes: 123 * mib,
                tx_bytes: 136 * mib,
                total_bytes: 259 * mib,
            })
        );

        // --all shares label and column widths even when eth1 has no records at all.
        let all = build_all_status(&cfg, now, &store).unwrap();
        assert_eq!(all.interfaces.len(), 3);
        assert_eq!(
            all.interfaces[0]
                .all_time
                .as_ref()
                .map(|a| a.since.as_str()),
            Some("2025-03-10")
        );
        assert_eq!(
            all.interfaces[1]
                .all_time
                .as_ref()
                .map(|a| a.since.as_str()),
            Some("2026-12-30")
        );
        assert!(all.interfaces[2].yesterday.is_none());
        assert!(all.interfaces[2].previous_month.is_none());
        assert!(all.interfaces[2].all_time.is_none());

        let all_table = all.render_table(&cfg.timezone());
        let slash_lines: Vec<Vec<usize>> = all_table
            .lines()
            .filter(|line| line.contains(" / "))
            .map(slash_separator_positions)
            .collect();
        // eth0: header + 5 rows = 6, wg0: header + 5 rows = 6, eth1: header + 2 rows = 3 -> 15
        assert_eq!(slash_lines.len(), 15, "{all_table}");
        for positions in &slash_lines {
            assert_eq!(positions, &slash_lines[0], "{all_table}");
        }
        for line in all_table.lines() {
            assert!(
                line.len() <= 80,
                "status --all line exceeded 80 columns ({} chars): {line:?}\n{all_table}",
                line.len()
            );
        }

        // JSON omits optional fields for eth1.
        let all_json: serde_json::Value = serde_json::from_str(&all.render_json()).unwrap();
        let ifaces = all_json["interfaces"].as_array().unwrap();
        assert_eq!(ifaces[0]["all_time"]["since"], "2025-03-10");
        assert_eq!(ifaces[1]["all_time"]["since"], "2026-12-30");
        assert!(ifaces[2].get("yesterday").is_none());
        assert!(ifaces[2].get("previous_month").is_none());
        assert!(ifaces[2].get("all_time").is_none());

        // Clock rollback where earliest stored year is strictly greater than today.year().
        let future_only_dir = temp_dir("status-future-only");
        let future_cfg = test_config(&future_only_dir, "UTC");
        let future_store = LedgerStore::new(&future_only_dir);
        let lock = future_store.lock_exclusive().unwrap();
        let mut future_bucket = DayBucket::new(Date::constant(2028, 5, 1));
        future_bucket.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(50 * mib, 50 * mib),
        );
        let mut future_state = CurrentState::empty();
        future_state.seq = 1;
        future_state.active_day = Some(future_bucket);
        future_store
            .commit(&lock, &BTreeMap::new(), &future_state)
            .unwrap();
        drop(lock);

        let rolled_back = build_status(&future_cfg, None, now, &future_store).unwrap();
        assert!(rolled_back.yesterday.is_none());
        assert!(rolled_back.previous_month.is_none());
        assert!(rolled_back.all_time.is_none());
        assert_eq!(rolled_back.today.total_bytes, 0);
        assert_eq!(rolled_back.month.total_bytes, 0);

        // Empty ledger omits optional fields and historical table rows.
        let empty_dir = temp_dir("status-empty-history");
        let empty_cfg = test_config(&empty_dir, "UTC");
        let empty_store = LedgerStore::new(&empty_dir);
        let empty_report = build_status(&empty_cfg, None, now, &empty_store).unwrap();
        assert!(empty_report.yesterday.is_none());
        assert!(empty_report.previous_month.is_none());
        assert!(empty_report.all_time.is_none());
        let empty_table = empty_report.render_table(&empty_cfg.timezone());
        assert!(!empty_table.contains("since:"), "{empty_table}");
        assert!(!empty_table.contains("yesterday:"), "{empty_table}");
        assert!(!empty_table.contains("all-time:"), "{empty_table}");
        let empty_json: serde_json::Value =
            serde_json::from_str(&empty_report.render_json()).unwrap();
        assert!(empty_json.get("yesterday").is_none());
        assert!(empty_json.get("previous_month").is_none());
        assert!(empty_json.get("all_time").is_none());

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&future_only_dir);
        let _ = fs::remove_dir_all(&empty_dir);
    }

    #[test]
    fn renders_status_oneline_and_csv_for_single_all_empty_and_escaped_fields() {
        let dir = temp_dir("status-oneline-csv");
        let cfg = test_config(&dir, "Asia/Shanghai");
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();

        let d1 = Date::constant(2026, 12, 1);
        let d4 = Date::constant(2026, 12, 4);
        let mut b1 = DayBucket::new(d1);
        b1.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(1000, 2000),
        );
        let mut b4 = DayBucket::new(d4);
        b4.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(500, 1500),
        );
        b4.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(10, 20),
        );

        let mut state = CurrentState::empty();
        state.seq = 2;
        state.updated_at = Some("2026-12-04T04:00:00Z".to_string());
        state.active_day = Some(b4);
        state.cursors.interfaces.insert(
            "eth0".to_string(),
            EntityCursor {
                boot_id: "b1".to_string(),
                generation_id: 1,
                boot_time_ns: 100,
                wall_time: "2026-12-04T04:00:00Z".to_string(),
                rx_bytes: 0,
                tx_bytes: 0,
                missing: false,
            },
        );
        state.cursors.interfaces.insert(
            "wg0".to_string(),
            EntityCursor {
                boot_id: "b1".to_string(),
                generation_id: 2,
                boot_time_ns: 100,
                wall_time: "2026-12-04T04:00:00Z".to_string(),
                rx_bytes: 0,
                tx_bytes: 0,
                missing: true,
            },
        );
        store
            .commit(&lock, &BTreeMap::from([(d1, b1)]), &state)
            .unwrap();
        drop(lock);

        let now: Timestamp = "2026-12-04T04:00:00Z".parse().unwrap();
        let report = build_status(&cfg, None, now, &store).unwrap();

        let oneline = report.render_oneline();
        assert!(oneline.ends_with('\n'));
        let lines: Vec<&str> = oneline.lines().collect();
        assert_eq!(lines.len(), 1);
        let cols: Vec<&str> = lines[0].split(';').collect();
        assert_eq!(cols.len(), 15, "{oneline}");
        assert_eq!(cols[0], "1");
        assert_eq!(cols[1], "eth0");
        assert_eq!(cols[2], "2026-12-04");
        assert_eq!(cols[3], "500");
        assert_eq!(cols[4], "1500");
        assert_eq!(cols[5], "2000");
        assert_eq!(cols[6], "4000");
        assert_eq!(cols[7], "2026-12");
        assert_eq!(cols[8], "1500");
        assert_eq!(cols[9], "3500");
        assert_eq!(cols[10], "5000");
        assert_eq!(cols[11], "1429"); // 5000 / 3.5 = 1428.571... -> 1429
        assert_eq!(cols[12], report.month.estimated_bytes.unwrap().to_string());
        assert_eq!(cols[13], "0");
        assert_eq!(cols[14], "0");

        let csv = report.render_csv();
        let csv_lines: Vec<&str> = csv.lines().collect();
        assert_eq!(csv_lines.len(), 2);
        assert_eq!(
            csv_lines[0],
            "interface,timezone,updated_at,missing,stale,today_date,today_rx_bytes,today_tx_bytes,today_total_bytes,today_estimated_bytes,month_period,month_rx_bytes,month_tx_bytes,month_total_bytes,month_daily_avg_bytes,month_estimated_bytes"
        );
        let csv_cols: Vec<&str> = csv_lines[1].split(',').collect();
        assert_eq!(csv_cols.len(), 16, "{csv}");
        assert_eq!(csv_cols[0], "eth0");
        assert_eq!(csv_cols[1], "Asia/Shanghai");
        assert_eq!(csv_cols[2], "2026-12-04T04:00:00Z");
        assert_eq!(csv_cols[3], "0");
        assert_eq!(csv_cols[4], "0");
        assert_eq!(csv_cols[5], "2026-12-04");
        assert_eq!(csv_cols[9], "4000");
        assert_eq!(csv_cols[14], "1429");

        // AllStatusReport emits two oneline rows and a single CSV header + two rows in config order.
        let stale_now: Timestamp = "2026-12-04T05:00:00Z".parse().unwrap();
        let all = build_all_status(&cfg, stale_now, &store).unwrap();
        let all_oneline = all.render_oneline();
        let all_oneline_lines: Vec<&str> = all_oneline.lines().collect();
        assert_eq!(all_oneline_lines.len(), 2);
        assert_eq!(all_oneline_lines[0].split(';').count(), 15);
        assert_eq!(all_oneline_lines[1].split(';').count(), 15);
        assert!(all_oneline_lines[0].starts_with("1;eth0;"));
        assert!(all_oneline_lines[0].ends_with(";0;1"));
        assert!(all_oneline_lines[1].starts_with("1;wg0;"));
        assert!(all_oneline_lines[1].ends_with(";1;1"));

        let all_csv = all.render_csv();
        let all_csv_lines: Vec<&str> = all_csv.lines().collect();
        assert_eq!(all_csv_lines.len(), 3);
        assert_eq!(all_csv_lines[0], csv_lines[0]);
        assert!(all_csv_lines[1].starts_with("eth0,Asia/Shanghai,2026-12-04T04:00:00Z,0,1,"));
        assert!(all_csv_lines[2].starts_with("wg0,Asia/Shanghai,2026-12-04T04:00:00Z,1,1,"));

        // Empty ledger: updated_at and estimated_bytes render as empty cells, not "--".
        let empty_dir = temp_dir("status-oneline-csv-empty");
        let empty_cfg = test_config(&empty_dir, "UTC");
        let empty_store = LedgerStore::new(&empty_dir);
        let empty = build_status(&empty_cfg, None, now, &empty_store).unwrap();
        let empty_oneline = empty.render_oneline();
        let empty_cols: Vec<&str> = empty_oneline.trim_end().split(';').collect();
        assert_eq!(empty_cols.len(), 15);
        assert_eq!(empty_cols[6], "");
        assert_eq!(empty_cols[11], "0");
        assert_eq!(empty_cols[12], "");
        assert!(!empty_oneline.contains("--"));

        let empty_csv = empty.render_csv();
        let empty_csv_lines: Vec<&str> = empty_csv.lines().collect();
        assert_eq!(empty_csv_lines.len(), 2);
        let empty_csv_cols: Vec<&str> = empty_csv_lines[1].split(',').collect();
        assert_eq!(empty_csv_cols.len(), 16);
        assert_eq!(empty_csv_cols[2], "");
        assert_eq!(empty_csv_cols[9], "");
        assert_eq!(empty_csv_cols[15], "");
        assert!(!empty_csv.contains("--"));

        // RFC-4180 escaping for fields containing commas, quotes, or newlines.
        let mut escaped = empty.clone();
        escaped.interface = "eth0,\"prod\"".to_string();
        escaped.timezone = "UTC\n+0".to_string();
        let escaped_csv = escaped.render_csv();
        assert!(
            escaped_csv.contains("\"eth0,\"\"prod\"\"\",\"UTC\n+0\","),
            "{escaped_csv}"
        );

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&empty_dir);
    }

    #[test]
    fn renders_history_csv_for_default_by_service_empty_all_and_escaped_units() {
        let dir = temp_dir("history-csv");
        let cfg = enabled_config(&dir);
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();

        let d = Date::constant(2026, 12, 4);
        let mut bucket = DayBucket::new(d);
        bucket.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(1000, 2000),
        );
        bucket.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(300, 400),
        );
        // Service traffic exceeds interface rx to produce negative unattributed rx_bytes.
        bucket.add_traffic(
            &EntityKey::Service("edge-proxy.service".to_string()),
            TrafficBytes::new(1200, 500),
        );
        let mut state = CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2026-12-04T12:00:00Z".to_string());
        state.active_day = Some(bucket);
        store.commit(&lock, &BTreeMap::new(), &state).unwrap();
        drop(lock);

        let now: Timestamp = "2026-12-04T12:00:00Z".parse().unwrap();

        // Default history CSV (no total row).
        let report =
            build_history(&cfg, None, HistoryGranularity::Daily, 7, now, &store, false).unwrap();
        let csv = report.render_csv(false);
        assert_eq!(
            csv,
            "interface,granularity,period,rx_bytes,tx_bytes,total_bytes\n\
             eth0,daily,2026-12-04,1000,2000,3000\n"
        );
        assert!(!csv.contains("total,"));

        // --by-service history CSV with empty unit on interface row and negative unattributed.
        let svc_report =
            build_history(&cfg, None, HistoryGranularity::Daily, 7, now, &store, true).unwrap();
        let svc_csv = svc_report.render_csv(true);
        assert_eq!(
            svc_csv,
            "interface,granularity,period,unit,rx_bytes,tx_bytes,total_bytes\n\
             eth0,daily,2026-12-04,,1000,2000,3000\n\
             eth0,daily,2026-12-04,app.service,0,0,0\n\
             eth0,daily,2026-12-04,edge-proxy.service,1200,500,1700\n\
             eth0,daily,2026-12-04,unattributed,-200,1500,1300\n"
        );

        // AllHistoryReport CSV emits header once and includes interfaces in config order.
        let all_report = build_all_history_with_query(
            &cfg,
            HistoryQuery {
                granularity: HistoryGranularity::Daily,
                limit: 7,
                begin: None,
                end: None,
                top: None,
                by_service: false,
            },
            now,
            &store,
        )
        .unwrap();
        assert_eq!(
            all_report.render_csv(),
            "interface,granularity,period,rx_bytes,tx_bytes,total_bytes\n\
             eth0,daily,2026-12-04,1000,2000,3000\n\
             wg0,daily,2026-12-04,300,400,700\n"
        );

        // Empty query window emits only the header line (no "(no data)").
        let empty_report = build_history_with_query(
            &cfg,
            None,
            HistoryQuery {
                granularity: HistoryGranularity::Daily,
                limit: 7,
                begin: Some(Date::constant(2026, 11, 1)),
                end: Some(Date::constant(2026, 11, 5)),
                top: None,
                by_service: false,
            },
            now,
            &store,
        )
        .unwrap();
        assert_eq!(
            empty_report.render_csv(false),
            "interface,granularity,period,rx_bytes,tx_bytes,total_bytes\n"
        );
        assert_eq!(
            empty_report.render_csv(true),
            "interface,granularity,period,unit,rx_bytes,tx_bytes,total_bytes\n"
        );

        // RFC-4180 escaping on special characters in unit names.
        let mut special_report = svc_report;
        special_report.rows[0].services.as_mut().unwrap()[1].unit =
            "svc,\"alpha\",1.service".to_string();
        let special_csv = special_report.render_csv(true);
        assert!(
            special_csv
                .contains("eth0,daily,2026-12-04,\"svc,\"\"alpha\"\",1.service\",1200,500,1700\n"),
            "{special_csv}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn history_and_status_avg_rate_covers_completed_custom_cycle_by_service_all_and_80_cols() {
        let dir = temp_dir("avg-rate-full");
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

            [billing]
            reset_day = 15
            "#,
            dir.display()
        ))
        .unwrap();
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();

        // Previous cycle: 2026-11-15..2026-12-14 (30 days = 2,592,000s)
        // Current cycle:  2026-12-15..2027-01-14; now = 2026-12-16T12:00:00Z (1.5 days = 129,600s)
        let d_prev = Date::constant(2026, 11, 20);
        let d_yest = Date::constant(2026, 12, 15);
        let d_today = Date::constant(2026, 12, 16);

        let mut b_prev = DayBucket::new(d_prev);
        b_prev.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(2_592_000 * 50, 2_592_000 * 50), // 100 B/s over 30-day cycle
        );

        let mut b_yest = DayBucket::new(d_yest);
        b_yest.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(86_400 * 1_024, 86_400 * 1_024), // 2.00 KiB/s over 86,400s
        );
        b_yest.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(86_400 * 512, 0), // 512 B/s over 86,400s
        );

        let mut b_today = DayBucket::new(d_today);
        b_today.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(43_200 * 2_048, 43_200 * 2_048), // 4.00 KiB/s over 43,200s
        );
        // Deliberately exceed primary traffic so unattributed is negative.
        b_today.add_traffic(
            &EntityKey::Service("app.service".to_string()),
            TrafficBytes::new(43_200 * 3_072, 43_200 * 2_048), // 5.00 KiB/s over 43,200s
        );

        let mut state = CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2026-12-16T12:00:00Z".to_string());
        state.active_day = Some(b_today);
        state.cursors.interfaces.insert(
            "eth0".to_string(),
            EntityCursor {
                boot_id: "b1".to_string(),
                generation_id: 1,
                boot_time_ns: 100,
                wall_time: "2026-12-16T12:00:00Z".to_string(),
                rx_bytes: 0,
                tx_bytes: 0,
                missing: false,
            },
        );
        state.cursors.interfaces.insert(
            "wg0".to_string(),
            EntityCursor {
                boot_id: "b1".to_string(),
                generation_id: 1,
                boot_time_ns: 100,
                wall_time: "2026-12-16T12:00:00Z".to_string(),
                rx_bytes: 0,
                tx_bytes: 0,
                missing: false,
            },
        );
        store
            .commit(
                &lock,
                &BTreeMap::from([(d_prev, b_prev), (d_yest, b_yest)]),
                &state,
            )
            .unwrap();
        drop(lock);

        let now: Timestamp = "2026-12-16T12:00:00Z".parse().unwrap();

        // 1. Daily history with --by-service: completed day + half-day today + negative unattributed.
        let daily =
            build_history(&cfg, None, HistoryGranularity::Daily, 7, now, &store, true).unwrap();
        assert_eq!(daily.rows.len(), 2);
        assert!((daily.rows[0].avg_rate_bps.unwrap() - 2_048.0).abs() < 1e-6);
        assert!((daily.rows[1].avg_rate_bps.unwrap() - 4_096.0).abs() < 1e-6);
        // Service row reuses parent row elapsed seconds (43,200s -> 5.00 KiB/s).
        let svc_row = &daily.rows[1].services.as_ref().unwrap()[0];
        assert_eq!(svc_row.unit, "app.service");
        assert!((svc_row.avg_rate_bps.unwrap() - 5_120.0).abs() < 1e-6);
        assert!(daily.rows[1].unattributed.unwrap().total_bytes < 0);
        // Total spans 86,400 + 43,200 = 129,600s -> (2048*86400 + 4096*43200) / 129600 = 2730.666... B/s.
        let expected_daily_total = (86_400.0 * 2_048.0 + 43_200.0 * 4_096.0) / 129_600.0;
        assert!((daily.avg_rate_bps.unwrap() - expected_daily_total).abs() < 1e-6);

        let daily_table = daily.render_table();
        assert!(daily_table.contains("avg rate"), "{daily_table}");
        assert!(daily_table.contains("2.00 KiB/s"), "{daily_table}");
        assert!(daily_table.contains("4.00 KiB/s"), "{daily_table}");
        assert!(daily_table.contains("5.00 KiB/s"), "{daily_table}");
        // Negative unattributed row must display "--", never "0 B/s".
        let unattr_line = daily_table
            .lines()
            .find(|line| line.trim_start().starts_with("unattributed"))
            .expect("unattributed line present");
        assert!(
            unattr_line.trim_end().ends_with("|       --")
                || unattr_line.trim_end().ends_with("| --")
                || unattr_line.ends_with("--"),
            "{unattr_line}"
        );
        assert!(!unattr_line.contains("0 B/s"), "{unattr_line}");
        for line in daily_table.lines() {
            assert!(
                line.len() <= 80,
                "daily history line exceeded 80 cols ({} chars): {line:?}\n{daily_table}",
                line.len()
            );
        }

        let daily_json: serde_json::Value = serde_json::from_str(&daily.render_json()).unwrap();
        assert!(daily_json["avg_rate_bps"].as_f64().is_some());
        assert!(daily_json["rows"][0]["avg_rate_bps"].as_f64().is_some());
        assert!(
            daily_json["rows"][1]["services"][0]["avg_rate_bps"]
                .as_f64()
                .is_some()
        );

        // 2. --top 1 computes total avg_rate_bps only over the retained top row.
        let top1 = build_history_with_query(
            &cfg,
            None,
            HistoryQuery {
                granularity: HistoryGranularity::Daily,
                limit: 7,
                begin: None,
                end: None,
                top: Some(1),
                by_service: false,
            },
            now,
            &store,
        )
        .unwrap();
        assert_eq!(top1.rows.len(), 1);
        assert_eq!(top1.avg_rate_bps, top1.rows[0].avg_rate_bps);

        // 3. Custom billing cycle monthly history (22-char labels still <= 80 cols).
        let monthly = build_history(
            &cfg,
            None,
            HistoryGranularity::Monthly,
            2,
            now,
            &store,
            false,
        )
        .unwrap();
        assert_eq!(monthly.rows.len(), 2);
        assert_eq!(monthly.rows[0].period, "2026-11-15..2026-12-14");
        assert!((monthly.rows[0].avg_rate_bps.unwrap() - 100.0).abs() < 1e-6);
        assert_eq!(monthly.rows[1].period, "2026-12-15..2027-01-14");
        assert!((monthly.rows[1].avg_rate_bps.unwrap() - expected_daily_total).abs() < 1e-6);
        let monthly_table = monthly.render_table();
        assert!(monthly_table.contains("100 B/s"), "{monthly_table}");
        for line in monthly_table.lines() {
            assert!(
                line.len() <= 80,
                "custom-cycle monthly history line exceeded 80 cols ({} chars): {line:?}\n{monthly_table}",
                line.len()
            );
        }

        // 4. history --all exposes per-interface avg_rate_bps and renders <= 80 cols.
        let all_hist = build_all_history_with_query(
            &cfg,
            HistoryQuery {
                granularity: HistoryGranularity::Daily,
                limit: 7,
                begin: None,
                end: None,
                top: None,
                by_service: false,
            },
            now,
            &store,
        )
        .unwrap();
        assert_eq!(all_hist.interfaces.len(), 2);
        assert!(all_hist.interfaces[0].avg_rate_bps.is_some());
        assert!((all_hist.interfaces[1].avg_rate_bps.unwrap() - 512.0).abs() < 1e-6);
        let all_hist_table = all_hist.render_table();
        assert!(all_hist_table.contains("512 B/s"), "{all_hist_table}");
        for line in all_hist_table.lines() {
            assert!(
                line.len() <= 80,
                "history --all line exceeded 80 cols ({} chars): {line:?}\n{all_hist_table}",
                line.len()
            );
        }
        let all_hist_json: serde_json::Value =
            serde_json::from_str(&all_hist.render_json()).unwrap();
        assert!(
            all_hist_json["interfaces"][0]["avg_rate_bps"]
                .as_f64()
                .is_some()
        );
        assert!(
            all_hist_json["interfaces"][1]["avg_rate_bps"]
                .as_f64()
                .is_some()
        );

        // 5. Weekly and yearly history also compute avg_rate_bps cleanly.
        let weekly = build_history(
            &cfg,
            None,
            HistoryGranularity::Weekly,
            4,
            now,
            &store,
            false,
        )
        .unwrap();
        assert!(weekly.rows.iter().all(|r| r.avg_rate_bps.is_some()));
        assert!(weekly.avg_rate_bps.is_some());
        let yearly = build_history(
            &cfg,
            None,
            HistoryGranularity::Yearly,
            2,
            now,
            &store,
            false,
        )
        .unwrap();
        assert_eq!(yearly.rows.len(), 1);
        assert!(yearly.rows[0].avg_rate_bps.is_some());
        assert_eq!(yearly.avg_rate_bps, yearly.rows[0].avg_rate_bps);

        // 6. status --all stays <= 80 cols with custom cycle and avg rate column, and
        //    yesterday/previous_month avg_rate_bps match history's completed periods.
        let all_status = build_all_status(&cfg, now, &store).unwrap();
        assert_eq!(
            all_status.interfaces[0]
                .yesterday
                .as_ref()
                .and_then(|d| d.avg_rate_bps),
            daily.rows[0].avg_rate_bps
        );
        assert_eq!(
            all_status.interfaces[0]
                .previous_month
                .as_ref()
                .and_then(|m| m.avg_rate_bps),
            monthly.rows[0].avg_rate_bps
        );
        assert!(
            (all_status.interfaces[1]
                .yesterday
                .as_ref()
                .and_then(|d| d.avg_rate_bps)
                .unwrap()
                - 512.0)
                .abs()
                < 1e-6
        );
        let all_status_table = all_status.render_table(&cfg.timezone());
        assert!(all_status_table.contains("avg rate"), "{all_status_table}");
        assert!(
            all_status_table.contains("2.00 KiB/s"),
            "{all_status_table}"
        );
        assert!(all_status_table.contains("100 B/s"), "{all_status_table}");
        assert!(all_status_table.contains("512 B/s"), "{all_status_table}");
        let all_time_line = all_status_table
            .lines()
            .find(|line| line.trim_start().starts_with("all-time:"))
            .expect("all-time line present");
        let all_time_cols: Vec<&str> = all_time_line.split(" / ").collect();
        assert_eq!(all_time_cols[3].trim(), "--", "{all_time_line}");
        assert_eq!(all_time_cols[4].trim(), "--", "{all_time_line}");
        for line in all_status_table.lines() {
            assert!(
                line.len() <= 80,
                "status --all line exceeded 80 cols ({} chars): {line:?}\n{all_status_table}",
                line.len()
            );
        }
        let all_status_json: serde_json::Value =
            serde_json::from_str(&all_status.render_json()).unwrap();
        assert!(
            all_status_json["interfaces"][0]["today"]["avg_rate_bps"]
                .as_f64()
                .is_some()
        );
        assert!(
            all_status_json["interfaces"][0]["month"]["avg_rate_bps"]
                .as_f64()
                .is_some()
        );
        assert!(
            all_status_json["interfaces"][0]["yesterday"]["avg_rate_bps"]
                .as_f64()
                .is_some()
        );
        assert!(
            all_status_json["interfaces"][0]["previous_month"]["avg_rate_bps"]
                .as_f64()
                .is_some()
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_yesterday_avg_rate_uses_dst_day_duration() {
        let dir = temp_dir("status-yesterday-dst");
        let cfg = test_config(&dir, "America/New_York");
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();

        // 2026-03-08 is a 23-hour spring-forward DST day (82,800s) in America/New_York.
        let dst_day = Date::constant(2026, 3, 8);
        let mut dst_bucket = DayBucket::new(dst_day);
        dst_bucket.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(82_800 * 1_024, 0),
        );

        let mut state = CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2026-03-09T12:00:00Z".to_string());
        store
            .commit(&lock, &BTreeMap::from([(dst_day, dst_bucket)]), &state)
            .unwrap();
        drop(lock);

        let now: Timestamp = "2026-03-09T12:00:00Z".parse().unwrap();
        let status = build_status(&cfg, None, now, &store).unwrap();
        let history =
            build_history(&cfg, None, HistoryGranularity::Daily, 7, now, &store, false).unwrap();

        let yesterday = status.yesterday.as_ref().expect("yesterday present");
        assert!((yesterday.avg_rate_bps.unwrap() - 1_024.0).abs() < 1e-6);
        assert_eq!(yesterday.avg_rate_bps, history.rows[0].avg_rate_bps);
        let table = status.render_table(&cfg.timezone());
        assert!(table.contains("1.00 KiB/s"), "{table}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn history_estimates_daily_weekly_monthly_custom_cycle_and_yearly_in_table_and_json() {
        let dir = temp_dir("history-estimate-granularities");
        let cfg = test_config(&dir, "UTC");
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();

        // 2026-12-09 is Wednesday of 2026-W50 (Mon Dec 7 .. Sun Dec 13).
        let d_prev_day = Date::constant(2026, 12, 8);
        let d_today = Date::constant(2026, 12, 9);
        let d_earlier_month = Date::constant(2026, 11, 20);

        let mut b_nov = DayBucket::new(d_earlier_month);
        b_nov.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(500, 1_000),
        );
        let mut b_prev = DayBucket::new(d_prev_day);
        b_prev.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(1_000, 2_000),
        );
        let mut b_today = DayBucket::new(d_today);
        b_today.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(3_000, 6_000),
        );

        let mut state = CurrentState::empty();
        state.seq = 1;
        // 2026-12-09 12:00:00Z -> half of today (12h / 24h)
        state.updated_at = Some("2026-12-09T12:00:00Z".to_string());
        state.active_day = Some(b_today);
        state.cursors.interfaces.insert(
            "eth0".to_string(),
            EntityCursor {
                boot_id: "b1".to_string(),
                generation_id: 1,
                boot_time_ns: 100,
                wall_time: "2026-12-09T12:00:00Z".to_string(),
                rx_bytes: 3_000,
                tx_bytes: 6_000,
                missing: false,
            },
        );
        store
            .commit(
                &lock,
                &BTreeMap::from([(d_earlier_month, b_nov), (d_prev_day, b_prev)]),
                &state,
            )
            .unwrap();
        drop(lock);

        let now: Timestamp = "2026-12-09T12:00:00Z".parse().unwrap();

        // 1. Daily: today is 3000/6000 at 12h/24h -> estimated 6000/12000/18000.
        let daily =
            build_history(&cfg, None, HistoryGranularity::Daily, 7, now, &store, false).unwrap();
        assert_eq!(
            daily.estimated,
            Some(HistoryEstimate {
                period: "2026-12-09".to_string(),
                rx_bytes: 6_000,
                tx_bytes: 12_000,
                total_bytes: 18_000,
            })
        );
        let assert_estimate_footer = |table: &str, expected_label: &str| {
            let lines: Vec<&str> = table.lines().collect();
            let header_pipes = char_positions(lines[1], '|');
            assert_eq!(char_positions(lines[2], '+'), header_pipes, "{table}");
            assert!(
                lines[lines.len() - 3].starts_with("total "),
                "expected total before divider:\n{table}"
            );
            assert_eq!(
                lines[lines.len() - 2],
                lines[2],
                "expected divider between total and estimated:\n{table}"
            );
            let expected_prefix = format!("{expected_label} ");
            assert!(
                lines[lines.len() - 1].starts_with(&expected_prefix),
                "expected '{expected_prefix}' prefix:\n{table}"
            );
            assert_eq!(
                lines[lines.len() - 1].rsplit('|').next().map(str::trim),
                Some("--"),
                "{table}"
            );
            assert_eq!(
                char_positions(lines[lines.len() - 3], '|'),
                header_pipes,
                "{table}"
            );
            assert_eq!(
                char_positions(lines[lines.len() - 1], '|'),
                header_pipes,
                "{table}"
            );
            assert!(
                lines.iter().all(|line| line.len() <= 80),
                "table exceeded 80 columns:\n{table}"
            );
        };
        let daily_table = daily.render_table();
        assert_estimate_footer(&daily_table, "estimated (2026-12-09)");
        let daily_json: serde_json::Value = serde_json::from_str(&daily.render_json()).unwrap();
        assert_eq!(daily_json["schema_version"], 1);
        assert_eq!(daily_json["estimated"]["period"], "2026-12-09");
        assert_eq!(daily_json["estimated"]["rx_bytes"], 6_000);
        assert_eq!(daily_json["estimated"]["tx_bytes"], 12_000);
        assert_eq!(daily_json["estimated"]["total_bytes"], 18_000);
        // CSV does not include estimated row.
        assert!(!daily.render_csv(false).contains("estimated"));

        // 2. Weekly: 2026-W50 has Dec 8 + Dec 9 = 4000/8000; elapsed = 2.5 days out of 7 days.
        let weekly = build_history(
            &cfg,
            None,
            HistoryGranularity::Weekly,
            4,
            now,
            &store,
            false,
        )
        .unwrap();
        let w_elapsed = 2 * 86_400 + 12 * 3_600;
        let w_total = 7 * 86_400;
        let w_rx = (4_000_u128 * w_total as u128 / w_elapsed as u128) as u64;
        let w_tx = (8_000_u128 * w_total as u128 / w_elapsed as u128) as u64;
        assert_eq!(
            weekly.estimated,
            Some(HistoryEstimate {
                period: "2026-W50".to_string(),
                rx_bytes: w_rx,
                tx_bytes: w_tx,
                total_bytes: w_rx + w_tx,
            })
        );
        assert_estimate_footer(&weekly.render_table(), "estimated (2026-W50)");

        // 3. Monthly (reset_day = 1): 2026-12 has 4000/8000; elapsed = 8.5 days out of 31 days.
        let monthly = build_history(
            &cfg,
            None,
            HistoryGranularity::Monthly,
            6,
            now,
            &store,
            false,
        )
        .unwrap();
        let m_elapsed = 8 * 86_400 + 12 * 3_600;
        let m_total = 31 * 86_400;
        let m_rx = (4_000_u128 * m_total as u128 / m_elapsed as u128) as u64;
        let m_tx = (8_000_u128 * m_total as u128 / m_elapsed as u128) as u64;
        assert_eq!(
            monthly.estimated,
            Some(HistoryEstimate {
                period: "2026-12".to_string(),
                rx_bytes: m_rx,
                tx_bytes: m_tx,
                total_bytes: m_rx + m_tx,
            })
        );
        assert_estimate_footer(&monthly.render_table(), "estimated (2026-12)");

        // 4. Monthly with custom reset_day = 15: cycle 2026-11-15..2026-12-14 (30 days)
        // includes Nov 20 (500/1000) + Dec 8 (1000/2000) + Dec 9 (3000/6000) = 4500/9000.
        // Elapsed from Nov 15 00:00 to Dec 9 12:00 = 24.5 days.
        let custom_cfg = Config::from_toml_str(&format!(
            r#"
                [general]
                data_dir = "{}"
                timezone = "UTC"

                [billing]
                reset_day = 15

                [[interfaces]]
                name = "eth0"
                primary = true
            "#,
            dir.display()
        ))
        .unwrap();
        let custom_monthly = build_history(
            &custom_cfg,
            None,
            HistoryGranularity::Monthly,
            3,
            now,
            &store,
            false,
        )
        .unwrap();
        let c_elapsed = 24 * 86_400 + 12 * 3_600;
        let c_total = 30 * 86_400;
        let c_rx = (4_500_u128 * c_total as u128 / c_elapsed as u128) as u64;
        let c_tx = (9_000_u128 * c_total as u128 / c_elapsed as u128) as u64;
        assert_eq!(
            custom_monthly.estimated,
            Some(HistoryEstimate {
                period: "2026-11-15..2026-12-14".to_string(),
                rx_bytes: c_rx,
                tx_bytes: c_tx,
                total_bytes: c_rx + c_tx,
            })
        );
        assert_estimate_footer(&custom_monthly.render_table(), "estimated (cycle)");
        let custom_json: serde_json::Value =
            serde_json::from_str(&custom_monthly.render_json()).unwrap();
        assert_eq!(custom_json["estimated"]["period"], "2026-11-15..2026-12-14");

        // 5. Yearly: 2026 has 4500/9000; elapsed from 2026-01-01 00:00 to 2026-12-09 12:00 = 342.5 days of 365.
        let yearly = build_history(
            &cfg,
            None,
            HistoryGranularity::Yearly,
            3,
            now,
            &store,
            false,
        )
        .unwrap();
        let y_elapsed = 342 * 86_400 + 12 * 3_600;
        let y_total = 365 * 86_400;
        let y_rx = (4_500_u128 * y_total as u128 / y_elapsed as u128) as u64;
        let y_tx = (9_000_u128 * y_total as u128 / y_elapsed as u128) as u64;
        assert_eq!(
            yearly.estimated,
            Some(HistoryEstimate {
                period: "2026".to_string(),
                rx_bytes: y_rx,
                tx_bytes: y_tx,
                total_bytes: y_rx + y_tx,
            })
        );
        assert_estimate_footer(&yearly.render_table(), "estimated (2026)");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn history_estimate_handles_merged_all_by_service_and_query_suppression() {
        let dir = temp_dir("history-estimate-modes");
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
                units = ["edge-proxy.service"]
            "#,
            dir.display()
        ))
        .unwrap();
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();

        let d_today = Date::constant(2026, 12, 4);
        let mut b_today = DayBucket::new(d_today);
        b_today.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(1_000, 2_000),
        );
        b_today.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(3_000, 6_000),
        );
        b_today.add_traffic(
            &EntityKey::Service("edge-proxy.service".to_string()),
            TrafficBytes::new(800, 1_600),
        );

        let mut state = CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2026-12-04T12:00:00Z".to_string());
        state.active_day = Some(b_today);
        // eth0 cursor at 06:00Z (1/4 day), wg0 cursor at 12:00Z (1/2 day)
        state.cursors.interfaces.insert(
            "eth0".to_string(),
            EntityCursor {
                boot_id: "b1".to_string(),
                generation_id: 1,
                boot_time_ns: 100,
                wall_time: "2026-12-04T06:00:00Z".to_string(),
                rx_bytes: 1_000,
                tx_bytes: 2_000,
                missing: false,
            },
        );
        state.cursors.interfaces.insert(
            "wg0".to_string(),
            EntityCursor {
                boot_id: "b1".to_string(),
                generation_id: 1,
                boot_time_ns: 200,
                wall_time: "2026-12-04T12:00:00Z".to_string(),
                rx_bytes: 3_000,
                tx_bytes: 6_000,
                missing: false,
            },
        );
        store.commit(&lock, &BTreeMap::new(), &state).unwrap();
        drop(lock);

        let now: Timestamp = "2026-12-04T12:00:00Z".parse().unwrap();

        // 1. Merged eth0+wg0 uses max cursor wall_time (12:00Z -> 2x) on combined 4000/8000 -> 8000/16000/24000.
        let merged = build_history(
            &cfg,
            Some("eth0+wg0"),
            HistoryGranularity::Daily,
            7,
            now,
            &store,
            false,
        )
        .unwrap();
        assert_eq!(
            merged.estimated,
            Some(HistoryEstimate {
                period: "2026-12-04".to_string(),
                rx_bytes: 8_000,
                tx_bytes: 16_000,
                total_bytes: 24_000,
            })
        );

        // 2. --by-service uses only primary interface (eth0: 1000/2000 at 06:00Z -> 4x = 4000/8000/12000),
        // without double-counting edge-proxy.service.
        let by_svc =
            build_history(&cfg, None, HistoryGranularity::Daily, 7, now, &store, true).unwrap();
        assert_eq!(
            by_svc.estimated,
            Some(HistoryEstimate {
                period: "2026-12-04".to_string(),
                rx_bytes: 4_000,
                tx_bytes: 8_000,
                total_bytes: 12_000,
            })
        );
        let by_svc_table = by_svc.render_table();
        let by_svc_lines: Vec<&str> = by_svc_table.lines().collect();
        let by_svc_pipes = char_positions(by_svc_lines[1], '|');
        assert!(
            by_svc_table.contains("edge-proxy.service"),
            "{by_svc_table}"
        );
        assert!(
            by_svc_lines[by_svc_lines.len() - 3].starts_with("total "),
            "{by_svc_table}"
        );
        assert_eq!(
            by_svc_lines[by_svc_lines.len() - 2],
            by_svc_lines[2],
            "{by_svc_table}"
        );
        assert!(
            by_svc_lines[by_svc_lines.len() - 1].starts_with("estimated (2026-12-04) "),
            "{by_svc_table}"
        );
        assert_eq!(
            char_positions(by_svc_lines[by_svc_lines.len() - 1], '|'),
            by_svc_pipes,
            "{by_svc_table}"
        );

        // 3. --begin without --end still computes estimated when today is present.
        let begin_only = build_history_with_query(
            &cfg,
            Some("eth0"),
            HistoryQuery {
                granularity: HistoryGranularity::Daily,
                limit: DEFAULT_HISTORY_DAYS,
                begin: Some(Date::constant(2026, 12, 1)),
                end: None,
                top: None,
                by_service: false,
            },
            now,
            &store,
        )
        .unwrap();
        assert_eq!(
            begin_only.estimated,
            Some(HistoryEstimate {
                period: "2026-12-04".to_string(),
                rx_bytes: 4_000,
                tx_bytes: 8_000,
                total_bytes: 12_000,
            })
        );

        // 4. --end (even equal to today) suppresses estimated in struct, table, and JSON,
        // without adding an extra divider or widening the label column.
        let with_end = build_history_with_query(
            &cfg,
            Some("eth0"),
            HistoryQuery {
                granularity: HistoryGranularity::Daily,
                limit: DEFAULT_HISTORY_DAYS,
                begin: Some(Date::constant(2026, 12, 1)),
                end: Some(d_today),
                top: None,
                by_service: false,
            },
            now,
            &store,
        )
        .unwrap();
        assert_eq!(with_end.estimated, None);
        let with_end_table = with_end.render_table();
        assert!(!with_end_table.contains("estimated"));
        let with_end_lines: Vec<&str> = with_end_table.lines().collect();
        assert!(
            with_end_lines
                .last()
                .is_some_and(|l| l.starts_with("total ")),
            "{with_end_table}"
        );
        // Label column should remain 10 chars ("YYYY-MM-DD"), not widened to 22 for estimated.
        assert!(
            char_positions(with_end_lines[1], '|')[0]
                < char_positions(begin_only.render_table().lines().nth(1).unwrap(), '|')[0],
            "expected suppressed estimate not to widen label column:\n{with_end_table}"
        );
        let with_end_json: serde_json::Value =
            serde_json::from_str(&with_end.render_json()).unwrap();
        assert!(with_end_json.get("estimated").is_none());

        // 5. --top suppresses estimated even when today is in the returned rows.
        let with_top = build_history_with_query(
            &cfg,
            Some("eth0"),
            HistoryQuery {
                granularity: HistoryGranularity::Daily,
                limit: DEFAULT_HISTORY_DAYS,
                begin: None,
                end: None,
                top: Some(5),
                by_service: false,
            },
            now,
            &store,
        )
        .unwrap();
        assert_eq!(with_top.estimated, None);
        let with_top_table = with_top.render_table();
        assert!(!with_top_table.contains("estimated"));
        assert!(
            with_top_table
                .lines()
                .last()
                .is_some_and(|l| l.starts_with("total ")),
            "{with_top_table}"
        );
        let with_top_json: serde_json::Value =
            serde_json::from_str(&with_top.render_json()).unwrap();
        assert!(with_top_json.get("estimated").is_none());

        // 6. --all with one interface having a cursor and the other missing its cursor.
        let lock = store.lock_exclusive().unwrap();
        let mut partial_state = state;
        partial_state.seq = 2;
        partial_state.cursors.interfaces.remove("wg0");
        store
            .commit(&lock, &BTreeMap::new(), &partial_state)
            .unwrap();
        drop(lock);

        let all_report = build_all_history_with_query(
            &cfg,
            HistoryQuery {
                granularity: HistoryGranularity::Daily,
                limit: 7,
                begin: None,
                end: None,
                top: None,
                by_service: false,
            },
            now,
            &store,
        )
        .unwrap();
        assert_eq!(
            all_report.interfaces[0].estimated,
            Some(HistoryEstimate {
                period: "2026-12-04".to_string(),
                rx_bytes: 4_000,
                tx_bytes: 8_000,
                total_bytes: 12_000,
            })
        );
        assert_eq!(all_report.interfaces[1].estimated, None);
        let all_json: serde_json::Value = serde_json::from_str(&all_report.render_json()).unwrap();
        assert_eq!(
            all_json["interfaces"][0]["estimated"]["period"],
            "2026-12-04"
        );
        assert!(all_json["interfaces"][1].get("estimated").is_none());
        let all_table = all_report.render_table();
        assert_eq!(
            all_table.matches("\nestimated (2026-12-04) ").count(),
            1,
            "{all_table}"
        );
        let sections: Vec<&str> = all_table.split("\n\n").collect();
        assert_eq!(sections.len(), 2, "{all_table}");
        let eth0_lines: Vec<&str> = sections[0].lines().collect();
        assert!(eth0_lines[eth0_lines.len() - 3].starts_with("total "));
        assert_eq!(eth0_lines[eth0_lines.len() - 2], eth0_lines[2]);
        assert!(eth0_lines[eth0_lines.len() - 1].starts_with("estimated (2026-12-04) "));
        let wg0_lines: Vec<&str> = sections[1].lines().collect();
        assert!(wg0_lines.last().is_some_and(|l| l.starts_with("total ")));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn history_estimate_handles_zero_elapsed_stale_cursor_dst_and_u64_max_clamp() {
        let dir = temp_dir("history-estimate-edge-cases");
        let cfg = test_config(&dir, "America/New_York");
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();

        // 2026-03-08 is DST spring-forward day in America/New_York (23 hours = 82,800s).
        let spring_day = Date::constant(2026, 3, 8);
        let mut bucket = DayBucket::new(spring_day);
        bucket.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(1_000, 2_000),
        );

        let mut state = CurrentState::empty();
        state.seq = 1;
        // 01:00 EST = 06:00Z -> 1h elapsed out of 23h -> 23x
        state.updated_at = Some("2026-03-08T06:00:00Z".to_string());
        state.active_day = Some(bucket.clone());
        state.cursors.interfaces.insert(
            "eth0".to_string(),
            EntityCursor {
                boot_id: "b1".to_string(),
                generation_id: 1,
                boot_time_ns: 100,
                wall_time: "2026-03-08T06:00:00Z".to_string(),
                rx_bytes: 1_000,
                tx_bytes: 2_000,
                missing: false,
            },
        );
        store.commit(&lock, &BTreeMap::new(), &state).unwrap();
        drop(lock);

        let now: Timestamp = "2026-03-08T06:00:00Z".parse().unwrap();
        let dst_daily =
            build_history(&cfg, None, HistoryGranularity::Daily, 7, now, &store, false).unwrap();
        assert_eq!(
            dst_daily.estimated,
            Some(HistoryEstimate {
                period: "2026-03-08".to_string(),
                rx_bytes: 23_000,
                tx_bytes: 46_000,
                total_bytes: 69_000,
            })
        );

        // Exact midnight (00:00 EST = 05:00Z) -> elapsed_secs == 0 -> estimated == None.
        let lock = store.lock_exclusive().unwrap();
        let mut zero_state = state.clone();
        zero_state.seq = 2;
        zero_state.updated_at = Some("2026-03-08T05:00:00Z".to_string());
        zero_state
            .cursors
            .interfaces
            .get_mut("eth0")
            .unwrap()
            .wall_time = "2026-03-08T05:00:00Z".to_string();
        store.commit(&lock, &BTreeMap::new(), &zero_state).unwrap();
        drop(lock);
        let zero_report =
            build_history(&cfg, None, HistoryGranularity::Daily, 7, now, &store, false).unwrap();
        assert_eq!(zero_report.estimated, None);

        // Stale cursor in previous day (2026-03-07 23:00 EST = 2026-03-08T04:00:00Z) -> None.
        let lock = store.lock_exclusive().unwrap();
        let mut stale_state = zero_state.clone();
        stale_state.seq = 3;
        stale_state
            .cursors
            .interfaces
            .get_mut("eth0")
            .unwrap()
            .wall_time = "2026-03-08T04:00:00Z".to_string();
        store.commit(&lock, &BTreeMap::new(), &stale_state).unwrap();
        drop(lock);
        let stale_report =
            build_history(&cfg, None, HistoryGranularity::Daily, 7, now, &store, false).unwrap();
        assert_eq!(stale_report.estimated, None);

        // u64::MAX saturation clamp & wide column alignment in table output.
        let lock = store.lock_exclusive().unwrap();
        let mut huge_bucket = DayBucket::new(spring_day);
        huge_bucket.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(u64::MAX / 2, u64::MAX / 2),
        );
        let mut huge_state = state;
        huge_state.seq = 4;
        huge_state.active_day = Some(huge_bucket);
        store.commit(&lock, &BTreeMap::new(), &huge_state).unwrap();
        drop(lock);

        let huge_report =
            build_history(&cfg, None, HistoryGranularity::Daily, 7, now, &store, false).unwrap();
        assert_eq!(
            huge_report.estimated,
            Some(HistoryEstimate {
                period: "2026-03-08".to_string(),
                rx_bytes: u64::MAX,
                tx_bytes: u64::MAX,
                total_bytes: u64::MAX,
            })
        );
        let huge_table = huge_report.render_table();
        let lines: Vec<&str> = huge_table.lines().collect();
        let header_pipes = char_positions(lines[1], '|');
        assert_eq!(char_positions(lines[2], '+'), header_pipes, "{huge_table}");
        assert!(lines[lines.len() - 3].starts_with("total "), "{huge_table}");
        assert_eq!(lines[lines.len() - 2], lines[2], "{huge_table}");
        assert!(
            lines[lines.len() - 1].starts_with("estimated (2026-03-08) "),
            "{huge_table}"
        );
        assert_eq!(
            char_positions(lines[lines.len() - 1], '|'),
            header_pipes,
            "{huge_table}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn history_estimate_table_stays_within_80_columns_for_large_values_and_custom_cycle() {
        let dir = temp_dir("history-estimate-width");
        let cfg = Config::from_toml_str(&format!(
            r#"
                [general]
                data_dir = "{}"
                timezone = "UTC"

                [billing]
                reset_day = 15

                [[interfaces]]
                name = "eth0"
                primary = true
            "#,
            dir.display()
        ))
        .unwrap();
        let store = LedgerStore::new(&dir);
        let lock = store.lock_exclusive().unwrap();

        // ~511.99 GiB each direction at 12h/24h -> estimated ~1023.99 GiB (4-digit GiB)
        // and ~1023.99 MiB/s scale rates across daily, weekly, monthly (custom cycle), and yearly.
        let half_tib = 511 * (1_u64 << 30) + 990 * (1_u64 << 20);
        let d_prev = Date::constant(2026, 12, 8);
        let d_today = Date::constant(2026, 12, 9);
        let mut b_prev = DayBucket::new(d_prev);
        b_prev.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(half_tib, half_tib),
        );
        let mut b_today = DayBucket::new(d_today);
        b_today.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(half_tib, half_tib),
        );

        let mut state = CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2026-12-09T12:00:00Z".to_string());
        state.active_day = Some(b_today);
        state.cursors.interfaces.insert(
            "eth0".to_string(),
            EntityCursor {
                boot_id: "b1".to_string(),
                generation_id: 1,
                boot_time_ns: 100,
                wall_time: "2026-12-09T12:00:00Z".to_string(),
                rx_bytes: half_tib,
                tx_bytes: half_tib,
                missing: false,
            },
        );
        store
            .commit(&lock, &BTreeMap::from([(d_prev, b_prev)]), &state)
            .unwrap();
        drop(lock);

        let now: Timestamp = "2026-12-09T12:00:00Z".parse().unwrap();
        for (granularity, limit, expected_label) in [
            (HistoryGranularity::Daily, 7, "estimated (2026-12-09)"),
            (HistoryGranularity::Weekly, 4, "estimated (2026-W50)"),
            (HistoryGranularity::Monthly, 3, "estimated (cycle)"),
            (HistoryGranularity::Yearly, 2, "estimated (2026)"),
        ] {
            let report = build_history(&cfg, None, granularity, limit, now, &store, false).unwrap();
            let table = report.render_table();
            let lines: Vec<&str> = table.lines().collect();
            let max_len = lines.iter().map(|line| line.len()).max().unwrap_or(0);
            assert!(
                max_len <= 80,
                "granularity {granularity} exceeded 80 columns (max {max_len}):\n{table}"
            );
            assert!(
                lines[lines.len() - 1].starts_with(&format!("{expected_label} ")),
                "granularity {granularity} missing '{expected_label}':\n{table}"
            );
            assert_eq!(lines[lines.len() - 2], lines[2], "{table}");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_table_switches_to_compact_separator_at_4_digit_iec_widths() {
        let gib_1023_99: u64 = 1_099_500_890_358; // formats as "1023.99 GiB" (11 chars)
        let rate_1023_99_kib_day: u64 = 90_596_081_664; // over 86,400s -> "1023.99 KiB/s" (13 chars)
        let half_gib_1023_99: u64 = gib_1023_99 / 2; // over 43,200s -> estimated "1023.99 GiB" (11 chars)
        let cycle_fill: u64 = gib_1023_99 - rate_1023_99_kib_day - half_gib_1023_99;

        let make_cursor = |wall_time: &str| EntityCursor {
            boot_id: "b1".to_string(),
            generation_id: 1,
            boot_time_ns: 100,
            wall_time: wall_time.to_string(),
            rx_bytes: 0,
            tx_bytes: 0,
            missing: false,
        };

        let is_summary_row = |line: &str| {
            let trimmed = line.trim_start();
            line.starts_with("  ")
                && (trimmed.starts_with("rx")
                    || trimmed.starts_with("yesterday:")
                    || trimmed.starts_with("today:")
                    || trimmed.starts_with("prev cycle:")
                    || trimmed.starts_with("cycle:")
                    || trimmed.starts_with("all-time:")
                    || trimmed.starts_with("2026-"))
        };

        let assert_compact_aligned = |table: &str, expected_row_len: usize| {
            for line in table.lines() {
                assert!(
                    line.len() <= 80,
                    "status line exceeded 80 cols ({} chars): {line:?}\n{table}",
                    line.len()
                );
            }
            let summary_rows: Vec<&str> =
                table.lines().filter(|line| is_summary_row(line)).collect();
            assert!(!summary_rows.is_empty(), "{table}");
            // Expected separator offsets for [11, 11, 11, 13, 11] with 2-space separator:
            // prefix = 2 + label_width + 1; sep_i starts right after each column.
            let label_width = expected_row_len - 11 - 57;
            let sep_offsets = [
                2 + label_width + 1 + 11,
                2 + label_width + 1 + 11 + 2 + 11,
                2 + label_width + 1 + 11 + 2 + 11 + 2 + 11,
                2 + label_width + 1 + 11 + 2 + 11 + 2 + 11 + 2 + 13,
            ];
            for row in &summary_rows {
                assert_eq!(row.len(), expected_row_len, "row={row:?}\n{table}");
                assert!(!row.contains(" / "), "row={row:?}\n{table}");
                for &offset in &sep_offsets {
                    assert_eq!(&row[offset..offset + 2], "  ", "row={row:?}\n{table}");
                }
            }
        };

        // 1. Default calendar-month cycle (label_width = 10 from "yesterday:") -> 78 cols.
        let dir_default = temp_dir("status-80col-default");
        let cfg_default = test_config(&dir_default, "UTC");
        let store_default = LedgerStore::new(&dir_default);
        let lock = store_default.lock_exclusive().unwrap();

        let d_prev = Date::constant(2026, 11, 20);
        let d_cur_early = Date::constant(2026, 12, 1);
        let d_yest = Date::constant(2026, 12, 15);
        let d_today = Date::constant(2026, 12, 16);

        let mut b_prev = DayBucket::new(d_prev);
        b_prev.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(gib_1023_99, gib_1023_99),
        );
        let mut b_early = DayBucket::new(d_cur_early);
        b_early.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(cycle_fill, 0),
        );
        let mut b_yest = DayBucket::new(d_yest);
        b_yest.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(rate_1023_99_kib_day / 2, rate_1023_99_kib_day / 2),
        );
        let mut b_today = DayBucket::new(d_today);
        b_today.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(0, half_gib_1023_99),
        );

        let now_str = "2026-12-16T12:00:00Z";
        let mut state_default = CurrentState::empty();
        state_default.seq = 1;
        state_default.updated_at = Some(now_str.to_string());
        state_default.active_day = Some(b_today);
        state_default
            .cursors
            .interfaces
            .insert("eth0".to_string(), make_cursor(now_str));
        store_default
            .commit(
                &lock,
                &BTreeMap::from([(d_prev, b_prev), (d_cur_early, b_early), (d_yest, b_yest)]),
                &state_default,
            )
            .unwrap();
        drop(lock);

        let now: Timestamp = now_str.parse().unwrap();
        let default_table = build_status(&cfg_default, None, now, &store_default)
            .unwrap()
            .render_table(&cfg_default.timezone());
        assert!(default_table.contains("1023.99 GiB"), "{default_table}");
        assert!(default_table.contains("1023.99 KiB/s"), "{default_table}");
        assert_compact_aligned(&default_table, 78);
        let _ = fs::remove_dir_all(&dir_default);

        // 2. Custom cycle (reset_day = 15, label_width = 11 from "prev cycle:") + status --all
        //    with mixed high-traffic eth0 and low-traffic wg0 -> 79 cols and unified alignment.
        let dir_custom = temp_dir("status-80col-custom-all");
        let cfg_custom = Config::from_toml_str(&format!(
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
            reset_day = 15
            "#,
            dir_custom.display()
        ))
        .unwrap();
        let store_custom = LedgerStore::new(&dir_custom);
        let lock = store_custom.lock_exclusive().unwrap();

        let d_cycle_prev = Date::constant(2026, 11, 20);
        let d_cycle_early = Date::constant(2026, 12, 15);
        let d_cycle_yest = Date::constant(2026, 12, 16);
        let d_cycle_today = Date::constant(2026, 12, 17);

        let mut c_prev = DayBucket::new(d_cycle_prev);
        c_prev.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(gib_1023_99, gib_1023_99),
        );
        let mut c_early = DayBucket::new(d_cycle_early);
        c_early.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(cycle_fill, 0),
        );
        let mut c_yest = DayBucket::new(d_cycle_yest);
        c_yest.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(rate_1023_99_kib_day / 2, rate_1023_99_kib_day / 2),
        );
        c_yest.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(86_400 * 64, 86_400 * 64),
        );
        let mut c_today = DayBucket::new(d_cycle_today);
        c_today.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(0, half_gib_1023_99),
        );
        c_today.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(1_024, 2_048),
        );

        let custom_now_str = "2026-12-17T12:00:00Z";
        let mut state_custom = CurrentState::empty();
        state_custom.seq = 1;
        state_custom.updated_at = Some(custom_now_str.to_string());
        state_custom.active_day = Some(c_today);
        state_custom
            .cursors
            .interfaces
            .insert("eth0".to_string(), make_cursor(custom_now_str));
        state_custom
            .cursors
            .interfaces
            .insert("wg0".to_string(), make_cursor(custom_now_str));
        store_custom
            .commit(
                &lock,
                &BTreeMap::from([
                    (d_cycle_prev, c_prev),
                    (d_cycle_early, c_early),
                    (d_cycle_yest, c_yest),
                ]),
                &state_custom,
            )
            .unwrap();
        drop(lock);

        let custom_now: Timestamp = custom_now_str.parse().unwrap();
        let custom_single = build_status(&cfg_custom, None, custom_now, &store_custom)
            .unwrap()
            .render_table(&cfg_custom.timezone());
        assert!(custom_single.contains("prev cycle:"), "{custom_single}");
        assert!(custom_single.contains("1023.99 GiB"), "{custom_single}");
        assert!(custom_single.contains("1023.99 KiB/s"), "{custom_single}");
        assert_compact_aligned(&custom_single, 79);

        let custom_all = build_all_status(&cfg_custom, custom_now, &store_custom)
            .unwrap()
            .render_table(&cfg_custom.timezone());
        assert!(custom_all.contains("eth0 [primary]"), "{custom_all}");
        assert!(custom_all.contains("wg0 (UTC,"), "{custom_all}");
        assert_compact_aligned(&custom_all, 79);

        // Regular low-traffic single interface keeps the default " / " separator.
        let wg0_single = build_status(&cfg_custom, Some("wg0"), custom_now, &store_custom)
            .unwrap()
            .render_table(&cfg_custom.timezone());
        let wg0_rows: Vec<&str> = wg0_single
            .lines()
            .filter(|line| is_summary_row(line))
            .collect();
        assert!(!wg0_rows.is_empty(), "{wg0_single}");
        let expected_slashes = slash_separator_positions(wg0_rows[0]);
        assert_eq!(expected_slashes.len(), 4, "{wg0_single}");
        for row in &wg0_rows {
            assert!(row.len() <= 80, "{wg0_single}");
            assert_eq!(
                slash_separator_positions(row),
                expected_slashes,
                "{wg0_single}"
            );
        }

        let _ = fs::remove_dir_all(&dir_custom);
    }
}

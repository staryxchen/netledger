//! Unprivileged live throughput monitoring for `netledger live`.
//!
//! Polls kernel interface counters directly via [`CounterSource`] and [`Clock`]
//! without acquiring `netledger.lock` or touching ledger files.

use std::fmt::{self, Write as _};
use std::io::{self, Write};
use std::time::{Duration, Instant};

use jiff::Timestamp;
use jiff::tz::TimeZone;
use serde::Serialize;

use crate::clock::{Clock, ClockSnapshot};
use crate::config::{split_merged_interfaces, validate_interface_name};
use crate::sampler::{
    CounterDelta, MAX_WRAP_RATE_PACKETS_PER_SEC, compute_u64_delta, compute_u64_delta_with_max_rate,
};
use crate::signal_fd::{
    POLLERR, POLLHUP, POLLIN, POLLNVAL, PollFd, SIGINT, SIGTERM, SignalFdHandle, poll_fds,
};
use crate::source::{CounterSource, EntityKey, RawCounterSample};
use crate::units::{format_bytes, format_rate_per_sec};

pub const LIVE_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_LIVE_INTERVAL_SECS: u32 = 1;
pub const MAX_LIVE_INTERVAL_SECS: u32 = 60;
pub const MAX_LIVE_DURATION_SECS: u32 = 86_400;
pub const DEFAULT_TTY_WIDTH: usize = 80;

const MIN_RATE_COL_WIDTH: usize = 12;
const MIN_SECONDARY_COL_WIDTH: usize = 10;

const SHUTDOWN_SIGNALS: [i32; 2] = [SIGTERM, SIGINT];

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum LiveMode {
    #[default]
    Rate,
    Transfer,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveOptions {
    pub interface: String,
    pub interfaces: Vec<String>,
    pub interval_secs: u32,
    pub duration_secs: Option<u32>,
    pub mode: LiveMode,
    pub json: bool,
    pub interactive_tty: bool,
    /// Fixed or fallback terminal width in columns used for interactive TTY truncation.
    ///
    /// Used as a fallback by [`run_live_with_tty_width`] when its `query_tty_width` callback
    /// returns `None` (before falling back to [`DEFAULT_TTY_WIDTH`]).
    pub tty_width: Option<usize>,
    pub timezone: TimeZone,
}

impl LiveOptions {
    fn resolved_interfaces(&self) -> Vec<String> {
        if self.interfaces.is_empty() {
            vec![self.interface.clone()]
        } else {
            self.interfaces.clone()
        }
    }
}

/// Parses an ad-hoc `-i/--interface` specification for `live`, supporting both
/// single interface names (`eth0`) and `+`-merged interfaces (`eth0+wg0`).
pub fn parse_live_interfaces(raw: &str) -> Result<(String, Vec<String>), LiveError> {
    if !raw.contains('+') {
        validate_interface_name(raw).map_err(|err| LiveError::new(err.to_string()))?;
        return Ok((raw.to_string(), vec![raw.to_string()]));
    }

    let parts = split_merged_interfaces(raw).map_err(LiveError::new)?;
    let mut interfaces = Vec::with_capacity(parts.len());
    for part in parts {
        validate_interface_name(part).map_err(|err| LiveError::new(err.to_string()))?;
        interfaces.push(part.to_string());
    }

    Ok((raw.to_string(), interfaces))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveError {
    pub message: String,
}

impl LiveError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for LiveError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for LiveError {}

/// Interruptible sleep abstraction used by [`run_live_with_tty_width`].
///
/// Production code uses [`LinuxLiveSleeper`] backed by Linux `signalfd` and `poll(2)`.
/// Tests inject a deterministic mock sleeper that advances clock and counters without real sleeps.
pub trait LiveSleeper {
    /// Sleeps for up to `duration`.
    ///
    /// Returns `Ok(true)` if interrupted by `SIGINT` or `SIGTERM`, or `Ok(false)` when
    /// the wait completed normally.
    fn sleep_or_signal(&mut self, duration: Duration) -> Result<bool, String>;
}

/// Pure-Rust Linux `signalfd` sleeper handling `SIGINT` and `SIGTERM` cleanly.
pub struct LinuxLiveSleeper {
    handle: SignalFdHandle,
}

impl LinuxLiveSleeper {
    pub fn install() -> Result<Self, String> {
        let handle = SignalFdHandle::install_restoring(&SHUTDOWN_SIGNALS)?;
        Ok(Self { handle })
    }
}

impl LiveSleeper for LinuxLiveSleeper {
    fn sleep_or_signal(&mut self, duration: Duration) -> Result<bool, String> {
        let deadline = Instant::now() + duration;
        loop {
            let now = Instant::now();
            let timeout_ms = if now >= deadline {
                0
            } else {
                let rem = deadline.saturating_duration_since(now);
                let ms = rem.as_millis();
                if ms == 0 {
                    1
                } else {
                    i32::try_from(ms).unwrap_or(i32::MAX)
                }
            };

            let mut pollfd = [PollFd {
                fd: self.handle.raw_fd(),
                events: POLLIN,
                revents: 0,
            }];
            poll_fds(&mut pollfd, timeout_ms)?;
            if pollfd[0].revents & (POLLERR | POLLHUP | POLLNVAL) != 0 {
                return Err(format!(
                    "poll returned error revents on signalfd: {:#x}",
                    pollfd[0].revents
                ));
            }
            if pollfd[0].revents & POLLIN != 0 {
                self.handle.drain();
                return Ok(true);
            }
            if Instant::now() >= deadline {
                return Ok(false);
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LiveCursor {
    boot_id: String,
    boot_time_ns: u64,
    generation_id: u64,
    rx_bytes: u64,
    tx_bytes: u64,
    rx_packets: u64,
    tx_packets: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum LiveSampleStatus {
    Ok,
    Waiting,
    Reset,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LiveSampleRecord {
    pub schema_version: u32,
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub timestamp: String,
    pub interface: String,
    pub interval_secs: f64,
    pub status: LiveSampleStatus,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub total_bytes: u64,
    pub rx_bytes_per_sec: f64,
    pub tx_bytes_per_sec: f64,
    pub total_bytes_per_sec: f64,
    pub rx_packets: u64,
    pub tx_packets: u64,
    pub total_packets: u64,
    pub rx_packets_per_sec: f64,
    pub tx_packets_per_sec: f64,
    pub total_packets_per_sec: f64,
    pub session_rx_bytes: u64,
    pub session_tx_bytes: u64,
    pub session_total_bytes: u64,
    pub session_rx_packets: u64,
    pub session_tx_packets: u64,
    pub session_total_packets: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct DirectionSummary {
    pub min_bytes_per_sec: f64,
    pub avg_bytes_per_sec: f64,
    pub max_bytes_per_sec: f64,
    pub total_bytes: u64,
    pub min_packets_per_sec: f64,
    pub avg_packets_per_sec: f64,
    pub max_packets_per_sec: f64,
    pub total_packets: u64,
}

fn is_zero(value: &u64) -> bool {
    *value == 0
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LiveSummaryRecord {
    pub schema_version: u32,
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub timestamp: String,
    pub interface: String,
    pub samples: u64,
    #[serde(skip_serializing_if = "is_zero")]
    pub partial_samples: u64,
    pub elapsed_secs: f64,
    pub rx: DirectionSummary,
    pub tx: DirectionSummary,
    pub total: DirectionSummary,
}

#[derive(Debug, Default)]
struct RateAccumulator {
    min_rate: Option<f64>,
    max_rate: Option<f64>,
    total_bytes: u64,
    min_packet_rate: Option<f64>,
    max_packet_rate: Option<f64>,
    total_packets: u64,
}

impl RateAccumulator {
    fn record(&mut self, bytes: u64, rate: f64, packets: u64, packet_rate: f64) {
        self.total_bytes = self.total_bytes.saturating_add(bytes);
        self.min_rate = Some(match self.min_rate {
            Some(prev) => prev.min(rate),
            None => rate,
        });
        self.max_rate = Some(match self.max_rate {
            Some(prev) => prev.max(rate),
            None => rate,
        });
        self.total_packets = self.total_packets.saturating_add(packets);
        self.min_packet_rate = Some(match self.min_packet_rate {
            Some(prev) => prev.min(packet_rate),
            None => packet_rate,
        });
        self.max_packet_rate = Some(match self.max_packet_rate {
            Some(prev) => prev.max(packet_rate),
            None => packet_rate,
        });
    }

    fn finish(&self, elapsed_secs: f64) -> DirectionSummary {
        let (avg_bytes, avg_packets) = if elapsed_secs > 0.0 {
            (
                self.total_bytes as f64 / elapsed_secs,
                self.total_packets as f64 / elapsed_secs,
            )
        } else {
            (0.0, 0.0)
        };
        DirectionSummary {
            min_bytes_per_sec: self.min_rate.unwrap_or(0.0),
            avg_bytes_per_sec: avg_bytes,
            max_bytes_per_sec: self.max_rate.unwrap_or(0.0),
            total_bytes: self.total_bytes,
            min_packets_per_sec: self.min_packet_rate.unwrap_or(0.0),
            avg_packets_per_sec: avg_packets,
            max_packets_per_sec: self.max_packet_rate.unwrap_or(0.0),
            total_packets: self.total_packets,
        }
    }
}

#[derive(Debug)]
struct MemberTracker {
    name: String,
    baseline: Option<LiveCursor>,
}

enum MemberTickOutcome {
    Ok {
        rx_bytes: u64,
        tx_bytes: u64,
        rx_packets: u64,
        tx_packets: u64,
        interval_secs: f64,
    },
    Waiting,
    Reset(String),
}

/// Stateful per-interface (or `+`-merged multi-interface) live rate tracker.
#[derive(Debug)]
pub struct LiveTracker {
    interface: String,
    members: Vec<MemberTracker>,
    last_boot_time_ns: Option<u64>,
    samples: u64,
    partial_samples: u64,
    elapsed_secs: f64,
    rx: RateAccumulator,
    tx: RateAccumulator,
    total: RateAccumulator,
}

impl LiveTracker {
    pub fn new_multi(label: String, interfaces: Vec<String>) -> Self {
        let members = if interfaces.is_empty() {
            vec![MemberTracker {
                name: label.clone(),
                baseline: None,
            }]
        } else {
            interfaces
                .into_iter()
                .map(|name| MemberTracker {
                    name,
                    baseline: None,
                })
                .collect()
        };
        Self {
            interface: label,
            members,
            last_boot_time_ns: None,
            samples: 0,
            partial_samples: 0,
            elapsed_secs: 0.0,
            rx: RateAccumulator::default(),
            tx: RateAccumulator::default(),
            total: RateAccumulator::default(),
        }
    }

    /// Establishes the initial counter baseline before the first interval wait.
    pub fn seed(&mut self, snap: &ClockSnapshot, raw: &[RawCounterSample]) {
        self.last_boot_time_ns = Some(snap.boot_time_ns);
        for member in &mut self.members {
            member.baseline = find_interface_sample(raw, &member.name).map(|sample| LiveCursor {
                boot_id: snap.boot_id.clone(),
                boot_time_ns: snap.boot_time_ns,
                generation_id: sample.generation_id,
                rx_bytes: sample.rx_bytes,
                tx_bytes: sample.tx_bytes,
                rx_packets: sample.rx_packets,
                tx_packets: sample.tx_packets,
            });
        }
    }

    /// Returns `true` if at least one tracked interface has an established counter baseline.
    #[cfg(test)]
    fn has_baseline(&self) -> bool {
        self.members.iter().any(|member| member.baseline.is_some())
    }

    /// Returns an immediate `waiting` status record when any target interface was missing at `seed`.
    pub fn initial_waiting_record(&self, snap: &ClockSnapshot) -> Option<LiveSampleRecord> {
        let missing: Vec<&str> = self
            .members
            .iter()
            .filter(|m| m.baseline.is_none())
            .map(|m| m.name.as_str())
            .collect();
        if missing.is_empty() {
            return None;
        }
        Some(self.status_record(
            snap.wall_time,
            0.0,
            LiveSampleStatus::Waiting,
            format_missing_note(&missing),
        ))
    }

    /// Processes one polling tick and returns the resulting sample record.
    pub fn observe(
        &mut self,
        snap: &ClockSnapshot,
        raw: &[RawCounterSample],
        fallback_interval_secs: f64,
    ) -> LiveSampleRecord {
        let tick_elapsed_secs = self
            .last_boot_time_ns
            .and_then(|prev_ns| snap.boot_time_ns.checked_sub(prev_ns))
            .filter(|&dt| dt > 0)
            .map(|dt| dt as f64 / 1_000_000_000.0)
            .unwrap_or(fallback_interval_secs);
        self.last_boot_time_ns = Some(snap.boot_time_ns);

        let multi = self.members.len() > 1;
        let mut ok_count = 0usize;
        let mut rx_bytes_sum = 0u64;
        let mut tx_bytes_sum = 0u64;
        let mut rx_packets_sum = 0u64;
        let mut tx_packets_sum = 0u64;
        let mut sample_interval_secs: Option<f64> = None;
        let mut missing_names: Vec<String> = Vec::new();
        let mut reset_notes: Vec<String> = Vec::new();

        for member in &mut self.members {
            match observe_member(member, snap, raw) {
                MemberTickOutcome::Ok {
                    rx_bytes,
                    tx_bytes,
                    rx_packets,
                    tx_packets,
                    interval_secs,
                } => {
                    ok_count += 1;
                    rx_bytes_sum = rx_bytes_sum.saturating_add(rx_bytes);
                    tx_bytes_sum = tx_bytes_sum.saturating_add(tx_bytes);
                    rx_packets_sum = rx_packets_sum.saturating_add(rx_packets);
                    tx_packets_sum = tx_packets_sum.saturating_add(tx_packets);
                    if sample_interval_secs.is_none() {
                        sample_interval_secs = Some(interval_secs);
                    }
                }
                MemberTickOutcome::Waiting => {
                    missing_names.push(member.name.clone());
                }
                MemberTickOutcome::Reset(reason) => {
                    if multi {
                        reset_notes.push(format!("{}: {reason}", member.name));
                    } else {
                        reset_notes.push(reason);
                    }
                }
            }
        }

        if ok_count > 0 {
            let interval_secs = sample_interval_secs.unwrap_or(tick_elapsed_secs);
            let total_bytes = rx_bytes_sum.saturating_add(tx_bytes_sum);
            let rx_rate = rx_bytes_sum as f64 / interval_secs;
            let tx_rate = tx_bytes_sum as f64 / interval_secs;
            let total_rate = total_bytes as f64 / interval_secs;
            let total_packets = rx_packets_sum.saturating_add(tx_packets_sum);
            let rx_pkt_rate = rx_packets_sum as f64 / interval_secs;
            let tx_pkt_rate = tx_packets_sum as f64 / interval_secs;
            let total_pkt_rate = total_packets as f64 / interval_secs;

            self.samples = self.samples.saturating_add(1);
            self.elapsed_secs += interval_secs;
            self.rx
                .record(rx_bytes_sum, rx_rate, rx_packets_sum, rx_pkt_rate);
            self.tx
                .record(tx_bytes_sum, tx_rate, tx_packets_sum, tx_pkt_rate);
            self.total
                .record(total_bytes, total_rate, total_packets, total_pkt_rate);

            let note = combine_partial_notes(&missing_names, &reset_notes);
            if note.is_some() {
                self.partial_samples = self.partial_samples.saturating_add(1);
            }
            return LiveSampleRecord {
                schema_version: LIVE_SCHEMA_VERSION,
                kind: "sample",
                timestamp: snap.wall_time.to_string(),
                interface: self.interface.clone(),
                interval_secs,
                status: LiveSampleStatus::Ok,
                rx_bytes: rx_bytes_sum,
                tx_bytes: tx_bytes_sum,
                total_bytes,
                rx_bytes_per_sec: rx_rate,
                tx_bytes_per_sec: tx_rate,
                total_bytes_per_sec: total_rate,
                rx_packets: rx_packets_sum,
                tx_packets: tx_packets_sum,
                total_packets,
                rx_packets_per_sec: rx_pkt_rate,
                tx_packets_per_sec: tx_pkt_rate,
                total_packets_per_sec: total_pkt_rate,
                session_rx_bytes: self.rx.total_bytes,
                session_tx_bytes: self.tx.total_bytes,
                session_total_bytes: self.total.total_bytes,
                session_rx_packets: self.rx.total_packets,
                session_tx_packets: self.tx.total_packets,
                session_total_packets: self.total.total_packets,
                note,
            };
        }

        if !reset_notes.is_empty() {
            let note = combine_partial_notes(&missing_names, &reset_notes)
                .unwrap_or_else(|| "counter baseline re-established".to_string());
            return self.status_record(
                snap.wall_time,
                tick_elapsed_secs,
                LiveSampleStatus::Reset,
                note,
            );
        }

        let missing_refs: Vec<&str> = missing_names.iter().map(String::as_str).collect();
        self.status_record(
            snap.wall_time,
            tick_elapsed_secs,
            LiveSampleStatus::Waiting,
            format_missing_note(&missing_refs),
        )
    }

    pub fn summary(&self, timestamp: Timestamp) -> LiveSummaryRecord {
        LiveSummaryRecord {
            schema_version: LIVE_SCHEMA_VERSION,
            kind: "summary",
            timestamp: timestamp.to_string(),
            interface: self.interface.clone(),
            samples: self.samples,
            partial_samples: self.partial_samples,
            elapsed_secs: self.elapsed_secs,
            rx: self.rx.finish(self.elapsed_secs),
            tx: self.tx.finish(self.elapsed_secs),
            total: self.total.finish(self.elapsed_secs),
        }
    }

    fn status_record(
        &self,
        wall_time: Timestamp,
        interval_secs: f64,
        status: LiveSampleStatus,
        note: impl Into<String>,
    ) -> LiveSampleRecord {
        LiveSampleRecord {
            schema_version: LIVE_SCHEMA_VERSION,
            kind: "sample",
            timestamp: wall_time.to_string(),
            interface: self.interface.clone(),
            interval_secs,
            status,
            rx_bytes: 0,
            tx_bytes: 0,
            total_bytes: 0,
            rx_bytes_per_sec: 0.0,
            tx_bytes_per_sec: 0.0,
            total_bytes_per_sec: 0.0,
            rx_packets: 0,
            tx_packets: 0,
            total_packets: 0,
            rx_packets_per_sec: 0.0,
            tx_packets_per_sec: 0.0,
            total_packets_per_sec: 0.0,
            session_rx_bytes: self.rx.total_bytes,
            session_tx_bytes: self.tx.total_bytes,
            session_total_bytes: self.total.total_bytes,
            session_rx_packets: self.rx.total_packets,
            session_tx_packets: self.tx.total_packets,
            session_total_packets: self.total.total_packets,
            note: Some(note.into()),
        }
    }
}

fn observe_member(
    member: &mut MemberTracker,
    snap: &ClockSnapshot,
    raw: &[RawCounterSample],
) -> MemberTickOutcome {
    let Some(sample) = find_interface_sample(raw, &member.name) else {
        member.baseline = None;
        return MemberTickOutcome::Waiting;
    };

    let next_cursor = LiveCursor {
        boot_id: snap.boot_id.clone(),
        boot_time_ns: snap.boot_time_ns,
        generation_id: sample.generation_id,
        rx_bytes: sample.rx_bytes,
        tx_bytes: sample.tx_bytes,
        rx_packets: sample.rx_packets,
        tx_packets: sample.tx_packets,
    };

    let Some(prev) = member.baseline.take() else {
        member.baseline = Some(next_cursor);
        return MemberTickOutcome::Reset(
            "interface reappeared; baseline re-established".to_string(),
        );
    };

    if snap.boot_id != prev.boot_id || snap.boot_time_ns <= prev.boot_time_ns {
        member.baseline = Some(next_cursor);
        return MemberTickOutcome::Reset("clock reset; baseline re-established".to_string());
    }

    let boot_dt_ns = snap.boot_time_ns - prev.boot_time_ns;
    let interval_secs = boot_dt_ns as f64 / 1_000_000_000.0;

    if sample.generation_id != prev.generation_id {
        member.baseline = Some(next_cursor);
        return MemberTickOutcome::Reset(format!(
            "ifindex changed ({} -> {}); baseline re-established",
            prev.generation_id, sample.generation_id
        ));
    }

    let rx_delta = compute_u64_delta(prev.rx_bytes, sample.rx_bytes, boot_dt_ns);
    let tx_delta = compute_u64_delta(prev.tx_bytes, sample.tx_bytes, boot_dt_ns);
    let rx_pkt_delta = compute_u64_delta_with_max_rate(
        prev.rx_packets,
        sample.rx_packets,
        boot_dt_ns,
        MAX_WRAP_RATE_PACKETS_PER_SEC,
    );
    let tx_pkt_delta = compute_u64_delta_with_max_rate(
        prev.tx_packets,
        sample.tx_packets,
        boot_dt_ns,
        MAX_WRAP_RATE_PACKETS_PER_SEC,
    );
    member.baseline = Some(next_cursor);

    if matches!(rx_delta, CounterDelta::Reset(_))
        || matches!(tx_delta, CounterDelta::Reset(_))
        || matches!(rx_pkt_delta, CounterDelta::Reset(_))
        || matches!(tx_pkt_delta, CounterDelta::Reset(_))
    {
        return MemberTickOutcome::Reset(
            "counter reset detected; baseline re-established".to_string(),
        );
    }

    MemberTickOutcome::Ok {
        rx_bytes: rx_delta.bytes(),
        tx_bytes: tx_delta.bytes(),
        rx_packets: rx_pkt_delta.count(),
        tx_packets: tx_pkt_delta.count(),
        interval_secs,
    }
}

fn format_missing_note(missing: &[&str]) -> String {
    match missing {
        [single] => format!("interface '{single}' is not present"),
        many => format!("interfaces '{}' are not present", many.join(", ")),
    }
}

fn combine_partial_notes(missing: &[String], resets: &[String]) -> Option<String> {
    let mut parts: Vec<String> = Vec::new();
    if !resets.is_empty() {
        parts.extend(resets.iter().cloned());
    }
    if !missing.is_empty() {
        let refs: Vec<&str> = missing.iter().map(String::as_str).collect();
        parts.push(format_missing_note(&refs));
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("; "))
    }
}

fn find_interface_sample<'a>(
    samples: &'a [RawCounterSample],
    interface: &str,
) -> Option<&'a RawCounterSample> {
    samples.iter().find(|sample| match &sample.entity {
        EntityKey::Interface(name) => name == interface,
        EntityKey::Service(_) => false,
    })
}

pub fn render_header(options: &LiveOptions) -> String {
    match options.duration_secs {
        Some(duration) => format!(
            "Monitoring {} (interval {}s, duration {}s)\n",
            options.interface, options.interval_secs, duration
        ),
        None => format!(
            "Monitoring {} (interval {}s, press Ctrl+C to stop)\n",
            options.interface, options.interval_secs
        ),
    }
}

fn format_local_second(rfc3339: &str, tz: &TimeZone) -> String {
    match rfc3339.parse::<Timestamp>() {
        Ok(ts) => {
            let z = ts.to_zoned_datetime(tz.clone());
            format!(
                "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
                z.year(),
                z.month(),
                z.day(),
                z.hour(),
                z.minute(),
                z.second()
            )
        }
        Err(_) => rfc3339.to_string(),
    }
}

fn format_packets_per_sec(packets_per_sec: f64) -> String {
    if !packets_per_sec.is_finite() || packets_per_sec <= 0.0 {
        return "0 p/s".to_string();
    }
    format!("{packets_per_sec:.0} p/s")
}

fn format_rate_line(record: &LiveSampleRecord, mode: LiveMode) -> String {
    let (rx_secondary, tx_secondary) = match mode {
        LiveMode::Rate => (
            format_packets_per_sec(record.rx_packets_per_sec),
            format_packets_per_sec(record.tx_packets_per_sec),
        ),
        LiveMode::Transfer => (
            format_bytes(record.session_rx_bytes),
            format_bytes(record.session_tx_bytes),
        ),
    };
    format!(
        "  rx: {:>rate_w$} ({:>sec_w$})  |  tx: {:>rate_w$} ({:>sec_w$})",
        format_rate_per_sec(record.rx_bytes_per_sec),
        rx_secondary,
        format_rate_per_sec(record.tx_bytes_per_sec),
        tx_secondary,
        rate_w = MIN_RATE_COL_WIDTH,
        sec_w = MIN_SECONDARY_COL_WIDTH,
    )
}

fn effective_tty_line_width(tty_width: Option<usize>) -> usize {
    let cols = tty_width.filter(|&w| w > 0).unwrap_or(DEFAULT_TTY_WIDTH);
    if cols > 1 { cols.saturating_sub(1) } else { 1 }
}

fn truncate_with_ellipsis(text: &str, max_chars: usize) -> String {
    if text.chars().count() <= max_chars {
        return text.to_string();
    }
    if max_chars <= 3 {
        return text.chars().take(max_chars).collect();
    }
    let mut out: String = text.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

fn render_sample_line_for_tty(
    record: &LiveSampleRecord,
    mode: LiveMode,
    max_width: usize,
) -> String {
    match record.status {
        LiveSampleStatus::Ok => {
            let base = format_rate_line(record, mode);
            let Some(note) = record.note.as_deref().filter(|s| !s.is_empty()) else {
                return truncate_with_ellipsis(&base, max_width);
            };

            let base_len = base.chars().count();
            let note_len = note.chars().count();
            const PARTIAL_PREFIX: &str = "  [partial: ";
            const PARTIAL_SUFFIX: &str = "]";
            const PARTIAL_TRUNCATED_SUFFIX: &str = "...]";
            const PARTIAL_COMPACT: &str = "  [partial]";

            if base_len + PARTIAL_PREFIX.len() + note_len + PARTIAL_SUFFIX.len() <= max_width {
                return format!("{base}{PARTIAL_PREFIX}{note}{PARTIAL_SUFFIX}");
            }

            let truncated_overhead =
                base_len + PARTIAL_PREFIX.len() + PARTIAL_TRUNCATED_SUFFIX.len();
            if max_width > truncated_overhead {
                let avail_note_chars = max_width - truncated_overhead;
                let prefix: String = note.chars().take(avail_note_chars).collect();
                return format!("{base}{PARTIAL_PREFIX}{prefix}{PARTIAL_TRUNCATED_SUFFIX}");
            }

            let compact = format!("{base}{PARTIAL_COMPACT}");
            if base_len + PARTIAL_COMPACT.len() <= max_width {
                compact
            } else {
                truncate_with_ellipsis(&compact, max_width)
            }
        }
        LiveSampleStatus::Waiting | LiveSampleStatus::Reset => {
            let full = render_sample_line_for_mode(record, mode);
            truncate_with_ellipsis(&full, max_width)
        }
    }
}

pub fn render_sample_line_for_mode(record: &LiveSampleRecord, mode: LiveMode) -> String {
    match record.status {
        LiveSampleStatus::Ok => {
            let mut line = format_rate_line(record, mode);
            if let Some(note) = record.note.as_deref().filter(|s| !s.is_empty()) {
                let _ = write!(line, "  [partial: {note}]");
            }
            line
        }
        LiveSampleStatus::Waiting => format!(
            "  waiting: {}",
            record.note.as_deref().unwrap_or("interface is not present")
        ),
        LiveSampleStatus::Reset => format!(
            "  reset: {}",
            record
                .note
                .as_deref()
                .unwrap_or("counter baseline re-established")
        ),
    }
}

pub fn render_sample_output_for_mode(
    record: &LiveSampleRecord,
    mode: LiveMode,
    interactive_tty: bool,
    tty_width: Option<usize>,
    tz: &TimeZone,
) -> String {
    if interactive_tty {
        let max_width = effective_tty_line_width(tty_width);
        let body = render_sample_line_for_tty(record, mode, max_width);
        format!("\r\x1b[2K{body}")
    } else {
        let body = render_sample_line_for_mode(record, mode);
        format!("{}{body}\n", format_local_second(&record.timestamp, tz))
    }
}

pub fn render_summary_text(summary: &LiveSummaryRecord) -> String {
    if summary.samples == 0 {
        return format!(
            "\n{} summary (0 samples):\n  no valid samples collected\n",
            summary.interface
        );
    }

    let rows = [
        (
            "min:",
            format_rate_per_sec(summary.rx.min_bytes_per_sec),
            format_rate_per_sec(summary.tx.min_bytes_per_sec),
            format_rate_per_sec(summary.total.min_bytes_per_sec),
        ),
        (
            "avg:",
            format_rate_per_sec(summary.rx.avg_bytes_per_sec),
            format_rate_per_sec(summary.tx.avg_bytes_per_sec),
            format_rate_per_sec(summary.total.avg_bytes_per_sec),
        ),
        (
            "max:",
            format_rate_per_sec(summary.rx.max_bytes_per_sec),
            format_rate_per_sec(summary.tx.max_bytes_per_sec),
            format_rate_per_sec(summary.total.max_bytes_per_sec),
        ),
        (
            "total:",
            format_bytes(summary.rx.total_bytes),
            format_bytes(summary.tx.total_bytes),
            format_bytes(summary.total.total_bytes),
        ),
        (
            "pkt min:",
            format_packets_per_sec(summary.rx.min_packets_per_sec),
            format_packets_per_sec(summary.tx.min_packets_per_sec),
            format_packets_per_sec(summary.total.min_packets_per_sec),
        ),
        (
            "pkt avg:",
            format_packets_per_sec(summary.rx.avg_packets_per_sec),
            format_packets_per_sec(summary.tx.avg_packets_per_sec),
            format_packets_per_sec(summary.total.avg_packets_per_sec),
        ),
        (
            "pkt max:",
            format_packets_per_sec(summary.rx.max_packets_per_sec),
            format_packets_per_sec(summary.tx.max_packets_per_sec),
            format_packets_per_sec(summary.total.max_packets_per_sec),
        ),
        (
            "packets:",
            summary.rx.total_packets.to_string(),
            summary.tx.total_packets.to_string(),
            summary.total.total_packets.to_string(),
        ),
    ];

    let col_width = rows
        .iter()
        .flat_map(|(_, rx, tx, total)| [rx.len(), tx.len(), total.len()])
        .fold(MIN_RATE_COL_WIDTH, usize::max);

    let mut out = String::new();
    let sample_word = if summary.samples == 1 {
        "sample"
    } else {
        "samples"
    };
    let _ = writeln!(
        out,
        "\n{} summary ({} {sample_word}, {:.2}s):",
        summary.interface, summary.samples, summary.elapsed_secs
    );
    let _ = writeln!(
        out,
        "{:<10} {:>col_width$} / {:>col_width$} / {:>col_width$}",
        "", "rx", "tx", "total"
    );
    for (label, rx, tx, total) in &rows {
        let _ = writeln!(
            out,
            "  {:<8} {:>col_width$} / {:>col_width$} / {:>col_width$}",
            label, rx, tx, total
        );
    }
    if summary.partial_samples > 0 {
        let _ = writeln!(
            out,
            "  note: {} of {} {} had partial interface data",
            summary.partial_samples, summary.samples, sample_word
        );
    }
    out
}

fn write_and_flush<W: Write>(out: &mut W, text: &str) -> Result<bool, LiveError> {
    if let Err(err) = out.write_all(text.as_bytes()).and_then(|()| out.flush()) {
        if err.kind() == io::ErrorKind::BrokenPipe {
            return Ok(false);
        }
        return Err(LiveError::new(format!("failed to write output: {err}")));
    }
    Ok(true)
}

fn emit_live_record<W, F>(
    out: &mut W,
    record: &LiveSampleRecord,
    options: &LiveOptions,
    interactive_tty: bool,
    query_tty_width: &mut F,
    wrote_tty_line: &mut bool,
) -> Result<bool, LiveError>
where
    W: Write,
    F: FnMut() -> Option<usize>,
{
    let line = if options.json {
        let mut json =
            serde_json::to_string(record).expect("LiveSampleRecord serialization never fails");
        json.push('\n');
        json
    } else {
        let tty_width = interactive_tty
            .then(|| query_tty_width().or(options.tty_width))
            .flatten();
        render_sample_output_for_mode(
            record,
            options.mode,
            interactive_tty,
            tty_width,
            &options.timezone,
        )
    };
    if !write_and_flush(out, &line)? {
        return Ok(false);
    }
    if interactive_tty {
        *wrote_tty_line = true;
    }
    Ok(true)
}

/// Runs the live throughput monitor while querying the current terminal width before each
/// interactive TTY frame (including the initial waiting line and each periodic sample).
///
/// When `query_tty_width` returns `None`, this falls back to `options.tty_width` (and then
/// [`DEFAULT_TTY_WIDTH`] if that is also `None`). When `options.json` is enabled or
/// `options.interactive_tty` is `false`, `query_tty_width` is not invoked.
pub fn run_live_with_tty_width<W, F>(
    options: &LiveOptions,
    source: &dyn CounterSource,
    clock: &dyn Clock,
    sleeper: &mut dyn LiveSleeper,
    mut query_tty_width: F,
    out: &mut W,
) -> Result<LiveSummaryRecord, LiveError>
where
    W: Write,
    F: FnMut() -> Option<usize>,
{
    if !(1..=MAX_LIVE_INTERVAL_SECS).contains(&options.interval_secs) {
        return Err(LiveError::new(format!(
            "--interval must be between 1 and {MAX_LIVE_INTERVAL_SECS}"
        )));
    }
    if let Some(duration_secs) = options.duration_secs {
        if !(1..=MAX_LIVE_DURATION_SECS).contains(&duration_secs) {
            return Err(LiveError::new(format!(
                "--duration must be between 1 and {MAX_LIVE_DURATION_SECS}"
            )));
        }
    }

    let mut tracker =
        LiveTracker::new_multi(options.interface.clone(), options.resolved_interfaces());
    let initial_snap = clock
        .now()
        .map_err(|err| LiveError::new(format!("clock error: {err}")))?;
    let initial_raw = source
        .read_counters()
        .map_err(|err| LiveError::new(format!("counter source error: {err}")))?;
    tracker.seed(&initial_snap, &initial_raw);

    let interactive_tty = !options.json && options.interactive_tty;
    let mut wrote_tty_line = false;

    let mut last_wall_time = initial_snap.wall_time;
    if !options.json && !write_and_flush(out, &render_header(options))? {
        return Ok(tracker.summary(last_wall_time));
    }

    if let Some(waiting) = tracker.initial_waiting_record(&initial_snap) {
        if !emit_live_record(
            out,
            &waiting,
            options,
            interactive_tty,
            &mut query_tty_width,
            &mut wrote_tty_line,
        )? {
            return Ok(tracker.summary(last_wall_time));
        }
    }

    let interval_ns = u64::from(options.interval_secs) * 1_000_000_000;
    let mut remaining_ns = options
        .duration_secs
        .map(|secs| u64::from(secs) * 1_000_000_000);

    loop {
        if remaining_ns == Some(0) {
            break;
        }
        let step_ns = match remaining_ns {
            Some(rem) => rem.min(interval_ns),
            None => interval_ns,
        };

        let signaled = sleeper
            .sleep_or_signal(Duration::from_nanos(step_ns))
            .map_err(LiveError::new)?;
        if signaled {
            if let Ok(snap) = clock.now() {
                last_wall_time = snap.wall_time;
            }
            break;
        }

        let snap = clock
            .now()
            .map_err(|err| LiveError::new(format!("clock error: {err}")))?;
        let raw = source
            .read_counters()
            .map_err(|err| LiveError::new(format!("counter source error: {err}")))?;
        last_wall_time = snap.wall_time;

        let fallback_secs = step_ns as f64 / 1_000_000_000.0;
        let record = tracker.observe(&snap, &raw, fallback_secs);
        if !emit_live_record(
            out,
            &record,
            options,
            interactive_tty,
            &mut query_tty_width,
            &mut wrote_tty_line,
        )? {
            return Ok(tracker.summary(last_wall_time));
        }

        if let Some(rem) = remaining_ns.as_mut() {
            *rem = rem.saturating_sub(step_ns);
        }
    }

    let summary = tracker.summary(last_wall_time);
    let summary_text = if options.json {
        let mut json =
            serde_json::to_string(&summary).expect("LiveSummaryRecord serialization never fails");
        json.push('\n');
        json
    } else if wrote_tty_line {
        format!("\n{}", render_summary_text(&summary))
    } else {
        render_summary_text(&summary)
    };
    let _ = write_and_flush(out, &summary_text)?;
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ClockError;
    use crate::source::SourceError;
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::rc::Rc;

    fn render_sample_output(
        record: &LiveSampleRecord,
        interactive_tty: bool,
        tty_width: Option<usize>,
        tz: &TimeZone,
    ) -> String {
        render_sample_output_for_mode(record, LiveMode::Rate, interactive_tty, tty_width, tz)
    }

    fn run_live<W: Write>(
        options: &LiveOptions,
        source: &dyn CounterSource,
        clock: &dyn Clock,
        sleeper: &mut dyn LiveSleeper,
        out: &mut W,
    ) -> Result<LiveSummaryRecord, LiveError> {
        run_live_with_tty_width(options, source, clock, sleeper, || options.tty_width, out)
    }

    struct ScriptedStep {
        snap: ClockSnapshot,
        samples: Vec<RawCounterSample>,
        signal: bool,
    }

    struct ScriptedClock {
        snap: Rc<RefCell<ClockSnapshot>>,
    }

    impl Clock for ScriptedClock {
        fn now(&self) -> Result<ClockSnapshot, ClockError> {
            Ok(self.snap.borrow().clone())
        }
    }

    struct ScriptedSource {
        samples: Rc<RefCell<Vec<RawCounterSample>>>,
    }

    impl CounterSource for ScriptedSource {
        fn read_counters(&self) -> Result<Vec<RawCounterSample>, SourceError> {
            Ok(self.samples.borrow().clone())
        }
    }

    struct ScriptedSleeper {
        clock_snap: Rc<RefCell<ClockSnapshot>>,
        samples: Rc<RefCell<Vec<RawCounterSample>>>,
        steps: VecDeque<ScriptedStep>,
        slept_durations: Vec<Duration>,
    }

    impl LiveSleeper for ScriptedSleeper {
        fn sleep_or_signal(&mut self, duration: Duration) -> Result<bool, String> {
            self.slept_durations.push(duration);
            if let Some(step) = self.steps.pop_front() {
                *self.clock_snap.borrow_mut() = step.snap;
                *self.samples.borrow_mut() = step.samples;
                Ok(step.signal)
            } else {
                Ok(true)
            }
        }
    }

    fn snap(wall: &str, boot_secs: u64) -> ClockSnapshot {
        ClockSnapshot {
            wall_time: wall.parse().unwrap(),
            boot_time_ns: boot_secs * 1_000_000_000,
            boot_id: "boot-1".to_string(),
        }
    }

    fn sample(name: &str, rx: u64, tx: u64, ifindex: u64) -> RawCounterSample {
        sample_with_packets(name, rx, tx, 0, 0, ifindex)
    }

    fn sample_with_packets(
        name: &str,
        rx_bytes: u64,
        tx_bytes: u64,
        rx_packets: u64,
        tx_packets: u64,
        ifindex: u64,
    ) -> RawCounterSample {
        RawCounterSample {
            entity: EntityKey::Interface(name.to_string()),
            rx_bytes,
            tx_bytes,
            rx_packets,
            tx_packets,
            generation_id: ifindex,
        }
    }

    #[test]
    fn tracker_computes_normal_wrap_reset_ifindex_and_missing() {
        let mut tracker = LiveTracker::new_multi("wg0".to_string(), vec!["wg0".to_string()]);
        tracker.seed(
            &snap("2026-12-04T04:00:00Z", 100),
            &[sample("wg0", 1_000, 2_000, 5)],
        );

        // 1. Normal increment (+2048 rx, +4096 tx over 2s -> 1024 B/s rx, 2048 B/s tx)
        let r1 = tracker.observe(
            &snap("2026-12-04T04:00:02Z", 102),
            &[sample("wg0", 3_048, 6_096, 5)],
            2.0,
        );
        assert_eq!(r1.status, LiveSampleStatus::Ok);
        assert_eq!(r1.rx_bytes, 2_048);
        assert_eq!(r1.tx_bytes, 4_096);
        assert_eq!(r1.rx_bytes_per_sec, 1_024.0);
        assert_eq!(r1.tx_bytes_per_sec, 2_048.0);
        assert_eq!(r1.total_bytes_per_sec, 3_072.0);

        // 2. Counter reset (drop from 3_048 -> 100 is implausible wrap -> CounterDelta::Reset)
        let r2 = tracker.observe(
            &snap("2026-12-04T04:00:03Z", 103),
            &[sample("wg0", 100, 6_500, 5)],
            1.0,
        );
        assert_eq!(r2.status, LiveSampleStatus::Reset);
        assert_eq!(r2.rx_bytes_per_sec, 0.0);
        assert!(r2.note.as_deref().unwrap().contains("counter reset"));

        // 3. Interface disappears -> Waiting
        let r3 = tracker.observe(&snap("2026-12-04T04:00:04Z", 104), &[], 1.0);
        assert_eq!(r3.status, LiveSampleStatus::Waiting);
        assert!(r3.note.as_deref().unwrap().contains("not present"));

        // 4. Interface reappears with new ifindex -> Reset (re-baselined, no spike)
        let r4 = tracker.observe(
            &snap("2026-12-04T04:00:05Z", 105),
            &[sample("wg0", 50_000, 80_000, 9)],
            1.0,
        );
        assert_eq!(r4.status, LiveSampleStatus::Reset);
        assert!(r4.note.as_deref().unwrap().contains("reappeared"));

        // 5. Direct ifindex change without missing tick -> Reset (no spike)
        let r5 = tracker.observe(
            &snap("2026-12-04T04:00:06Z", 106),
            &[sample("wg0", 1_000, 2_000, 12)],
            1.0,
        );
        assert_eq!(r5.status, LiveSampleStatus::Reset);
        assert!(r5.note.as_deref().unwrap().contains("ifindex changed"));

        // 6. Genuine 64-bit counter wrap
        let mut wrap_tracker = LiveTracker::new_multi("eth0".to_string(), vec!["eth0".to_string()]);
        wrap_tracker.seed(
            &snap("2026-12-04T04:00:00Z", 100),
            &[sample("eth0", u64::MAX - 999, 10_000, 2)],
        );
        let rw = wrap_tracker.observe(
            &snap("2026-12-04T04:00:01Z", 101),
            &[sample("eth0", 500, 12_000, 2)],
            1.0,
        );
        assert_eq!(rw.status, LiveSampleStatus::Ok);
        assert_eq!(rw.rx_bytes, 1_500);
        assert_eq!(rw.tx_bytes, 2_000);
        assert_eq!(rw.rx_bytes_per_sec, 1_500.0);
    }

    #[test]
    fn run_live_fixed_duration_ndjson_and_text_summary() {
        let clock_snap = Rc::new(RefCell::new(snap("2026-12-04T04:00:00Z", 100)));
        let samples = Rc::new(RefCell::new(vec![sample("eth0", 10_000, 20_000, 2)]));
        let clock = ScriptedClock {
            snap: Rc::clone(&clock_snap),
        };
        let source = ScriptedSource {
            samples: Rc::clone(&samples),
        };
        let mut sleeper = ScriptedSleeper {
            clock_snap,
            samples,
            steps: VecDeque::from([
                ScriptedStep {
                    snap: snap("2026-12-04T04:00:02Z", 102),
                    samples: vec![sample("eth0", 12_048, 24_096, 2)],
                    signal: false,
                },
                ScriptedStep {
                    snap: snap("2026-12-04T04:00:04Z", 104),
                    samples: vec![sample("eth0", 16_144, 32_288, 2)],
                    signal: false,
                },
                ScriptedStep {
                    snap: snap("2026-12-04T04:00:06Z", 106),
                    samples: vec![sample("eth0", 18_192, 34_336, 2)],
                    signal: false,
                },
            ]),
            slept_durations: Vec::new(),
        };

        let opts = LiveOptions {
            interface: "eth0".to_string(),
            interfaces: vec!["eth0".to_string()],
            interval_secs: 2,
            duration_secs: Some(6),
            mode: LiveMode::Rate,
            json: true,
            interactive_tty: false,
            tty_width: None,
            timezone: TimeZone::UTC,
        };
        let mut out = Vec::new();
        let summary = run_live(&opts, &source, &clock, &mut sleeper, &mut out).unwrap();
        assert_eq!(sleeper.slept_durations.len(), 3);
        assert_eq!(summary.samples, 3);
        assert_eq!(summary.elapsed_secs, 6.0);
        assert_eq!(summary.rx.total_bytes, 8_192);
        assert_eq!(summary.tx.total_bytes, 14_336);

        let text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 4);
        for line in &lines[..3] {
            let v: serde_json::Value = serde_json::from_str(line).unwrap();
            assert_eq!(v["schema_version"], 1);
            assert_eq!(v["type"], "sample");
            assert_eq!(v["interface"], "eth0");
            assert_eq!(v["interval_secs"], 2.0);
            assert_eq!(v["status"], "ok");
        }
        let sum_v: serde_json::Value = serde_json::from_str(lines[3]).unwrap();
        assert_eq!(sum_v["schema_version"], 1);
        assert_eq!(sum_v["type"], "summary");
        assert_eq!(sum_v["samples"], 3);
        assert_eq!(sum_v["rx"]["min_bytes_per_sec"], 1024.0);
        assert_eq!(sum_v["rx"]["max_bytes_per_sec"], 2048.0);
        assert_eq!(sum_v["rx"]["total_bytes"], 8192);
    }

    #[test]
    fn run_live_stops_cleanly_on_signal_and_prints_summary() {
        let clock_snap = Rc::new(RefCell::new(snap("2026-12-04T04:00:00Z", 100)));
        let samples = Rc::new(RefCell::new(vec![sample("eth0", 1_000, 2_000, 2)]));
        let clock = ScriptedClock {
            snap: Rc::clone(&clock_snap),
        };
        let source = ScriptedSource {
            samples: Rc::clone(&samples),
        };
        let mut sleeper = ScriptedSleeper {
            clock_snap,
            samples,
            steps: VecDeque::from([
                ScriptedStep {
                    snap: snap("2026-12-04T04:00:01Z", 101),
                    samples: vec![sample("eth0", 2_024, 4_048, 2)],
                    signal: false,
                },
                ScriptedStep {
                    snap: snap("2026-12-04T04:00:01Z", 101),
                    samples: vec![sample("eth0", 2_024, 4_048, 2)],
                    signal: true,
                },
            ]),
            slept_durations: Vec::new(),
        };

        let opts = LiveOptions {
            interface: "eth0".to_string(),
            interfaces: vec!["eth0".to_string()],
            interval_secs: 1,
            duration_secs: None,
            mode: LiveMode::Rate,
            json: false,
            interactive_tty: false,
            tty_width: None,
            timezone: TimeZone::UTC,
        };
        let mut out = Vec::new();
        let summary = run_live(&opts, &source, &clock, &mut sleeper, &mut out).unwrap();
        assert_eq!(summary.samples, 1);

        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains("\x1b[2K"));
        assert!(text.contains("Monitoring eth0 (interval 1s, press Ctrl+C to stop)"));
        assert!(text.contains("2026-12-04 04:00:01  rx:"));
        assert!(text.contains("1.00 KiB/s"));
        assert!(text.contains("2.00 KiB/s"));
        assert!(text.contains("eth0 summary (1 sample, 1.00s):"));
        assert!(text.contains("min:"));
        assert!(text.contains("avg:"));
        assert!(text.contains("max:"));
        assert!(text.contains("total:"));
    }

    #[test]
    fn run_live_rejects_invalid_interval_and_duration() {
        let clock_snap = Rc::new(RefCell::new(snap("2026-12-04T04:00:00Z", 100)));
        let samples = Rc::new(RefCell::new(vec![sample("eth0", 1_000, 2_000, 2)]));
        let clock = ScriptedClock {
            snap: Rc::clone(&clock_snap),
        };
        let source = ScriptedSource {
            samples: Rc::clone(&samples),
        };
        let mut sleeper = ScriptedSleeper {
            clock_snap,
            samples,
            steps: VecDeque::new(),
            slept_durations: Vec::new(),
        };

        let cases = [
            (0, Some(5), "--interval must be between 1 and 60"),
            (
                MAX_LIVE_INTERVAL_SECS + 1,
                None,
                "--interval must be between 1 and 60",
            ),
            (1, Some(0), "--duration must be between 1 and 86400"),
            (
                1,
                Some(MAX_LIVE_DURATION_SECS + 1),
                "--duration must be between 1 and 86400",
            ),
        ];

        for (interval_secs, duration_secs, expected_msg) in cases {
            let opts = LiveOptions {
                interface: "eth0".to_string(),
                interfaces: vec!["eth0".to_string()],
                interval_secs,
                duration_secs,
                mode: LiveMode::Rate,
                json: false,
                interactive_tty: false,
                tty_width: None,
                timezone: TimeZone::UTC,
            };
            let mut out = Vec::new();
            let err = run_live(&opts, &source, &clock, &mut sleeper, &mut out).unwrap_err();
            assert_eq!(err.message, expected_msg);
            assert!(out.is_empty());
        }
        assert!(sleeper.slept_durations.is_empty());
    }

    #[test]
    fn run_live_tty_refreshes_in_place_across_five_samples_and_separates_summary() {
        let clock_snap = Rc::new(RefCell::new(snap("2026-12-04T04:00:00Z", 100)));
        let samples = Rc::new(RefCell::new(vec![sample("eth0", 1_000, 2_000, 2)]));
        let clock = ScriptedClock {
            snap: Rc::clone(&clock_snap),
        };
        let source = ScriptedSource {
            samples: Rc::clone(&samples),
        };
        let mut steps = VecDeque::new();
        for i in 1u64..=5 {
            steps.push_back(ScriptedStep {
                snap: snap(&format!("2026-12-04T04:00:0{i}Z"), 100 + i),
                samples: vec![sample("eth0", 1_000 + i * 1_024, 2_000 + i * 2_048, 2)],
                signal: false,
            });
        }
        let mut sleeper = ScriptedSleeper {
            clock_snap,
            samples,
            steps,
            slept_durations: Vec::new(),
        };

        let opts = LiveOptions {
            interface: "eth0".to_string(),
            interfaces: vec!["eth0".to_string()],
            interval_secs: 1,
            duration_secs: Some(5),
            mode: LiveMode::Rate,
            json: false,
            interactive_tty: true,
            tty_width: None,
            timezone: TimeZone::UTC,
        };
        let mut out = Vec::new();
        let summary = run_live(&opts, &source, &clock, &mut sleeper, &mut out).unwrap();
        assert_eq!(summary.samples, 5);

        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.matches("\r\x1b[2K").count(), 5);
        // Header + 1 in-place live line (separated by \n\n) + summary lines, never 5 separate sample lines.
        let (before_summary, after_summary) = text
            .split_once("\n\neth0 summary (5 samples, 5.00s):\n")
            .expect("TTY output must terminate in-place line before summary");
        assert!(
            before_summary.starts_with("Monitoring eth0 (interval 1s, duration 5s)\n\r\x1b[2K")
        );
        assert_eq!(before_summary.matches('\n').count(), 1);
        assert!(after_summary.contains("min:"));
        assert!(after_summary.contains("total:"));
    }

    #[test]
    fn run_live_non_tty_formats_configured_timezone_timestamps_without_ansi() {
        let clock_snap = Rc::new(RefCell::new(snap("2026-12-04T04:00:00Z", 100)));
        let samples = Rc::new(RefCell::new(vec![sample("wg0", 1_000, 2_000, 5)]));
        let clock = ScriptedClock {
            snap: Rc::clone(&clock_snap),
        };
        let source = ScriptedSource {
            samples: Rc::clone(&samples),
        };
        let mut sleeper = ScriptedSleeper {
            clock_snap,
            samples,
            steps: VecDeque::from([
                ScriptedStep {
                    snap: snap("2026-12-04T04:00:01Z", 101),
                    samples: vec![sample("wg0", 2_024, 4_048, 5)],
                    signal: false,
                },
                ScriptedStep {
                    snap: snap("2026-12-04T04:00:02Z", 102),
                    samples: vec![],
                    signal: false,
                },
                ScriptedStep {
                    snap: snap("2026-12-04T04:00:03Z", 103),
                    samples: vec![sample("wg0", 100, 200, 9)],
                    signal: false,
                },
            ]),
            slept_durations: Vec::new(),
        };

        let tz = TimeZone::get("Asia/Shanghai").unwrap();
        let opts = LiveOptions {
            interface: "wg0".to_string(),
            interfaces: vec!["wg0".to_string()],
            interval_secs: 1,
            duration_secs: Some(3),
            mode: LiveMode::Rate,
            json: false,
            interactive_tty: false,
            tty_width: None,
            timezone: tz,
        };
        let mut out = Vec::new();
        run_live(&opts, &source, &clock, &mut sleeper, &mut out).unwrap();

        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains('\x1b'));
        assert!(!text.contains('\r'));
        assert!(text.contains("2026-12-04 12:00:01  rx:"));
        assert!(text.contains("2026-12-04 12:00:02  waiting: interface 'wg0' is not present"));
        assert!(text.contains("2026-12-04 12:00:03  reset: interface reappeared"));
    }

    #[test]
    fn run_live_emits_waiting_immediately_on_startup_missing_and_empty_summary_on_early_signal() {
        struct RecordingSleeper {
            observed_out_before_sleep: Rc<RefCell<usize>>,
            out_buf: Rc<RefCell<Vec<u8>>>,
        }
        impl LiveSleeper for RecordingSleeper {
            fn sleep_or_signal(&mut self, _duration: Duration) -> Result<bool, String> {
                *self.observed_out_before_sleep.borrow_mut() = self.out_buf.borrow().len();
                Ok(true)
            }
        }
        struct SharedWriter(Rc<RefCell<Vec<u8>>>);
        impl Write for SharedWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.borrow_mut().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let clock_snap = Rc::new(RefCell::new(snap("2026-12-04T04:00:00Z", 100)));
        let samples = Rc::new(RefCell::new(Vec::new()));
        let clock = ScriptedClock {
            snap: Rc::clone(&clock_snap),
        };
        let source = ScriptedSource {
            samples: Rc::clone(&samples),
        };

        let out_buf = Rc::new(RefCell::new(Vec::new()));
        let observed = Rc::new(RefCell::new(0usize));
        let mut sleeper = RecordingSleeper {
            observed_out_before_sleep: Rc::clone(&observed),
            out_buf: Rc::clone(&out_buf),
        };
        let mut writer = SharedWriter(Rc::clone(&out_buf));

        let opts = LiveOptions {
            interface: "wg0".to_string(),
            interfaces: vec!["wg0".to_string()],
            interval_secs: 60,
            duration_secs: None,
            mode: LiveMode::Rate,
            json: false,
            interactive_tty: false,
            tty_width: None,
            timezone: TimeZone::UTC,
        };

        let summary = run_live(&opts, &source, &clock, &mut sleeper, &mut writer).unwrap();
        assert_eq!(summary.samples, 0);

        let before_sleep_len = *observed.borrow();
        let full_text = String::from_utf8(out_buf.borrow().clone()).unwrap();
        let before_sleep = &full_text[..before_sleep_len];
        assert!(
            before_sleep.contains("2026-12-04 04:00:00  waiting: interface 'wg0' is not present"),
            "waiting must be emitted before entering the 60s sleep; got: {before_sleep:?}"
        );
        assert!(full_text.contains("wg0 summary (0 samples):\n  no valid samples collected\n"));
        assert!(!full_text.contains("min:"));
        assert!(!full_text.contains("avg:"));
        assert!(!full_text.contains("0 B/s"));

        // JSON mode keeps schema_version = 1 and full LiveSummaryRecord structure even with 0 samples.
        let mut json_out = Vec::new();
        let mut json_sleeper = ScriptedSleeper {
            clock_snap,
            samples,
            steps: VecDeque::from([ScriptedStep {
                snap: snap("2026-12-04T04:00:00Z", 100),
                samples: vec![],
                signal: true,
            }]),
            slept_durations: Vec::new(),
        };
        let json_opts = LiveOptions { json: true, ..opts };
        let json_summary = run_live(
            &json_opts,
            &source,
            &clock,
            &mut json_sleeper,
            &mut json_out,
        )
        .unwrap();
        assert_eq!(json_summary.samples, 0);
        let json_text = String::from_utf8(json_out).unwrap();
        let lines: Vec<&str> = json_text.lines().collect();
        assert_eq!(lines.len(), 2);
        let wait_v: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(wait_v["schema_version"], 1);
        assert_eq!(wait_v["status"], "waiting");
        let sum_v: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(sum_v["schema_version"], 1);
        assert_eq!(sum_v["type"], "summary");
        assert_eq!(sum_v["samples"], 0);
        assert_eq!(sum_v["rx"]["total_bytes"], 0);
    }

    #[test]
    fn tracker_multi_interface_aggregates_and_isolates_member_resets_and_disappearances() {
        let mut tracker = LiveTracker::new_multi(
            "eth0+wg0".to_string(),
            vec!["eth0".to_string(), "wg0".to_string()],
        );
        tracker.seed(
            &snap("2026-12-04T04:00:00Z", 100),
            &[sample("eth0", 1_000, 2_000, 2), sample("wg0", 500, 600, 5)],
        );
        assert!(tracker.has_baseline());
        assert!(
            tracker
                .initial_waiting_record(&snap("2026-12-04T04:00:00Z", 100))
                .is_none()
        );

        // 1. Both interfaces advance normally over 1s: rx = 1024 + 2048 = 3072, tx = 512 + 1024 = 1536
        let r1 = tracker.observe(
            &snap("2026-12-04T04:00:01Z", 101),
            &[
                sample("eth0", 2_024, 2_512, 2),
                sample("wg0", 2_548, 1_624, 5),
            ],
            1.0,
        );
        assert_eq!(r1.status, LiveSampleStatus::Ok);
        assert_eq!(r1.interface, "eth0+wg0");
        assert_eq!(r1.rx_bytes, 3_072);
        assert_eq!(r1.tx_bytes, 1_536);
        assert_eq!(r1.total_bytes, 4_608);
        assert_eq!(r1.note, None);

        // 2. wg0 disappears while eth0 keeps moving -> Ok with eth0's delta only
        let r2 = tracker.observe(
            &snap("2026-12-04T04:00:02Z", 102),
            &[sample("eth0", 3_048, 3_024, 2)],
            1.0,
        );
        assert_eq!(r2.status, LiveSampleStatus::Ok);
        assert_eq!(r2.rx_bytes, 1_024);
        assert_eq!(r2.tx_bytes, 512);
        assert!(r2.note.as_deref().unwrap().contains("wg0"));

        // 3. wg0 reappears with new ifindex and large initial counter -> re-baselined without spike
        let r3 = tracker.observe(
            &snap("2026-12-04T04:00:03Z", 103),
            &[
                sample("eth0", 4_072, 3_536, 2),
                sample("wg0", 999_999, 888_888, 9),
            ],
            1.0,
        );
        assert_eq!(r3.status, LiveSampleStatus::Ok);
        assert_eq!(r3.rx_bytes, 1_024);
        assert_eq!(r3.tx_bytes, 512);
        assert!(r3.note.as_deref().unwrap().contains("reappeared"));

        // 4. Next tick sums both eth0 and re-baselined wg0 cleanly
        let r4 = tracker.observe(
            &snap("2026-12-04T04:00:04Z", 104),
            &[
                sample("eth0", 5_096, 4_048, 2),
                sample("wg0", 1_001_023, 889_912, 9),
            ],
            1.0,
        );
        assert_eq!(r4.status, LiveSampleStatus::Ok);
        assert_eq!(r4.rx_bytes, 2_048);
        assert_eq!(r4.tx_bytes, 1_536);
        assert_eq!(r4.note, None);

        // 5. Both disappear -> Waiting listing both
        let r5 = tracker.observe(&snap("2026-12-04T04:00:05Z", 105), &[], 1.0);
        assert_eq!(r5.status, LiveSampleStatus::Waiting);
        assert_eq!(
            r5.note.as_deref(),
            Some("interfaces 'eth0, wg0' are not present")
        );
    }

    #[test]
    fn parse_live_interfaces_validates_single_merged_and_rejects_bad_inputs() {
        assert_eq!(
            parse_live_interfaces("eth0").unwrap(),
            ("eth0".to_string(), vec!["eth0".to_string()])
        );
        assert_eq!(
            parse_live_interfaces("eth0+wg0").unwrap(),
            (
                "eth0+wg0".to_string(),
                vec!["eth0".to_string(), "wg0".to_string()]
            )
        );
        for bad in [
            "",
            "eth0+",
            "+eth0",
            "eth0++wg0",
            "eth0+eth0",
            "../eth0",
            "eth0/1",
            "eth0:0",
            "abcdefghijklmnop",
        ] {
            assert!(
                parse_live_interfaces(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn tracker_new_multi_empty_interfaces_falls_back_to_label() {
        let mut tracker = LiveTracker::new_multi("eth0".to_string(), Vec::new());
        let t0 = snap("2026-12-04T04:00:00Z", 100);
        tracker.seed(&t0, &[]);
        assert!(!tracker.has_baseline());
        let waiting = tracker.initial_waiting_record(&t0).unwrap();
        assert_eq!(waiting.status, LiveSampleStatus::Waiting);
        assert_eq!(waiting.interface, "eth0");
        assert_eq!(
            waiting.note.as_deref(),
            Some("interface 'eth0' is not present")
        );

        tracker.seed(&t0, &[sample("eth0", 1_000, 2_000, 2)]);
        assert!(tracker.has_baseline());
        let r1 = tracker.observe(
            &snap("2026-12-04T04:00:01Z", 101),
            &[sample("eth0", 2_024, 4_048, 2)],
            1.0,
        );
        assert_eq!(r1.status, LiveSampleStatus::Ok);
        assert_eq!(r1.interface, "eth0");
        assert_eq!(r1.rx_bytes, 1_024);
        assert_eq!(r1.tx_bytes, 2_048);
    }

    #[test]
    fn emit_live_record_broken_pipe_preserves_tty_flag() {
        struct BrokenPipeWriter;
        impl Write for BrokenPipeWriter {
            fn write(&mut self, _buf: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "broken pipe"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let tracker = LiveTracker::new_multi("eth0".to_string(), vec!["eth0".to_string()]);
        let waiting = tracker
            .initial_waiting_record(&snap("2026-12-04T04:00:00Z", 100))
            .unwrap();
        let opts = LiveOptions {
            interface: "eth0".to_string(),
            interfaces: vec!["eth0".to_string()],
            interval_secs: 1,
            duration_secs: None,
            mode: LiveMode::Rate,
            json: false,
            interactive_tty: true,
            tty_width: None,
            timezone: TimeZone::UTC,
        };
        let mut wrote_tty_line = false;
        let cont = emit_live_record(
            &mut BrokenPipeWriter,
            &waiting,
            &opts,
            true,
            &mut || opts.tty_width,
            &mut wrote_tty_line,
        )
        .unwrap();
        assert!(!cont);
        assert!(!wrote_tty_line);
    }

    #[test]
    fn run_live_partial_startup_missing_emits_waiting_before_sleep_and_clean_early_summary() {
        struct RecordingSleeper {
            observed_out_before_sleep: Rc<RefCell<usize>>,
            out_buf: Rc<RefCell<Vec<u8>>>,
        }
        impl LiveSleeper for RecordingSleeper {
            fn sleep_or_signal(&mut self, _duration: Duration) -> Result<bool, String> {
                *self.observed_out_before_sleep.borrow_mut() = self.out_buf.borrow().len();
                Ok(true)
            }
        }
        struct SharedWriter(Rc<RefCell<Vec<u8>>>);
        impl Write for SharedWriter {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.borrow_mut().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let clock_snap = Rc::new(RefCell::new(snap("2026-12-04T04:00:00Z", 100)));
        // eth0 is present at seed, wg99 is missing (e.g. typo or down tunnel).
        let samples = Rc::new(RefCell::new(vec![sample("eth0", 1_000, 2_000, 2)]));
        let clock = ScriptedClock {
            snap: Rc::clone(&clock_snap),
        };
        let source = ScriptedSource {
            samples: Rc::clone(&samples),
        };

        let out_buf = Rc::new(RefCell::new(Vec::new()));
        let observed = Rc::new(RefCell::new(0usize));
        let mut sleeper = RecordingSleeper {
            observed_out_before_sleep: Rc::clone(&observed),
            out_buf: Rc::clone(&out_buf),
        };
        let mut writer = SharedWriter(Rc::clone(&out_buf));

        let opts = LiveOptions {
            interface: "eth0+wg99".to_string(),
            interfaces: vec!["eth0".to_string(), "wg99".to_string()],
            interval_secs: 60,
            duration_secs: None,
            mode: LiveMode::Rate,
            json: false,
            interactive_tty: false,
            tty_width: None,
            timezone: TimeZone::UTC,
        };

        let summary = run_live(&opts, &source, &clock, &mut sleeper, &mut writer).unwrap();
        assert_eq!(summary.samples, 0);
        assert_eq!(summary.partial_samples, 0);

        let before_sleep_len = *observed.borrow();
        let full_text = String::from_utf8(out_buf.borrow().clone()).unwrap();
        let before_sleep = &full_text[..before_sleep_len];
        assert!(
            before_sleep.contains("2026-12-04 04:00:00  waiting: interface 'wg99' is not present"),
            "partial missing member waiting must be emitted before 60s sleep; got: {before_sleep:?}"
        );
        assert!(!before_sleep.contains("eth0' is not present"));
        assert!(
            full_text.contains("eth0+wg99 summary (0 samples):\n  no valid samples collected\n")
        );
        assert!(!full_text.contains("0 B/s"));
        assert!(!full_text.contains("note:"));
    }

    #[test]
    fn run_live_tty_merged_displays_and_clears_partial_warning_with_summary_note() {
        let clock_snap = Rc::new(RefCell::new(snap("2026-12-04T04:00:00Z", 100)));
        let samples = Rc::new(RefCell::new(vec![
            sample("eth0", 1_000, 2_000, 2),
            sample("wg0", 500, 600, 5),
        ]));
        let clock = ScriptedClock {
            snap: Rc::clone(&clock_snap),
        };
        let source = ScriptedSource {
            samples: Rc::clone(&samples),
        };
        let mut sleeper = ScriptedSleeper {
            clock_snap,
            samples,
            steps: VecDeque::from([
                // 1. Both healthy
                ScriptedStep {
                    snap: snap("2026-12-04T04:00:01Z", 101),
                    samples: vec![
                        sample("eth0", 2_024, 2_512, 2),
                        sample("wg0", 1_524, 1_112, 5),
                    ],
                    signal: false,
                },
                // 2. wg0 disappears
                ScriptedStep {
                    snap: snap("2026-12-04T04:00:02Z", 102),
                    samples: vec![sample("eth0", 3_048, 3_024, 2)],
                    signal: false,
                },
                // 3. wg0 reappears -> re-baselined
                ScriptedStep {
                    snap: snap("2026-12-04T04:00:03Z", 103),
                    samples: vec![
                        sample("eth0", 4_072, 3_536, 2),
                        sample("wg0", 50_000, 60_000, 9),
                    ],
                    signal: false,
                },
                // 4. Both healthy again -> [partial: ...] cleared
                ScriptedStep {
                    snap: snap("2026-12-04T04:00:04Z", 104),
                    samples: vec![
                        sample("eth0", 5_096, 4_048, 2),
                        sample("wg0", 51_024, 60_512, 9),
                    ],
                    signal: false,
                },
            ]),
            slept_durations: Vec::new(),
        };

        let opts = LiveOptions {
            interface: "eth0+wg0".to_string(),
            interfaces: vec!["eth0".to_string(), "wg0".to_string()],
            interval_secs: 1,
            duration_secs: Some(4),
            mode: LiveMode::Rate,
            json: false,
            interactive_tty: true,
            tty_width: Some(140),
            timezone: TimeZone::UTC,
        };
        let mut out = Vec::new();
        let summary = run_live(&opts, &source, &clock, &mut sleeper, &mut out).unwrap();
        assert_eq!(summary.samples, 4);
        assert_eq!(summary.partial_samples, 2);

        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.matches("\r\x1b[2K").count(), 4);
        let (before_summary, after_summary) = text
            .split_once("\n\neth0+wg0 summary (4 samples, 4.00s):\n")
            .expect("TTY output must terminate in-place line before summary");
        // Only the header newline should appear before the summary separator.
        assert_eq!(before_summary.matches('\n').count(), 1);

        let frames: Vec<&str> = before_summary.split("\r\x1b[2K").skip(1).collect();
        assert_eq!(frames.len(), 4);
        for frame in &frames {
            assert!(
                frame.chars().count() <= 139,
                "frame exceeded 140-col TTY limit: {frame:?} ({} chars)",
                frame.chars().count()
            );
        }
        assert!(!frames[0].contains("[partial:"));
        assert!(frames[1].contains("  [partial: interface 'wg0' is not present]"));
        assert!(
            frames[2].contains("  [partial: wg0: interface reappeared; baseline re-established]")
        );
        assert!(!frames[3].contains("[partial:"));

        assert!(after_summary.contains("  note: 2 of 4 samples had partial interface data\n"));
    }

    #[test]
    fn render_sample_output_tty_truncates_partial_waiting_and_reset_by_terminal_width() {
        let partial_record = LiveSampleRecord {
            schema_version: LIVE_SCHEMA_VERSION,
            kind: "sample",
            timestamp: "2026-12-04T04:00:02Z".to_string(),
            interface: "eth0+wg0".to_string(),
            interval_secs: 1.0,
            status: LiveSampleStatus::Ok,
            rx_bytes: 1_024,
            tx_bytes: 512,
            total_bytes: 1_536,
            rx_bytes_per_sec: 1_024.0,
            tx_bytes_per_sec: 512.0,
            total_bytes_per_sec: 1_536.0,
            rx_packets: 10,
            tx_packets: 5,
            total_packets: 15,
            rx_packets_per_sec: 10.0,
            tx_packets_per_sec: 5.0,
            total_packets_per_sec: 15.0,
            session_rx_bytes: 1_024,
            session_tx_bytes: 512,
            session_total_bytes: 1_536,
            session_rx_packets: 10,
            session_tx_packets: 5,
            session_total_packets: 15,
            note: Some("wg0: interface reappeared; baseline re-established".to_string()),
        };
        let waiting_record = LiveSampleRecord {
            status: LiveSampleStatus::Waiting,
            rx_bytes: 0,
            tx_bytes: 0,
            total_bytes: 0,
            rx_bytes_per_sec: 0.0,
            tx_bytes_per_sec: 0.0,
            total_bytes_per_sec: 0.0,
            rx_packets: 0,
            tx_packets: 0,
            total_packets: 0,
            rx_packets_per_sec: 0.0,
            tx_packets_per_sec: 0.0,
            total_packets_per_sec: 0.0,
            note: Some(
                "interfaces 'enp1s0f0, wireguard0, tailscale0, docker_br0' are not present"
                    .to_string(),
            ),
            ..partial_record.clone()
        };
        let reset_record = LiveSampleRecord {
            status: LiveSampleStatus::Reset,
            note: Some(
                "eth0: interface reappeared; baseline re-established; wg0: interface reappeared; baseline re-established"
                    .to_string(),
            ),
            ..waiting_record.clone()
        };

        // 1. Default (None / Some(0)) falls back to 80 cols -> max 79 chars.
        for width in [None, Some(0), Some(80)] {
            let out = render_sample_output(&partial_record, true, width, &TimeZone::UTC);
            let body = out.strip_prefix("\r\x1b[2K").unwrap();
            assert!(body.ends_with("  [partial]"), "got: {body:?}");
            assert!(body.chars().count() <= 79);

            let wait_out = render_sample_output(&waiting_record, true, width, &TimeZone::UTC);
            let wait_body = wait_out.strip_prefix("\r\x1b[2K").unwrap();
            assert!(wait_body.starts_with("  waiting: "));
            assert!(wait_body.ends_with("..."));
            assert_eq!(wait_body.chars().count(), 79);

            let reset_out = render_sample_output(&reset_record, true, width, &TimeZone::UTC);
            let reset_body = reset_out.strip_prefix("\r\x1b[2K").unwrap();
            assert!(reset_body.starts_with("  reset: "));
            assert!(reset_body.ends_with("..."));
            assert_eq!(reset_body.chars().count(), 79);
        }

        // 2. 100 cols -> max 99 chars: partial note truncated with ...], waiting fits, reset truncated.
        let out_100 = render_sample_output(&partial_record, true, Some(100), &TimeZone::UTC);
        let body_100 = out_100.strip_prefix("\r\x1b[2K").unwrap();
        assert!(body_100.contains("  [partial: wg0: interface"));
        assert!(body_100.ends_with("...]"));
        assert_eq!(body_100.chars().count(), 99);

        let wait_100 = render_sample_output(&waiting_record, true, Some(100), &TimeZone::UTC);
        let wait_body_100 = wait_100.strip_prefix("\r\x1b[2K").unwrap();
        assert_eq!(
            wait_body_100,
            render_sample_line_for_mode(&waiting_record, LiveMode::Rate)
        );
        assert!(wait_body_100.chars().count() <= 99);

        let reset_100 = render_sample_output(&reset_record, true, Some(100), &TimeZone::UTC);
        let reset_body_100 = reset_100.strip_prefix("\r\x1b[2K").unwrap();
        assert!(reset_body_100.ends_with("..."));
        assert_eq!(reset_body_100.chars().count(), 99);

        // 3. 140 cols -> max 139 chars: full partial note preserved, reset fits.
        let out_140 = render_sample_output(&partial_record, true, Some(140), &TimeZone::UTC);
        let body_140 = out_140.strip_prefix("\r\x1b[2K").unwrap();
        assert!(
            body_140.ends_with("  [partial: wg0: interface reappeared; baseline re-established]")
        );
        assert!(body_140.chars().count() <= 139);

        let reset_140 = render_sample_output(&reset_record, true, Some(140), &TimeZone::UTC);
        let reset_body_140 = reset_140.strip_prefix("\r\x1b[2K").unwrap();
        assert_eq!(
            reset_body_140,
            render_sample_line_for_mode(&reset_record, LiveMode::Rate)
        );
        assert!(reset_body_140.chars().count() <= 139);

        // 4. Very narrow terminal (40 cols -> max 39 chars) truncates entire line with ellipsis.
        let out_40 = render_sample_output(&partial_record, true, Some(40), &TimeZone::UTC);
        let body_40 = out_40.strip_prefix("\r\x1b[2K").unwrap();
        assert!(body_40.ends_with("..."));
        assert_eq!(body_40.chars().count(), 39);

        let wait_40 = render_sample_output(&waiting_record, true, Some(40), &TimeZone::UTC);
        let wait_body_40 = wait_40.strip_prefix("\r\x1b[2K").unwrap();
        assert!(wait_body_40.ends_with("..."));
        assert_eq!(wait_body_40.chars().count(), 39);

        // 5. Extreme narrow widths and multi-byte UTF-8 notes never panic or exceed limit.
        let unicode_record = LiveSampleRecord {
            note: Some("网卡eth0重新上线；基线已重建".to_string()),
            ..partial_record.clone()
        };
        for cols in [1usize, 2, 3, 4, 5, 10, 65, 74, 75, 80, 85] {
            let expected_max = if cols > 1 { cols - 1 } else { 1 };
            for rec in [
                &partial_record,
                &waiting_record,
                &reset_record,
                &unicode_record,
            ] {
                let rendered = render_sample_output(rec, true, Some(cols), &TimeZone::UTC);
                let body = rendered.strip_prefix("\r\x1b[2K").unwrap();
                assert!(
                    body.chars().count() <= expected_max,
                    "cols={cols} expected <= {expected_max}, got {} ({body:?})",
                    body.chars().count()
                );
            }
        }

        // 6. Non-TTY (--stream / pipe) ignores tty_width and preserves full untruncated notes.
        let stream_partial = render_sample_output(&partial_record, false, Some(40), &TimeZone::UTC);
        assert!(
            stream_partial
                .ends_with("  [partial: wg0: interface reappeared; baseline re-established]\n")
        );
        let stream_reset = render_sample_output(&reset_record, false, Some(40), &TimeZone::UTC);
        assert!(stream_reset.contains(reset_record.note.as_deref().unwrap()));
    }

    #[test]
    fn run_live_stream_merged_preserves_timestamps_and_partial_warnings() {
        let clock_snap = Rc::new(RefCell::new(snap("2026-12-04T04:00:00Z", 100)));
        // Start with wg0 missing, eth0 present.
        let samples = Rc::new(RefCell::new(vec![sample("eth0", 1_000, 2_000, 2)]));
        let clock = ScriptedClock {
            snap: Rc::clone(&clock_snap),
        };
        let source = ScriptedSource {
            samples: Rc::clone(&samples),
        };
        let mut sleeper = ScriptedSleeper {
            clock_snap,
            samples,
            steps: VecDeque::from([
                // 1. wg0 still missing
                ScriptedStep {
                    snap: snap("2026-12-04T04:00:01Z", 101),
                    samples: vec![sample("eth0", 2_024, 4_048, 2)],
                    signal: false,
                },
                // 2. wg0 appears -> re-baselined
                ScriptedStep {
                    snap: snap("2026-12-04T04:00:02Z", 102),
                    samples: vec![
                        sample("eth0", 3_048, 6_096, 2),
                        sample("wg0", 10_000, 20_000, 7),
                    ],
                    signal: false,
                },
                // 3. Both healthy
                ScriptedStep {
                    snap: snap("2026-12-04T04:00:03Z", 103),
                    samples: vec![
                        sample("eth0", 4_072, 8_144, 2),
                        sample("wg0", 11_024, 22_048, 7),
                    ],
                    signal: false,
                },
            ]),
            slept_durations: Vec::new(),
        };

        let opts = LiveOptions {
            interface: "eth0+wg0".to_string(),
            interfaces: vec!["eth0".to_string(), "wg0".to_string()],
            interval_secs: 1,
            duration_secs: Some(3),
            mode: LiveMode::Rate,
            json: false,
            interactive_tty: false,
            tty_width: None,
            timezone: TimeZone::get("Asia/Shanghai").unwrap(),
        };
        let mut out = Vec::new();
        let summary = run_live(&opts, &source, &clock, &mut sleeper, &mut out).unwrap();
        assert_eq!(summary.samples, 3);
        assert_eq!(summary.partial_samples, 2);

        let text = String::from_utf8(out).unwrap();
        assert!(!text.contains('\x1b'));
        assert!(!text.contains('\r'));
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines[1],
            "2026-12-04 12:00:00  waiting: interface 'wg0' is not present"
        );
        assert!(lines[2].starts_with("2026-12-04 12:00:01  rx:"));
        assert!(lines[2].ends_with("  [partial: interface 'wg0' is not present]"));
        assert!(lines[3].starts_with("2026-12-04 12:00:02  rx:"));
        assert!(
            lines[3].ends_with("  [partial: wg0: interface reappeared; baseline re-established]")
        );
        assert!(lines[4].starts_with("2026-12-04 12:00:03  rx:"));
        assert!(!lines[4].contains("[partial:"));
        assert!(text.contains("  note: 2 of 3 samples had partial interface data\n"));
    }

    #[test]
    fn run_live_summary_json_and_text_partial_samples_presence() {
        // Case 1: All members healthy -> partial_samples omitted in JSON and no note in text.
        let clock_snap = Rc::new(RefCell::new(snap("2026-12-04T04:00:00Z", 100)));
        let samples = Rc::new(RefCell::new(vec![
            sample("eth0", 1_000, 2_000, 2),
            sample("wg0", 500, 600, 5),
        ]));
        let clock = ScriptedClock {
            snap: Rc::clone(&clock_snap),
        };
        let source = ScriptedSource {
            samples: Rc::clone(&samples),
        };
        let mut sleeper = ScriptedSleeper {
            clock_snap: Rc::clone(&clock_snap),
            samples: Rc::clone(&samples),
            steps: VecDeque::from([
                ScriptedStep {
                    snap: snap("2026-12-04T04:00:01Z", 101),
                    samples: vec![
                        sample("eth0", 2_024, 3_024, 2),
                        sample("wg0", 1_524, 1_624, 5),
                    ],
                    signal: false,
                },
                ScriptedStep {
                    snap: snap("2026-12-04T04:00:02Z", 102),
                    samples: vec![
                        sample("eth0", 3_048, 4_048, 2),
                        sample("wg0", 2_548, 2_648, 5),
                    ],
                    signal: false,
                },
            ]),
            slept_durations: Vec::new(),
        };

        let healthy_opts = LiveOptions {
            interface: "eth0+wg0".to_string(),
            interfaces: vec!["eth0".to_string(), "wg0".to_string()],
            interval_secs: 1,
            duration_secs: Some(2),
            mode: LiveMode::Rate,
            json: true,
            interactive_tty: false,
            tty_width: None,
            timezone: TimeZone::UTC,
        };
        let mut healthy_out = Vec::new();
        let healthy_summary = run_live(
            &healthy_opts,
            &source,
            &clock,
            &mut sleeper,
            &mut healthy_out,
        )
        .unwrap();
        assert_eq!(healthy_summary.samples, 2);
        assert_eq!(healthy_summary.partial_samples, 0);
        assert!(!render_summary_text(&healthy_summary).contains("note:"));

        let healthy_json = String::from_utf8(healthy_out).unwrap();
        let healthy_lines: Vec<&str> = healthy_json.lines().collect();
        assert_eq!(healthy_lines.len(), 3);
        let healthy_sum_v: serde_json::Value = serde_json::from_str(healthy_lines[2]).unwrap();
        assert_eq!(healthy_sum_v["schema_version"], 1);
        assert_eq!(healthy_sum_v["type"], "summary");
        assert_eq!(healthy_sum_v["samples"], 2);
        assert!(
            healthy_sum_v.get("partial_samples").is_none(),
            "partial_samples must be omitted when 0; got: {healthy_sum_v}"
        );

        // Case 2: Partial samples occurred -> partial_samples included in JSON and note in text.
        *clock_snap.borrow_mut() = snap("2026-12-04T04:00:00Z", 100);
        *samples.borrow_mut() = vec![sample("eth0", 1_000, 2_000, 2), sample("wg0", 500, 600, 5)];
        let mut partial_sleeper = ScriptedSleeper {
            clock_snap,
            samples,
            steps: VecDeque::from([
                ScriptedStep {
                    snap: snap("2026-12-04T04:00:01Z", 101),
                    samples: vec![sample("eth0", 2_024, 3_024, 2)],
                    signal: false,
                },
                ScriptedStep {
                    snap: snap("2026-12-04T04:00:02Z", 102),
                    samples: vec![
                        sample("eth0", 3_048, 4_048, 2),
                        sample("wg0", 9_000, 9_000, 8),
                    ],
                    signal: false,
                },
            ]),
            slept_durations: Vec::new(),
        };

        let mut partial_out = Vec::new();
        let partial_summary = run_live(
            &healthy_opts,
            &source,
            &clock,
            &mut partial_sleeper,
            &mut partial_out,
        )
        .unwrap();
        assert_eq!(partial_summary.samples, 2);
        assert_eq!(partial_summary.partial_samples, 2);
        assert!(
            render_summary_text(&partial_summary)
                .contains("  note: 2 of 2 samples had partial interface data\n")
        );

        let partial_json = String::from_utf8(partial_out).unwrap();
        let partial_lines: Vec<&str> = partial_json.lines().collect();
        assert_eq!(partial_lines.len(), 3);
        let partial_sum_v: serde_json::Value = serde_json::from_str(partial_lines[2]).unwrap();
        assert_eq!(partial_sum_v["schema_version"], 1);
        assert_eq!(partial_sum_v["type"], "summary");
        assert_eq!(partial_sum_v["samples"], 2);
        assert_eq!(partial_sum_v["partial_samples"], 2);
    }

    #[test]
    fn run_live_with_tty_width_adapts_to_dynamic_resize_narrow_and_widen() {
        let clock_snap = Rc::new(RefCell::new(snap("2026-12-04T04:00:00Z", 100)));
        // Start with wg0 missing to exercise initial waiting line + 4 periodic samples.
        let samples = Rc::new(RefCell::new(vec![sample("eth0", 1_000, 2_000, 2)]));
        let clock = ScriptedClock {
            snap: Rc::clone(&clock_snap),
        };
        let source = ScriptedSource {
            samples: Rc::clone(&samples),
        };
        let mut sleeper = ScriptedSleeper {
            clock_snap,
            samples,
            steps: VecDeque::from([
                ScriptedStep {
                    snap: snap("2026-12-04T04:00:01Z", 101),
                    samples: vec![sample("eth0", 2_024, 4_048, 2)],
                    signal: false,
                },
                ScriptedStep {
                    snap: snap("2026-12-04T04:00:02Z", 102),
                    samples: vec![sample("eth0", 4_072, 6_096, 2)],
                    signal: false,
                },
                ScriptedStep {
                    snap: snap("2026-12-04T04:00:03Z", 103),
                    samples: vec![sample("eth0", 6_120, 8_144, 2)],
                    signal: false,
                },
                ScriptedStep {
                    snap: snap("2026-12-04T04:00:04Z", 104),
                    samples: vec![sample("eth0", 8_168, 10_192, 2)],
                    signal: false,
                },
            ]),
            slept_durations: Vec::new(),
        };

        let opts = LiveOptions {
            interface: "eth0+wg0".to_string(),
            interfaces: vec!["eth0".to_string(), "wg0".to_string()],
            interval_secs: 1,
            duration_secs: Some(4),
            mode: LiveMode::Rate,
            json: false,
            interactive_tty: true,
            tty_width: None,
            timezone: TimeZone::UTC,
        };
        // Widths per rendered frame: initial waiting (40) -> 120 -> 40 -> 120 -> None (fallback 80).
        let mut widths = VecDeque::from([Some(40), Some(120), Some(40), Some(120), None]);
        let mut queries = 0usize;
        let mut out = Vec::new();
        let summary = run_live_with_tty_width(
            &opts,
            &source,
            &clock,
            &mut sleeper,
            || {
                queries += 1;
                widths.pop_front().flatten()
            },
            &mut out,
        )
        .unwrap();
        assert_eq!(summary.samples, 4);
        assert_eq!(queries, 5);

        let text = String::from_utf8(out).unwrap();
        let (before_summary, _) = text
            .split_once("\n\neth0+wg0 summary")
            .expect("TTY output must contain summary");
        let frames: Vec<&str> = before_summary.split("\r\x1b[2K").skip(1).collect();
        assert_eq!(frames.len(), 5);

        // Frame 0: initial waiting line at 40 cols -> <= 39 chars with ellipsis.
        assert!(frames[0].starts_with("  waiting: "));
        assert!(frames[0].ends_with("..."));
        assert_eq!(frames[0].chars().count(), 39);

        // Frame 1: 120 cols -> full rate + partial note.
        assert!(frames[1].ends_with("  [partial: interface 'wg0' is not present]"));
        assert!(frames[1].chars().count() <= 119);

        // Frame 2: narrowed to 40 cols -> truncated to 39 chars with ellipsis.
        assert!(frames[2].ends_with("..."));
        assert_eq!(frames[2].chars().count(), 39);

        // Frame 3: widened back to 120 cols -> full rate + partial note restored.
        assert!(frames[3].ends_with("  [partial: interface 'wg0' is not present]"));
        assert!(frames[3].chars().count() <= 119);

        // Frame 4: width query returned None -> falls back to DEFAULT_TTY_WIDTH (80 -> max 79 chars).
        assert!(frames[4].ends_with("  [partial]"));
        assert!(frames[4].chars().count() < DEFAULT_TTY_WIDTH);
    }

    #[test]
    fn run_live_with_tty_width_skips_width_query_when_non_interactive_or_json() {
        for (interactive_tty, json) in [(false, false), (true, true)] {
            let clock_snap = Rc::new(RefCell::new(snap("2026-12-04T04:00:00Z", 100)));
            let samples = Rc::new(RefCell::new(vec![sample("eth0", 1_000, 2_000, 2)]));
            let clock = ScriptedClock {
                snap: Rc::clone(&clock_snap),
            };
            let source = ScriptedSource {
                samples: Rc::clone(&samples),
            };
            let mut sleeper = ScriptedSleeper {
                clock_snap,
                samples,
                steps: VecDeque::from([ScriptedStep {
                    snap: snap("2026-12-04T04:00:01Z", 101),
                    samples: vec![sample("eth0", 2_024, 4_048, 2)],
                    signal: false,
                }]),
                slept_durations: Vec::new(),
            };
            let opts = LiveOptions {
                interface: "eth0".to_string(),
                interfaces: vec!["eth0".to_string()],
                interval_secs: 1,
                duration_secs: Some(1),
                mode: LiveMode::Rate,
                json,
                interactive_tty,
                tty_width: Some(40),
                timezone: TimeZone::UTC,
            };
            let mut queries = 0usize;
            let mut out = Vec::new();
            let summary = run_live_with_tty_width(
                &opts,
                &source,
                &clock,
                &mut sleeper,
                || {
                    queries += 1;
                    Some(40)
                },
                &mut out,
            )
            .unwrap();
            assert_eq!(summary.samples, 1);
            assert_eq!(
                queries, 0,
                "width callback must not run for interactive_tty={interactive_tty}, json={json}"
            );
            let text = String::from_utf8(out).unwrap();
            assert!(!text.contains('\x1b'));
        }
    }

    #[test]
    fn run_live_with_tty_width_falls_back_to_options_tty_width_when_query_returns_none() {
        let clock_snap = Rc::new(RefCell::new(snap("2026-12-04T04:00:00Z", 100)));
        let samples = Rc::new(RefCell::new(vec![sample("eth0", 1_000, 2_000, 2)]));
        let clock = ScriptedClock {
            snap: Rc::clone(&clock_snap),
        };
        let source = ScriptedSource {
            samples: Rc::clone(&samples),
        };
        let mut sleeper = ScriptedSleeper {
            clock_snap,
            samples,
            steps: VecDeque::from([
                ScriptedStep {
                    snap: snap("2026-12-04T04:00:01Z", 101),
                    samples: vec![sample("eth0", 2_024, 4_048, 2)],
                    signal: false,
                },
                ScriptedStep {
                    snap: snap("2026-12-04T04:00:02Z", 102),
                    samples: vec![sample("eth0", 4_072, 6_096, 2)],
                    signal: false,
                },
            ]),
            slept_durations: Vec::new(),
        };

        let opts = LiveOptions {
            interface: "eth0+wg0".to_string(),
            interfaces: vec!["eth0".to_string(), "wg0".to_string()],
            interval_secs: 1,
            duration_secs: Some(2),
            mode: LiveMode::Rate,
            json: false,
            interactive_tty: true,
            tty_width: Some(40),
            timezone: TimeZone::UTC,
        };
        // Initial waiting line: None -> fallback to options.tty_width (40).
        // Sample 1: Some(120) -> overrides options.tty_width.
        // Sample 2: None -> fallback to options.tty_width (40).
        let mut widths = VecDeque::from([None, Some(120), None]);
        let mut out = Vec::new();
        let summary = run_live_with_tty_width(
            &opts,
            &source,
            &clock,
            &mut sleeper,
            || widths.pop_front().flatten(),
            &mut out,
        )
        .unwrap();
        assert_eq!(summary.samples, 2);

        let text = String::from_utf8(out).unwrap();
        let (before_summary, _) = text
            .split_once("\n\neth0+wg0 summary")
            .expect("TTY output must contain summary");
        let frames: Vec<&str> = before_summary.split("\r\x1b[2K").skip(1).collect();
        assert_eq!(frames.len(), 3);

        assert!(frames[0].ends_with("..."));
        assert_eq!(frames[0].chars().count(), 39);

        assert!(frames[1].ends_with("  [partial: interface 'wg0' is not present]"));
        assert!(frames[1].chars().count() <= 119);

        assert!(frames[2].ends_with("..."));
        assert_eq!(frames[2].chars().count(), 39);
    }

    #[test]
    fn tracker_handles_packet_wrap_and_packet_only_reset() {
        // 1. Genuine u64 packet counter wrap produces accurate packet delta and p/s.
        let mut wrap_tracker = LiveTracker::new_multi("eth0".to_string(), vec!["eth0".to_string()]);
        wrap_tracker.seed(
            &snap("2026-12-04T04:00:00Z", 100),
            &[sample_with_packets(
                "eth0",
                1_000,
                2_000,
                u64::MAX - 99,
                500,
                2,
            )],
        );
        let rw = wrap_tracker.observe(
            &snap("2026-12-04T04:00:01Z", 101),
            &[sample_with_packets("eth0", 3_048, 6_096, 50, 750, 2)],
            1.0,
        );
        assert_eq!(rw.status, LiveSampleStatus::Ok);
        assert_eq!(rw.rx_bytes, 2_048);
        assert_eq!(rw.tx_bytes, 4_096);
        assert_eq!(rw.rx_packets, 150);
        assert_eq!(rw.tx_packets, 250);
        assert_eq!(rw.total_packets, 400);
        assert_eq!(rw.rx_packets_per_sec, 150.0);
        assert_eq!(rw.tx_packets_per_sec, 250.0);
        assert_eq!(rw.total_packets_per_sec, 400.0);
        assert_eq!(rw.session_rx_bytes, 2_048);
        assert_eq!(rw.session_tx_bytes, 4_096);
        assert_eq!(rw.session_total_bytes, 6_144);
        assert_eq!(rw.session_rx_packets, 150);
        assert_eq!(rw.session_tx_packets, 250);
        assert_eq!(rw.session_total_packets, 400);

        // 2. Packet-only implausible drop (while byte counters keep advancing) triggers Reset
        // and re-establishes baseline for both bytes and packets without spikes.
        let mut reset_tracker =
            LiveTracker::new_multi("eth0".to_string(), vec!["eth0".to_string()]);
        reset_tracker.seed(
            &snap("2026-12-04T04:00:00Z", 100),
            &[sample_with_packets(
                "eth0", 10_000, 20_000, 50_000, 60_000, 2,
            )],
        );
        let r_ok = reset_tracker.observe(
            &snap("2026-12-04T04:00:01Z", 101),
            &[sample_with_packets(
                "eth0", 11_024, 22_048, 50_010, 60_020, 2,
            )],
            1.0,
        );
        assert_eq!(r_ok.status, LiveSampleStatus::Ok);
        assert_eq!(r_ok.rx_packets, 10);
        assert_eq!(r_ok.tx_packets, 20);

        let r_reset = reset_tracker.observe(
            &snap("2026-12-04T04:00:02Z", 102),
            &[sample_with_packets("eth0", 12_048, 24_096, 5, 60_030, 2)],
            1.0,
        );
        assert_eq!(r_reset.status, LiveSampleStatus::Reset);
        assert_eq!(r_reset.rx_bytes, 0);
        assert_eq!(r_reset.rx_packets, 0);
        assert_eq!(r_reset.rx_packets_per_sec, 0.0);
        // Session cumulative counters are preserved across a reset tick.
        assert_eq!(r_reset.session_rx_bytes, 1_024);
        assert_eq!(r_reset.session_tx_bytes, 2_048);
        assert_eq!(r_reset.session_rx_packets, 10);
        assert_eq!(r_reset.session_tx_packets, 20);
        assert!(r_reset.note.as_deref().unwrap().contains("counter reset"));

        let r_after = reset_tracker.observe(
            &snap("2026-12-04T04:00:03Z", 103),
            &[sample_with_packets("eth0", 13_072, 26_144, 25, 60_060, 2)],
            1.0,
        );
        assert_eq!(r_after.status, LiveSampleStatus::Ok);
        assert_eq!(r_after.rx_bytes, 1_024);
        assert_eq!(r_after.tx_bytes, 2_048);
        assert_eq!(r_after.rx_packets, 20);
        assert_eq!(r_after.tx_packets, 30);
        assert_eq!(r_after.session_rx_packets, 30);
        assert_eq!(r_after.session_tx_packets, 50);
    }

    #[test]
    fn tracker_multi_interface_aggregates_packets_and_session_totals() {
        let mut tracker = LiveTracker::new_multi(
            "eth0+wg0".to_string(),
            vec!["eth0".to_string(), "wg0".to_string()],
        );
        tracker.seed(
            &snap("2026-12-04T04:00:00Z", 100),
            &[
                sample_with_packets("eth0", 1_000, 2_000, 100, 200, 2),
                sample_with_packets("wg0", 500, 600, 50, 60, 5),
            ],
        );

        let r1 = tracker.observe(
            &snap("2026-12-04T04:00:02Z", 102),
            &[
                sample_with_packets("eth0", 3_048, 6_096, 120, 240, 2),
                sample_with_packets("wg0", 2_548, 2_648, 90, 80, 5),
            ],
            2.0,
        );
        assert_eq!(r1.status, LiveSampleStatus::Ok);
        assert_eq!(r1.rx_bytes, 4_096);
        assert_eq!(r1.tx_bytes, 6_144);
        assert_eq!(r1.rx_packets, 60);
        assert_eq!(r1.tx_packets, 60);
        assert_eq!(r1.total_packets, 120);
        assert_eq!(r1.rx_packets_per_sec, 30.0);
        assert_eq!(r1.tx_packets_per_sec, 30.0);
        assert_eq!(r1.total_packets_per_sec, 60.0);
        assert_eq!(r1.session_rx_bytes, 4_096);
        assert_eq!(r1.session_tx_bytes, 6_144);
        assert_eq!(r1.session_total_bytes, 10_240);
        assert_eq!(r1.session_rx_packets, 60);
        assert_eq!(r1.session_tx_packets, 60);
        assert_eq!(r1.session_total_packets, 120);

        let sum = tracker.summary(snap("2026-12-04T04:00:02Z", 102).wall_time);
        assert_eq!(sum.rx.total_packets, 60);
        assert_eq!(sum.tx.total_packets, 60);
        assert_eq!(sum.total.total_packets, 120);
        assert_eq!(sum.rx.avg_packets_per_sec, 30.0);
        assert_eq!(sum.total.avg_packets_per_sec, 60.0);
    }

    #[test]
    fn run_live_renders_rate_transfer_and_ndjson_with_packet_and_session_stats() {
        let make_run =
            |mode: LiveMode, json: bool, interactive_tty: bool, tty_width: Option<usize>| {
                let clock_snap = Rc::new(RefCell::new(snap("2026-12-04T04:00:00Z", 100)));
                let samples = Rc::new(RefCell::new(vec![sample_with_packets(
                    "eth0", 10_000, 20_000, 100, 200, 2,
                )]));
                let clock = ScriptedClock {
                    snap: Rc::clone(&clock_snap),
                };
                let source = ScriptedSource {
                    samples: Rc::clone(&samples),
                };
                let mut sleeper = ScriptedSleeper {
                    clock_snap,
                    samples,
                    steps: VecDeque::from([
                        ScriptedStep {
                            snap: snap("2026-12-04T04:00:01Z", 101),
                            samples: vec![sample_with_packets("eth0", 11_024, 22_048, 110, 220, 2)],
                            signal: false,
                        },
                        ScriptedStep {
                            snap: snap("2026-12-04T04:00:02Z", 102),
                            samples: vec![sample_with_packets("eth0", 14_096, 26_144, 140, 260, 2)],
                            signal: false,
                        },
                    ]),
                    slept_durations: Vec::new(),
                };
                let opts = LiveOptions {
                    interface: "eth0".to_string(),
                    interfaces: vec!["eth0".to_string()],
                    interval_secs: 1,
                    duration_secs: Some(2),
                    mode,
                    json,
                    interactive_tty,
                    tty_width,
                    timezone: TimeZone::UTC,
                };
                let mut out = Vec::new();
                let summary = run_live(&opts, &source, &clock, &mut sleeper, &mut out).unwrap();
                (summary, String::from_utf8(out).unwrap())
            };

        // 1. Rate mode (stream): shows byte rates and p/s per sample, plus packet stats in summary.
        let (rate_summary, rate_text) = make_run(LiveMode::Rate, false, false, None);
        assert_eq!(rate_summary.rx.min_packets_per_sec, 10.0);
        assert_eq!(rate_summary.rx.avg_packets_per_sec, 20.0);
        assert_eq!(rate_summary.rx.max_packets_per_sec, 30.0);
        assert_eq!(rate_summary.rx.total_packets, 40);
        assert_eq!(rate_summary.tx.min_packets_per_sec, 20.0);
        assert_eq!(rate_summary.tx.avg_packets_per_sec, 30.0);
        assert_eq!(rate_summary.tx.max_packets_per_sec, 40.0);
        assert_eq!(rate_summary.tx.total_packets, 60);
        assert_eq!(rate_summary.total.total_packets, 100);
        assert!(rate_text.contains("1.00 KiB/s (    10 p/s)"));
        assert!(rate_text.contains("2.00 KiB/s (    20 p/s)"));
        assert!(rate_text.contains("3.00 KiB/s (    30 p/s)"));
        assert!(rate_text.contains("4.00 KiB/s (    40 p/s)"));
        assert!(rate_text.contains("pkt min:"));
        assert!(rate_text.contains("pkt avg:"));
        assert!(rate_text.contains("pkt max:"));
        assert!(rate_text.contains("packets:"));
        assert!(rate_text.contains("10 p/s"));
        assert!(rate_text.contains("100"));

        // 2. Transfer mode (stream): shows byte rates and cumulative IEC 1024 session totals.
        let (_, transfer_text) = make_run(LiveMode::Transfer, false, false, None);
        assert!(transfer_text.contains("1.00 KiB/s (  1.00 KiB)"));
        assert!(transfer_text.contains("2.00 KiB/s (  2.00 KiB)"));
        assert!(transfer_text.contains("3.00 KiB/s (  4.00 KiB)"));
        assert!(transfer_text.contains("4.00 KiB/s (  6.00 KiB)"));
        assert!(transfer_text.contains("pkt min:"));
        assert!(transfer_text.contains("packets:"));

        // 3. Transfer mode (80-col TTY): fits strictly within 79 chars without wrapping.
        let (_, tty_transfer_text) = make_run(LiveMode::Transfer, false, true, Some(80));
        let (before_summary, _) = tty_transfer_text
            .split_once("\n\neth0 summary")
            .expect("TTY transfer output must contain summary");
        let frames: Vec<&str> = before_summary.split("\r\x1b[2K").skip(1).collect();
        assert_eq!(frames.len(), 2);
        for frame in &frames {
            assert!(
                frame.chars().count() <= 79,
                "80-col transfer frame exceeded 79 chars: {frame:?}"
            );
        }
        assert!(frames[1].contains("4.00 KiB"));
        assert!(frames[1].contains("6.00 KiB"));

        // 4. NDJSON output includes packet rates, packet deltas, session totals, and summary packet stats.
        let (_, json_text) = make_run(LiveMode::Transfer, true, false, None);
        let lines: Vec<&str> = json_text.lines().collect();
        assert_eq!(lines.len(), 3);
        let s1: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(s1["schema_version"], 1);
        assert_eq!(s1["rx_packets"], 10);
        assert_eq!(s1["tx_packets"], 20);
        assert_eq!(s1["total_packets"], 30);
        assert_eq!(s1["rx_packets_per_sec"], 10.0);
        assert_eq!(s1["tx_packets_per_sec"], 20.0);
        assert_eq!(s1["total_packets_per_sec"], 30.0);
        assert_eq!(s1["session_rx_bytes"], 1024);
        assert_eq!(s1["session_tx_bytes"], 2048);
        assert_eq!(s1["session_total_bytes"], 3072);
        assert_eq!(s1["session_rx_packets"], 10);
        assert_eq!(s1["session_tx_packets"], 20);
        assert_eq!(s1["session_total_packets"], 30);

        let s2: serde_json::Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(s2["session_rx_bytes"], 4096);
        assert_eq!(s2["session_tx_bytes"], 6144);
        assert_eq!(s2["session_total_bytes"], 10240);
        assert_eq!(s2["session_rx_packets"], 40);
        assert_eq!(s2["session_tx_packets"], 60);
        assert_eq!(s2["session_total_packets"], 100);

        let sum: serde_json::Value = serde_json::from_str(lines[2]).unwrap();
        assert_eq!(sum["schema_version"], 1);
        assert_eq!(sum["rx"]["min_packets_per_sec"], 10.0);
        assert_eq!(sum["rx"]["avg_packets_per_sec"], 20.0);
        assert_eq!(sum["rx"]["max_packets_per_sec"], 30.0);
        assert_eq!(sum["rx"]["total_packets"], 40);
        assert_eq!(sum["tx"]["total_packets"], 60);
        assert_eq!(sum["total"]["total_packets"], 100);
    }

    #[test]
    fn linux_live_sleeper_completes_short_wait() {
        let mut sleeper = LinuxLiveSleeper::install().unwrap();
        let signaled = sleeper.sleep_or_signal(Duration::from_millis(10)).unwrap();
        assert!(!signaled);
    }
}

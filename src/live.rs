//! Unprivileged live throughput monitoring for `netledger live`.
//!
//! Polls kernel interface counters directly via [`CounterSource`] and [`Clock`]
//! without acquiring `netledger.lock` or touching ledger files.

use std::fmt::{self, Write as _};
use std::io::{self, Write};
use std::time::{Duration, Instant};

use jiff::Timestamp;
use serde::Serialize;

use crate::clock::{Clock, ClockSnapshot};
use crate::sampler::{CounterDelta, compute_u64_delta};
use crate::source::{CounterSource, EntityKey, RawCounterSample};
use crate::units::{format_bytes, format_rate_per_sec};

pub const LIVE_SCHEMA_VERSION: u32 = 1;
pub const DEFAULT_LIVE_INTERVAL_SECS: u32 = 1;
pub const MAX_LIVE_INTERVAL_SECS: u32 = 60;
pub const MAX_LIVE_DURATION_SECS: u32 = 86_400;

const MIN_RATE_COL_WIDTH: usize = 12;

const POLLIN: i16 = 0x1;
const POLLERR: i16 = 0x8;
const POLLHUP: i16 = 0x10;
const POLLNVAL: i16 = 0x20;
const SIGINT: i32 = 2;
const SIGTERM: i32 = 15;
const SHUTDOWN_SIGNALS: [i32; 2] = [SIGTERM, SIGINT];
const SIG_BLOCK: i32 = 0;
const SIG_SETMASK: i32 = 2;
const SFD_CLOEXEC: i32 = 0x80000;
const SFD_NONBLOCK: i32 = 0x800;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveOptions {
    pub interface: String,
    pub interval_secs: u32,
    pub duration_secs: Option<u32>,
    pub json: bool,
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

/// Interruptible sleep abstraction used by [`run_live`].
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

#[repr(C)]
#[derive(Clone, Copy)]
struct SigSet([std::ffi::c_ulong; 16]);

const _: () = assert!(std::mem::size_of::<SigSet>() == 128);
const _: () = assert!(std::mem::align_of::<SigSet>() >= std::mem::align_of::<std::ffi::c_ulong>());

#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

unsafe extern "C" {
    fn sigemptyset(set: *mut SigSet) -> i32;
    fn sigaddset(set: *mut SigSet, signum: i32) -> i32;
    fn sigprocmask(how: i32, set: *const SigSet, oldset: *mut SigSet) -> i32;
    fn signalfd(fd: i32, mask: *const SigSet, flags: i32) -> i32;
    fn poll(fds: *mut PollFd, nfds: u64, timeout: i32) -> i32;
    #[link_name = "read"]
    fn c_read(fd: i32, buf: *mut std::ffi::c_void, count: usize) -> isize;
    #[link_name = "close"]
    fn c_close(fd: i32) -> i32;
}

/// Pure-Rust Linux `signalfd` sleeper handling `SIGINT` and `SIGTERM` cleanly.
pub struct LinuxLiveSleeper {
    fd: i32,
    prev_mask: SigSet,
}

impl LinuxLiveSleeper {
    pub fn install() -> Result<Self, String> {
        let mut mask = SigSet([0; 16]);
        // SAFETY: `mask` is properly aligned and sized for Linux `sigset_t`.
        let rc = unsafe { sigemptyset(&mut mask) };
        if rc != 0 {
            return Err(format!(
                "sigemptyset failed: {}",
                io::Error::last_os_error()
            ));
        }
        for sig in SHUTDOWN_SIGNALS {
            // SAFETY: `mask` was initialized by `sigemptyset` above.
            let rc = unsafe { sigaddset(&mut mask, sig) };
            if rc != 0 {
                return Err(format!(
                    "sigaddset({sig}) failed: {}",
                    io::Error::last_os_error()
                ));
            }
        }
        let mut prev_mask = SigSet([0; 16]);
        // SAFETY: `mask` and `prev_mask` are valid aligned `sigset_t` buffers.
        let rc = unsafe { sigprocmask(SIG_BLOCK, &mask, &mut prev_mask) };
        if rc != 0 {
            return Err(format!(
                "sigprocmask failed: {}",
                io::Error::last_os_error()
            ));
        }
        // SAFETY: `mask` is an initialized, aligned `sigset_t`.
        let fd = unsafe { signalfd(-1, &mask, SFD_CLOEXEC | SFD_NONBLOCK) };
        if fd < 0 {
            let err = io::Error::last_os_error();
            // Restore previous signal mask before returning error.
            let _ = unsafe { sigprocmask(SIG_SETMASK, &prev_mask, std::ptr::null_mut()) };
            return Err(format!("signalfd failed: {err}"));
        }
        Ok(Self { fd, prev_mask })
    }

    fn drain_signals(&self) {
        let mut info = [0u64; 16];
        loop {
            // SAFETY: `info` is a 128-byte aligned buffer matching `struct signalfd_siginfo`.
            let n = unsafe {
                c_read(
                    self.fd,
                    info.as_mut_ptr().cast(),
                    std::mem::size_of_val(&info),
                )
            };
            if n <= 0 {
                break;
            }
        }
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

            let mut pollfd = PollFd {
                fd: self.fd,
                events: POLLIN,
                revents: 0,
            };
            // SAFETY: `pollfd` points to a valid single `PollFd`.
            let rc = unsafe { poll(&mut pollfd, 1, timeout_ms) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(format!("poll failed: {err}"));
            }
            if pollfd.revents & (POLLERR | POLLHUP | POLLNVAL) != 0 {
                return Err(format!(
                    "poll returned error revents on signalfd: {:#x}",
                    pollfd.revents
                ));
            }
            if pollfd.revents & POLLIN != 0 {
                self.drain_signals();
                return Ok(true);
            }
            if Instant::now() >= deadline {
                return Ok(false);
            }
        }
    }
}

impl Drop for LinuxLiveSleeper {
    fn drop(&mut self) {
        // SAFETY: `self.fd` is an open signalfd owned exclusively by this struct.
        unsafe { c_close(self.fd) };
        // SAFETY: `self.prev_mask` was populated by `sigprocmask` in `install`.
        let _ = unsafe { sigprocmask(SIG_SETMASK, &self.prev_mask, std::ptr::null_mut()) };
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct LiveCursor {
    boot_id: String,
    boot_time_ns: u64,
    generation_id: u64,
    rx_bytes: u64,
    tx_bytes: u64,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct DirectionSummary {
    pub min_bytes_per_sec: f64,
    pub avg_bytes_per_sec: f64,
    pub max_bytes_per_sec: f64,
    pub total_bytes: u64,
}

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LiveSummaryRecord {
    pub schema_version: u32,
    #[serde(rename = "type")]
    pub kind: &'static str,
    pub timestamp: String,
    pub interface: String,
    pub samples: u64,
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
}

impl RateAccumulator {
    fn record(&mut self, bytes: u64, rate: f64) {
        self.total_bytes = self.total_bytes.saturating_add(bytes);
        self.min_rate = Some(match self.min_rate {
            Some(prev) => prev.min(rate),
            None => rate,
        });
        self.max_rate = Some(match self.max_rate {
            Some(prev) => prev.max(rate),
            None => rate,
        });
    }

    fn finish(&self, elapsed_secs: f64) -> DirectionSummary {
        let avg = if elapsed_secs > 0.0 {
            self.total_bytes as f64 / elapsed_secs
        } else {
            0.0
        };
        DirectionSummary {
            min_bytes_per_sec: self.min_rate.unwrap_or(0.0),
            avg_bytes_per_sec: avg,
            max_bytes_per_sec: self.max_rate.unwrap_or(0.0),
            total_bytes: self.total_bytes,
        }
    }
}

/// Stateful per-interface live rate tracker.
#[derive(Debug)]
pub struct LiveTracker {
    interface: String,
    baseline: Option<LiveCursor>,
    last_boot_time_ns: Option<u64>,
    samples: u64,
    elapsed_secs: f64,
    rx: RateAccumulator,
    tx: RateAccumulator,
    total: RateAccumulator,
}

impl LiveTracker {
    pub fn new(interface: String) -> Self {
        Self {
            interface,
            baseline: None,
            last_boot_time_ns: None,
            samples: 0,
            elapsed_secs: 0.0,
            rx: RateAccumulator::default(),
            tx: RateAccumulator::default(),
            total: RateAccumulator::default(),
        }
    }

    /// Establishes the initial counter baseline before the first interval wait.
    pub fn seed(&mut self, snap: &ClockSnapshot, raw: &[RawCounterSample]) {
        self.last_boot_time_ns = Some(snap.boot_time_ns);
        self.baseline = find_interface_sample(raw, &self.interface).map(|sample| LiveCursor {
            boot_id: snap.boot_id.clone(),
            boot_time_ns: snap.boot_time_ns,
            generation_id: sample.generation_id,
            rx_bytes: sample.rx_bytes,
            tx_bytes: sample.tx_bytes,
        });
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

        let Some(sample) = find_interface_sample(raw, &self.interface) else {
            self.baseline = None;
            return LiveSampleRecord {
                schema_version: LIVE_SCHEMA_VERSION,
                kind: "sample",
                timestamp: snap.wall_time.to_string(),
                interface: self.interface.clone(),
                interval_secs: tick_elapsed_secs,
                status: LiveSampleStatus::Waiting,
                rx_bytes: 0,
                tx_bytes: 0,
                total_bytes: 0,
                rx_bytes_per_sec: 0.0,
                tx_bytes_per_sec: 0.0,
                total_bytes_per_sec: 0.0,
                note: Some(format!("interface '{}' is not present", self.interface)),
            };
        };

        let next_cursor = LiveCursor {
            boot_id: snap.boot_id.clone(),
            boot_time_ns: snap.boot_time_ns,
            generation_id: sample.generation_id,
            rx_bytes: sample.rx_bytes,
            tx_bytes: sample.tx_bytes,
        };

        let Some(prev) = self.baseline.take() else {
            self.baseline = Some(next_cursor);
            return self.reset_record(
                snap.wall_time,
                tick_elapsed_secs,
                "interface reappeared; baseline re-established",
            );
        };

        if snap.boot_id != prev.boot_id || snap.boot_time_ns <= prev.boot_time_ns {
            self.baseline = Some(next_cursor);
            return self.reset_record(
                snap.wall_time,
                tick_elapsed_secs,
                "clock reset; baseline re-established",
            );
        }

        let boot_dt_ns = snap.boot_time_ns - prev.boot_time_ns;
        let interval_secs = boot_dt_ns as f64 / 1_000_000_000.0;

        if sample.generation_id != prev.generation_id {
            self.baseline = Some(next_cursor);
            return self.reset_record(
                snap.wall_time,
                interval_secs,
                format!(
                    "ifindex changed ({} -> {}); baseline re-established",
                    prev.generation_id, sample.generation_id
                ),
            );
        }

        let rx_delta = compute_u64_delta(prev.rx_bytes, sample.rx_bytes, boot_dt_ns);
        let tx_delta = compute_u64_delta(prev.tx_bytes, sample.tx_bytes, boot_dt_ns);
        self.baseline = Some(next_cursor);

        if matches!(rx_delta, CounterDelta::Reset(_)) || matches!(tx_delta, CounterDelta::Reset(_))
        {
            return self.reset_record(
                snap.wall_time,
                interval_secs,
                "counter reset detected; baseline re-established",
            );
        }

        let rx_bytes = rx_delta.bytes();
        let tx_bytes = tx_delta.bytes();
        let total_bytes = rx_bytes.saturating_add(tx_bytes);
        let rx_rate = rx_bytes as f64 / interval_secs;
        let tx_rate = tx_bytes as f64 / interval_secs;
        let total_rate = total_bytes as f64 / interval_secs;

        self.samples = self.samples.saturating_add(1);
        self.elapsed_secs += interval_secs;
        self.rx.record(rx_bytes, rx_rate);
        self.tx.record(tx_bytes, tx_rate);
        self.total.record(total_bytes, total_rate);

        LiveSampleRecord {
            schema_version: LIVE_SCHEMA_VERSION,
            kind: "sample",
            timestamp: snap.wall_time.to_string(),
            interface: self.interface.clone(),
            interval_secs,
            status: LiveSampleStatus::Ok,
            rx_bytes,
            tx_bytes,
            total_bytes,
            rx_bytes_per_sec: rx_rate,
            tx_bytes_per_sec: tx_rate,
            total_bytes_per_sec: total_rate,
            note: None,
        }
    }

    pub fn summary(&self, timestamp: Timestamp) -> LiveSummaryRecord {
        LiveSummaryRecord {
            schema_version: LIVE_SCHEMA_VERSION,
            kind: "summary",
            timestamp: timestamp.to_string(),
            interface: self.interface.clone(),
            samples: self.samples,
            elapsed_secs: self.elapsed_secs,
            rx: self.rx.finish(self.elapsed_secs),
            tx: self.tx.finish(self.elapsed_secs),
            total: self.total.finish(self.elapsed_secs),
        }
    }

    fn reset_record(
        &self,
        wall_time: Timestamp,
        interval_secs: f64,
        reason: impl Into<String>,
    ) -> LiveSampleRecord {
        LiveSampleRecord {
            schema_version: LIVE_SCHEMA_VERSION,
            kind: "sample",
            timestamp: wall_time.to_string(),
            interface: self.interface.clone(),
            interval_secs,
            status: LiveSampleStatus::Reset,
            rx_bytes: 0,
            tx_bytes: 0,
            total_bytes: 0,
            rx_bytes_per_sec: 0.0,
            tx_bytes_per_sec: 0.0,
            total_bytes_per_sec: 0.0,
            note: Some(reason.into()),
        }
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

pub fn render_sample_text(record: &LiveSampleRecord) -> String {
    match record.status {
        LiveSampleStatus::Ok => format!(
            "  rx: {:>width$}  |  tx: {:>width$}  |  total: {:>width$}\n",
            format_rate_per_sec(record.rx_bytes_per_sec),
            format_rate_per_sec(record.tx_bytes_per_sec),
            format_rate_per_sec(record.total_bytes_per_sec),
            width = MIN_RATE_COL_WIDTH,
        ),
        LiveSampleStatus::Waiting => format!(
            "  waiting: {}\n",
            record.note.as_deref().unwrap_or("interface is not present")
        ),
        LiveSampleStatus::Reset => format!(
            "  reset: {}\n",
            record
                .note
                .as_deref()
                .unwrap_or("counter baseline re-established")
        ),
    }
}

pub fn render_summary_text(summary: &LiveSummaryRecord) -> String {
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

/// Runs the live throughput monitor until `--duration` elapses or a shutdown signal arrives.
pub fn run_live<W: Write>(
    options: &LiveOptions,
    source: &dyn CounterSource,
    clock: &dyn Clock,
    sleeper: &mut dyn LiveSleeper,
    out: &mut W,
) -> Result<LiveSummaryRecord, LiveError> {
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

    let mut tracker = LiveTracker::new(options.interface.clone());
    let initial_snap = clock
        .now()
        .map_err(|err| LiveError::new(format!("clock error: {err}")))?;
    let initial_raw = source
        .read_counters()
        .map_err(|err| LiveError::new(format!("counter source error: {err}")))?;
    tracker.seed(&initial_snap, &initial_raw);

    let mut last_wall_time = initial_snap.wall_time;
    if !options.json && !write_and_flush(out, &render_header(options))? {
        return Ok(tracker.summary(last_wall_time));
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
        let line = if options.json {
            let mut json =
                serde_json::to_string(&record).expect("LiveSampleRecord serialization never fails");
            json.push('\n');
            json
        } else {
            render_sample_text(&record)
        };
        if !write_and_flush(out, &line)? {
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
        RawCounterSample {
            entity: EntityKey::Interface(name.to_string()),
            rx_bytes: rx,
            tx_bytes: tx,
            generation_id: ifindex,
        }
    }

    #[test]
    fn tracker_computes_normal_wrap_reset_ifindex_and_missing() {
        let mut tracker = LiveTracker::new("wg0".to_string());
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
        let mut wrap_tracker = LiveTracker::new("eth0".to_string());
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
            interval_secs: 2,
            duration_secs: Some(6),
            json: true,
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
            interval_secs: 1,
            duration_secs: None,
            json: false,
        };
        let mut out = Vec::new();
        let summary = run_live(&opts, &source, &clock, &mut sleeper, &mut out).unwrap();
        assert_eq!(summary.samples, 1);

        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Monitoring eth0 (interval 1s, press Ctrl+C to stop)"));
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
                interval_secs,
                duration_secs,
                json: false,
            };
            let mut out = Vec::new();
            let err = run_live(&opts, &source, &clock, &mut sleeper, &mut out).unwrap_err();
            assert_eq!(err.message, expected_msg);
            assert!(out.is_empty());
        }
        assert!(sleeper.slept_durations.is_empty());
    }

    #[test]
    fn linux_live_sleeper_completes_short_wait() {
        let mut sleeper = LinuxLiveSleeper::install().unwrap();
        let signaled = sleeper.sleep_or_signal(Duration::from_millis(10)).unwrap();
        assert!(!signaled);
    }
}

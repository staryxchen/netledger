use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

use jiff::civil::Date;
use jiff::tz::TimeZone;

use crate::check::{
    DataDirStatus, EnvProbe, LinuxEnvProbe, format_check_config_cmd, format_install_data_dir_cmd,
    format_missing_interface_warning, run_check,
};
use crate::clock::{Clock, LinuxClock};
use crate::collect;
use crate::config::{Config, ConfigError, DEFAULT_CONFIG_PATH};
use crate::init::{InitOptions, missing_config_hint, run_init, unreadable_config_hint};
use crate::ledger::{LedgerStore, atomic_write_bytes};
use crate::live::{
    DEFAULT_LIVE_INTERVAL_SECS, LinuxLiveSleeper, LiveMode, LiveOptions, LiveSleeper,
    MAX_LIVE_DURATION_SECS, MAX_LIVE_INTERVAL_SECS, parse_live_interfaces, run_live_with_tty_width,
};
use crate::report::{
    AlertMode, AllHistoryReport, AllStatusReport, DEFAULT_HISTORY_DAYS, HistoryGranularity,
    HistoryQuery, HistoryReport, MAX_HISTORY_DAYS, MAX_HISTORY_MONTHS, MAX_HISTORY_WEEKS,
    MAX_HISTORY_YEARS, ReportError, StatusReport, build_alert, build_all_history_with_query,
    build_all_status, build_history_with_query, build_status, format_local_minute,
};
use crate::sampler::sample_once;
use crate::source::{CounterSource, EntityKey, ProcNetDevSource};
use crate::units::format_bytes;

const VERSION: &str = env!("NETLEDGER_VERSION");
const COMMIT: &str = env!("NETLEDGER_COMMIT");
const BUILD_TIME: &str = env!("NETLEDGER_BUILD_TIME");
const METRICS_FILE_MODE: u32 = 0o644;

pub trait Runtime {
    fn env_probe(&self) -> &dyn EnvProbe;
    fn clock(&self) -> &dyn Clock;
    fn counter_source(&self, interfaces: &[String]) -> Box<dyn CounterSource>;
    fn live_sleeper(&self) -> Result<Box<dyn LiveSleeper>, String>;

    fn stdout_is_terminal(&self) -> bool {
        false
    }

    /// Returns the terminal type (typically `$TERM`) for stdout.
    ///
    /// The default `None` disables interactive TTY refresh in `netledger live` even when
    /// `stdout_is_terminal()` returns `true`, causing it to fall back to timestamped streaming
    /// output. Custom `Runtime` implementations that enable `stdout_is_terminal()` should
    /// override this to return a capable `TERM` value if interactive refresh is desired.
    fn stdout_term(&self) -> Option<String> {
        None
    }

    fn stdout_terminal_width(&self) -> Option<usize> {
        None
    }
}

const STDOUT_FILENO: std::ffi::c_int = 1;

#[cfg(target_env = "musl")]
type IoctlRequest = std::ffi::c_int;
#[cfg(not(target_env = "musl"))]
type IoctlRequest = std::ffi::c_ulong;

const TIOCGWINSZ: IoctlRequest = 0x5413;

#[repr(C)]
#[allow(dead_code)]
struct WinSize {
    ws_row: u16,
    ws_col: u16,
    ws_xpixel: u16,
    ws_ypixel: u16,
}

unsafe extern "C" {
    fn ioctl(fd: std::ffi::c_int, request: IoctlRequest, ...) -> std::ffi::c_int;
}

fn parse_terminal_columns(raw: &str) -> Option<usize> {
    raw.trim().parse::<usize>().ok().filter(|&cols| cols > 0)
}

fn term_supports_interactive_refresh(term: Option<&str>) -> bool {
    let Some(raw) = term else {
        return false;
    };
    let trimmed = raw.trim();
    !trimmed.is_empty() && !trimmed.eq_ignore_ascii_case("dumb")
}

fn detect_stdout_terminal_width() -> Option<usize> {
    let mut ws = WinSize {
        ws_row: 0,
        ws_col: 0,
        ws_xpixel: 0,
        ws_ypixel: 0,
    };
    // SAFETY: `ws` is a valid, properly aligned `struct winsize` buffer for `TIOCGWINSZ`.
    let rc = unsafe { ioctl(STDOUT_FILENO, TIOCGWINSZ, &raw mut ws) };
    if rc == 0 && ws.ws_col > 0 {
        return Some(usize::from(ws.ws_col));
    }
    std::env::var("COLUMNS")
        .ok()
        .as_deref()
        .and_then(parse_terminal_columns)
}

#[derive(Debug, Default)]
pub struct LinuxRuntime {
    probe: LinuxEnvProbe,
    clock: LinuxClock,
}

impl Runtime for LinuxRuntime {
    fn env_probe(&self) -> &dyn EnvProbe {
        &self.probe
    }

    fn clock(&self) -> &dyn Clock {
        &self.clock
    }

    fn counter_source(&self, interfaces: &[String]) -> Box<dyn CounterSource> {
        Box::new(ProcNetDevSource::new(interfaces.to_vec()))
    }

    fn live_sleeper(&self) -> Result<Box<dyn LiveSleeper>, String> {
        Ok(Box::new(LinuxLiveSleeper::install()?))
    }

    fn stdout_is_terminal(&self) -> bool {
        std::io::stdout().is_terminal()
    }

    fn stdout_term(&self) -> Option<String> {
        std::env::var("TERM").ok()
    }

    fn stdout_terminal_width(&self) -> Option<usize> {
        detect_stdout_terminal_width()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Help(Option<String>),
    Version,
    Init {
        config_path: PathBuf,
        write: bool,
        force: bool,
        interface: Option<String>,
        timezone: Option<String>,
        data_dir: Option<String>,
    },
    CheckConfig {
        config_path: PathBuf,
        json: bool,
    },
    Sample {
        config_path: PathBuf,
        quiet: bool,
    },
    Collect {
        config_path: PathBuf,
        quiet: bool,
    },
    Status {
        config_path: PathBuf,
        interface: Option<String>,
        all: bool,
        compact: bool,
        oneline: bool,
        csv: bool,
        json: bool,
        check_quota: bool,
    },
    Alert {
        config_path: PathBuf,
        interface: Option<String>,
        estimate: bool,
        quiet: bool,
        json: bool,
        fail_on_unhealthy: bool,
    },
    History {
        config_path: PathBuf,
        interface: Option<String>,
        all: bool,
        granularity: HistoryGranularity,
        limit: u32,
        begin: Option<Date>,
        end: Option<Date>,
        top: Option<u32>,
        csv: bool,
        json: bool,
        by_service: bool,
    },
    Live {
        config_path: Option<PathBuf>,
        interface: Option<String>,
        interval_secs: u32,
        duration_secs: Option<u32>,
        mode: LiveMode,
        stream: bool,
        json: bool,
    },
    Metrics {
        config_path: PathBuf,
        interface: Option<String>,
        output: Option<PathBuf>,
    },
}

pub fn version_line() -> String {
    format!("netledger {VERSION} (commit {COMMIT}, built {BUILD_TIME})")
}

pub fn usage_text() -> &'static str {
    "netledger - lightweight Linux network traffic ledger\n\
     \n\
     USAGE:\n\
     \x20   netledger [OPTIONS] <COMMAND>\n\
     \n\
     COMMANDS:\n\
     \x20   init            Detect host interface and timezone and generate config.toml\n\
     \x20   sample          Collect one counter snapshot and persist atomically\n\
     \x20   collect         Run the resident sampler until SIGTERM\n\
     \x20   status          Show traffic summary (yesterday, today, periods, all-time)\n\
     \x20   history         Show daily, weekly, monthly, or yearly traffic history\n\
     \x20   alert           Evaluate current billing period usage against configured quota\n\
     \x20   live            Stream live interface throughput rates\n\
     \x20   metrics         Export read-only Prometheus 0.0.4 text metrics\n\
     \x20   check-config    Validate config file and runtime environment\n\
     \x20   version         Print version information\n\
     \x20   help [COMMAND]  Print global or command-specific help\n\
     \n\
     OPTIONS:\n\
     \x20   -c, --config <PATH>   Path to config file (default: /etc/netledger/config.toml)\n\
     \x20   -V, --version         Print version information\n\
     \x20   -h, --help            Print this help message\n\
     \n\
     Run 'netledger <COMMAND> --help' or 'netledger help <COMMAND>' for command-specific options.\n"
}

pub fn subcommand_usage_text(subcommand: &str) -> Option<&'static str> {
    match subcommand {
        "init" => Some(
            "netledger init - detect host interface and timezone and generate config.toml\n\
             \n\
             USAGE:\n\
             \x20   netledger init [OPTIONS]\n\
             \n\
             OPTIONS:\n\
             \x20   -c, --config <PATH>      Path to config file (default: /etc/netledger/config.toml)\n\
             \x20   -i, --interface <NAME>   Override detected network interface\n\
             \x20   --write                  Write generated config to target path\n\
             \x20   --force                  Overwrite existing config file (requires --write)\n\
             \x20   --timezone <IANA>        Override detected IANA timezone\n\
             \x20   --data-dir <PATH>        Override data_dir path\n\
             \x20   -h, --help               Print this help message\n",
        ),
        "sample" => Some(
            "netledger sample - collect one counter snapshot and persist atomically\n\
             \n\
             USAGE:\n\
             \x20   netledger sample [OPTIONS]\n\
             \n\
             OPTIONS:\n\
             \x20   -c, --config <PATH>   Path to config file (default: /etc/netledger/config.toml)\n\
             \x20   --quiet               Suppress normal output\n\
             \x20   -h, --help            Print this help message\n",
        ),
        "collect" => Some(
            "netledger collect - run the resident sampler until SIGTERM\n\
             \n\
             USAGE:\n\
             \x20   netledger collect [OPTIONS]\n\
             \n\
             OPTIONS:\n\
             \x20   -c, --config <PATH>   Path to config file (default: /etc/netledger/config.toml)\n\
             \x20   --quiet               Suppress normal output\n\
             \x20   -h, --help            Print this help message\n",
        ),
        "status" => Some(
            "netledger status - show traffic summary (yesterday, today, periods, all-time)\n\
             \n\
             USAGE:\n\
             \x20   netledger status [OPTIONS]\n\
             \n\
             OPTIONS:\n\
             \x20   -c, --config <PATH>      Path to config file (default: /etc/netledger/config.toml)\n\
             \x20   -i, --interface <NAME>   Target configured interface (supports iface1+iface2 merge)\n\
             \x20   --all                    Show all configured interfaces (cannot be combined with -i/--interface or --check-quota)\n\
             \x20   --compact                Single-line human-readable summary output\n\
             \x20   --oneline                Semicolon-delimited raw-byte single-line output (15 columns)\n\
             \x20   --csv                    Emit RFC-4180 CSV output with header (raw bytes)\n\
             \x20   --json                   Emit JSON output\n\
             \x20   --check-quota            Exit with quota status code (0=ok, 3=warn, 4=exceeded; requires [billing] monthly_quota_gib)\n\
             \x20   -h, --help               Print this help message\n\
             \n\
             --compact, --oneline, --csv, and --json are mutually exclusive.\n",
        ),
        "alert" => Some(
            "netledger alert - evaluate current billing period usage against configured quota\n\
             \n\
             USAGE:\n\
             \x20   netledger alert [OPTIONS]\n\
             \n\
             OPTIONS:\n\
             \x20   -c, --config <PATH>      Path to config file (default: /etc/netledger/config.toml)\n\
             \x20   -i, --interface <NAME>   Target configured interface (supports iface1+iface2 merge)\n\
             \x20   --estimate               Evaluate projected end-of-period traffic instead of actual usage\n\
             \x20   --fail-on-unhealthy      Exit with code 1 when quota is ok and interface is missing, has no samples, or data is stale\n\
             \x20   --quiet                  Suppress normal output (cannot be combined with --json)\n\
             \x20   --json                   Emit JSON output (cannot be combined with --quiet)\n\
             \x20   -h, --help               Print this help message\n",
        ),
        "history" => Some(
            "netledger history - show daily, weekly, monthly, or yearly traffic history\n\
             \n\
             USAGE:\n\
             \x20   netledger history [OPTIONS]\n\
             \n\
             OPTIONS:\n\
             \x20   -c, --config <PATH>      Path to config file (default: /etc/netledger/config.toml)\n\
             \x20   -i, --interface <NAME>   Target configured interface (supports iface1+iface2 merge)\n\
             \x20   --all                    Show all configured interfaces (cannot be combined with -i/--interface or --by-service)\n\
             \x20   --days <N>               Show last N days (1..=3650, default: 7)\n\
             \x20   --weeks <N>              Show last N ISO weeks (1..=520)\n\
             \x20   --months <N>             Show last N months (1..=120)\n\
             \x20   --years <N>              Show last N years (1..=10)\n\
             \x20   --begin <YYYY-MM-DD>     Start date for daily history (inclusive)\n\
             \x20   --end <YYYY-MM-DD>       End date for daily history (inclusive)\n\
             \x20   --top <N>                Show top N days by total traffic (1..=3650)\n\
             \x20   --by-service             Show services and unattributed (requires [services] enabled = true)\n\
             \x20   --csv                    Emit RFC-4180 CSV output with header (cannot be combined with --json)\n\
             \x20   --json                   Emit JSON output (cannot be combined with --csv)\n\
             \x20   -h, --help               Print this help message\n\
             \n\
             --days, --weeks, --months, and --years are mutually exclusive.\n\
             --begin, --end, and --top apply to daily history only (combinable with each other,\n\
             not with --days/--weeks/--months/--years).\n",
        ),
        "live" => Some(
            "netledger live - stream live interface throughput rates\n\
             \n\
             USAGE:\n\
             \x20   netledger live [OPTIONS]\n\
             \n\
             OPTIONS:\n\
             \x20   -c, --config <PATH>      Path to config file (default: /etc/netledger/config.toml; optional with -i)\n\
             \x20   -i, --interface <NAME>   Target interface or iface1+iface2 merge (works without config.toml)\n\
             \x20   --interval <SECS>        Polling interval in seconds (1..=60, default: 1)\n\
             \x20   --duration <SECS>        Stop live monitoring after N seconds (1..=86400)\n\
             \x20   --mode <MODE>            Display mode: rate (bytes/s + p/s, default) or transfer (bytes/s + session total)\n\
             \x20   --stream                 Emit timestamped line-by-line text instead of TTY in-place refresh\n\
             \x20   --json                   Emit newline-delimited JSON (NDJSON) output (cannot be combined with --stream)\n\
             \x20   -h, --help               Print this help message\n\
             \n\
             On an interactive TTY with a non-empty TERM other than dumb, text output refreshes a single line\n\
             in place and adapts truncation to the latest terminal width on each sample. When piped, with\n\
             --stream, or when TERM is unset, empty, or dumb, each sample and status line is prefixed with a\n\
             local timestamp without ANSI escape sequences.\n",
        ),
        "metrics" => Some(
            "netledger metrics - export read-only Prometheus 0.0.4 text metrics\n\
             \n\
             USAGE:\n\
             \x20   netledger metrics [OPTIONS]\n\
             \n\
             OPTIONS:\n\
             \x20   -c, --config <PATH>      Path to config file (default: /etc/netledger/config.toml)\n\
             \x20   -i, --interface <NAME>   Export only a configured interface (supports iface1+iface2 merge)\n\
             \x20   --output <PATH>          Atomically write Prometheus text to file instead of stdout\n\
             \x20   -h, --help               Print this help message\n",
        ),
        "check-config" => Some(
            "netledger check-config - validate config file and runtime environment\n\
             \n\
             USAGE:\n\
             \x20   netledger check-config [OPTIONS]\n\
             \n\
             OPTIONS:\n\
             \x20   -c, --config <PATH>   Path to config file (default: /etc/netledger/config.toml)\n\
             \x20   --json                Emit JSON output\n\
             \x20   -h, --help            Print this help message\n",
        ),
        "version" => Some(
            "netledger version - print version information\n\
             \n\
             USAGE:\n\
             \x20   netledger version\n\
             \n\
             OPTIONS:\n\
             \x20   -h, --help   Print this help message\n",
        ),
        "help" => Some(
            "netledger help - print global or command-specific help\n\
             \n\
             USAGE:\n\
             \x20   netledger help [COMMAND]\n\
             \n\
             OPTIONS:\n\
             \x20   -h, --help   Print this help message\n",
        ),
        _ => None,
    }
}

const OPT_CONFIG: u32 = 1 << 0;
const OPT_INTERFACE: u32 = 1 << 1;
const OPT_TIMEZONE: u32 = 1 << 2;
const OPT_DATA_DIR: u32 = 1 << 3;
const OPT_WRITE: u32 = 1 << 4;
const OPT_FORCE: u32 = 1 << 5;
const OPT_DAYS: u32 = 1 << 6;
const OPT_MONTHS: u32 = 1 << 7;
const OPT_ALL: u32 = 1 << 8;
const OPT_BEGIN: u32 = 1 << 9;
const OPT_END: u32 = 1 << 10;
const OPT_TOP: u32 = 1 << 11;
const OPT_INTERVAL: u32 = 1 << 12;
const OPT_DURATION: u32 = 1 << 13;
const OPT_COMPACT: u32 = 1 << 14;
const OPT_BY_SERVICE: u32 = 1 << 15;
const OPT_QUIET: u32 = 1 << 16;
const OPT_JSON: u32 = 1 << 17;
const OPT_CHECK_QUOTA: u32 = 1 << 18;
const OPT_ESTIMATE: u32 = 1 << 19;
const OPT_STREAM: u32 = 1 << 20;
const OPT_FAIL_ON_UNHEALTHY: u32 = 1 << 21;
const OPT_OUTPUT: u32 = 1 << 22;
const OPT_WEEKS: u32 = 1 << 23;
const OPT_YEARS: u32 = 1 << 24;
const OPT_MODE: u32 = 1 << 25;
const OPT_ONELINE: u32 = 1 << 26;
const OPT_CSV: u32 = 1 << 27;

const ALLOWED_NONE: u32 = 0;
const ALLOWED_INIT: u32 =
    OPT_CONFIG | OPT_WRITE | OPT_FORCE | OPT_INTERFACE | OPT_TIMEZONE | OPT_DATA_DIR;
const ALLOWED_CHECK_CONFIG: u32 = OPT_CONFIG | OPT_JSON;
const ALLOWED_SAMPLE_OR_COLLECT: u32 = OPT_CONFIG | OPT_QUIET;
const ALLOWED_STATUS: u32 = OPT_CONFIG
    | OPT_INTERFACE
    | OPT_ALL
    | OPT_COMPACT
    | OPT_ONELINE
    | OPT_CSV
    | OPT_JSON
    | OPT_CHECK_QUOTA;
const ALLOWED_ALERT: u32 =
    OPT_CONFIG | OPT_INTERFACE | OPT_ESTIMATE | OPT_QUIET | OPT_JSON | OPT_FAIL_ON_UNHEALTHY;
const ALLOWED_HISTORY: u32 = OPT_CONFIG
    | OPT_INTERFACE
    | OPT_ALL
    | OPT_DAYS
    | OPT_WEEKS
    | OPT_MONTHS
    | OPT_YEARS
    | OPT_BEGIN
    | OPT_END
    | OPT_TOP
    | OPT_BY_SERVICE
    | OPT_CSV
    | OPT_JSON;
const ALLOWED_LIVE: u32 =
    OPT_CONFIG | OPT_INTERFACE | OPT_INTERVAL | OPT_DURATION | OPT_MODE | OPT_STREAM | OPT_JSON;
const ALLOWED_METRICS: u32 = OPT_CONFIG | OPT_INTERFACE | OPT_OUTPUT;

#[derive(Debug, Clone, PartialEq, Eq)]
struct ParseError {
    message: String,
    help_command: Option<String>,
}

fn parse_err(message: impl Into<String>, subcommand: Option<&str>) -> ParseError {
    let help_command = subcommand
        .filter(|cmd| subcommand_usage_text(cmd).is_some())
        .map(str::to_string);
    ParseError {
        message: message.into(),
        help_command,
    }
}

#[cfg(test)]
fn parse_args<I, S>(args: I) -> Result<Command, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    parse_args_with_context(args).map_err(|err| err.message)
}

fn parse_args_with_context<I, S>(args: I) -> Result<Command, ParseError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let items: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();
    if items.is_empty() {
        return Ok(Command::Help(None));
    }

    let mut config_path: Option<PathBuf> = None;
    let mut interface: Option<String> = None;
    let mut output: Option<PathBuf> = None;
    let mut timezone: Option<String> = None;
    let mut data_dir: Option<String> = None;
    let mut help_topic: Option<String> = None;
    let mut days: Option<u32> = None;
    let mut weeks: Option<u32> = None;
    let mut months: Option<u32> = None;
    let mut years: Option<u32> = None;
    let mut begin: Option<Date> = None;
    let mut end: Option<Date> = None;
    let mut top: Option<u32> = None;
    let mut interval: Option<u32> = None;
    let mut duration: Option<u32> = None;
    let mut mode: Option<LiveMode> = None;
    let mut flags = BoolFlags::default();
    let mut help = false;
    let mut version = false;
    let mut state = ArgState::new(&items);

    while state.idx < state.items.len() {
        let arg = state.items[state.idx].as_str();
        let (flag, inline) = if arg.starts_with("--") {
            match arg.split_once('=') {
                Some((f, v)) => (f, Some(v)),
                None => (arg, None),
            }
        } else {
            (arg, None)
        };
        if let Some((slot, opt_bit)) = flags.slot(flag) {
            if inline.is_some() {
                return Err(state.err(format!("'{flag}' does not take a value")));
            }
            *slot = true;
            state.seen_opts.push((opt_bit, flag));
            state.idx += 1;
            continue;
        }
        match (flag, inline) {
            ("-h" | "--help", inline) => {
                if inline.is_some() {
                    return Err(state.err(format!("'{flag}' does not take a value")));
                }
                help = true;
                state.idx += 1;
            }
            ("-V" | "--version", inline) => {
                if inline.is_some() {
                    return Err(state.err(format!("'{flag}' does not take a value")));
                }
                version = true;
                state.idx += 1;
            }
            ("-c" | "--config", inline) => {
                let val = state.take_value(flag, inline, false)?;
                config_path = Some(PathBuf::from(val));
                state.seen_opts.push((OPT_CONFIG, flag));
            }
            ("-i" | "--interface", inline) => {
                let val = state.take_value(flag, inline, false)?;
                interface = Some(val.to_string());
                state.seen_opts.push((OPT_INTERFACE, flag));
            }
            ("--output", inline) => {
                let val = state.take_value(flag, inline, false)?;
                output = Some(PathBuf::from(val));
                state.seen_opts.push((OPT_OUTPUT, flag));
            }
            ("--timezone", inline) => {
                let val = state.take_value(flag, inline, false)?;
                timezone = Some(val.to_string());
                state.seen_opts.push((OPT_TIMEZONE, flag));
            }
            ("--data-dir", inline) => {
                let val = state.take_value(flag, inline, false)?;
                data_dir = Some(val.to_string());
                state.seen_opts.push((OPT_DATA_DIR, flag));
            }
            ("--days", inline) => {
                days =
                    Some(state.parse_positive_u32_opt(flag, inline, MAX_HISTORY_DAYS, OPT_DAYS)?);
            }
            ("--weeks", inline) => {
                weeks = Some(state.parse_positive_u32_opt(
                    flag,
                    inline,
                    MAX_HISTORY_WEEKS,
                    OPT_WEEKS,
                )?);
            }
            ("--months", inline) => {
                months = Some(state.parse_positive_u32_opt(
                    flag,
                    inline,
                    MAX_HISTORY_MONTHS,
                    OPT_MONTHS,
                )?);
            }
            ("--years", inline) => {
                years = Some(state.parse_positive_u32_opt(
                    flag,
                    inline,
                    MAX_HISTORY_YEARS,
                    OPT_YEARS,
                )?);
            }
            ("--begin", inline) => {
                begin = Some(state.parse_date_opt(flag, inline, OPT_BEGIN)?);
            }
            ("--end", inline) => {
                end = Some(state.parse_date_opt(flag, inline, OPT_END)?);
            }
            ("--top", inline) => {
                top =
                    Some(state.parse_positive_u32_opt(flag, inline, MAX_HISTORY_DAYS, OPT_TOP)?);
            }
            ("--interval", inline) => {
                interval = Some(state.parse_positive_u32_opt(
                    flag,
                    inline,
                    MAX_LIVE_INTERVAL_SECS,
                    OPT_INTERVAL,
                )?);
            }
            ("--duration", inline) => {
                duration = Some(state.parse_positive_u32_opt(
                    flag,
                    inline,
                    MAX_LIVE_DURATION_SECS,
                    OPT_DURATION,
                )?);
            }
            ("--mode", inline) => {
                let val = state.take_value(flag, inline, false)?;
                mode = Some(parse_live_mode(val).map_err(|msg| state.err(msg))?);
                state.seen_opts.push((OPT_MODE, flag));
            }
            _ if arg.starts_with('-') => {
                return Err(state.err(format!("unknown option '{arg}'")));
            }
            _ => {
                if state.subcommand.is_none() {
                    state.subcommand = Some(arg.to_string());
                    state.idx += 1;
                } else if state.subcommand.as_deref() == Some("help") && help_topic.is_none() {
                    help_topic = Some(arg.to_string());
                    state.idx += 1;
                } else {
                    return Err(state.err(format!("unexpected argument '{arg}'")));
                }
            }
        }
    }

    let ArgState {
        subcommand,
        seen_opts,
        ..
    } = state;
    let BoolFlags {
        all,
        write,
        force,
        compact,
        oneline,
        csv,
        quiet,
        stream,
        json,
        by_service,
        check_quota,
        estimate,
        fail_on_unhealthy,
    } = flags;

    if help {
        let target = if subcommand.as_deref() == Some("help") {
            help_topic.or(subcommand)
        } else {
            subcommand
        };
        if let Some(cmd) = target {
            if subcommand_usage_text(&cmd).is_none() {
                return Err(parse_err(format!("unknown command '{cmd}'"), None));
            }
            return Ok(Command::Help(Some(cmd)));
        }
        return Ok(Command::Help(None));
    }

    if version {
        if subcommand.is_some() || !seen_opts.is_empty() {
            return Err(parse_err(
                "'--version' cannot be combined with commands or other options",
                subcommand.as_deref(),
            ));
        }
        return Ok(Command::Version);
    }

    let cmd = match subcommand.as_deref() {
        None => return Err(parse_err("missing command", None)),
        Some("help") => {
            check_allowed_opts(&seen_opts, ALLOWED_NONE, "help")?;
            if let Some(topic) = help_topic {
                if subcommand_usage_text(&topic).is_none() {
                    return Err(parse_err(format!("unknown command '{topic}'"), None));
                }
                Command::Help(Some(topic))
            } else {
                Command::Help(None)
            }
        }
        Some("version") => {
            check_allowed_opts(&seen_opts, ALLOWED_NONE, "version")?;
            Command::Version
        }
        Some("init") => {
            check_allowed_opts(&seen_opts, ALLOWED_INIT, "init")?;
            if force && !write {
                return Err(parse_err("'--force' requires '--write'", Some("init")));
            }
            Command::Init {
                config_path: config_path.unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH)),
                write,
                force,
                interface,
                timezone,
                data_dir,
            }
        }
        Some("check-config") => {
            check_allowed_opts(&seen_opts, ALLOWED_CHECK_CONFIG, "check-config")?;
            Command::CheckConfig {
                config_path: config_path.unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH)),
                json,
            }
        }
        Some("sample") => {
            check_allowed_opts(&seen_opts, ALLOWED_SAMPLE_OR_COLLECT, "sample")?;
            Command::Sample {
                config_path: config_path.unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH)),
                quiet,
            }
        }
        Some("collect") => {
            check_allowed_opts(&seen_opts, ALLOWED_SAMPLE_OR_COLLECT, "collect")?;
            Command::Collect {
                config_path: config_path.unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH)),
                quiet,
            }
        }
        Some("status") => {
            check_allowed_opts(&seen_opts, ALLOWED_STATUS, "status")?;
            if all && interface.is_some() {
                return Err(parse_err(
                    "'--all' and '-i/--interface' cannot be used together",
                    Some("status"),
                ));
            }
            if all && check_quota {
                return Err(parse_err(
                    "'--all' and '--check-quota' cannot be used together",
                    Some("status"),
                ));
            }
            let mut status_formats = Vec::new();
            if compact {
                status_formats.push("--compact");
            }
            if oneline {
                status_formats.push("--oneline");
            }
            if csv {
                status_formats.push("--csv");
            }
            if json {
                status_formats.push("--json");
            }
            if status_formats.len() > 1 {
                return Err(parse_err(
                    format!(
                        "'{}' and '{}' cannot be used together",
                        status_formats[0], status_formats[1]
                    ),
                    Some("status"),
                ));
            }
            Command::Status {
                config_path: config_path.unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH)),
                interface,
                all,
                compact,
                oneline,
                csv,
                json,
                check_quota,
            }
        }
        Some("alert") => {
            check_allowed_opts(&seen_opts, ALLOWED_ALERT, "alert")?;
            if quiet && json {
                return Err(parse_err(
                    "'--quiet' and '--json' cannot be used together",
                    Some("alert"),
                ));
            }
            Command::Alert {
                config_path: config_path.unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH)),
                interface,
                estimate,
                quiet,
                json,
                fail_on_unhealthy,
            }
        }
        Some("history") => {
            check_allowed_opts(&seen_opts, ALLOWED_HISTORY, "history")?;
            if all && interface.is_some() {
                return Err(parse_err(
                    "'--all' and '-i/--interface' cannot be used together",
                    Some("history"),
                ));
            }
            if all && by_service {
                return Err(parse_err(
                    "'--all' and '--by-service' cannot be used together",
                    Some("history"),
                ));
            }
            if (days.is_some() || weeks.is_some() || months.is_some() || years.is_some())
                && (begin.is_some() || end.is_some() || top.is_some())
            {
                return Err(parse_err(
                    "'--days', '--weeks', '--months', and '--years' cannot be used together with '--begin', '--end', or '--top'",
                    Some("history"),
                ));
            }
            if let (Some(b), Some(e)) = (begin, end) {
                if b > e {
                    return Err(parse_err(
                        format!("'--begin' ({b}) cannot be later than '--end' ({e})"),
                        Some("history"),
                    ));
                }
            }
            let (granularity, limit) = match (days, weeks, months, years) {
                (Some(d), None, None, None) => (HistoryGranularity::Daily, d),
                (None, Some(w), None, None) => (HistoryGranularity::Weekly, w),
                (None, None, Some(m), None) => (HistoryGranularity::Monthly, m),
                (None, None, None, Some(y)) => (HistoryGranularity::Yearly, y),
                (None, None, None, None) => (HistoryGranularity::Daily, DEFAULT_HISTORY_DAYS),
                _ => {
                    return Err(parse_err(
                        "'--days', '--weeks', '--months', and '--years' cannot be used together",
                        Some("history"),
                    ));
                }
            };
            if csv && json {
                return Err(parse_err(
                    "'--csv' and '--json' cannot be used together",
                    Some("history"),
                ));
            }
            Command::History {
                config_path: config_path.unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH)),
                interface,
                all,
                granularity,
                limit,
                begin,
                end,
                top,
                csv,
                json,
                by_service,
            }
        }
        Some("live") => {
            check_allowed_opts(&seen_opts, ALLOWED_LIVE, "live")?;
            if stream && json {
                return Err(parse_err(
                    "'--stream' and '--json' cannot be used together",
                    Some("live"),
                ));
            }
            Command::Live {
                config_path,
                interface,
                interval_secs: interval.unwrap_or(DEFAULT_LIVE_INTERVAL_SECS),
                duration_secs: duration,
                mode: mode.unwrap_or_default(),
                stream,
                json,
            }
        }
        Some("metrics") => {
            check_allowed_opts(&seen_opts, ALLOWED_METRICS, "metrics")?;
            Command::Metrics {
                config_path: config_path.unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH)),
                interface,
                output,
            }
        }
        Some(other) => return Err(parse_err(format!("unknown command '{other}'"), None)),
    };

    Ok(cmd)
}

fn check_allowed_opts(
    seen_opts: &[(u32, &str)],
    allowed: u32,
    target: &str,
) -> Result<(), ParseError> {
    for &(bit, opt) in seen_opts {
        if allowed & bit == 0 {
            return Err(parse_err(
                format!("'{opt}' is not valid for '{target}'"),
                Some(target),
            ));
        }
    }
    Ok(())
}

fn is_negative_number(token: &str) -> bool {
    let Some(rest) = token.strip_prefix('-') else {
        return false;
    };
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
}

#[derive(Default)]
struct BoolFlags {
    all: bool,
    write: bool,
    force: bool,
    compact: bool,
    oneline: bool,
    csv: bool,
    quiet: bool,
    stream: bool,
    json: bool,
    by_service: bool,
    check_quota: bool,
    estimate: bool,
    fail_on_unhealthy: bool,
}

impl BoolFlags {
    fn slot(&mut self, flag: &str) -> Option<(&mut bool, u32)> {
        match flag {
            "--write" => Some((&mut self.write, OPT_WRITE)),
            "--force" => Some((&mut self.force, OPT_FORCE)),
            "--all" => Some((&mut self.all, OPT_ALL)),
            "--compact" => Some((&mut self.compact, OPT_COMPACT)),
            "--oneline" => Some((&mut self.oneline, OPT_ONELINE)),
            "--csv" => Some((&mut self.csv, OPT_CSV)),
            "--by-service" => Some((&mut self.by_service, OPT_BY_SERVICE)),
            "--quiet" => Some((&mut self.quiet, OPT_QUIET)),
            "--stream" => Some((&mut self.stream, OPT_STREAM)),
            "--json" => Some((&mut self.json, OPT_JSON)),
            "--check-quota" => Some((&mut self.check_quota, OPT_CHECK_QUOTA)),
            "--estimate" => Some((&mut self.estimate, OPT_ESTIMATE)),
            "--fail-on-unhealthy" => Some((&mut self.fail_on_unhealthy, OPT_FAIL_ON_UNHEALTHY)),
            _ => None,
        }
    }
}

struct ArgState<'a> {
    items: &'a [String],
    idx: usize,
    subcommand: Option<String>,
    seen_opts: Vec<(u32, &'a str)>,
}

impl<'a> ArgState<'a> {
    fn new(items: &'a [String]) -> Self {
        Self {
            items,
            idx: 0,
            subcommand: None,
            seen_opts: Vec::new(),
        }
    }

    fn err(&self, message: impl Into<String>) -> ParseError {
        parse_err(message, self.subcommand.as_deref())
    }

    fn take_value(
        &mut self,
        flag: &'a str,
        inline: Option<&'a str>,
        allow_negative_num: bool,
    ) -> Result<&'a str, ParseError> {
        take_opt_value(self.items, &mut self.idx, flag, inline, allow_negative_num)
            .map_err(|msg| self.err(msg))
    }

    fn parse_positive_u32_opt(
        &mut self,
        flag: &'a str,
        inline: Option<&'a str>,
        max: u32,
        opt_bit: u32,
    ) -> Result<u32, ParseError> {
        let val = self.take_value(flag, inline, true)?;
        let parsed = parse_positive_u32(val, flag, max).map_err(|msg| self.err(msg))?;
        self.seen_opts.push((opt_bit, flag));
        Ok(parsed)
    }

    fn parse_date_opt(
        &mut self,
        flag: &'a str,
        inline: Option<&'a str>,
        opt_bit: u32,
    ) -> Result<Date, ParseError> {
        let val = self.take_value(flag, inline, false)?;
        let parsed = parse_date(val, flag).map_err(|msg| self.err(msg))?;
        self.seen_opts.push((opt_bit, flag));
        Ok(parsed)
    }
}

fn take_value<'a>(
    items: &'a [String],
    idx: usize,
    flag: &str,
    allow_negative_num: bool,
) -> Result<&'a str, String> {
    let next = items
        .get(idx + 1)
        .ok_or_else(|| format!("missing value for '{flag}'"))?;
    let allow_negative_num = allow_negative_num && is_negative_number(next);
    if next.is_empty() || (next.starts_with('-') && !allow_negative_num) {
        return Err(format!("missing value for '{flag}'"));
    }
    Ok(next.as_str())
}

fn take_opt_value<'a>(
    items: &'a [String],
    idx: &mut usize,
    flag: &str,
    inline: Option<&'a str>,
    allow_negative_num: bool,
) -> Result<&'a str, String> {
    if let Some(val) = inline {
        if val.is_empty() {
            return Err(format!("missing value for '{flag}'"));
        }
        *idx += 1;
        Ok(val)
    } else {
        let val = take_value(items, *idx, flag, allow_negative_num)?;
        *idx += 2;
        Ok(val)
    }
}

fn parse_positive_u32(raw: &str, flag: &str, max: u32) -> Result<u32, String> {
    let n: u32 = raw
        .parse()
        .map_err(|_| format!("invalid value '{raw}' for '{flag}' (expected 1..={max})"))?;
    if n == 0 || n > max {
        return Err(format!(
            "invalid value '{raw}' for '{flag}' (expected 1..={max})"
        ));
    }
    Ok(n)
}

fn parse_date(raw: &str, flag: &str) -> Result<Date, String> {
    let bytes = raw.as_bytes();
    let valid_shape = bytes.len() == 10
        && bytes[4] == b'-'
        && bytes[7] == b'-'
        && bytes
            .iter()
            .enumerate()
            .all(|(idx, b)| idx == 4 || idx == 7 || b.is_ascii_digit());
    if !valid_shape {
        return Err(format!(
            "invalid value '{raw}' for '{flag}' (expected YYYY-MM-DD)"
        ));
    }
    raw.parse::<Date>()
        .map_err(|_| format!("invalid value '{raw}' for '{flag}' (expected YYYY-MM-DD)"))
}

fn parse_live_mode(raw: &str) -> Result<LiveMode, String> {
    match raw {
        "rate" => Ok(LiveMode::Rate),
        "transfer" => Ok(LiveMode::Transfer),
        _ => Err(format!(
            "invalid value '{raw}' for '--mode' (expected 'rate' or 'transfer')"
        )),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StatusFormat {
    Table,
    Compact,
    Oneline,
    Csv,
    Json,
}

trait StatusOutput {
    fn render_json(&self) -> String;
    fn render_compact(&self) -> String;
    fn render_oneline(&self) -> String;
    fn render_csv(&self) -> String;
    fn render_table(&self, tz: &TimeZone) -> String;
}

impl StatusOutput for StatusReport {
    fn render_json(&self) -> String {
        StatusReport::render_json(self)
    }

    fn render_compact(&self) -> String {
        StatusReport::render_compact(self)
    }

    fn render_oneline(&self) -> String {
        StatusReport::render_oneline(self)
    }

    fn render_csv(&self) -> String {
        StatusReport::render_csv(self)
    }

    fn render_table(&self, tz: &TimeZone) -> String {
        StatusReport::render_table(self, tz)
    }
}

impl StatusOutput for AllStatusReport {
    fn render_json(&self) -> String {
        AllStatusReport::render_json(self)
    }

    fn render_compact(&self) -> String {
        AllStatusReport::render_compact(self)
    }

    fn render_oneline(&self) -> String {
        AllStatusReport::render_oneline(self)
    }

    fn render_csv(&self) -> String {
        AllStatusReport::render_csv(self)
    }

    fn render_table(&self, tz: &TimeZone) -> String {
        AllStatusReport::render_table(self, tz)
    }
}

fn write_status_result<R, W, E, F>(
    result: Result<R, ReportError>,
    tz: &TimeZone,
    format: StatusFormat,
    out: &mut W,
    err: &mut E,
    resolve_exit_code: F,
) -> u8
where
    R: StatusOutput,
    W: Write,
    E: Write,
    F: FnOnce(&R) -> Result<u8, &'static str>,
{
    match result {
        Ok(report) => {
            let code = match resolve_exit_code(&report) {
                Ok(code) => code,
                Err(msg) => {
                    let _ = writeln!(err, "error: {msg}");
                    return 1;
                }
            };
            match format {
                StatusFormat::Json => {
                    let _ = writeln!(out, "{}", report.render_json());
                }
                StatusFormat::Compact => {
                    let _ = out.write_all(report.render_compact().as_bytes());
                }
                StatusFormat::Oneline => {
                    let _ = out.write_all(report.render_oneline().as_bytes());
                }
                StatusFormat::Csv => {
                    let _ = out.write_all(report.render_csv().as_bytes());
                }
                StatusFormat::Table => {
                    let _ = out.write_all(report.render_table(tz).as_bytes());
                }
            }
            code
        }
        Err(e) => {
            let _ = writeln!(err, "error: {e}");
            1
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HistoryFormat {
    Table,
    Csv,
    Json,
}

trait HistoryOutput {
    fn render_json(&self) -> String;
    fn render_csv(&self, by_service: bool) -> String;
    fn render_table(&self) -> String;
}

impl HistoryOutput for HistoryReport {
    fn render_json(&self) -> String {
        HistoryReport::render_json(self)
    }

    fn render_csv(&self, by_service: bool) -> String {
        HistoryReport::render_csv(self, by_service)
    }

    fn render_table(&self) -> String {
        HistoryReport::render_table(self)
    }
}

impl HistoryOutput for AllHistoryReport {
    fn render_json(&self) -> String {
        AllHistoryReport::render_json(self)
    }

    fn render_csv(&self, _by_service: bool) -> String {
        AllHistoryReport::render_csv(self)
    }

    fn render_table(&self) -> String {
        AllHistoryReport::render_table(self)
    }
}

fn write_history_result<R: HistoryOutput, W: Write, E: Write>(
    result: Result<R, ReportError>,
    format: HistoryFormat,
    by_service: bool,
    out: &mut W,
    err: &mut E,
) -> u8 {
    match result {
        Ok(report) => {
            match format {
                HistoryFormat::Json => {
                    let _ = writeln!(out, "{}", report.render_json());
                }
                HistoryFormat::Csv => {
                    let _ = out.write_all(report.render_csv(by_service).as_bytes());
                }
                HistoryFormat::Table => {
                    let _ = out.write_all(report.render_table().as_bytes());
                }
            }
            0
        }
        Err(e) => {
            let _ = writeln!(err, "error: {e}");
            1
        }
    }
}

fn write_config_error<E: Write>(err: &mut E, e: &ConfigError) {
    match e {
        ConfigError::Io {
            path,
            not_found: true,
            ..
        } => {
            let _ = writeln!(err, "error: {e} (hint: {})", missing_config_hint(path));
        }
        ConfigError::Io {
            path,
            permission_denied: true,
            ..
        } => {
            let _ = writeln!(err, "error: {e} (hint: {})", unreadable_config_hint(path));
        }
        _ => {
            let _ = writeln!(err, "error: {e}");
        }
    }
}

fn write_live_config_error<E: Write>(err: &mut E, e: &ConfigError) {
    match e {
        ConfigError::Io {
            path,
            not_found: true,
            ..
        } => {
            let _ = writeln!(
                err,
                "error: {e} (hint: {}; or run 'netledger live -i <iface>' to monitor an interface without a config file)",
                missing_config_hint(path)
            );
        }
        ConfigError::Io {
            path,
            permission_denied: true,
            ..
        } => {
            let _ = writeln!(
                err,
                "error: {e} (hint: {}; or run 'netledger live -i <iface>' to monitor an interface without a config file)",
                unreadable_config_hint(path)
            );
        }
        _ => {
            let _ = writeln!(err, "error: {e}");
        }
    }
}

fn write_init_next_steps<W: Write>(
    out: &mut W,
    config_path: &Path,
    data_dir: &str,
    data_dir_status: &DataDirStatus,
) {
    let check_cmd = format_check_config_cmd("netledger", config_path);
    let install_cmd = format_install_data_dir_cmd(Path::new(data_dir));
    match data_dir_status {
        DataDirStatus::Writable => {
            let _ = writeln!(out, "next: run '{check_cmd}'");
        }
        DataDirStatus::Creatable { .. } => {
            let _ = writeln!(out, "next:");
            let _ = writeln!(
                out,
                "  1. create data_dir '{data_dir}' (e.g. {install_cmd})"
            );
            let _ = writeln!(out, "  2. run '{check_cmd}'");
        }
        DataDirStatus::NotWritable { reason, .. } => {
            let _ = writeln!(out, "next:");
            let _ = writeln!(
                out,
                "  1. ensure data_dir '{data_dir}' exists and is writable ({reason}; e.g. {install_cmd})"
            );
            let _ = writeln!(out, "  2. run '{check_cmd}'");
        }
        DataDirStatus::NotADirectory => {
            let _ = writeln!(out, "next:");
            let _ = writeln!(
                out,
                "  1. replace '{data_dir}' with a writable directory (currently not a directory)"
            );
            let _ = writeln!(out, "  2. run '{check_cmd}'");
        }
    }
}

pub fn run<I, S, W, E>(args: I, runtime: &dyn Runtime, mut out: W, mut err: E) -> u8
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
    W: Write,
    E: Write,
{
    let cmd = match parse_args_with_context(args) {
        Ok(cmd) => cmd,
        Err(parse_error) => {
            if let Some(help_cmd) = parse_error.help_command {
                let _ = writeln!(
                    err,
                    "error: {}\n\nRun 'netledger {help_cmd} --help' for usage.",
                    parse_error.message
                );
            } else {
                let _ = writeln!(
                    err,
                    "error: {}\n\nRun 'netledger --help' for usage.",
                    parse_error.message
                );
            }
            return 2;
        }
    };

    match cmd {
        Command::Help(topic) => {
            let text = topic
                .as_deref()
                .and_then(subcommand_usage_text)
                .unwrap_or_else(usage_text);
            let _ = out.write_all(text.as_bytes());
            0
        }
        Command::Version => {
            let _ = writeln!(out, "{}", version_line());
            0
        }
        Command::Init {
            config_path,
            write,
            force,
            interface,
            timezone,
            data_dir,
        } => {
            let opts = InitOptions {
                config_path,
                write,
                force,
                interface,
                timezone,
                data_dir,
            };
            match run_init(&opts, runtime.env_probe()) {
                Ok(outcome) => {
                    if outcome.wrote {
                        let _ = writeln!(
                            out,
                            "wrote {} (interface={}, timezone={}, data_dir={})",
                            outcome.config_path.display(),
                            outcome.interface,
                            outcome.timezone,
                            outcome.data_dir
                        );
                        for warning in &outcome.warnings {
                            let _ = writeln!(err, "warning: {warning}");
                        }
                        let data_dir_status = runtime
                            .env_probe()
                            .check_data_dir(Path::new(&outcome.data_dir));
                        write_init_next_steps(
                            &mut out,
                            &outcome.config_path,
                            &outcome.data_dir,
                            &data_dir_status,
                        );
                    } else {
                        let _ = out.write_all(outcome.toml.as_bytes());
                        for warning in &outcome.warnings {
                            let _ = writeln!(err, "warning: {warning}");
                        }
                    }
                    0
                }
                Err(e) => {
                    let _ = writeln!(err, "error: {e}");
                    1
                }
            }
        }
        Command::CheckConfig { config_path, json } => {
            let report = run_check(&config_path, runtime.env_probe());
            if json {
                let _ = writeln!(out, "{}", report.render_json());
            } else {
                let _ = out.write_all(report.render_text().as_bytes());
            }
            if report.ok { 0 } else { 1 }
        }
        Command::Sample { config_path, quiet } => {
            let cfg = match Config::load(&config_path) {
                Ok(cfg) => cfg,
                Err(e) => {
                    write_config_error(&mut err, &e);
                    return 1;
                }
            };
            let ifaces: Vec<String> = cfg.interfaces.iter().map(|i| i.name.clone()).collect();
            let source = runtime.counter_source(&ifaces);
            let store = LedgerStore::new(&cfg.general.data_dir);
            // Manual sample reads interfaces only. It must not mark service cursors missing.
            match sample_once(&cfg, source.as_ref(), runtime.clock(), &store) {
                Ok(outcome) => {
                    if !quiet {
                        let ts =
                            format_local_minute(&outcome.sampled_at.to_string(), &cfg.timezone());
                        let mut parts = Vec::new();
                        for iface in &cfg.interfaces {
                            let key = EntityKey::Interface(iface.name.clone());
                            if let Some(delta) = outcome.deltas.get(&key) {
                                parts.push(format!(
                                    "{} +{} rx / +{} tx",
                                    iface.name,
                                    format_bytes(delta.rx_bytes),
                                    format_bytes(delta.tx_bytes)
                                ));
                            }
                        }
                        if !outcome.missing_entities.is_empty() {
                            let missing: Vec<String> = outcome
                                .missing_entities
                                .iter()
                                .map(|e| e.to_string())
                                .collect();
                            parts.push(format!("missing: {}", missing.join(", ")));
                        }
                        let _ = writeln!(out, "sampled {ts} ({})", parts.join("; "));
                    }
                    0
                }
                Err(e) => {
                    let _ = writeln!(err, "error: {e}");
                    1
                }
            }
        }
        Command::Collect { config_path, quiet } => {
            let cfg = match Config::load(&config_path) {
                Ok(cfg) => cfg,
                Err(e) => {
                    write_config_error(&mut err, &e);
                    return 1;
                }
            };
            match collect::run(&cfg, &config_path, runtime.clock(), quiet) {
                Ok(()) => 0,
                Err(e) => {
                    let _ = writeln!(err, "error: {e}");
                    1
                }
            }
        }
        Command::Status {
            config_path,
            interface,
            all,
            compact,
            oneline,
            csv,
            json,
            check_quota,
        } => {
            let cfg = match Config::load(&config_path) {
                Ok(cfg) => cfg,
                Err(e) => {
                    write_config_error(&mut err, &e);
                    return 1;
                }
            };
            if check_quota && cfg.cycle.monthly_quota_gib.is_none() {
                let _ = writeln!(
                    err,
                    "error: billing.monthly_quota_gib is not configured (set [billing] monthly_quota_gib in config to use --check-quota)"
                );
                return 1;
            }
            let snap = match runtime.clock().now() {
                Ok(snap) => snap,
                Err(e) => {
                    let _ = writeln!(err, "error: {e}");
                    return 1;
                }
            };
            let store = LedgerStore::new(&cfg.general.data_dir);
            let tz = cfg.timezone();
            let format = if json {
                StatusFormat::Json
            } else if compact {
                StatusFormat::Compact
            } else if oneline {
                StatusFormat::Oneline
            } else if csv {
                StatusFormat::Csv
            } else {
                StatusFormat::Table
            };
            if all {
                write_status_result(
                    build_all_status(&cfg, snap.wall_time, &store),
                    &tz,
                    format,
                    &mut out,
                    &mut err,
                    |_| Ok(0),
                )
            } else {
                write_status_result(
                    build_status(&cfg, interface.as_deref(), snap.wall_time, &store),
                    &tz,
                    format,
                    &mut out,
                    &mut err,
                    |report| {
                        if check_quota {
                            report
                                .quota
                                .as_ref()
                                .map(|quota| quota.state.exit_code())
                                .ok_or("billing.monthly_quota_gib is not configured")
                        } else {
                            Ok(0)
                        }
                    },
                )
            }
        }
        Command::Alert {
            config_path,
            interface,
            estimate,
            quiet,
            json,
            fail_on_unhealthy,
        } => {
            let cfg = match Config::load(&config_path) {
                Ok(cfg) => cfg,
                Err(e) => {
                    write_config_error(&mut err, &e);
                    return 1;
                }
            };
            let snap = match runtime.clock().now() {
                Ok(snap) => snap,
                Err(e) => {
                    let _ = writeln!(err, "error: {e}");
                    return 1;
                }
            };
            let store = LedgerStore::new(&cfg.general.data_dir);
            let mode = if estimate {
                AlertMode::Estimate
            } else {
                AlertMode::Actual
            };
            match build_alert(&cfg, interface.as_deref(), mode, snap.wall_time, &store) {
                Ok(mut report) => {
                    if fail_on_unhealthy {
                        report.apply_fail_on_unhealthy();
                    }
                    if json {
                        let _ = writeln!(out, "{}", report.render_json());
                    } else if !quiet {
                        let _ = out.write_all(report.render_text().as_bytes());
                    }
                    report.exit_code
                }
                Err(e) => {
                    let _ = writeln!(err, "error: {e}");
                    1
                }
            }
        }
        Command::History {
            config_path,
            interface,
            all,
            granularity,
            limit,
            begin,
            end,
            top,
            csv,
            json,
            by_service,
        } => {
            let cfg = match Config::load(&config_path) {
                Ok(cfg) => cfg,
                Err(e) => {
                    write_config_error(&mut err, &e);
                    return 1;
                }
            };
            let snap = match runtime.clock().now() {
                Ok(snap) => snap,
                Err(e) => {
                    let _ = writeln!(err, "error: {e}");
                    return 1;
                }
            };
            let store = LedgerStore::new(&cfg.general.data_dir);
            let query = HistoryQuery {
                granularity,
                limit,
                begin,
                end,
                top,
                by_service,
            };
            let format = if json {
                HistoryFormat::Json
            } else if csv {
                HistoryFormat::Csv
            } else {
                HistoryFormat::Table
            };
            if all {
                write_history_result(
                    build_all_history_with_query(&cfg, query, snap.wall_time, &store),
                    format,
                    false,
                    &mut out,
                    &mut err,
                )
            } else {
                write_history_result(
                    build_history_with_query(
                        &cfg,
                        interface.as_deref(),
                        query,
                        snap.wall_time,
                        &store,
                    ),
                    format,
                    by_service,
                    &mut out,
                    &mut err,
                )
            }
        }
        Command::Live {
            config_path,
            interface,
            interval_secs,
            duration_secs,
            mode,
            stream,
            json,
        } => {
            let (label, interfaces, timezone) = match interface {
                Some(raw_iface) => {
                    let (label, interfaces) = match parse_live_interfaces(&raw_iface) {
                        Ok(parsed) => parsed,
                        Err(e) => {
                            let _ = writeln!(err, "error: {e}");
                            return 1;
                        }
                    };
                    let tz = match config_path {
                        Some(path) => match Config::load(&path) {
                            Ok(cfg) => cfg.timezone(),
                            Err(e) => {
                                write_config_error(&mut err, &e);
                                return 1;
                            }
                        },
                        None => Config::load(Path::new(DEFAULT_CONFIG_PATH))
                            .ok()
                            .map(|cfg| cfg.timezone())
                            .or_else(|| {
                                runtime
                                    .env_probe()
                                    .detect_timezone()
                                    .and_then(|name| TimeZone::get(&name).ok())
                            })
                            .unwrap_or(TimeZone::UTC),
                    };
                    (label, interfaces, tz)
                }
                None => {
                    let path = config_path.unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH));
                    let cfg = match Config::load(&path) {
                        Ok(cfg) => cfg,
                        Err(e) => {
                            write_live_config_error(&mut err, &e);
                            return 1;
                        }
                    };
                    let primary = cfg.primary_interface().name.clone();
                    (primary.clone(), vec![primary], cfg.timezone())
                }
            };
            let mut sleeper = match runtime.live_sleeper() {
                Ok(sleeper) => sleeper,
                Err(e) => {
                    let _ = writeln!(err, "error: {e}");
                    return 1;
                }
            };
            let mut available_ifaces: Option<Vec<String>> = None;
            for iface in &interfaces {
                if !runtime.env_probe().interface_exists(iface) {
                    let available = available_ifaces.get_or_insert_with(|| {
                        let mut names = runtime.env_probe().available_interfaces();
                        names.sort();
                        names.dedup();
                        names
                    });
                    let _ = writeln!(
                        err,
                        "warning: {}",
                        format_missing_interface_warning(iface, available)
                    );
                }
            }
            let source = runtime.counter_source(&interfaces);
            let interactive_tty = !json
                && !stream
                && runtime.stdout_is_terminal()
                && term_supports_interactive_refresh(runtime.stdout_term().as_deref());
            let opts = LiveOptions {
                interface: label,
                interfaces,
                interval_secs,
                duration_secs,
                mode,
                json,
                interactive_tty,
                tty_width: None,
                timezone,
            };
            match run_live_with_tty_width(
                &opts,
                source.as_ref(),
                runtime.clock(),
                sleeper.as_mut(),
                || runtime.stdout_terminal_width(),
                &mut out,
            ) {
                Ok(_) => 0,
                Err(e) => {
                    let _ = writeln!(err, "error: {e}");
                    1
                }
            }
        }
        Command::Metrics {
            config_path,
            interface,
            output,
        } => {
            let cfg = match Config::load(&config_path) {
                Ok(cfg) => cfg,
                Err(e) => {
                    write_config_error(&mut err, &e);
                    return 1;
                }
            };
            let snap = match runtime.clock().now() {
                Ok(snap) => snap,
                Err(e) => {
                    let _ = writeln!(err, "error: {e}");
                    return 1;
                }
            };
            let store = LedgerStore::new(&cfg.general.data_dir);
            let rendered = match interface.as_deref() {
                Some(iface) => build_status(&cfg, Some(iface), snap.wall_time, &store)
                    .map(|report| report.render_prometheus(&cfg)),
                None => build_all_status(&cfg, snap.wall_time, &store)
                    .map(|report| report.render_prometheus(&cfg)),
            };
            let payload = match rendered {
                Ok(text) => text,
                Err(e) => {
                    let _ = writeln!(err, "error: {e}");
                    return 1;
                }
            };
            if let Some(target) = output {
                if let Err(e) =
                    atomic_write_bytes(&target, payload.as_bytes(), Some(METRICS_FILE_MODE))
                {
                    let _ = writeln!(err, "error: {}", format_write_metrics_error(&target, &e));
                    return 1;
                }
            } else {
                let _ = out.write_all(payload.as_bytes());
            }
            0
        }
    }
}

fn format_write_metrics_error(target: &Path, err: &io::Error) -> String {
    let base = format!("failed to write metrics to '{}': {err}", target.display());
    let is_dir_error = err.kind() == io::ErrorKind::IsADirectory
        || (err.kind() == io::ErrorKind::InvalidInput
            && std::fs::metadata(target).is_ok_and(|meta| meta.is_dir()));
    if is_dir_error {
        let example = target.join("netledger.prom");
        format!(
            "{base} (hint: '--output' expects a file path, not a directory; try '--output {}')",
            example.display()
        )
    } else if err.kind() == io::ErrorKind::NotFound {
        let parent = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        format!(
            "{base} (hint: parent directory '{}' does not exist; create it first, or omit '--output' to write to stdout)",
            parent.display()
        )
    } else if err.kind() == io::ErrorKind::PermissionDenied {
        let parent = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        format!(
            "{base} (hint: check write permissions on '{}' or run as a user with write access, or omit '--output' to write to stdout)",
            parent.display()
        )
    } else {
        base
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::DataDirStatus;
    use crate::clock::{ClockError, ClockSnapshot};
    use crate::source::{RawCounterSample, SourceError};
    use crate::test_support::temp_dir;
    use std::cell::{Cell, RefCell};
    use std::collections::VecDeque;
    use std::fs;
    use std::path::Path;
    use std::rc::Rc;
    use std::time::Duration;

    #[derive(Default)]
    struct HealthyProbe {
        present_interfaces: Option<Vec<String>>,
        available_interfaces: Vec<String>,
        available_interfaces_calls: Cell<usize>,
    }

    impl EnvProbe for HealthyProbe {
        fn proc_net_dev_readable(&self) -> Result<(), String> {
            Ok(())
        }
        fn interface_exists(&self, name: &str) -> bool {
            match &self.present_interfaces {
                Some(present) => present.iter().any(|iface| iface == name),
                None => true,
            }
        }
        fn available_interfaces(&self) -> Vec<String> {
            self.available_interfaces_calls
                .set(self.available_interfaces_calls.get() + 1);
            self.available_interfaces.clone()
        }
        fn check_data_dir(&self, _path: &Path) -> DataDirStatus {
            DataDirStatus::Writable
        }
    }

    struct MockClock {
        snap: Rc<RefCell<ClockSnapshot>>,
    }

    impl Clock for MockClock {
        fn now(&self) -> Result<ClockSnapshot, ClockError> {
            Ok(self.snap.borrow().clone())
        }
    }

    struct SharedSource {
        samples: Rc<RefCell<Vec<RawCounterSample>>>,
    }

    impl CounterSource for SharedSource {
        fn read_counters(&self) -> Result<Vec<RawCounterSample>, SourceError> {
            Ok(self.samples.borrow().clone())
        }
    }

    struct MockLiveStep {
        snap: ClockSnapshot,
        samples: Vec<RawCounterSample>,
        signal: bool,
    }

    struct MockLiveSleeper {
        clock_snap: Rc<RefCell<ClockSnapshot>>,
        samples: Rc<RefCell<Vec<RawCounterSample>>>,
        steps: Rc<RefCell<VecDeque<MockLiveStep>>>,
    }

    impl LiveSleeper for MockLiveSleeper {
        fn sleep_or_signal(&mut self, _duration: Duration) -> Result<bool, String> {
            if let Some(step) = self.steps.borrow_mut().pop_front() {
                *self.clock_snap.borrow_mut() = step.snap;
                *self.samples.borrow_mut() = step.samples;
                Ok(step.signal)
            } else {
                Ok(true)
            }
        }
    }

    struct MockRuntime {
        probe: HealthyProbe,
        clock: MockClock,
        samples: Rc<RefCell<Vec<RawCounterSample>>>,
        live_steps: Rc<RefCell<VecDeque<MockLiveStep>>>,
        stdout_tty: bool,
        stdout_term: Option<String>,
        stdout_width: Option<usize>,
        stdout_widths: RefCell<VecDeque<Option<usize>>>,
        stdout_width_calls: Cell<usize>,
    }

    impl MockRuntime {
        fn new(wall: &str, boot_secs: u64, samples: Vec<RawCounterSample>) -> Self {
            Self {
                probe: HealthyProbe::default(),
                clock: MockClock {
                    snap: Rc::new(RefCell::new(ClockSnapshot {
                        wall_time: wall.parse().unwrap(),
                        boot_time_ns: boot_secs * 1_000_000_000,
                        boot_id: "boot-1".to_string(),
                    })),
                },
                samples: Rc::new(RefCell::new(samples)),
                live_steps: Rc::new(RefCell::new(VecDeque::new())),
                stdout_tty: false,
                stdout_term: Some("xterm-256color".to_string()),
                stdout_width: None,
                stdout_widths: RefCell::new(VecDeque::new()),
                stdout_width_calls: Cell::new(0),
            }
        }

        fn with_stdout_tty(mut self, stdout_tty: bool) -> Self {
            self.stdout_tty = stdout_tty;
            self
        }

        fn with_stdout_term(mut self, stdout_term: Option<&str>) -> Self {
            self.stdout_term = stdout_term.map(str::to_string);
            self
        }

        fn with_stdout_width(mut self, stdout_width: Option<usize>) -> Self {
            self.stdout_width = stdout_width;
            self
        }

        fn with_stdout_widths(
            mut self,
            stdout_widths: impl IntoIterator<Item = Option<usize>>,
        ) -> Self {
            self.stdout_widths = RefCell::new(stdout_widths.into_iter().collect());
            self
        }

        fn with_present_interfaces<'a>(
            mut self,
            interfaces: impl IntoIterator<Item = &'a str>,
        ) -> Self {
            self.probe.present_interfaces =
                Some(interfaces.into_iter().map(str::to_string).collect());
            self
        }

        fn with_available_interfaces<'a>(
            mut self,
            interfaces: impl IntoIterator<Item = &'a str>,
        ) -> Self {
            self.probe.available_interfaces = interfaces.into_iter().map(str::to_string).collect();
            self
        }

        fn available_interfaces_calls(&self) -> usize {
            self.probe.available_interfaces_calls.get()
        }

        fn stdout_width_calls(&self) -> usize {
            self.stdout_width_calls.get()
        }

        fn advance(&self, wall: &str, boot_secs: u64, samples: Vec<RawCounterSample>) {
            *self.clock.snap.borrow_mut() = ClockSnapshot {
                wall_time: wall.parse().unwrap(),
                boot_time_ns: boot_secs * 1_000_000_000,
                boot_id: "boot-1".to_string(),
            };
            *self.samples.borrow_mut() = samples;
        }

        fn push_live_step(
            &self,
            wall: &str,
            boot_secs: u64,
            samples: Vec<RawCounterSample>,
            signal: bool,
        ) {
            self.live_steps.borrow_mut().push_back(MockLiveStep {
                snap: ClockSnapshot {
                    wall_time: wall.parse().unwrap(),
                    boot_time_ns: boot_secs * 1_000_000_000,
                    boot_id: "boot-1".to_string(),
                },
                samples,
                signal,
            });
        }
    }

    impl Runtime for MockRuntime {
        fn env_probe(&self) -> &dyn EnvProbe {
            &self.probe
        }

        fn clock(&self) -> &dyn Clock {
            &self.clock
        }

        fn counter_source(&self, _interfaces: &[String]) -> Box<dyn CounterSource> {
            Box::new(SharedSource {
                samples: Rc::clone(&self.samples),
            })
        }

        fn live_sleeper(&self) -> Result<Box<dyn LiveSleeper>, String> {
            Ok(Box::new(MockLiveSleeper {
                clock_snap: Rc::clone(&self.clock.snap),
                samples: Rc::clone(&self.samples),
                steps: Rc::clone(&self.live_steps),
            }))
        }

        fn stdout_is_terminal(&self) -> bool {
            self.stdout_tty
        }

        fn stdout_term(&self) -> Option<String> {
            self.stdout_term.clone()
        }

        fn stdout_terminal_width(&self) -> Option<usize> {
            self.stdout_width_calls
                .set(self.stdout_width_calls.get() + 1);
            if let Some(next) = self.stdout_widths.borrow_mut().pop_front() {
                next
            } else {
                self.stdout_width
            }
        }
    }

    fn iface_sample(name: &str, rx: u64, tx: u64) -> RawCounterSample {
        RawCounterSample {
            entity: EntityKey::Interface(name.to_string()),
            rx_bytes: rx,
            tx_bytes: tx,
            rx_packets: 0,
            tx_packets: 0,
            generation_id: 2,
        }
    }

    #[test]
    fn prints_version_for_flag_and_subcommand() {
        let rt = MockRuntime::new("2026-12-04T04:00:00Z", 100, vec![]);
        for args in [vec!["--version"], vec!["-V"], vec!["version"]] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(args, &rt, &mut out, &mut err);
            assert_eq!(code, 0);
            assert!(err.is_empty());
            assert_eq!(String::from_utf8(out).unwrap().trim_end(), version_line());
        }
    }

    #[test]
    fn rejects_version_flag_combined_with_commands_or_other_options() {
        let rt = MockRuntime::new("2026-12-04T04:00:00Z", 100, vec![]);
        for (args, expected_hint) in [
            (
                vec!["status", "--version"],
                "Run 'netledger status --help' for usage.",
            ),
            (
                vec!["status", "-V"],
                "Run 'netledger status --help' for usage.",
            ),
            (
                vec!["status", "--compact", "--version"],
                "Run 'netledger status --help' for usage.",
            ),
            (
                vec!["version", "--version"],
                "Run 'netledger version --help' for usage.",
            ),
            (
                vec!["--compact", "--version"],
                "Run 'netledger --help' for usage.",
            ),
            (vec!["--compact", "-V"], "Run 'netledger --help' for usage."),
            (
                vec!["unknown", "--version"],
                "Run 'netledger --help' for usage.",
            ),
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(args.clone(), &rt, &mut out, &mut err);
            assert_eq!(code, 2, "expected exit code 2 for {args:?}");
            assert!(out.is_empty(), "expected empty stdout for {args:?}");
            let stderr = String::from_utf8(err).unwrap();
            assert!(
                stderr.contains(
                    "error: '--version' cannot be combined with commands or other options"
                ),
                "unexpected stderr for {args:?}: {stderr}"
            );
            assert!(
                stderr.contains(expected_hint),
                "expected hint '{expected_hint}' for {args:?}: {stderr}"
            );
        }
    }

    #[test]
    fn prints_help_for_empty_and_help_args() {
        let rt = MockRuntime::new("2026-12-04T04:00:00Z", 100, vec![]);
        for args in [vec![], vec!["--help"], vec!["-h"], vec!["help"]] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(args, &rt, &mut out, &mut err);
            assert_eq!(code, 0);
            assert!(err.is_empty());
            let help = String::from_utf8(out).unwrap();
            assert!(help.contains("USAGE:"), "{help}");
            assert!(help.contains("-c, --config <PATH>"), "{help}");
            assert!(help.contains("-V, --version"), "{help}");
            assert!(help.contains("-h, --help"), "{help}");
            assert!(
                help.contains("netledger <COMMAND> --help")
                    && help.contains("netledger help <COMMAND>"),
                "{help}"
            );
            assert!(!help.contains("(for "), "{help}");
            assert!(!help.contains("--compact"), "{help}");
            assert!(!help.contains("--days"), "{help}");
        }
    }

    #[test]
    fn prints_per_subcommand_help_and_rejects_invalid_help_topics() {
        let rt = MockRuntime::new("2026-12-04T04:00:00Z", 100, vec![]);
        assert_eq!(
            parse_args(["help", "status"]).unwrap(),
            Command::Help(Some("status".to_string()))
        );
        assert_eq!(
            parse_args(["status", "--help"]).unwrap(),
            Command::Help(Some("status".to_string()))
        );
        assert_eq!(
            parse_args(["status", "-h"]).unwrap(),
            Command::Help(Some("status".to_string()))
        );

        for sub in [
            "init",
            "sample",
            "collect",
            "status",
            "history",
            "alert",
            "live",
            "check-config",
            "version",
            "help",
        ] {
            for args in [vec!["help", sub], vec![sub, "--help"], vec![sub, "-h"]] {
                let mut out = Vec::new();
                let mut err = Vec::new();
                let code = run(args, &rt, &mut out, &mut err);
                assert_eq!(code, 0, "failed for {sub}");
                assert!(err.is_empty());
                let text = String::from_utf8(out).unwrap();
                assert!(text.contains(&format!("netledger {sub}")), "{text}");
                assert!(text.contains("USAGE:"), "{text}");
            }
        }

        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(["status", "--help"], &rt, &mut out, &mut err);
        assert_eq!(code, 0);
        let status_help = String::from_utf8(out).unwrap();
        assert!(status_help.contains("--compact"));
        assert!(!status_help.contains("--by-service"));

        for args in [
            ["history", "--help"],
            ["history", "-h"],
            ["help", "history"],
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(args, &rt, &mut out, &mut err);
            assert_eq!(code, 0, "failed for {args:?}");
            assert!(err.is_empty(), "unexpected stderr for {args:?}");
            let history_help = String::from_utf8(out).unwrap();
            assert!(
                history_help.contains("Start date for daily history (inclusive)"),
                "{history_help}"
            );
            assert!(
                history_help.contains("End date for daily history (inclusive)"),
                "{history_help}"
            );
            assert!(
                history_help
                    .contains("--days, --weeks, --months, and --years are mutually exclusive."),
                "{history_help}"
            );
            assert!(
                history_help.contains(
                    "--begin, --end, and --top apply to daily history only (combinable with each other,\n\
                     not with --days/--weeks/--months/--years)."
                ),
                "{history_help}"
            );
        }

        for bad in [
            vec!["help", "unknown"],
            vec!["help", "status", "extra"],
            vec!["unknown", "--help"],
            vec!["status", "--help", "--bogus"],
            vec!["--help", "--bogus"],
            vec!["unknown", "--version"],
            vec!["unknown", "-V"],
            vec!["status", "--version", "--bogus"],
            vec!["status", "-V", "--bogus"],
            vec!["--version", "--bogus"],
            vec!["--version", "--json"],
            vec!["status", "--days", "5", "--version"],
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(bad.clone(), &rt, &mut out, &mut err);
            assert_eq!(code, 2, "expected exit code 2 for {bad:?}");
            assert!(out.is_empty(), "expected empty stdout for {bad:?}");
            assert!(
                String::from_utf8(err).unwrap().contains("error:"),
                "expected error message for {bad:?}"
            );
        }
    }

    #[test]
    fn missing_config_guides_init_in_cli_and_check_config_notes() {
        let dir = temp_dir("cli-missing-cfg");
        fs::create_dir_all(&dir).unwrap();
        let missing = dir.join("missing.toml");
        let missing_str = missing.to_string_lossy().to_string();
        let dir_str = dir.to_string_lossy().to_string();
        let rt = MockRuntime::new("2026-12-04T04:00:00Z", 100, vec![]);

        // All config-loading subcommands guide users to `netledger init --write` and `-c <PATH>`.
        for subcmd in ["sample", "collect", "status", "alert", "history", "live"] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run([subcmd, "-c", &missing_str], &rt, &mut out, &mut err);
            assert_eq!(code, 1, "subcmd={subcmd}");
            assert!(out.is_empty(), "subcmd={subcmd}");
            let stderr = String::from_utf8(err).unwrap();
            assert!(stderr.contains("failed to read config"), "{stderr}");
            assert!(
                stderr.contains(&format!("netledger init --write -c {missing_str}")),
                "subcmd={subcmd}: {stderr}"
            );
            assert!(stderr.contains("-c <PATH>"), "subcmd={subcmd}: {stderr}");
            assert!(
                !stderr.contains("netledger check-config"),
                "subcmd={subcmd}: {stderr}"
            );
            if subcmd == "live" {
                assert!(
                    stderr.contains("netledger live -i <iface>"),
                    "subcmd={subcmd}: {stderr}"
                );
            } else {
                assert!(
                    !stderr.contains("netledger live -i <iface>"),
                    "subcmd={subcmd}: {stderr}"
                );
            }
        }

        // live with explicit -i and explicit missing -c keeps standard config error without redundant -i hint.
        let mut live_iface_out = Vec::new();
        let mut live_iface_err = Vec::new();
        let live_iface_code = run(
            ["live", "-i", "eth0", "-c", &missing_str],
            &rt,
            &mut live_iface_out,
            &mut live_iface_err,
        );
        assert_eq!(live_iface_code, 1);
        let live_iface_stderr = String::from_utf8(live_iface_err).unwrap();
        assert!(
            live_iface_stderr.contains("netledger init --write"),
            "{live_iface_stderr}"
        );
        assert!(
            !live_iface_stderr.contains("netledger live -i <iface>"),
            "{live_iface_stderr}"
        );

        // Default config path hint omits redundant `-c <DEFAULT_CONFIG_PATH>`.
        let mut default_err = Vec::new();
        write_config_error(
            &mut default_err,
            &ConfigError::Io {
                path: PathBuf::from(DEFAULT_CONFIG_PATH),
                message: "No such file or directory (os error 2)".to_string(),
                not_found: true,
                permission_denied: false,
            },
        );
        let default_stderr = String::from_utf8(default_err).unwrap();
        assert!(
            default_stderr.contains("run 'netledger init --write'"),
            "{default_stderr}"
        );
        assert!(default_stderr.contains("-c <PATH>"), "{default_stderr}");

        // PermissionDenied config error appends readability hint (0644).
        let mut perm_err = Vec::new();
        write_config_error(
            &mut perm_err,
            &ConfigError::Io {
                path: PathBuf::from(DEFAULT_CONFIG_PATH),
                message: "Permission denied (os error 13)".to_string(),
                not_found: false,
                permission_denied: true,
            },
        );
        let perm_stderr = String::from_utf8(perm_err).unwrap();
        assert!(
            perm_stderr.contains("Permission denied (os error 13)"),
            "{perm_stderr}"
        );
        assert!(perm_stderr.contains("(hint: "), "{perm_stderr}");
        assert!(perm_stderr.contains("0644"), "{perm_stderr}");
        assert!(perm_stderr.contains("netledger"), "{perm_stderr}");

        // live default config path hint includes both init guidance and -i <iface> configless option.
        let mut live_default_err = Vec::new();
        write_live_config_error(
            &mut live_default_err,
            &ConfigError::Io {
                path: PathBuf::from(DEFAULT_CONFIG_PATH),
                message: "No such file or directory (os error 2)".to_string(),
                not_found: true,
                permission_denied: false,
            },
        );
        let live_default_stderr = String::from_utf8(live_default_err).unwrap();
        assert!(
            live_default_stderr.contains("run 'netledger init --write'"),
            "{live_default_stderr}"
        );
        assert!(
            live_default_stderr.contains("netledger live -i <iface>"),
            "{live_default_stderr}"
        );

        // live PermissionDenied config error includes readability hint and -i <iface> option.
        let mut live_perm_err = Vec::new();
        write_live_config_error(
            &mut live_perm_err,
            &ConfigError::Io {
                path: PathBuf::from(DEFAULT_CONFIG_PATH),
                message: "Permission denied (os error 13)".to_string(),
                not_found: false,
                permission_denied: true,
            },
        );
        let live_perm_stderr = String::from_utf8(live_perm_err).unwrap();
        assert!(live_perm_stderr.contains("(hint: "), "{live_perm_stderr}");
        assert!(live_perm_stderr.contains("0644"), "{live_perm_stderr}");
        assert!(
            live_perm_stderr.contains("netledger live -i <iface>"),
            "{live_perm_stderr}"
        );

        // live non-NotFound / non-PermissionDenied error omits hints.
        let mut live_non_missing_err = Vec::new();
        write_live_config_error(
            &mut live_non_missing_err,
            &ConfigError::Io {
                path: PathBuf::from(DEFAULT_CONFIG_PATH),
                message: "Is a directory (os error 21)".to_string(),
                not_found: false,
                permission_denied: false,
            },
        );
        let live_non_missing_stderr = String::from_utf8(live_non_missing_err).unwrap();
        assert!(
            !live_non_missing_stderr.contains("hint:"),
            "{live_non_missing_stderr}"
        );

        // Non-NotFound I/O errors (e.g. reading a directory) do not emit the missing-file hint.
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(["status", "-c", &dir_str], &rt, &mut out, &mut err);
        assert_eq!(code, 1);
        let dir_stderr = String::from_utf8(err).unwrap();
        assert!(dir_stderr.contains("failed to read config"), "{dir_stderr}");
        assert!(
            !dir_stderr.contains("netledger init --write"),
            "{dir_stderr}"
        );
        assert!(!dir_stderr.contains("-c <PATH>"), "{dir_stderr}");

        // check-config (text and JSON) keeps errors concise and surfaces init guidance in notes.
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(
            ["check-config", "-c", &missing_str],
            &rt,
            &mut out,
            &mut err,
        );
        assert_eq!(code, 1);
        assert!(err.is_empty());
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("failed to read config"), "{text}");
        assert!(text.contains("notes:\n"), "{text}");
        assert!(
            text.contains(&format!("netledger init --write -c {missing_str}")),
            "{text}"
        );
        assert!(text.contains("-c <PATH>"), "{text}");
        assert!(!text.contains("netledger check-config"), "{text}");

        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(
            ["check-config", "-c", &missing_str, "--json"],
            &rt,
            &mut out,
            &mut err,
        );
        assert_eq!(code, 1);
        assert!(err.is_empty());
        let json: serde_json::Value =
            serde_json::from_slice(&out).expect("check-config --json must be valid JSON");
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["ok"], false);
        let notes = json["notes"].as_array().unwrap();
        assert_eq!(notes.len(), 1);
        assert!(
            notes[0]
                .as_str()
                .unwrap()
                .contains(&format!("netledger init --write -c {missing_str}"))
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reports_range_error_for_negative_numeric_flags_and_missing_value_for_flag_tokens() {
        let rt = MockRuntime::new("2026-12-04T04:00:00Z", 100, vec![]);

        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(["history", "--days", "-5"], &rt, &mut out, &mut err);
        assert_eq!(code, 2);
        assert!(out.is_empty());
        let stderr = String::from_utf8(err).unwrap();
        assert!(
            stderr.contains("invalid value '-5' for '--days'"),
            "{stderr}"
        );
        assert!(stderr.contains("expected 1..="), "{stderr}");

        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(["history", "--months", "-2"], &rt, &mut out, &mut err);
        assert_eq!(code, 2);
        assert!(out.is_empty());
        let stderr = String::from_utf8(err).unwrap();
        assert!(
            stderr.contains("invalid value '-2' for '--months'"),
            "{stderr}"
        );

        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(["history", "--days", "--json"], &rt, &mut out, &mut err);
        assert_eq!(code, 2);
        assert!(out.is_empty());
        let stderr = String::from_utf8(err).unwrap();
        assert!(stderr.contains("missing value for '--days'"), "{stderr}");

        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(["live", "--interval", "-1"], &rt, &mut out, &mut err);
        assert_eq!(code, 2);
        assert!(out.is_empty());
        let stderr = String::from_utf8(err).unwrap();
        assert!(
            stderr.contains("invalid value '-1' for '--interval'"),
            "{stderr}"
        );

        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(["live", "--duration", "-5"], &rt, &mut out, &mut err);
        assert_eq!(code, 2);
        assert!(out.is_empty());
        let stderr = String::from_utf8(err).unwrap();
        assert!(
            stderr.contains("invalid value '-5' for '--duration'"),
            "{stderr}"
        );
    }

    #[test]
    fn parses_all_subcommands_and_flag_variants() {
        assert_eq!(
            parse_args(["check-config"]).unwrap(),
            Command::CheckConfig {
                config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
                json: false,
            }
        );
        assert_eq!(
            parse_args(["-c", "/tmp/a.toml", "sample", "--quiet"]).unwrap(),
            Command::Sample {
                config_path: PathBuf::from("/tmp/a.toml"),
                quiet: true,
            }
        );
        assert_eq!(
            parse_args(["collect", "--quiet", "-c", "/tmp/a.toml"]).unwrap(),
            Command::Collect {
                config_path: PathBuf::from("/tmp/a.toml"),
                quiet: true,
            }
        );
        assert_eq!(
            parse_args(["status", "--config=/tmp/b.toml", "-i", "eth0", "--compact"]).unwrap(),
            Command::Status {
                config_path: PathBuf::from("/tmp/b.toml"),
                interface: Some("eth0".to_string()),
                all: false,
                compact: true,
                oneline: false,
                csv: false,
                json: false,
                check_quota: false,
            }
        );
        assert_eq!(
            parse_args(["status", "--all"]).unwrap(),
            Command::Status {
                config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
                interface: None,
                all: true,
                compact: false,
                oneline: false,
                csv: false,
                json: false,
                check_quota: false,
            }
        );
        assert_eq!(
            parse_args(["status", "--all", "--compact"]).unwrap(),
            Command::Status {
                config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
                interface: None,
                all: true,
                compact: true,
                oneline: false,
                csv: false,
                json: false,
                check_quota: false,
            }
        );
        assert_eq!(
            parse_args(["status", "--all", "--json"]).unwrap(),
            Command::Status {
                config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
                interface: None,
                all: true,
                compact: false,
                oneline: false,
                csv: false,
                json: true,
                check_quota: false,
            }
        );
        assert_eq!(
            parse_args(["history", "--months=6", "--interface=wg0", "--json"]).unwrap(),
            Command::History {
                config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
                interface: Some("wg0".to_string()),
                all: false,
                granularity: HistoryGranularity::Monthly,
                limit: 6,
                begin: None,
                end: None,
                top: None,
                csv: false,
                json: true,
                by_service: false,
            }
        );
        assert_eq!(
            parse_args(["history", "--all", "--days", "14", "--json"]).unwrap(),
            Command::History {
                config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
                interface: None,
                all: true,
                granularity: HistoryGranularity::Daily,
                limit: 14,
                begin: None,
                end: None,
                top: None,
                csv: false,
                json: true,
                by_service: false,
            }
        );
        assert_eq!(
            parse_args(["status", "-i", "eth0+wg0"]).unwrap(),
            Command::Status {
                config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
                interface: Some("eth0+wg0".to_string()),
                all: false,
                compact: false,
                oneline: false,
                csv: false,
                json: false,
                check_quota: false,
            }
        );
        assert_eq!(
            parse_args(["history", "-i", "eth0+wg0", "--months", "3"]).unwrap(),
            Command::History {
                config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
                interface: Some("eth0+wg0".to_string()),
                all: false,
                granularity: HistoryGranularity::Monthly,
                limit: 3,
                begin: None,
                end: None,
                top: None,
                csv: false,
                json: false,
                by_service: false,
            }
        );
        assert_eq!(
            parse_args(["history", "--by-service", "--days", "30"]).unwrap(),
            Command::History {
                config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
                interface: None,
                all: false,
                granularity: HistoryGranularity::Daily,
                limit: 30,
                begin: None,
                end: None,
                top: None,
                csv: false,
                json: false,
                by_service: true,
            }
        );
        assert_eq!(
            parse_args(["history"]).unwrap(),
            Command::History {
                config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
                interface: None,
                all: false,
                granularity: HistoryGranularity::Daily,
                limit: DEFAULT_HISTORY_DAYS,
                begin: None,
                end: None,
                top: None,
                csv: false,
                json: false,
                by_service: false,
            }
        );
        assert_eq!(
            parse_args([
                "history",
                "--begin",
                "2026-01-01",
                "--end=2026-01-31",
                "--top",
                "5",
                "--by-service",
                "--json"
            ])
            .unwrap(),
            Command::History {
                config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
                interface: None,
                all: false,
                granularity: HistoryGranularity::Daily,
                limit: DEFAULT_HISTORY_DAYS,
                begin: Some(Date::constant(2026, 1, 1)),
                end: Some(Date::constant(2026, 1, 31)),
                top: Some(5),
                csv: false,
                json: true,
                by_service: true,
            }
        );
        assert_eq!(
            parse_args(["history", "--begin=2026-02-01", "--top=10"]).unwrap(),
            Command::History {
                config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
                interface: None,
                all: false,
                granularity: HistoryGranularity::Daily,
                limit: DEFAULT_HISTORY_DAYS,
                begin: Some(Date::constant(2026, 2, 1)),
                end: None,
                top: Some(10),
                csv: false,
                json: false,
                by_service: false,
            }
        );
        assert_eq!(
            parse_args(["history", "--end", "2026-03-15"]).unwrap(),
            Command::History {
                config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
                interface: None,
                all: false,
                granularity: HistoryGranularity::Daily,
                limit: DEFAULT_HISTORY_DAYS,
                begin: None,
                end: Some(Date::constant(2026, 3, 15)),
                top: None,
                csv: false,
                json: false,
                by_service: false,
            }
        );
        assert_eq!(
            parse_args(["live"]).unwrap(),
            Command::Live {
                config_path: None,
                interface: None,
                interval_secs: DEFAULT_LIVE_INTERVAL_SECS,
                duration_secs: None,
                mode: LiveMode::Rate,
                stream: false,
                json: false,
            }
        );
        assert_eq!(
            parse_args([
                "live",
                "-c",
                "/tmp/live.toml",
                "-i",
                "wg0",
                "--interval",
                "2",
                "--duration=6",
                "--json"
            ])
            .unwrap(),
            Command::Live {
                config_path: Some(PathBuf::from("/tmp/live.toml")),
                interface: Some("wg0".to_string()),
                interval_secs: 2,
                duration_secs: Some(6),
                mode: LiveMode::Rate,
                stream: false,
                json: true,
            }
        );
        assert_eq!(
            parse_args(["live", "-i", "eth0+wg0", "--stream"]).unwrap(),
            Command::Live {
                config_path: None,
                interface: Some("eth0+wg0".to_string()),
                interval_secs: DEFAULT_LIVE_INTERVAL_SECS,
                duration_secs: None,
                mode: LiveMode::Rate,
                stream: true,
                json: false,
            }
        );
    }

    #[test]
    fn rejects_invalid_cli_arguments_with_exit_code_2() {
        let rt = MockRuntime::new("2026-12-04T04:00:00Z", 100, vec![]);
        for args in [
            vec!["--unknown-flag"],
            vec!["unknown-cmd"],
            vec!["-c"],
            vec!["--config="],
            vec!["-c", "/tmp/a.toml"],
            vec!["help", "--json"],
            vec!["help", "--top", "5"],
            vec!["version", "--json"],
            vec!["version", "--begin", "2026-01-01"],
            vec!["check-config", "extra"],
            vec!["check-config", "--quiet"],
            vec!["check-config", "--begin", "2026-01-01"],
            vec!["sample", "--json"],
            vec!["sample", "--end", "2026-01-01"],
            vec!["collect", "--json"],
            vec!["collect", "--top", "5"],
            vec!["status", "--compact", "--json"],
            vec!["status", "--all", "-i", "eth0"],
            vec!["status", "--all", "--interface=wg0"],
            vec!["status", "--all", "--compact", "--json"],
            vec!["status", "--days", "5"],
            vec!["status", "--by-service"],
            vec!["history", "--all", "-i", "eth0"],
            vec!["history", "--all", "--interface=wg0"],
            vec!["history", "--all", "--by-service"],
            vec!["check-config", "--all"],
            vec!["sample", "--all"],
            vec!["collect", "--all"],
            vec!["live", "--all"],
            vec!["help", "--all"],
            vec!["version", "--all"],
            vec!["status", "--begin", "2026-01-01"],
            vec!["status", "--end", "2026-01-01"],
            vec!["status", "--top", "5"],
            vec!["history", "--by-service", "--compact"],
            vec!["history", "--days", "7", "--months", "2"],
            vec!["history", "--days", "7", "--begin", "2026-01-01"],
            vec!["history", "--days", "7", "--end", "2026-01-31"],
            vec!["history", "--days", "7", "--top", "5"],
            vec!["history", "--months", "2", "--begin", "2026-01-01"],
            vec!["history", "--months", "2", "--end", "2026-01-31"],
            vec!["history", "--months", "2", "--top", "5"],
            vec!["history", "--begin", "2026-02-30"],
            vec!["history", "--end", "2026-13-01"],
            vec!["history", "--begin", "2026-1-1"],
            vec!["history", "--begin", "2026-01-01T00:00:00"],
            vec!["history", "--begin="],
            vec!["history", "--end="],
            vec!["history", "--top="],
            vec!["history", "--begin", "2026-02-10", "--end", "2026-02-01"],
            vec!["history", "--top", "0"],
            vec!["history", "--top", "abc"],
            vec!["history", "--top", "3651"],
            vec!["history", "--days", "0"],
            vec!["history", "--months", "abc"],
            vec!["history", "--compact"],
            vec!["history", "--interval", "2"],
            vec!["status", "--duration", "5"],
            vec!["live", "--interval", "0"],
            vec!["live", "--interval", "61"],
            vec!["live", "--interval="],
            vec!["live", "--duration", "0"],
            vec!["live", "--duration", "abc"],
            vec!["live", "--stream", "--json"],
            vec!["live", "--stream=1"],
            vec!["live", "--all"],
            vec!["live", "--compact"],
            vec!["live", "--quiet"],
            vec!["live", "--days", "7"],
            vec!["live", "--begin", "2026-01-01"],
            vec!["live", "--end", "2026-01-01"],
            vec!["live", "--top", "5"],
            vec!["live", "--by-service"],
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(args, &rt, &mut out, &mut err);
            assert_eq!(code, 2);
            assert!(out.is_empty());
            assert!(String::from_utf8(err).unwrap().contains("error:"));
        }
    }

    #[test]
    fn runs_full_sample_status_history_and_check_config_workflow() {
        let dir = temp_dir("cli-e2e");
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.toml");
        let data_dir = dir.join("data");
        fs::write(
            &cfg_path,
            format!(
                "[general]\ndata_dir = \"{}\"\ntimezone = \"Asia/Shanghai\"\n\n[[interfaces]]\nname = \"eth0\"\n",
                data_dir.display()
            ),
        )
        .unwrap();
        let cfg_str = cfg_path.to_string_lossy().to_string();

        let rt = MockRuntime::new(
            "2026-12-04T03:00:00Z",
            1_000,
            vec![iface_sample("eth0", 10_000, 20_000)],
        );

        // 1. check-config
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(["check-config", "-c", &cfg_str], &rt, &mut out, &mut err),
            0
        );
        assert!(String::from_utf8(out).unwrap().contains("status: OK"));

        // 2. Baseline sample (quiet)
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["sample", "-c", &cfg_str, "--quiet"],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        assert!(out.is_empty());

        // 3. Second sample (+1 MiB rx, +2 MiB tx)
        rt.advance(
            "2026-12-04T04:00:00Z",
            4_600,
            vec![iface_sample("eth0", 10_000 + 1_048_576, 20_000 + 2_097_152)],
        );
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run(["sample", "-c", &cfg_str], &rt, &mut out, &mut err), 0);
        let sample_out = String::from_utf8(out).unwrap();
        assert!(sample_out.contains("eth0 +1.00 MiB rx / +2.00 MiB tx"));

        // 4. status (table, compact, json)
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run(["status", "-c", &cfg_str], &rt, &mut out, &mut err), 0);
        let status_table = String::from_utf8(out).unwrap();
        assert!(status_table.contains("eth0 (Asia/Shanghai, updated 2026-12-04 12:00)"));
        assert!(status_table.contains("1.00 MiB"));
        assert!(status_table.contains("2.00 MiB"));
        assert!(status_table.contains("3.00 MiB"));

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["status", "-c", &cfg_str, "--compact"],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        assert!(String::from_utf8(out).unwrap().contains("today=3.00 MiB"));

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["status", "-c", &cfg_str, "--json"],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        let status_json: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(status_json["today"]["total_bytes"], 3_145_728);

        // 5. history (daily table + monthly json)
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["history", "-c", &cfg_str, "--days", "7"],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        let hist_table = String::from_utf8(out).unwrap();
        assert!(hist_table.contains("2026-12-04"));
        assert!(hist_table.contains("3.00 MiB"));

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["history", "-c", &cfg_str, "--months", "3", "--json"],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        let hist_json: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(hist_json["granularity"], "monthly");
        assert_eq!(hist_json["rows"][0]["period"], "2026-12");
        assert_eq!(hist_json["rows"][0]["total_bytes"], 3_145_728);

        // 6. Unknown interface -> exit code 1
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["status", "-c", &cfg_str, "-i", "eth9"],
                &rt,
                &mut out,
                &mut err
            ),
            1
        );
        assert!(String::from_utf8(err).unwrap().contains("not configured"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reports_initially_absent_interface_as_missing_until_observed() {
        let dir = temp_dir("cli-missing");
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.toml");
        let data_dir = dir.join("data");
        fs::write(
            &cfg_path,
            format!(
                "[general]\ndata_dir = \"{}\"\ntimezone = \"UTC\"\n\n[[interfaces]]\nname = \"eth0\"\nprimary = true\n\n[[interfaces]]\nname = \"wg0\"\nprimary = false\n",
                data_dir.display()
            ),
        )
        .unwrap();
        let cfg_str = cfg_path.to_string_lossy().to_string();

        // First sample: only eth0 is present; wg0 is absent from the start.
        let rt = MockRuntime::new(
            "2026-12-04T03:00:00Z",
            1_000,
            vec![iface_sample("eth0", 1_000, 2_000)],
        );
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run(["sample", "-c", &cfg_str], &rt, &mut out, &mut err), 0);
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("missing: interface:wg0")
        );

        // status -i wg0 must report missing: true and print the missing note.
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["status", "-c", &cfg_str, "-i", "wg0", "--json"],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        let status_json: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(status_json["missing"], true);
        assert!(status_json["today"]["estimated_bytes"].is_null());

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["status", "-c", &cfg_str, "-i", "wg0"],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        assert!(
            String::from_utf8(out)
                .unwrap()
                .contains("is currently missing")
        );

        // Once wg0 appears in a later sample, status flips missing back to false.
        rt.advance(
            "2026-12-04T04:00:00Z",
            4_600,
            vec![
                iface_sample("eth0", 2_000, 4_000),
                iface_sample("wg0", 500, 700),
            ],
        );
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["sample", "-c", &cfg_str, "--quiet"],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["status", "-c", &cfg_str, "-i", "wg0", "--json"],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        let recovered_json: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(recovered_json["missing"], false);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn sample_command_does_not_mark_service_cursors_missing() {
        use crate::sampler::{SamplePurpose, sample_once_with};

        let dir = temp_dir("cli-sample-svc");
        let data_dir = dir.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let cfg_path = dir.join("config.toml");
        fs::write(
            &cfg_path,
            format!(
                "[general]\ndata_dir = \"{}\"\ntimezone = \"UTC\"\n\n[[interfaces]]\nname = \"eth0\"\nprimary = true\n\n[services]\nenabled = true\nunits = [\"app.service\", \"edge-proxy.service\"]\n",
                data_dir.display()
            ),
        )
        .unwrap();
        let cfg = Config::load(&cfg_path).unwrap();
        let store = LedgerStore::new(&data_dir);
        let rt = MockRuntime::new(
            "2026-12-04T00:00:00Z",
            1_000,
            vec![
                iface_sample("eth0", 1_000, 2_000),
                RawCounterSample {
                    entity: EntityKey::Service("app.service".to_string()),
                    rx_bytes: 100,
                    tx_bytes: 200,
                    rx_packets: 0,
                    tx_packets: 0,
                    generation_id: 10,
                },
                RawCounterSample {
                    entity: EntityKey::Service("edge-proxy.service".to_string()),
                    rx_bytes: 5,
                    tx_bytes: 6,
                    rx_packets: 0,
                    tx_packets: 0,
                    generation_id: 12,
                },
            ],
        );
        sample_once_with(
            &cfg,
            &SharedSource {
                samples: Rc::clone(&rt.samples),
            },
            rt.clock(),
            &store,
            SamplePurpose::Collect,
        )
        .unwrap();

        rt.advance(
            "2026-12-04T00:01:00Z",
            1_060,
            vec![iface_sample("eth0", 1_800, 2_600)],
        );
        let cfg_str = cfg_path.to_string_lossy().to_string();
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run(["sample", "-c", &cfg_str], &rt, &mut out, &mut err), 0);
        assert!(err.is_empty());

        let state = store.read_current().unwrap().unwrap();
        let app = &state.cursors.services["app.service"];
        assert!(!app.missing);
        assert_eq!(app.rx_bytes, 100);
        assert_eq!(app.tx_bytes, 200);
        assert_eq!(app.generation_id, 10);
        let proxy = &state.cursors.services["edge-proxy.service"];
        assert!(!proxy.missing);
        assert_eq!(proxy.rx_bytes, 5);
        assert_eq!(proxy.tx_bytes, 6);
        assert_eq!(proxy.generation_id, 12);
        assert_eq!(state.cursors.interfaces["eth0"].rx_bytes, 1_800);
        assert!(state.missing_interfaces.is_empty());
        let text = fs::read_to_string(store.current_path()).unwrap();
        assert!(!text.contains("unattributed"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_and_history_surface_service_reconciliation_without_bpf() {
        let dir = temp_dir("cli-reconcile");
        let data_dir = dir.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let cfg_path = dir.join("config.toml");
        fs::write(
            &cfg_path,
            format!(
                "[general]\ndata_dir = \"{}\"\ntimezone = \"UTC\"\n\n[[interfaces]]\nname = \"eth0\"\nprimary = true\n\n[[interfaces]]\nname = \"wg0\"\nprimary = false\n\n[services]\nenabled = true\nunits = [\"app.service\", \"edge-proxy.service\"]\n",
                data_dir.display()
            ),
        )
        .unwrap();
        let store = LedgerStore::new(&data_dir);
        let lock = store.lock_exclusive().unwrap();
        let day = jiff::civil::Date::constant(2026, 12, 4);
        let mut bucket = crate::ledger::DayBucket::new(day);
        bucket.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            crate::source::TrafficBytes::new(1_000, 100),
        );
        bucket.add_traffic(
            &EntityKey::Service("app.service".to_string()),
            crate::source::TrafficBytes::new(1_500, 40),
        );
        bucket.add_traffic(
            &EntityKey::Service("edge-proxy.service".to_string()),
            crate::source::TrafficBytes::new(100, 10),
        );
        let mut state = crate::ledger::CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2026-12-04T00:00:00Z".to_string());
        state.active_day = Some(bucket);
        store
            .commit(&lock, &std::collections::BTreeMap::new(), &state)
            .unwrap();
        drop(lock);

        let rt = MockRuntime::new(
            "2026-12-04T01:00:00Z",
            2_000,
            vec![iface_sample("eth0", 1_000, 100), iface_sample("wg0", 1, 1)],
        );
        let cfg_str = cfg_path.to_string_lossy().to_string();

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["status", "-c", &cfg_str, "--json"],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        assert!(err.is_empty());
        let status_json: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(status_json["schema_version"], 1);
        assert_eq!(status_json["services"][0]["unit"], "app.service");
        assert_eq!(status_json["services"][1]["unit"], "edge-proxy.service");
        assert_eq!(status_json["unattributed"]["today"]["rx_bytes"], -600);
        assert_eq!(status_json["unattributed"]["today"]["total_bytes"], -550);

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["status", "-c", &cfg_str, "--compact"],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        let compact = String::from_utf8(out).unwrap();
        assert!(compact.contains("svc=2"));
        assert!(compact.contains("unattributed="));
        assert!(compact.contains('-'));

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["status", "-c", &cfg_str, "-i", "wg0", "--json"],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        let secondary: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert!(secondary.get("services").is_none());
        assert!(secondary.get("unattributed").is_none());

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["history", "-c", &cfg_str, "--days", "1", "--json"],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        let plain: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert!(plain["rows"][0].get("services").is_none());
        assert!(plain["rows"][0].get("unattributed").is_none());

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                [
                    "history",
                    "-c",
                    &cfg_str,
                    "--days",
                    "1",
                    "--by-service",
                    "--json"
                ],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        let by_service: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(by_service["rows"][0]["services"][0]["unit"], "app.service");
        assert_eq!(by_service["rows"][0]["unattributed"]["rx_bytes"], -600);

        let disabled_path = dir.join("disabled.toml");
        fs::write(
            &disabled_path,
            format!(
                "[general]\ndata_dir = \"{}\"\ntimezone = \"UTC\"\n\n[[interfaces]]\nname = \"eth0\"\n\n[services]\nenabled = false\nunits = [\"app.service\"]\n",
                data_dir.display()
            ),
        )
        .unwrap();
        let disabled = disabled_path.to_string_lossy().to_string();
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["history", "-c", &disabled, "--by-service"],
                &rt,
                &mut out,
                &mut err
            ),
            1
        );
        assert!(out.is_empty());
        assert!(
            String::from_utf8(err)
                .unwrap()
                .contains("service attribution is disabled")
        );

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["status", "-c", &disabled, "--json"],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        let disabled_json: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert!(disabled_json.get("services").is_none());
        assert!(disabled_json.get("unattributed").is_none());

        // Manual sample reads interfaces only and must not create missing service cursors.
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["sample", "-c", &cfg_str, "--quiet"],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        let after = store.read_current().unwrap().unwrap();
        assert!(after.cursors.services.is_empty());
        assert!(!after.cursors.interfaces["eth0"].missing);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_init_subcommand_and_rejects_invalid_init_flags() {
        assert_eq!(
            parse_args(["init"]).unwrap(),
            Command::Init {
                config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
                write: false,
                force: false,
                interface: None,
                timezone: None,
                data_dir: None,
            }
        );
        assert_eq!(
            parse_args([
                "init",
                "-c",
                "/tmp/custom.toml",
                "--write",
                "--force",
                "-i",
                "ens3",
                "--timezone",
                "America/New_York",
                "--data-dir",
                "/srv/netledger",
            ])
            .unwrap(),
            Command::Init {
                config_path: PathBuf::from("/tmp/custom.toml"),
                write: true,
                force: true,
                interface: Some("ens3".to_string()),
                timezone: Some("America/New_York".to_string()),
                data_dir: Some("/srv/netledger".to_string()),
            }
        );
        assert_eq!(
            parse_args([
                "init",
                "--config=/tmp/c.toml",
                "--interface=enp1s0",
                "--timezone=UTC",
                "--data-dir=/var/lib/nl",
            ])
            .unwrap(),
            Command::Init {
                config_path: PathBuf::from("/tmp/c.toml"),
                write: false,
                force: false,
                interface: Some("enp1s0".to_string()),
                timezone: Some("UTC".to_string()),
                data_dir: Some("/var/lib/nl".to_string()),
            }
        );

        let rt = MockRuntime::new("2026-12-04T04:00:00Z", 100, vec![]);
        for args in [
            vec!["init", "--all"],
            vec!["init", "--force"],
            vec!["init", "--json"],
            vec!["init", "--quiet"],
            vec!["init", "--days", "7"],
            vec!["init", "--begin", "2026-01-01"],
            vec!["init", "--end", "2026-01-31"],
            vec!["init", "--top", "5"],
            vec!["init", "--interval", "2"],
            vec!["init", "--duration", "5"],
            vec!["init", "--timezone"],
            vec!["init", "--timezone="],
            vec!["init", "--data-dir"],
            vec!["init", "--data-dir="],
            vec!["status", "--write"],
            vec!["check-config", "--force"],
            vec!["sample", "--timezone", "UTC"],
            vec!["history", "--data-dir", "/tmp"],
            vec!["live", "--write"],
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(args, &rt, &mut out, &mut err);
            assert_eq!(code, 2);
            assert!(out.is_empty());
            assert!(String::from_utf8(err).unwrap().contains("error:"));
        }
    }

    #[test]
    fn runs_init_preview_write_overwrite_and_error_workflows() {
        struct InitProbe {
            iface: Option<String>,
            tz: Option<String>,
        }

        impl EnvProbe for InitProbe {
            fn proc_net_dev_readable(&self) -> Result<(), String> {
                Ok(())
            }
            fn interface_exists(&self, name: &str) -> bool {
                self.iface.as_deref() == Some(name)
            }
            fn check_data_dir(&self, _path: &Path) -> DataDirStatus {
                DataDirStatus::Writable
            }
            fn detect_primary_interface(&self) -> Option<String> {
                self.iface.clone()
            }
            fn detect_timezone(&self) -> Option<String> {
                self.tz.clone()
            }
        }

        struct InitRuntime {
            probe: InitProbe,
            clock: MockClock,
        }

        impl Runtime for InitRuntime {
            fn env_probe(&self) -> &dyn EnvProbe {
                &self.probe
            }
            fn clock(&self) -> &dyn Clock {
                &self.clock
            }
            fn counter_source(&self, _interfaces: &[String]) -> Box<dyn CounterSource> {
                Box::new(SharedSource {
                    samples: Rc::new(RefCell::new(Vec::new())),
                })
            }
            fn live_sleeper(&self) -> Result<Box<dyn LiveSleeper>, String> {
                Err("unused in init test".to_string())
            }
        }

        let make_rt = |iface: Option<&str>, tz: Option<&str>| InitRuntime {
            probe: InitProbe {
                iface: iface.map(str::to_string),
                tz: tz.map(str::to_string),
            },
            clock: MockClock {
                snap: Rc::new(RefCell::new(ClockSnapshot {
                    wall_time: "2026-12-04T04:00:00Z".parse().unwrap(),
                    boot_time_ns: 100_000_000_000,
                    boot_id: "boot-1".to_string(),
                })),
            },
        };

        let rt = make_rt(Some("ens3"), Some("America/New_York"));

        // 1. Preview prints valid TOML with exit 0 and does not touch disk.
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run(["init"], &rt, &mut out, &mut err), 0);
        assert!(err.is_empty());
        let preview = String::from_utf8(out).unwrap();
        assert!(preview.contains("name = \"ens3\""));
        assert!(preview.contains("timezone = \"America/New_York\""));
        assert!(Config::from_toml_str(&preview).is_ok());

        // 2. --write creates file and check-config succeeds with zero warnings.
        let dir = temp_dir("cli-init");
        let cfg_path = dir.join("config.toml");
        let cfg_str = cfg_path.to_string_lossy().to_string();

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(["init", "--write", "-c", &cfg_str], &rt, &mut out, &mut err),
            0
        );
        assert!(err.is_empty());
        let summary = String::from_utf8(out).unwrap();
        assert!(summary.contains("wrote "));
        assert!(summary.contains("interface=ens3"));
        assert!(
            summary.contains(&format!("next: run 'netledger check-config -c {cfg_str}'")),
            "{summary}"
        );

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(["check-config", "-c", &cfg_str], &rt, &mut out, &mut err),
            0
        );
        assert!(err.is_empty());
        assert!(String::from_utf8(out).unwrap().contains("status: OK\n"));

        // 3. Re-running --write without --force exits 1 without modifying file.
        let before = fs::read_to_string(&cfg_path).unwrap();
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["init", "--write", "-c", &cfg_str, "-i", "eth0"],
                &rt,
                &mut out,
                &mut err
            ),
            1
        );
        assert!(out.is_empty());
        assert!(String::from_utf8(err).unwrap().contains("already exists"));
        assert_eq!(fs::read_to_string(&cfg_path).unwrap(), before);

        // 4. --write --force overwrites file and emits non-blocking stderr warning for missing -i.
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["init", "--write", "--force", "-c", &cfg_str, "-i", "eth0"],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        let stderr = String::from_utf8(err).unwrap();
        assert!(
            stderr.contains("warning: interface 'eth0' not found under /sys/class/net"),
            "{stderr}"
        );
        let summary = String::from_utf8(out).unwrap();
        assert!(summary.contains("wrote "), "{summary}");
        assert!(
            summary.contains(&format!("netledger check-config -c {cfg_str}")),
            "{summary}"
        );
        assert!(
            fs::read_to_string(&cfg_path)
                .unwrap()
                .contains("name = \"eth0\"")
        );

        // 5. Invalid override exits 1 without writing.
        let bad_path = dir.join("bad.toml");
        let bad_str = bad_path.to_string_lossy().to_string();
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                [
                    "init",
                    "--write",
                    "-c",
                    &bad_str,
                    "--timezone",
                    "Mars/Phobos"
                ],
                &rt,
                &mut out,
                &mut err
            ),
            1
        );
        assert!(out.is_empty());
        assert!(String::from_utf8(err).unwrap().contains("IANA timezone"));
        assert!(!bad_path.exists());

        // 6. Missing detected interface exits 1 with -i hint.
        let empty_rt = make_rt(None, None);
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run(["init"], &empty_rt, &mut out, &mut err), 1);
        assert!(out.is_empty());
        assert!(String::from_utf8(err).unwrap().contains("-i <NAME>"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn init_preview_isolates_stdout_toml_from_stderr_warnings_and_write_guides_next_steps() {
        struct PrecheckProbe {
            iface: Option<String>,
            tz: Option<String>,
            available: Vec<String>,
            data_dir_status: DataDirStatus,
        }

        impl EnvProbe for PrecheckProbe {
            fn proc_net_dev_readable(&self) -> Result<(), String> {
                Ok(())
            }
            fn interface_exists(&self, name: &str) -> bool {
                self.available.iter().any(|n| n == name)
            }
            fn available_interfaces(&self) -> Vec<String> {
                self.available.clone()
            }
            fn check_data_dir(&self, _path: &Path) -> DataDirStatus {
                self.data_dir_status.clone()
            }
            fn detect_primary_interface(&self) -> Option<String> {
                self.iface.clone()
            }
            fn detect_timezone(&self) -> Option<String> {
                self.tz.clone()
            }
        }

        struct PrecheckRuntime {
            probe: PrecheckProbe,
            clock: MockClock,
        }

        impl Runtime for PrecheckRuntime {
            fn env_probe(&self) -> &dyn EnvProbe {
                &self.probe
            }
            fn clock(&self) -> &dyn Clock {
                &self.clock
            }
            fn counter_source(&self, _interfaces: &[String]) -> Box<dyn CounterSource> {
                Box::new(SharedSource {
                    samples: Rc::new(RefCell::new(Vec::new())),
                })
            }
            fn live_sleeper(&self) -> Result<Box<dyn LiveSleeper>, String> {
                Err("unused in init test".to_string())
            }
        }

        let make_rt = |tz: Option<&str>, data_dir_status: DataDirStatus| PrecheckRuntime {
            probe: PrecheckProbe {
                iface: Some("eth0".to_string()),
                tz: tz.map(str::to_string),
                available: vec!["eth0".to_string(), "wg0".to_string()],
                data_dir_status,
            },
            clock: MockClock {
                snap: Rc::new(RefCell::new(ClockSnapshot {
                    wall_time: "2026-12-04T04:00:00Z".parse().unwrap(),
                    boot_time_ns: 100_000_000_000,
                    boot_id: "boot-1".to_string(),
                })),
            },
        };

        // 1. Preview mode keeps stdout pure TOML and sends all pre-check warnings to stderr.
        let rt_preview = make_rt(None, DataDirStatus::Writable);
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["init", "-i", "ens99", "--data-dir", "./data"],
                &rt_preview,
                &mut out,
                &mut err
            ),
            0
        );
        let stdout = String::from_utf8(out).unwrap();
        let parsed = Config::from_toml_str(&stdout).expect("preview stdout must be valid TOML");
        assert_eq!(parsed.primary_interface().name, "ens99");
        assert_eq!(parsed.general.data_dir, PathBuf::from("./data"));
        assert_eq!(parsed.general.timezone, "UTC");
        assert!(stdout.contains("# [billing]"), "{stdout}");
        assert!(!stdout.contains("warning:"), "{stdout}");

        let stderr = String::from_utf8(err).unwrap();
        assert!(
            stderr.contains(
                "warning: interface 'ens99' not found under /sys/class/net (available: eth0, wg0)"
            ),
            "{stderr}"
        );
        assert!(
            stderr.contains("warning: data_dir './data' is a relative path"),
            "{stderr}"
        );
        assert!(
            stderr.contains("netledger.service does not inherit"),
            "{stderr}"
        );
        assert!(
            stderr.contains("warning: could not detect host timezone; falling back to 'UTC'"),
            "{stderr}"
        );

        // 2. Write mode with Creatable data_dir prints write summary + data_dir creation + check-config -c <path>.
        let dir = temp_dir("cli-init-guidance");
        let cfg_path = dir.join("config.toml");
        let cfg_str = cfg_path.to_string_lossy().to_string();
        let rt_creatable = make_rt(
            Some("Asia/Shanghai"),
            DataDirStatus::Creatable {
                parent: PathBuf::from("/var/lib"),
            },
        );
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["init", "--write", "-c", &cfg_str],
                &rt_creatable,
                &mut out,
                &mut err
            ),
            0
        );
        assert!(err.is_empty(), "{}", String::from_utf8_lossy(&err));
        let summary = String::from_utf8(out).unwrap();
        assert!(summary.contains(&format!("wrote {cfg_str}")), "{summary}");
        assert!(
            summary.contains("create data_dir '/var/lib/netledger'"),
            "{summary}"
        );
        assert!(
            summary.contains(&format!("run 'netledger check-config -c {cfg_str}'")),
            "{summary}"
        );

        // 3. Write mode with NotWritable and NotADirectory data_dir gives actionable next steps.
        let mut default_next = Vec::new();
        write_init_next_steps(
            &mut default_next,
            Path::new(DEFAULT_CONFIG_PATH),
            "/var/lib/netledger",
            &DataDirStatus::NotWritable {
                reason: "Permission denied".to_string(),
                permission_denied: true,
            },
        );
        let default_next_str = String::from_utf8(default_next).unwrap();
        assert!(
            default_next_str
                .contains("ensure data_dir '/var/lib/netledger' exists and is writable"),
            "{default_next_str}"
        );
        assert!(
            default_next_str.contains("run 'netledger check-config'\n"),
            "{default_next_str}"
        );

        let mut not_dir_next = Vec::new();
        write_init_next_steps(
            &mut not_dir_next,
            Path::new(DEFAULT_CONFIG_PATH),
            "/var/lib/netledger",
            &DataDirStatus::NotADirectory,
        );
        let not_dir_str = String::from_utf8(not_dir_next).unwrap();
        assert!(
            not_dir_str.contains("replace '/var/lib/netledger' with a writable directory"),
            "{not_dir_str}"
        );
        assert!(
            not_dir_str.contains("run 'netledger check-config'\n"),
            "{not_dir_str}"
        );

        // 4. Paths containing spaces are shell-quoted in next-step commands.
        let mut spaced_next = Vec::new();
        write_init_next_steps(
            &mut spaced_next,
            Path::new("/tmp/my dir/config.toml"),
            "/var/lib/net ledger",
            &DataDirStatus::Creatable {
                parent: PathBuf::from("/var/lib"),
            },
        );
        let spaced_next_str = String::from_utf8(spaced_next).unwrap();
        assert!(
            spaced_next_str
                .contains("install -d -o netledger -g netledger -m 0755 '/var/lib/net ledger'"),
            "{spaced_next_str}"
        );
        assert!(
            spaced_next_str.contains("run 'netledger check-config -c '/tmp/my dir/config.toml''"),
            "{spaced_next_str}"
        );

        // 5. CLI init --write against a read-only directory exits 1 with recovery hints.
        if LinuxEnvProbe.effective_uid() != Some(0) {
            use std::os::unix::fs::PermissionsExt;
            let ro_dir = dir.join("readonly");
            fs::create_dir_all(&ro_dir).unwrap();
            fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();

            for target in [
                ro_dir.join("nested").join("config.toml"),
                ro_dir.join("config.toml"),
            ] {
                let target_str = target.to_string_lossy().to_string();
                let mut ro_out = Vec::new();
                let mut ro_err = Vec::new();
                let code = run(
                    ["init", "--write", "-c", &target_str],
                    &rt_creatable,
                    &mut ro_out,
                    &mut ro_err,
                );
                assert_eq!(code, 1);
                assert!(ro_out.is_empty());
                let stderr = String::from_utf8(ro_err).unwrap();
                assert!(stderr.contains("sudo"), "{stderr}");
                assert!(stderr.contains("-c <PATH>"), "{stderr}");
                assert!(stderr.contains("--write"), "{stderr}");
            }

            let _ = fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o755));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_all_cli_renders_multi_interface_table_compact_and_json() {
        let dir = temp_dir("cli-status-all");
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.toml");
        let data_dir = dir.join("data");
        fs::write(
            &cfg_path,
            format!(
                "[general]\ndata_dir = \"{}\"\ntimezone = \"UTC\"\n\n[[interfaces]]\nname = \"eth0\"\nprimary = true\n\n[[interfaces]]\nname = \"wg0\"\nprimary = false\n",
                data_dir.display()
            ),
        )
        .unwrap();
        let cfg_str = cfg_path.to_string_lossy().to_string();

        // Baseline sample with both eth0 and wg0.
        let rt = MockRuntime::new(
            "2026-12-04T03:00:00Z",
            1_000,
            vec![
                iface_sample("eth0", 1_000, 2_000),
                iface_sample("wg0", 500, 500),
            ],
        );
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["sample", "-c", &cfg_str, "--quiet"],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );

        // Second sample: eth0 advances, wg0 disappears.
        rt.advance(
            "2026-12-04T04:00:00Z",
            4_600,
            vec![iface_sample("eth0", 1_000 + 2_048, 2_000 + 4_096)],
        );
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["sample", "-c", &cfg_str, "--quiet"],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );

        // 1. status --all (table)
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(["status", "-c", &cfg_str, "--all"], &rt, &mut out, &mut err),
            0
        );
        assert!(err.is_empty());
        let table = String::from_utf8(out).unwrap();
        let eth0_pos = table
            .find("eth0 [primary] (UTC, updated 2026-12-04 04:00)")
            .unwrap();
        let wg0_pos = table.find("wg0 (UTC, updated 2026-12-04 04:00)").unwrap();
        assert!(eth0_pos < wg0_pos);
        assert!(table.contains("note: interface 'wg0' is currently missing"));

        // 2. status --all --compact
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["status", "-c", &cfg_str, "--all", "--compact"],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        assert!(err.is_empty());
        let compact = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = compact.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("eth0 today=6.00 KiB"));
        assert!(lines[1].starts_with("wg0 today=0 B"));
        assert!(lines[1].contains("[missing]"));

        // 3. status --all --json
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["status", "-c", &cfg_str, "--all", "--json"],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        assert!(err.is_empty());
        let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["timezone"], "UTC");
        assert_eq!(json["anomalies"]["reboots"], 0);
        assert_eq!(json["interfaces"].as_array().unwrap().len(), 2);
        assert_eq!(json["interfaces"][0]["interface"], "eth0");
        assert_eq!(json["interfaces"][0]["primary"], true);
        assert_eq!(json["interfaces"][0]["missing"], false);
        assert_eq!(json["interfaces"][0]["today"]["total_bytes"], 6_144);
        assert!(json["interfaces"][0].get("anomalies").is_none());
        assert_eq!(json["interfaces"][1]["interface"], "wg0");
        assert_eq!(json["interfaces"][1]["primary"], false);
        assert_eq!(json["interfaces"][1]["missing"], true);
        assert!(json["interfaces"][1].get("anomalies").is_none());

        // 4. --all with -i fails with exit code 2
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["status", "-c", &cfg_str, "--all", "-i", "eth0"],
                &rt,
                &mut out,
                &mut err
            ),
            2
        );
        assert!(out.is_empty());
        assert!(
            String::from_utf8(err)
                .unwrap()
                .contains("'--all' and '-i/--interface' cannot be used together")
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn history_cli_supports_begin_end_top_and_rejects_future_begin() {
        let dir = temp_dir("cli-history-range");
        let data_dir = dir.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let cfg_path = dir.join("config.toml");
        fs::write(
            &cfg_path,
            format!(
                "[general]\ndata_dir = \"{}\"\ntimezone = \"UTC\"\n\n[[interfaces]]\nname = \"eth0\"\nprimary = true\n",
                data_dir.display()
            ),
        )
        .unwrap();

        let store = LedgerStore::new(&data_dir);
        let lock = store.lock_exclusive().unwrap();
        let d1 = Date::constant(2025, 12, 30);
        let d2 = Date::constant(2025, 12, 31);
        let d3 = Date::constant(2026, 1, 1);

        let mut flushed = std::collections::BTreeMap::new();
        for (date, rx, tx) in [(d1, 100, 100), (d2, 500, 500)] {
            let mut b = crate::ledger::DayBucket::new(date);
            b.add_traffic(
                &EntityKey::Interface("eth0".to_string()),
                crate::source::TrafficBytes::new(rx, tx),
            );
            flushed.insert(date, b);
        }
        let mut active = crate::ledger::DayBucket::new(d3);
        active.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            crate::source::TrafficBytes::new(200, 200),
        );
        let mut state = crate::ledger::CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2026-01-01T12:00:00Z".to_string());
        state.active_day = Some(active);
        store.commit(&lock, &flushed, &state).unwrap();
        drop(lock);

        let rt = MockRuntime::new("2026-01-01T12:00:00Z", 1_000, vec![]);
        let cfg_str = cfg_path.to_string_lossy().to_string();

        // --begin + --end + --top + --json
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                [
                    "history",
                    "-c",
                    &cfg_str,
                    "--begin",
                    "2025-12-30",
                    "--end",
                    "2026-01-01",
                    "--top",
                    "2",
                    "--json"
                ],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        assert!(err.is_empty());
        let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["window_start"], "2025-12-30");
        assert_eq!(json["window_end"], "2026-01-01");
        assert_eq!(json["total"]["total_bytes"], 1_400);
        assert_eq!(json["begin"], "2025-12-30");
        assert_eq!(json["end"], "2026-01-01");
        assert_eq!(json["top"], 2);
        assert_eq!(json["rows"][0]["period"], "2025-12-31");
        assert_eq!(json["rows"][1]["period"], "2026-01-01");

        // Unbounded --top omits synthetic window_start/window_end from header and includes total row
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["history", "-c", &cfg_str, "--top", "1"],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        let table = String::from_utf8(out).unwrap();
        assert!(table.starts_with("eth0 daily (UTC, top 1)\n"));
        assert!(table.contains("2025-12-31"));
        assert!(table.contains("\ntotal "));

        // --begin > today (when --end omitted) fails with exit code 1
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["history", "-c", &cfg_str, "--begin", "2026-01-05"],
                &rt,
                &mut out,
                &mut err
            ),
            1
        );
        assert!(out.is_empty());
        assert!(String::from_utf8(err).unwrap().contains("today"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn runs_live_subcommand_deterministically_without_touching_ledger() {
        let dir = temp_dir("cli-live");
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.toml");
        let data_dir = dir.join("nonexistent-data-dir");
        fs::write(
            &cfg_path,
            format!(
                "[general]\ndata_dir = \"{}\"\ntimezone = \"UTC\"\n\n[[interfaces]]\nname = \"eth0\"\nprimary = true\n\n[[interfaces]]\nname = \"wg0\"\nprimary = false\n",
                data_dir.display()
            ),
        )
        .unwrap();
        let cfg_str = cfg_path.to_string_lossy().to_string();

        // 1. NDJSON fixed-duration run on primary interface (3 samples at interval 2s, duration 6s)
        let rt = MockRuntime::new(
            "2026-12-04T04:00:00Z",
            1_000,
            vec![iface_sample("eth0", 10_000, 20_000)],
        );
        rt.push_live_step(
            "2026-12-04T04:00:02Z",
            1_002,
            vec![iface_sample("eth0", 12_048, 24_096)],
            false,
        );
        rt.push_live_step(
            "2026-12-04T04:00:04Z",
            1_004,
            vec![iface_sample("eth0", 16_144, 32_288)],
            false,
        );
        rt.push_live_step(
            "2026-12-04T04:00:06Z",
            1_006,
            vec![iface_sample("eth0", 18_192, 34_336)],
            false,
        );

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                [
                    "live",
                    "-c",
                    &cfg_str,
                    "--interval",
                    "2",
                    "--duration",
                    "6",
                    "--json"
                ],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        assert!(err.is_empty());
        assert!(!data_dir.exists(), "live must not create or touch data_dir");

        let ndjson = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = ndjson.lines().collect();
        assert_eq!(lines.len(), 4);
        let summary: serde_json::Value = serde_json::from_str(lines[3]).unwrap();
        assert_eq!(summary["schema_version"], 1);
        assert_eq!(summary["type"], "summary");
        assert_eq!(summary["interface"], "eth0");
        assert_eq!(summary["samples"], 3);
        assert_eq!(summary["rx"]["total_bytes"], 8_192);
        assert_eq!(summary["tx"]["total_bytes"], 14_336);

        // 2. Text mode on secondary interface with missing -> recovery -> signal exit
        let rt_wg = MockRuntime::new(
            "2026-12-04T04:00:00Z",
            2_000,
            vec![iface_sample("wg0", 5_000, 5_000)],
        );
        rt_wg.push_live_step(
            "2026-12-04T04:00:01Z",
            2_001,
            vec![iface_sample("wg0", 6_024, 7_048)],
            false,
        );
        rt_wg.push_live_step("2026-12-04T04:00:02Z", 2_002, vec![], false);
        rt_wg.push_live_step(
            "2026-12-04T04:00:03Z",
            2_003,
            vec![iface_sample("wg0", 100, 200)],
            false,
        );
        rt_wg.push_live_step(
            "2026-12-04T04:00:03Z",
            2_003,
            vec![iface_sample("wg0", 100, 200)],
            true,
        );

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["live", "-c", &cfg_str, "-i", "wg0"],
                &rt_wg,
                &mut out,
                &mut err
            ),
            0
        );
        assert!(err.is_empty());
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("Monitoring wg0"));
        assert!(text.contains("1.00 KiB/s"));
        assert!(text.contains("waiting: interface 'wg0' is not present"));
        assert!(text.contains("reset: interface reappeared"));
        assert!(text.contains("wg0 summary (1 sample, 1.00s):"));

        // 3. Ad-hoc unconfigured interface works even when not listed in config.toml
        let rt_adhoc = MockRuntime::new("2026-12-04T04:00:00Z", 3_000, vec![]);
        rt_adhoc.push_live_step("2026-12-04T04:00:01Z", 3_001, vec![], false);
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["live", "-c", &cfg_str, "-i", "eth9", "--duration", "1"],
                &rt_adhoc,
                &mut out,
                &mut err
            ),
            0
        );
        assert!(err.is_empty());
        let adhoc_text = String::from_utf8(out).unwrap();
        assert!(adhoc_text.contains("waiting: interface 'eth9' is not present"));
        assert!(adhoc_text.contains("eth9 summary (0 samples):\n  no valid samples collected"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_supports_configless_adhoc_single_merged_tty_stream_and_rejects_invalid_specs() {
        // 1. Configless ad-hoc single interface in TTY mode vs --stream mode
        let rt_tty = MockRuntime::new(
            "2026-12-04T04:00:00Z",
            100,
            vec![iface_sample("eth0", 1_000, 2_000)],
        )
        .with_stdout_tty(true);
        rt_tty.push_live_step(
            "2026-12-04T04:00:01Z",
            101,
            vec![iface_sample("eth0", 2_024, 4_048)],
            false,
        );
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["live", "-i", "eth0", "--duration", "1"],
                &rt_tty,
                &mut out,
                &mut err
            ),
            0
        );
        assert!(err.is_empty());
        let tty_text = String::from_utf8(out).unwrap();
        assert!(tty_text.contains("\r\x1b[2K  rx:"));
        assert!(tty_text.contains("\n\neth0 summary (1 sample, 1.00s):"));

        // Same TTY runtime with --stream forces timestamped lines without ANSI
        let rt_stream = MockRuntime::new(
            "2026-12-04T04:00:00Z",
            100,
            vec![iface_sample("eth0", 1_000, 2_000)],
        )
        .with_stdout_tty(true);
        rt_stream.push_live_step(
            "2026-12-04T04:00:01Z",
            101,
            vec![iface_sample("eth0", 2_024, 4_048)],
            false,
        );
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["live", "-i", "eth0", "--duration", "1", "--stream"],
                &rt_stream,
                &mut out,
                &mut err
            ),
            0
        );
        assert!(err.is_empty());
        let stream_text = String::from_utf8(out).unwrap();
        assert!(!stream_text.contains('\x1b'));
        assert!(stream_text.contains("2026-12-04 04:00:01  rx:"));

        // 2. Configless ad-hoc merged interfaces eth0+wg0
        let rt_merged = MockRuntime::new(
            "2026-12-04T04:00:00Z",
            200,
            vec![
                iface_sample("eth0", 1_000, 2_000),
                iface_sample("wg0", 500, 600),
            ],
        );
        rt_merged.push_live_step(
            "2026-12-04T04:00:01Z",
            201,
            vec![
                iface_sample("eth0", 2_024, 3_024),
                iface_sample("wg0", 2_548, 1_624),
            ],
            false,
        );
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["live", "-i", "eth0+wg0", "--duration", "1", "--json"],
                &rt_merged,
                &mut out,
                &mut err
            ),
            0
        );
        assert!(err.is_empty());
        let ndjson = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = ndjson.lines().collect();
        assert_eq!(lines.len(), 2);
        let sample_v: serde_json::Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(sample_v["interface"], "eth0+wg0");
        assert_eq!(sample_v["rx_bytes"], 3_072);
        assert_eq!(sample_v["tx_bytes"], 2_048);

        // 3. Invalid -i specs and explicit missing -c fail with exit code 1
        let missing_cfg = "/tmp/netledger-nonexistent-live-config-999999.toml";
        for args in [
            vec!["live", "-i", "eth0+"],
            vec!["live", "-i", "eth0+eth0"],
            vec!["live", "-i", "../eth0"],
            vec!["live", "-c", missing_cfg, "-i", "eth0"],
            vec!["live", "-c", missing_cfg],
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            assert_eq!(
                run(args.clone(), &rt_merged, &mut out, &mut err),
                1,
                "expected exit 1 for {args:?}"
            );
            assert!(out.is_empty());
            assert!(!err.is_empty());
        }
    }

    #[test]
    fn parse_terminal_columns_handles_valid_and_invalid_values() {
        assert_eq!(parse_terminal_columns("80"), Some(80));
        assert_eq!(parse_terminal_columns("  120 \n"), Some(120));
        assert_eq!(parse_terminal_columns("1"), Some(1));
        assert_eq!(parse_terminal_columns("0"), None);
        assert_eq!(parse_terminal_columns("-10"), None);
        assert_eq!(parse_terminal_columns(""), None);
        assert_eq!(parse_terminal_columns("   "), None);
        assert_eq!(parse_terminal_columns("80px"), None);
    }

    #[test]
    fn live_passes_stdout_terminal_width_only_in_interactive_tty_mode() {
        // 80-col TTY: partial note degrades to compact [partial] and stays <= 79 chars.
        let rt_80 = MockRuntime::new(
            "2026-12-04T04:00:00Z",
            100,
            vec![
                iface_sample("eth0", 1_000, 2_000),
                iface_sample("wg0", 500, 600),
            ],
        )
        .with_stdout_tty(true)
        .with_stdout_width(Some(80));
        rt_80.push_live_step(
            "2026-12-04T04:00:01Z",
            101,
            vec![iface_sample("eth0", 2_024, 4_048)],
            false,
        );
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["live", "-i", "eth0+wg0", "--duration", "1"],
                &rt_80,
                &mut out,
                &mut err
            ),
            0
        );
        assert!(err.is_empty());
        let text_80 = String::from_utf8(out).unwrap();
        let (before_summary, _) = text_80
            .split_once("\n\neth0+wg0 summary")
            .expect("TTY output must contain summary");
        let frames: Vec<&str> = before_summary.split("\r\x1b[2K").skip(1).collect();
        assert_eq!(frames.len(), 1);
        assert!(frames[0].ends_with("  [partial]"));
        assert!(frames[0].chars().count() <= 79);

        // 100-col TTY: partial note is truncated with ...] and stays <= 99 chars.
        let rt_100 = MockRuntime::new(
            "2026-12-04T04:00:00Z",
            100,
            vec![
                iface_sample("eth0", 1_000, 2_000),
                iface_sample("wg0", 500, 600),
            ],
        )
        .with_stdout_tty(true)
        .with_stdout_width(Some(100));
        rt_100.push_live_step(
            "2026-12-04T04:00:01Z",
            101,
            vec![iface_sample("eth0", 2_024, 4_048)],
            false,
        );
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["live", "-i", "eth0+wg0", "--duration", "1"],
                &rt_100,
                &mut out,
                &mut err
            ),
            0
        );
        assert!(err.is_empty());
        let text_100 = String::from_utf8(out).unwrap();
        let (before_summary, _) = text_100
            .split_once("\n\neth0+wg0 summary")
            .expect("TTY output must contain summary");
        let frames: Vec<&str> = before_summary.split("\r\x1b[2K").skip(1).collect();
        assert_eq!(frames.len(), 1);
        assert!(frames[0].contains("  [partial: "));
        assert!(frames[0].ends_with("...]"));
        assert!(frames[0].chars().count() <= 99);

        // Same narrow TTY runtime with --stream preserves the full untruncated partial note.
        let rt_stream = MockRuntime::new(
            "2026-12-04T04:00:00Z",
            100,
            vec![
                iface_sample("eth0", 1_000, 2_000),
                iface_sample("wg0", 500, 600),
            ],
        )
        .with_stdout_tty(true)
        .with_stdout_width(Some(40));
        rt_stream.push_live_step(
            "2026-12-04T04:00:01Z",
            101,
            vec![iface_sample("eth0", 2_024, 4_048)],
            false,
        );
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["live", "-i", "eth0+wg0", "--duration", "1", "--stream"],
                &rt_stream,
                &mut out,
                &mut err
            ),
            0
        );
        assert!(err.is_empty());
        let stream_text = String::from_utf8(out).unwrap();
        assert!(stream_text.contains("  [partial: interface 'wg0' is not present]\n"));

        // Same narrow TTY runtime with --json preserves the full note field.
        let rt_json = MockRuntime::new(
            "2026-12-04T04:00:00Z",
            100,
            vec![
                iface_sample("eth0", 1_000, 2_000),
                iface_sample("wg0", 500, 600),
            ],
        )
        .with_stdout_tty(true)
        .with_stdout_width(Some(40));
        rt_json.push_live_step(
            "2026-12-04T04:00:01Z",
            101,
            vec![iface_sample("eth0", 2_024, 4_048)],
            false,
        );
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["live", "-i", "eth0+wg0", "--duration", "1", "--json"],
                &rt_json,
                &mut out,
                &mut err
            ),
            0
        );
        assert!(err.is_empty());
        let ndjson = String::from_utf8(out).unwrap();
        let first_line = ndjson.lines().next().unwrap();
        let v: serde_json::Value = serde_json::from_str(first_line).unwrap();
        assert_eq!(v["note"], "interface 'wg0' is not present");
        assert_eq!(rt_stream.stdout_width_calls(), 0);
        assert_eq!(rt_json.stdout_width_calls(), 0);
    }

    #[test]
    fn term_supports_interactive_refresh_handles_dumb_empty_and_interactive_values() {
        assert!(!term_supports_interactive_refresh(None));
        assert!(!term_supports_interactive_refresh(Some("")));
        assert!(!term_supports_interactive_refresh(Some("   \t\n ")));
        assert!(!term_supports_interactive_refresh(Some("dumb")));
        assert!(!term_supports_interactive_refresh(Some("DUMB")));
        assert!(!term_supports_interactive_refresh(Some("  DuMb  ")));
        assert!(term_supports_interactive_refresh(Some("xterm")));
        assert!(term_supports_interactive_refresh(Some("xterm-256color")));
        assert!(term_supports_interactive_refresh(Some("screen-256color")));
        assert!(term_supports_interactive_refresh(Some("tmux-256color")));
        assert!(term_supports_interactive_refresh(Some("vt100")));
    }

    #[test]
    fn live_falls_back_to_streaming_for_dumb_empty_or_unset_term() {
        for term in [Some("dumb"), Some("DUMB"), Some(""), Some("   "), None] {
            let rt = MockRuntime::new(
                "2026-12-04T04:00:00Z",
                100,
                vec![iface_sample("eth0", 1_000, 2_000)],
            )
            .with_stdout_tty(true)
            .with_stdout_term(term)
            .with_stdout_width(Some(40));
            rt.push_live_step(
                "2026-12-04T04:00:01Z",
                101,
                vec![iface_sample("eth0", 2_024, 4_048)],
                false,
            );
            let mut out = Vec::new();
            let mut err = Vec::new();
            assert_eq!(
                run(
                    ["live", "-i", "eth0", "--duration", "1"],
                    &rt,
                    &mut out,
                    &mut err
                ),
                0,
                "failed for TERM={term:?}"
            );
            assert!(err.is_empty(), "unexpected stderr for TERM={term:?}");
            assert_eq!(
                rt.stdout_width_calls(),
                0,
                "TERM={term:?} must not query terminal width"
            );
            let text = String::from_utf8(out).unwrap();
            assert!(
                !text.contains("\r\x1b[2K") && !text.contains('\x1b'),
                "TERM={term:?} must not emit ANSI escapes: {text:?}"
            );
            assert!(
                text.contains("2026-12-04 04:00:01  rx:"),
                "TERM={term:?} must emit timestamped sample line: {text:?}"
            );
            assert!(
                text.contains("\neth0 summary (1 sample, 1.00s):\n"),
                "TERM={term:?} must emit summary: {text:?}"
            );
        }

        // Interactive TERM enables in-place refresh and queries terminal width.
        let rt_xterm = MockRuntime::new(
            "2026-12-04T04:00:00Z",
            100,
            vec![iface_sample("eth0", 1_000, 2_000)],
        )
        .with_stdout_tty(true)
        .with_stdout_term(Some("xterm-256color"))
        .with_stdout_width(Some(120));
        rt_xterm.push_live_step(
            "2026-12-04T04:00:01Z",
            101,
            vec![iface_sample("eth0", 2_024, 4_048)],
            false,
        );
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["live", "-i", "eth0", "--duration", "1"],
                &rt_xterm,
                &mut out,
                &mut err
            ),
            0
        );
        assert!(err.is_empty());
        assert_eq!(rt_xterm.stdout_width_calls(), 1);
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.matches("\r\x1b[2K").count(), 1);
    }

    #[test]
    fn live_queries_terminal_width_dynamically_across_resize_cycles() {
        // Start with wg0 missing to exercise initial waiting line + 3 periodic samples
        // across terminal widths: 120 (waiting) -> 120 -> 40 -> 120.
        let rt = MockRuntime::new(
            "2026-12-04T04:00:00Z",
            100,
            vec![iface_sample("eth0", 1_000, 2_000)],
        )
        .with_stdout_tty(true)
        .with_stdout_term(Some("xterm-256color"))
        .with_stdout_widths([Some(120), Some(120), Some(40), Some(120)]);
        rt.push_live_step(
            "2026-12-04T04:00:01Z",
            101,
            vec![iface_sample("eth0", 2_024, 4_048)],
            false,
        );
        rt.push_live_step(
            "2026-12-04T04:00:02Z",
            102,
            vec![iface_sample("eth0", 4_072, 6_096)],
            false,
        );
        rt.push_live_step(
            "2026-12-04T04:00:03Z",
            103,
            vec![iface_sample("eth0", 6_120, 8_144)],
            false,
        );

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["live", "-i", "eth0+wg0", "--duration", "3"],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        assert!(err.is_empty());
        assert_eq!(rt.stdout_width_calls(), 4);

        let text = String::from_utf8(out).unwrap();
        let (before_summary, _) = text
            .split_once("\n\neth0+wg0 summary")
            .expect("TTY output must contain summary");
        let frames: Vec<&str> = before_summary.split("\r\x1b[2K").skip(1).collect();
        assert_eq!(frames.len(), 4);

        // Initial waiting line at 120 cols.
        assert!(frames[0].contains("waiting:"));
        assert!(frames[0].chars().count() <= 119);
        // Sample 1 at 120 cols: full partial note preserved.
        assert!(
            frames[1].ends_with("  [partial: interface 'wg0' is not present]"),
            "frame 1: {:?}",
            frames[1]
        );
        assert!(frames[1].chars().count() <= 119);
        // Sample 2 narrowed to 40 cols: truncated to <= 39 chars with ellipsis.
        assert!(frames[2].ends_with("..."), "frame 2: {:?}", frames[2]);
        assert!(
            frames[2].chars().count() <= 39,
            "frame 2 exceeded 39 chars: {} ({:?})",
            frames[2].chars().count(),
            frames[2]
        );
        // Sample 3 widened back to 120 cols: full partial note restored.
        assert!(
            frames[3].ends_with("  [partial: interface 'wg0' is not present]"),
            "frame 3: {:?}",
            frames[3]
        );
        assert!(frames[3].chars().count() <= 119);
    }

    #[test]
    fn live_warns_on_stderr_with_sorted_deduped_available_interfaces_in_text_mode() {
        let rt = MockRuntime::new("2026-12-04T04:00:00Z", 100, Vec::new())
            .with_present_interfaces(["enp0s3", "lo"])
            .with_available_interfaces(["sit0", "lo", "enp0s3", "lo"]);
        rt.push_live_step("2026-12-04T04:00:01Z", 101, Vec::new(), false);

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["live", "-i", "nonexistent0", "--duration", "1"],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        assert_eq!(rt.available_interfaces_calls(), 1);
        assert_eq!(
            String::from_utf8(err).unwrap(),
            "warning: interface 'nonexistent0' not found under /sys/class/net (available: enp0s3, lo, sit0)\n"
        );
        let text = String::from_utf8(out).unwrap();
        assert!(text.contains("interface 'nonexistent0' is not present"));
        assert!(text.contains("nonexistent0 summary"));
    }

    #[test]
    fn live_missing_interface_warning_preserves_json_ndjson_stdout() {
        let rt = MockRuntime::new("2026-12-04T04:00:00Z", 100, Vec::new())
            .with_present_interfaces(["eth0", "lo"])
            .with_available_interfaces(["lo", "eth0"]);
        rt.push_live_step("2026-12-04T04:00:01Z", 101, Vec::new(), false);

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["live", "-i", "nonexistent0", "--duration", "1", "--json"],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        assert_eq!(rt.available_interfaces_calls(), 1);
        assert_eq!(
            String::from_utf8(err).unwrap(),
            "warning: interface 'nonexistent0' not found under /sys/class/net (available: eth0, lo)\n"
        );
        let stdout_text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = stdout_text.lines().collect();
        assert!(!lines.is_empty());
        for line in &lines {
            let parsed: serde_json::Value = serde_json::from_str(line)
                .unwrap_or_else(|e| panic!("invalid NDJSON line {line:?}: {e}"));
            assert!(parsed.is_object());
        }
        assert!(!stdout_text.contains("warning:"));
    }

    #[test]
    fn live_missing_interface_warning_emits_once_in_interactive_tty_without_breaking_frames() {
        let rt = MockRuntime::new("2026-12-04T04:00:00Z", 100, Vec::new())
            .with_stdout_tty(true)
            .with_stdout_term(Some("xterm-256color"))
            .with_stdout_width(Some(120))
            .with_present_interfaces(["eth0", "lo"])
            .with_available_interfaces(["lo", "eth0"]);
        rt.push_live_step("2026-12-04T04:00:01Z", 101, Vec::new(), false);
        rt.push_live_step("2026-12-04T04:00:02Z", 102, Vec::new(), false);

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["live", "-i", "nonexistent0", "--duration", "2"],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        assert_eq!(rt.available_interfaces_calls(), 1);
        assert_eq!(
            String::from_utf8(err).unwrap(),
            "warning: interface 'nonexistent0' not found under /sys/class/net (available: eth0, lo)\n"
        );
        let text = String::from_utf8(out).unwrap();
        let (before_summary, _) = text
            .split_once("\n\nnonexistent0 summary")
            .expect("TTY output must contain summary");
        let frames: Vec<&str> = before_summary.split("\r\x1b[2K").skip(1).collect();
        assert_eq!(frames.len(), 3);
        assert!(frames[0].contains("waiting:"));
        assert!(!text.contains("warning:"));
    }

    #[test]
    fn live_multi_interface_partial_missing_warns_only_missing_and_probes_available_once() {
        let rt = MockRuntime::new(
            "2026-12-04T04:00:00Z",
            100,
            vec![iface_sample("lo", 1_000, 2_000)],
        )
        .with_present_interfaces(["lo", "eth0"])
        .with_available_interfaces(["eth0", "lo", "eth0"]);
        rt.push_live_step(
            "2026-12-04T04:00:01Z",
            101,
            vec![iface_sample("lo", 2_000, 4_000)],
            false,
        );

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["live", "-i", "lo+nonexistent0+missing1", "--duration", "1"],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        assert_eq!(rt.available_interfaces_calls(), 1);
        assert_eq!(
            String::from_utf8(err).unwrap(),
            concat!(
                "warning: interface 'nonexistent0' not found under /sys/class/net (available: eth0, lo)\n",
                "warning: interface 'missing1' not found under /sys/class/net (available: eth0, lo)\n",
            )
        );
    }

    #[test]
    fn live_missing_interface_warning_omits_available_suffix_when_empty() {
        let rt = MockRuntime::new("2026-12-04T04:00:00Z", 100, Vec::new())
            .with_present_interfaces(["eth0"])
            .with_available_interfaces([]);
        rt.push_live_step("2026-12-04T04:00:01Z", 101, Vec::new(), false);

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["live", "-i", "nonexistent0", "--duration", "1"],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        assert_eq!(rt.available_interfaces_calls(), 1);
        assert_eq!(
            String::from_utf8(err).unwrap(),
            "warning: interface 'nonexistent0' not found under /sys/class/net\n"
        );
    }

    #[test]
    fn live_all_target_interfaces_present_emits_no_stderr_and_skips_available_probe() {
        let rt = MockRuntime::new(
            "2026-12-04T04:00:00Z",
            100,
            vec![
                iface_sample("eth0", 1_000, 2_000),
                iface_sample("lo", 500, 500),
            ],
        )
        .with_present_interfaces(["eth0", "lo"])
        .with_available_interfaces(["eth0", "lo"]);
        rt.push_live_step(
            "2026-12-04T04:00:01Z",
            101,
            vec![
                iface_sample("eth0", 2_000, 4_000),
                iface_sample("lo", 600, 600),
            ],
            false,
        );

        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["live", "-i", "eth0+lo", "--duration", "1"],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        assert!(err.is_empty());
        assert_eq!(rt.available_interfaces_calls(), 0);
    }

    #[test]
    fn live_help_documents_term_fallback_and_dynamic_tty_width() {
        let rt = MockRuntime::new("2026-12-30T12:00:00Z", 100, Vec::new());
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(run(["live", "--help"], &rt, &mut out, &mut err), 0);
        assert!(err.is_empty());

        let help = String::from_utf8(out).unwrap();
        assert_eq!(help, subcommand_usage_text("live").unwrap());
        assert!(help.contains("non-empty TERM other than dumb"));
        assert!(help.contains("latest terminal width on each sample"));
        assert!(help.contains("when TERM is unset, empty, or dumb"));
        assert!(help.contains("without ANSI escape sequences"));
    }

    #[test]
    fn status_and_history_cli_support_merged_queries_and_history_all() {
        let dir = temp_dir("cli-merged-all");
        let data_dir = dir.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let cfg_path = dir.join("config.toml");
        fs::write(
            &cfg_path,
            format!(
                "[general]\ndata_dir = \"{}\"\ntimezone = \"UTC\"\n\n[[interfaces]]\nname = \"eth0\"\nprimary = true\n\n[[interfaces]]\nname = \"wg0\"\nprimary = false\n\n[services]\nenabled = true\nunits = [\"app.service\"]\n",
                data_dir.display()
            ),
        )
        .unwrap();

        let store = LedgerStore::new(&data_dir);
        let lock = store.lock_exclusive().unwrap();
        let d1 = Date::constant(2026, 12, 1);
        let d4 = Date::constant(2026, 12, 4);

        let mut b1 = crate::ledger::DayBucket::new(d1);
        b1.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            crate::source::TrafficBytes::new(1_000, 2_000),
        );
        b1.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            crate::source::TrafficBytes::new(300, 400),
        );

        let mut b4 = crate::ledger::DayBucket::new(d4);
        b4.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            crate::source::TrafficBytes::new(2_000, 3_000),
        );
        b4.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            crate::source::TrafficBytes::new(500, 600),
        );
        b4.add_traffic(
            &EntityKey::Service("app.service".to_string()),
            crate::source::TrafficBytes::new(400, 500),
        );

        let mut state = crate::ledger::CurrentState::empty();
        state.seq = 2;
        state.updated_at = Some("2026-12-04T12:00:00Z".to_string());
        state.active_day = Some(b4);
        state.cursors.interfaces.insert(
            "eth0".to_string(),
            crate::ledger::EntityCursor {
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
            crate::ledger::EntityCursor {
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
            .commit(&lock, &std::collections::BTreeMap::from([(d1, b1)]), &state)
            .unwrap();
        drop(lock);

        let rt = MockRuntime::new("2026-12-04T12:00:00Z", 1_000, vec![]);
        let cfg_str = cfg_path.to_string_lossy().to_string();

        // 1. status -i eth0+wg0 --json
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["status", "-c", &cfg_str, "-i", "eth0+wg0", "--json"],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        assert!(err.is_empty());
        let status_json: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(status_json["interface"], "eth0+wg0");
        assert_eq!(status_json["missing"], true);
        assert_eq!(status_json["today"]["rx_bytes"], 2_500);
        assert_eq!(status_json["today"]["tx_bytes"], 3_600);
        assert_eq!(status_json["month"]["rx_bytes"], 3_800);
        assert_eq!(status_json["month"]["tx_bytes"], 6_000);
        assert!(status_json.get("services").is_none());

        // 2. history -i eth0+wg0 --json
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["history", "-c", &cfg_str, "-i", "eth0+wg0", "--json"],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        assert!(err.is_empty());
        let hist_json: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(hist_json["interface"], "eth0+wg0");
        assert_eq!(hist_json["total"]["rx_bytes"], 3_800);
        assert_eq!(hist_json["total"]["tx_bytes"], 6_000);
        assert_eq!(hist_json["rows"].as_array().unwrap().len(), 2);

        // 3. history -i eth0+wg0 --by-service fails with exit code 1
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["history", "-c", &cfg_str, "-i", "eth0+wg0", "--by-service"],
                &rt,
                &mut out,
                &mut err
            ),
            1
        );
        assert!(out.is_empty());
        assert!(
            String::from_utf8(err)
                .unwrap()
                .contains("primary interface 'eth0'")
        );

        // 4. history --all (table)
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["history", "-c", &cfg_str, "--all"],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        assert!(err.is_empty());
        let table = String::from_utf8(out).unwrap();
        let eth0_pos = table.find("eth0 [primary] daily ").unwrap();
        let wg0_pos = table.find("\n\nwg0 daily ").unwrap();
        assert!(eth0_pos < wg0_pos, "{table}");

        // 5. history --all --json
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                [
                    "history", "-c", &cfg_str, "--all", "--months", "2", "--json"
                ],
                &rt,
                &mut out,
                &mut err
            ),
            0
        );
        assert!(err.is_empty());
        let all_json: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(all_json["schema_version"], 1);
        assert_eq!(all_json["granularity"], "monthly");
        let ifaces = all_json["interfaces"].as_array().unwrap();
        assert_eq!(ifaces.len(), 2);
        assert_eq!(ifaces[0]["interface"], "eth0");
        assert_eq!(ifaces[0]["primary"], true);
        assert_eq!(ifaces[0]["total"]["total_bytes"], 8_000);
        assert_eq!(ifaces[1]["interface"], "wg0");
        assert_eq!(ifaces[1]["primary"], false);
        assert_eq!(ifaces[1]["total"]["total_bytes"], 1_800);

        // 6. Invalid merged queries fail with exit code 1
        for bad in ["eth0+eth0", "eth0+", "+wg0", "eth0+eth9"] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            assert_eq!(
                run(
                    ["status", "-c", &cfg_str, "-i", bad],
                    &rt,
                    &mut out,
                    &mut err
                ),
                1
            );
            assert!(out.is_empty());
            assert!(String::from_utf8(err).unwrap().contains("error:"));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_inline_equals_on_boolean_short_and_unknown_options_with_original_arg() {
        for flag in [
            "--help",
            "--version",
            "--write",
            "--force",
            "--all",
            "--compact",
            "--oneline",
            "--csv",
            "--by-service",
            "--quiet",
            "--json",
            "--check-quota",
            "--estimate",
        ] {
            for val in ["true", "1", ""] {
                let arg = format!("{flag}={val}");
                let err = parse_args(["status", &arg]).unwrap_err();
                assert_eq!(err, format!("'{flag}' does not take a value"));
            }
        }

        for bad in ["-c=/tmp/a.toml", "-i=eth0", "--unknown=bar"] {
            let err = parse_args(["status", bad]).unwrap_err();
            assert_eq!(err, format!("unknown option '{bad}'"));
        }

        for flag in [
            "--config",
            "--interface",
            "--timezone",
            "--data-dir",
            "--days",
            "--months",
            "--begin",
            "--end",
            "--top",
            "--interval",
            "--duration",
        ] {
            let arg = format!("{flag}=");
            let err = parse_args(["status", &arg]).unwrap_err();
            assert_eq!(err, format!("missing value for '{flag}'"));
        }
    }

    #[test]
    fn guides_parse_errors_to_subcommand_or_global_help() {
        let rt = MockRuntime::new("2026-12-04T04:00:00Z", 100, vec![]);
        let cases: &[(&[&str], &str, &str)] = &[
            (
                &["status", "--days", "7"],
                "error: '--days' is not valid for 'status'",
                "Run 'netledger status --help' for usage.",
            ),
            (
                &["--days", "7", "status"],
                "error: '--days' is not valid for 'status'",
                "Run 'netledger status --help' for usage.",
            ),
            (
                &["history", "--compact"],
                "error: '--compact' is not valid for 'history'",
                "Run 'netledger history --help' for usage.",
            ),
            (
                &["status", "--json=true"],
                "error: '--json' does not take a value",
                "Run 'netledger status --help' for usage.",
            ),
            (
                &["history", "--days", "-5"],
                "error: invalid value '-5' for '--days'",
                "Run 'netledger history --help' for usage.",
            ),
            (
                &["status", "--bogus"],
                "error: unknown option '--bogus'",
                "Run 'netledger status --help' for usage.",
            ),
            (
                &["--unknown-flag"],
                "error: unknown option '--unknown-flag'",
                "Run 'netledger --help' for usage.",
            ),
            (
                &["unknown-cmd"],
                "error: unknown command 'unknown-cmd'",
                "Run 'netledger --help' for usage.",
            ),
            (
                &["unknown-cmd", "--json=true"],
                "error: '--json' does not take a value",
                "Run 'netledger --help' for usage.",
            ),
            (
                &["-c", "/tmp/a.toml"],
                "error: missing command",
                "Run 'netledger --help' for usage.",
            ),
            (
                &["help", "unknown"],
                "error: unknown command 'unknown'",
                "Run 'netledger --help' for usage.",
            ),
        ];

        for &(args, expected_err, expected_hint) in cases {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(args.iter().copied(), &rt, &mut out, &mut err);
            assert_eq!(code, 2, "expected exit code 2 for {args:?}");
            assert!(out.is_empty(), "expected empty stdout for {args:?}");
            let stderr = String::from_utf8(err).unwrap();
            assert!(
                stderr.contains(expected_err),
                "expected '{expected_err}' for {args:?}: {stderr}"
            );
            assert!(
                stderr.contains(expected_hint),
                "expected '{expected_hint}' for {args:?}: {stderr}"
            );
        }
    }

    #[test]
    fn parses_inline_and_space_separated_valued_options_equivalently() {
        assert_eq!(
            parse_args([
                "init",
                "--config=/tmp/init.toml",
                "--interface=eth0",
                "--timezone=UTC",
                "--data-dir=/tmp/data",
                "--write",
                "--force",
            ])
            .unwrap(),
            parse_args([
                "init",
                "-c",
                "/tmp/init.toml",
                "-i",
                "eth0",
                "--timezone",
                "UTC",
                "--data-dir",
                "/tmp/data",
                "--write",
                "--force",
            ])
            .unwrap()
        );
        assert_eq!(
            parse_args(["history", "--days=5"]).unwrap(),
            parse_args(["history", "--days", "5"]).unwrap()
        );
        assert_eq!(
            parse_args(["history", "--months=3"]).unwrap(),
            parse_args(["history", "--months", "3"]).unwrap()
        );
        assert_eq!(
            parse_args([
                "history",
                "--begin=2026-01-01",
                "--end=2026-01-31",
                "--top=5",
            ])
            .unwrap(),
            parse_args([
                "history",
                "--begin",
                "2026-01-01",
                "--end",
                "2026-01-31",
                "--top",
                "5",
            ])
            .unwrap()
        );
        assert_eq!(
            parse_args(["live", "--interval=5", "--duration=10"]).unwrap(),
            parse_args(["live", "--interval", "5", "--duration", "10"]).unwrap()
        );
    }

    #[test]
    fn subcommand_allowlists_reject_every_disallowed_option_with_exact_error() {
        let all_opts: &[(u32, &[&str])] = &[
            (OPT_CONFIG, &["-c", "/tmp/a.toml"]),
            (OPT_INTERFACE, &["-i", "eth0"]),
            (OPT_TIMEZONE, &["--timezone", "UTC"]),
            (OPT_DATA_DIR, &["--data-dir", "/tmp/data"]),
            (OPT_WRITE, &["--write"]),
            (OPT_FORCE, &["--force"]),
            (OPT_DAYS, &["--days", "7"]),
            (OPT_WEEKS, &["--weeks", "4"]),
            (OPT_MONTHS, &["--months", "2"]),
            (OPT_YEARS, &["--years", "2"]),
            (OPT_ALL, &["--all"]),
            (OPT_BEGIN, &["--begin", "2026-01-01"]),
            (OPT_END, &["--end", "2026-01-31"]),
            (OPT_TOP, &["--top", "5"]),
            (OPT_INTERVAL, &["--interval", "2"]),
            (OPT_DURATION, &["--duration", "10"]),
            (OPT_COMPACT, &["--compact"]),
            (OPT_ONELINE, &["--oneline"]),
            (OPT_CSV, &["--csv"]),
            (OPT_BY_SERVICE, &["--by-service"]),
            (OPT_QUIET, &["--quiet"]),
            (OPT_STREAM, &["--stream"]),
            (OPT_JSON, &["--json"]),
            (OPT_CHECK_QUOTA, &["--check-quota"]),
            (OPT_ESTIMATE, &["--estimate"]),
            (OPT_FAIL_ON_UNHEALTHY, &["--fail-on-unhealthy"]),
        ];

        for &(_, opt_args) in all_opts {
            let mut args = vec!["--version"];
            args.extend_from_slice(opt_args);
            let err = parse_args(args.clone()).unwrap_err();
            assert_eq!(
                err, "'--version' cannot be combined with commands or other options",
                "unexpected error for {args:?}"
            );
        }

        let cases: &[(&str, u32)] = &[
            ("help", ALLOWED_NONE),
            ("version", ALLOWED_NONE),
            ("init", ALLOWED_INIT),
            ("check-config", ALLOWED_CHECK_CONFIG),
            ("sample", ALLOWED_SAMPLE_OR_COLLECT),
            ("collect", ALLOWED_SAMPLE_OR_COLLECT),
            ("status", ALLOWED_STATUS),
            ("alert", ALLOWED_ALERT),
            ("history", ALLOWED_HISTORY),
            ("live", ALLOWED_LIVE),
        ];

        for &(cmd, allowed) in cases {
            for &(bit, opt_args) in all_opts {
                if allowed & bit != 0 {
                    continue;
                }
                let mut args = vec![cmd];
                args.extend_from_slice(opt_args);
                let err = parse_args(args.clone()).unwrap_err();
                let expected = format!("'{}' is not valid for '{cmd}'", opt_args[0]);
                assert_eq!(err, expected, "unexpected error for {args:?}");
            }
        }
    }

    #[test]
    fn alert_and_status_check_quota_return_deterministic_exit_codes() {
        use crate::config::BYTES_PER_GIB;
        use crate::ledger::{CurrentState, DayBucket, EntityCursor};
        use crate::source::TrafficBytes;
        use std::collections::BTreeMap;

        let dir = temp_dir("cli-alert-quota");
        let data_dir = dir.join("data");
        fs::create_dir_all(&data_dir).unwrap();

        let cfg_path = dir.join("config.toml");
        fs::write(
            &cfg_path,
            format!(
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
                monthly_quota_gib = 100
                warn_percent = 80
                "#,
                data_dir.display()
            ),
        )
        .unwrap();

        let no_quota_cfg_path = dir.join("no-quota.toml");
        fs::write(
            &no_quota_cfg_path,
            format!(
                r#"
                [general]
                data_dir = "{}"
                timezone = "UTC"

                [[interfaces]]
                name = "eth0"
                primary = true
                "#,
                data_dir.display()
            ),
        )
        .unwrap();

        // Seed 3 interfaces/states via eth0 (50 GiB actual, 100+ GiB estimated) and wg0 (105 GiB actual).
        let store = LedgerStore::new(&data_dir);
        let lock = store.lock_exclusive().unwrap();
        let today = Date::constant(2026, 12, 24);
        let mut bucket = DayBucket::new(today);
        bucket.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(25 * BYTES_PER_GIB, 25 * BYTES_PER_GIB),
        );
        bucket.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(60 * BYTES_PER_GIB, 45 * BYTES_PER_GIB),
        );
        let mut state = CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2026-12-24T12:00:00Z".to_string());
        state.active_day = Some(bucket);
        for name in ["eth0", "wg0"] {
            state.cursors.interfaces.insert(
                name.to_string(),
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
        }
        store.commit(&lock, &BTreeMap::new(), &state).unwrap();
        drop(lock);

        let rt = MockRuntime::new("2026-12-24T12:00:00Z", 100, vec![]);
        let run_cli = |args: &[&str]| -> (u8, String, String) {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(args.iter().copied(), &rt, &mut out, &mut err);
            (
                code,
                String::from_utf8(out).unwrap(),
                String::from_utf8(err).unwrap(),
            )
        };

        // 1. eth0 actual = 50 GiB / 100 GiB -> exit 0
        let (code, out, err) = run_cli(&["alert", "-c", cfg_path.to_str().unwrap()]);
        assert_eq!(code, 0, "stderr: {err}");
        assert!(out.contains("-> OK"), "{out}");

        // 2. alert --quiet -> exit 0 and empty stdout
        let (code, out, err) = run_cli(&["alert", "-c", cfg_path.to_str().unwrap(), "--quiet"]);
        assert_eq!(code, 0, "stderr: {err}");
        assert!(out.is_empty(), "{out}");

        // 3. eth0 --estimate --json -> 50 GiB in 10.5/31 days -> ~147 GiB -> exit 4
        let (code, out, err) = run_cli(&[
            "alert",
            "-c",
            cfg_path.to_str().unwrap(),
            "--estimate",
            "--json",
        ]);
        assert_eq!(code, 4, "stderr: {err}");
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["mode"], "estimate");
        assert_eq!(parsed["status"], "exceeded");
        assert_eq!(parsed["exit_code"], 4);

        // 4. wg0 actual = 105 GiB / 100 GiB -> exit 4
        let (code, out, err) = run_cli(&[
            "status",
            "-c",
            cfg_path.to_str().unwrap(),
            "-i",
            "wg0",
            "--check-quota",
        ]);
        assert_eq!(code, 4, "stderr: {err}");
        assert!(out.contains("quota: 105.00 GiB / 100.00 GiB"), "{out}");

        // 5. Update eth0 to 85 GiB -> warning (exit 3) for both alert and status --check-quota
        let lock = store.lock_exclusive().unwrap();
        let mut warn_bucket = DayBucket::new(today);
        warn_bucket.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(40 * BYTES_PER_GIB, 45 * BYTES_PER_GIB),
        );
        state.seq = 2;
        state.active_day = Some(warn_bucket);
        store.commit(&lock, &BTreeMap::new(), &state).unwrap();
        drop(lock);

        let (code, out, err) = run_cli(&["alert", "-c", cfg_path.to_str().unwrap()]);
        assert_eq!(code, 3, "stderr: {err}");
        assert!(out.contains("-> WARNING"), "{out}");

        let (code, out, err) = run_cli(&[
            "status",
            "-c",
            cfg_path.to_str().unwrap(),
            "--compact",
            "--check-quota",
        ]);
        assert_eq!(code, 3, "stderr: {err}");
        assert!(
            out.contains("quota=85.00 GiB/100.00 GiB (85.0%, warning)"),
            "{out}"
        );

        // 6. Unconfigured quota -> exit 1 for both alert and status --check-quota
        let (code, _, err) = run_cli(&["alert", "-c", no_quota_cfg_path.to_str().unwrap()]);
        assert_eq!(code, 1);
        assert!(err.contains("monthly_quota_gib"), "{err}");

        let (code, out, err) = run_cli(&[
            "status",
            "-c",
            no_quota_cfg_path.to_str().unwrap(),
            "--check-quota",
        ]);
        assert_eq!(code, 1);
        assert!(out.is_empty(), "{out}");
        assert!(err.contains("monthly_quota_gib"), "{err}");

        // 7. Invalid CLI combinations -> exit 2
        let (code, _, _) = run_cli(&["alert", "--quiet", "--json"]);
        assert_eq!(code, 2);
        let (code, _, _) = run_cli(&["status", "--all", "--check-quota"]);
        assert_eq!(code, 2);

        // 8. Help text for alert
        let (code, out, err) = run_cli(&["help", "alert"]);
        assert_eq!(code, 0, "stderr: {err}");
        assert!(out.contains("netledger alert"), "{out}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_status_result_skips_stdout_when_exit_code_check_fails() {
        struct DummyStatus;
        impl StatusOutput for DummyStatus {
            fn render_json(&self) -> String {
                "{}".to_string()
            }
            fn render_compact(&self) -> String {
                "compact\n".to_string()
            }
            fn render_oneline(&self) -> String {
                "1;eth0\n".to_string()
            }
            fn render_csv(&self) -> String {
                "interface\neth0\n".to_string()
            }
            fn render_table(&self, _tz: &TimeZone) -> String {
                "table\n".to_string()
            }
        }

        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = write_status_result(
            Ok(DummyStatus),
            &TimeZone::UTC,
            StatusFormat::Json,
            &mut out,
            &mut err,
            |_| Err("billing.monthly_quota_gib is not configured"),
        );

        assert_eq!(code, 1);
        assert!(out.is_empty());
        assert_eq!(
            String::from_utf8(err).unwrap(),
            "error: billing.monthly_quota_gib is not configured\n"
        );
    }

    #[test]
    fn alert_health_tags_json_fields_and_fail_on_unhealthy_combinations() {
        use crate::config::BYTES_PER_GIB;
        use crate::ledger::{CurrentState, DayBucket, EntityCursor};
        use crate::source::TrafficBytes;
        use std::collections::{BTreeMap, BTreeSet};

        let dir = temp_dir("cli-alert-health");
        let data_dir = dir.join("data");
        fs::create_dir_all(&data_dir).unwrap();

        let cfg_path = dir.join("config.toml");
        fs::write(
            &cfg_path,
            format!(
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
                data_dir.display()
            ),
        )
        .unwrap();
        let cfg_str = cfg_path.to_str().unwrap();

        let run_with_time = |now: &str, args: &[&str]| -> (u8, String, String) {
            let rt = MockRuntime::new(now, 100, vec![]);
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(args.iter().copied(), &rt, &mut out, &mut err);
            (
                code,
                String::from_utf8(out).unwrap(),
                String::from_utf8(err).unwrap(),
            )
        };

        // 1. Empty data_dir -> default exit 0 with [no samples], --fail-on-unhealthy -> exit 1
        let (code, out, err) = run_with_time("2026-12-24T12:00:00Z", &["alert", "-c", cfg_str]);
        assert_eq!(code, 0, "stderr: {err}");
        assert!(out.ends_with("-> OK [no samples]\n"), "{out}");

        let (code, out, err) =
            run_with_time("2026-12-24T12:00:00Z", &["alert", "-c", cfg_str, "--json"]);
        assert_eq!(code, 0, "stderr: {err}");
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["schema_version"], 1);
        assert!(parsed["updated_at"].is_null());
        assert_eq!(parsed["missing"], false);
        assert_eq!(parsed["stale"], false);
        assert_eq!(parsed["exit_code"], 0);

        let (code, out, err) = run_with_time(
            "2026-12-24T12:00:00Z",
            &["alert", "-c", cfg_str, "--fail-on-unhealthy"],
        );
        assert_eq!(code, 1, "stderr: {err}");
        assert!(out.ends_with("-> OK [no samples]\n"), "{out}");

        let (code, out, err) = run_with_time(
            "2026-12-24T12:00:00Z",
            &["alert", "-c", cfg_str, "--fail-on-unhealthy", "--quiet"],
        );
        assert_eq!(code, 1, "stderr: {err}");
        assert!(out.is_empty(), "{out}");

        let (code, out, err) = run_with_time(
            "2026-12-24T12:00:00Z",
            &["alert", "-c", cfg_str, "--fail-on-unhealthy", "--json"],
        );
        assert_eq!(code, 1, "stderr: {err}");
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["exit_code"], 1);
        assert!(parsed["updated_at"].is_null());
        assert_eq!(parsed["missing"], false);

        let (code, out, err) = run_with_time(
            "2026-12-24T12:00:00Z",
            &["alert", "-c", cfg_str, "--estimate", "--fail-on-unhealthy"],
        );
        assert_eq!(code, 1, "stderr: {err}");
        assert!(out.contains("estimate: unavailable"), "{out}");
        assert!(out.ends_with("-> OK [no samples]\n"), "{out}");

        // 2. Seed eth0 healthy (20 GiB), wg0 missing (0 B) at 12:00:00Z
        let store = LedgerStore::new(&data_dir);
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

        // Healthy eth0 with --fail-on-unhealthy stays exit 0
        let (code, out, err) = run_with_time(
            "2026-12-24T12:00:00Z",
            &["alert", "-c", cfg_str, "--fail-on-unhealthy"],
        );
        assert_eq!(code, 0, "stderr: {err}");
        assert!(out.ends_with("-> OK\n"), "{out}");

        // Single missing interface wg0
        let (code, out, err) = run_with_time(
            "2026-12-24T12:00:00Z",
            &["alert", "-c", cfg_str, "-i", "wg0"],
        );
        assert_eq!(code, 0, "stderr: {err}");
        assert!(out.ends_with("-> OK [missing]\n"), "{out}");

        let (code, out, err) = run_with_time(
            "2026-12-24T12:00:00Z",
            &[
                "alert",
                "-c",
                cfg_str,
                "-i",
                "wg0",
                "--fail-on-unhealthy",
                "--json",
            ],
        );
        assert_eq!(code, 1, "stderr: {err}");
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["exit_code"], 1);
        assert_eq!(parsed["missing"], true);
        assert_eq!(parsed["updated_at"], "2026-12-24T12:00:00Z");

        // Merged interface eth0+wg0 with partial missing
        let (code, out, err) = run_with_time(
            "2026-12-24T12:00:00Z",
            &["alert", "-c", cfg_str, "-i", "eth0+wg0"],
        );
        assert_eq!(code, 0, "stderr: {err}");
        assert!(out.ends_with("-> OK [missing]\n"), "{out}");

        let (code, out, err) = run_with_time(
            "2026-12-24T12:00:00Z",
            &[
                "alert",
                "-c",
                cfg_str,
                "-i",
                "eth0+wg0",
                "--fail-on-unhealthy",
                "--quiet",
            ],
        );
        assert_eq!(code, 1, "stderr: {err}");
        assert!(out.is_empty(), "{out}");

        // 3. Stale data (15m old) on healthy eth0
        let (code, out, err) = run_with_time("2026-12-24T12:15:00Z", &["alert", "-c", cfg_str]);
        assert_eq!(code, 0, "stderr: {err}");
        assert!(out.ends_with("-> OK [stale 15m]\n"), "{out}");

        let (code, out, err) = run_with_time(
            "2026-12-24T12:15:00Z",
            &["alert", "-c", cfg_str, "--fail-on-unhealthy", "--json"],
        );
        assert_eq!(code, 1, "stderr: {err}");
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["exit_code"], 1);
        assert_eq!(parsed["stale"], true);
        assert_eq!(parsed["stale_age_seconds"], 900);

        // 4. Warning (3) and Exceeded (4) retain quota exit codes even with --fail-on-unhealthy
        let lock = store.lock_exclusive().unwrap();
        let mut high_bucket = DayBucket::new(today);
        high_bucket.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            TrafficBytes::new(40 * BYTES_PER_GIB, 45 * BYTES_PER_GIB),
        );
        high_bucket.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            TrafficBytes::new(60 * BYTES_PER_GIB, 45 * BYTES_PER_GIB),
        );
        state.seq = 2;
        state.active_day = Some(high_bucket);
        state.missing_interfaces.insert("eth0".to_string());
        store.commit(&lock, &BTreeMap::new(), &state).unwrap();
        drop(lock);

        let (code, out, err) = run_with_time(
            "2026-12-24T12:15:00Z",
            &["alert", "-c", cfg_str, "--fail-on-unhealthy"],
        );
        assert_eq!(code, 3, "stderr: {err}");
        assert!(out.ends_with("-> WARNING [missing] [stale 15m]\n"), "{out}");

        let (code, out, err) = run_with_time(
            "2026-12-24T12:15:00Z",
            &["alert", "-c", cfg_str, "--fail-on-unhealthy", "--json"],
        );
        assert_eq!(code, 3, "stderr: {err}");
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["exit_code"], 3);
        assert_eq!(parsed["missing"], true);
        assert_eq!(parsed["stale"], true);

        let (code, out, err) = run_with_time(
            "2026-12-24T12:15:00Z",
            &["alert", "-c", cfg_str, "-i", "wg0", "--fail-on-unhealthy"],
        );
        assert_eq!(code, 4, "stderr: {err}");
        assert!(
            out.ends_with("-> EXCEEDED [missing] [stale 15m]\n"),
            "{out}"
        );

        let (code, out, err) = run_with_time(
            "2026-12-24T12:15:00Z",
            &[
                "alert",
                "-c",
                cfg_str,
                "-i",
                "wg0",
                "--fail-on-unhealthy",
                "--json",
            ],
        );
        assert_eq!(code, 4, "stderr: {err}");
        let parsed: serde_json::Value = serde_json::from_str(&out).unwrap();
        assert_eq!(parsed["exit_code"], 4);
        assert_eq!(parsed["missing"], true);
        assert_eq!(parsed["stale"], true);

        // 5. Reject --fail-on-unhealthy=<value> and verify help text
        let (code, _, err) = run_with_time(
            "2026-12-24T12:00:00Z",
            &["alert", "--fail-on-unhealthy=true"],
        );
        assert_eq!(code, 2);
        assert!(
            err.contains("'--fail-on-unhealthy' does not take a value"),
            "{err}"
        );

        let (code, out, err) = run_with_time("2026-12-24T12:00:00Z", &["help", "alert"]);
        assert_eq!(code, 0, "stderr: {err}");
        assert!(out.contains("--fail-on-unhealthy"), "{out}");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn man_page_and_completions_match_cli_spec() {
        const ALL_OPTIONS: &[(u32, Option<&str>, &str, bool)] = &[
            (OPT_CONFIG, Some("-c"), "--config", true),
            (OPT_INTERFACE, Some("-i"), "--interface", true),
            (OPT_TIMEZONE, None, "--timezone", true),
            (OPT_DATA_DIR, None, "--data-dir", true),
            (OPT_WRITE, None, "--write", false),
            (OPT_FORCE, None, "--force", false),
            (OPT_DAYS, None, "--days", true),
            (OPT_WEEKS, None, "--weeks", true),
            (OPT_MONTHS, None, "--months", true),
            (OPT_YEARS, None, "--years", true),
            (OPT_ALL, None, "--all", false),
            (OPT_BEGIN, None, "--begin", true),
            (OPT_END, None, "--end", true),
            (OPT_TOP, None, "--top", true),
            (OPT_INTERVAL, None, "--interval", true),
            (OPT_DURATION, None, "--duration", true),
            (OPT_MODE, None, "--mode", true),
            (OPT_COMPACT, None, "--compact", false),
            (OPT_ONELINE, None, "--oneline", false),
            (OPT_CSV, None, "--csv", false),
            (OPT_BY_SERVICE, None, "--by-service", false),
            (OPT_QUIET, None, "--quiet", false),
            (OPT_JSON, None, "--json", false),
            (OPT_CHECK_QUOTA, None, "--check-quota", false),
            (OPT_ESTIMATE, None, "--estimate", false),
            (OPT_STREAM, None, "--stream", false),
            (OPT_FAIL_ON_UNHEALTHY, None, "--fail-on-unhealthy", false),
            (OPT_OUTPUT, None, "--output", true),
        ];

        const SUBCOMMANDS: &[(&str, u32)] = &[
            ("init", ALLOWED_INIT),
            ("sample", ALLOWED_SAMPLE_OR_COLLECT),
            ("collect", ALLOWED_SAMPLE_OR_COLLECT),
            ("status", ALLOWED_STATUS),
            ("history", ALLOWED_HISTORY),
            ("alert", ALLOWED_ALERT),
            ("live", ALLOWED_LIVE),
            ("metrics", ALLOWED_METRICS),
            ("check-config", ALLOWED_CHECK_CONFIG),
            ("version", ALLOWED_NONE),
            ("help", ALLOWED_NONE),
        ];

        // Verify ALL_OPTIONS covers every bit used across ALLOWED_* masks.
        let all_opt_bits = ALL_OPTIONS
            .iter()
            .fold(0u32, |acc, &(bit, _, _, _)| acc | bit);
        let all_allowed_bits = SUBCOMMANDS.iter().fold(0u32, |acc, &(_, mask)| acc | mask);
        assert_eq!(
            all_allowed_bits & !all_opt_bits,
            0,
            "ALLOWED_* contains option bit(s) missing from ALL_OPTIONS"
        );

        // Verify SUBCOMMANDS matches every command listed in usage_text().
        let usage = usage_text();
        let mut usage_cmds = Vec::new();
        let mut in_commands = false;
        for line in usage.lines() {
            if line == "COMMANDS:" {
                in_commands = true;
                continue;
            }
            if in_commands {
                if line.trim().is_empty() {
                    break;
                }
                if let Some(cmd) = line.split_whitespace().next() {
                    usage_cmds.push(cmd);
                }
            }
        }
        let spec_cmds: Vec<&str> = SUBCOMMANDS.iter().map(|&(cmd, _)| cmd).collect();
        assert_eq!(usage_cmds, spec_cmds, "SUBCOMMANDS drift from usage_text()");

        // Verify each subcommand's usage text documents its allowed options.
        for &(cmd, mask) in SUBCOMMANDS {
            let sub_usage = subcommand_usage_text(cmd)
                .unwrap_or_else(|| panic!("missing subcommand_usage_text for {cmd}"));
            for &(bit, short, long, _) in ALL_OPTIONS {
                if mask & bit != 0 {
                    assert!(
                        sub_usage.contains(long),
                        "subcommand_usage_text({cmd}) missing {long}"
                    );
                    if let Some(s) = short {
                        assert!(
                            sub_usage.contains(s),
                            "subcommand_usage_text({cmd}) missing {s}"
                        );
                    }
                }
            }
        }

        fn has_flag_token(text: &str, flag: &str) -> bool {
            text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
                .any(|tok| tok == flag)
        }

        fn has_fish_flag(text: &str, flag_kind: &str, name: &str) -> bool {
            text.lines().any(|line| {
                let tokens: Vec<&str> = line.split_whitespace().collect();
                tokens.windows(2).any(|w| w[0] == flag_kind && w[1] == name)
            })
        }

        let root = Path::new(env!("CARGO_MANIFEST_DIR"));
        let man_raw =
            fs::read_to_string(root.join("man/netledger.1")).expect("man/netledger.1 must exist");
        let man_text = man_raw.replace("\\-", "-");
        let usage_doc =
            fs::read_to_string(root.join("docs/usage.md")).expect("docs/usage.md must exist");
        let bash_text = fs::read_to_string(root.join("completions/netledger.bash"))
            .expect("completions/netledger.bash must exist");
        let zsh_text = fs::read_to_string(root.join("completions/_netledger"))
            .expect("completions/_netledger must exist");
        let fish_text = fs::read_to_string(root.join("completions/netledger.fish"))
            .expect("completions/netledger.fish must exist");

        // 1. Check man/netledger.1 global details, exit codes, subcommands, and options.
        assert!(
            man_text.contains(DEFAULT_CONFIG_PATH),
            "man/netledger.1 missing default config path {DEFAULT_CONFIG_PATH}"
        );
        for flag in ["-c", "--config", "-V", "--version", "-h", "--help"] {
            assert!(
                has_flag_token(&man_text, flag),
                "man/netledger.1 missing {flag}"
            );
        }
        for code in ["0", "1", "2", "3", "4"] {
            let marker = format!(".B {code}\n");
            assert!(
                man_text.contains(&marker),
                "man/netledger.1 missing EXIT STATUS entry for {code}"
            );
        }

        for &(cmd, mask) in SUBCOMMANDS {
            let section_header = format!(".SS {cmd}\n");
            let section_start = man_text
                .find(&section_header)
                .unwrap_or_else(|| panic!("man/netledger.1 missing .SS {cmd}"));
            let rest = &man_text[section_start + section_header.len()..];
            let section_end = rest
                .find("\n.SS ")
                .or_else(|| rest.find("\n.SH "))
                .unwrap_or(rest.len());
            let section = &rest[..section_end];

            // Collect `.TP` option-definition header lines (the line immediately following `.TP`)
            // so positive and negative option checks target actual option definitions rather than
            // prose cross-references.
            let mut tp_headers = Vec::new();
            let mut lines = section.lines();
            while let Some(line) = lines.next() {
                if line.trim() == ".TP" {
                    if let Some(header) = lines.next() {
                        tp_headers.push(header);
                    }
                }
            }
            let tp_headers_text = tp_headers.join("\n");

            for &(bit, short, long, _) in ALL_OPTIONS {
                if mask & bit != 0 {
                    assert!(
                        has_flag_token(&tp_headers_text, long),
                        "man/netledger.1 section '{cmd}' missing .TP definition for {long}"
                    );
                    if let Some(s) = short {
                        assert!(
                            has_flag_token(&tp_headers_text, s),
                            "man/netledger.1 section '{cmd}' missing .TP definition for {s}"
                        );
                    }
                } else {
                    assert!(
                        !has_flag_token(&tp_headers_text, long),
                        "man/netledger.1 section '{cmd}' unexpectedly defines disallowed option {long}"
                    );
                    if let Some(s) = short {
                        assert!(
                            !has_flag_token(&tp_headers_text, s),
                            "man/netledger.1 section '{cmd}' unexpectedly defines disallowed option {s}"
                        );
                    }
                }
            }
            assert!(
                has_flag_token(&tp_headers_text, "-h")
                    && has_flag_token(&tp_headers_text, "--help"),
                "man/netledger.1 section '{cmd}' missing .TP definition for -h/--help"
            );
        }

        // 2. Check docs/usage.md covers default config path, subcommands, options, and exit codes.
        assert!(
            usage_doc.contains(DEFAULT_CONFIG_PATH),
            "docs/usage.md missing default config path {DEFAULT_CONFIG_PATH}"
        );
        for flag in ["-c", "--config", "-V", "--version", "-h", "--help"] {
            assert!(
                has_flag_token(&usage_doc, flag),
                "docs/usage.md missing global option {flag}"
            );
        }
        for &(cmd, _) in SUBCOMMANDS {
            let marker = format!("`{cmd}`");
            assert!(
                usage_doc.contains(&marker),
                "docs/usage.md missing subcommand {marker}"
            );
        }
        for &(_, short, long, _) in ALL_OPTIONS {
            assert!(
                has_flag_token(&usage_doc, long),
                "docs/usage.md missing option {long}"
            );
            if let Some(s) = short {
                assert!(
                    has_flag_token(&usage_doc, s),
                    "docs/usage.md missing option {s}"
                );
            }
        }
        let exit_section_start = usage_doc
            .find("## 3. 退出码")
            .expect("docs/usage.md missing exit code section");
        let exit_section = &usage_doc[exit_section_start..];
        for code in ["0", "1", "2", "3", "4"] {
            let marker = format!("退出码 {code}");
            assert!(
                exit_section.contains(&marker),
                "docs/usage.md missing exit code documentation for {code}"
            );
        }

        // 3. Check completions/netledger.bash global options and per-subcommand cases.
        for flag in ["-c", "--config", "-V", "--version", "-h", "--help"] {
            assert!(
                has_flag_token(&bash_text, flag),
                "completions/netledger.bash missing global option {flag}"
            );
        }
        for &(cmd, mask) in SUBCOMMANDS {
            let case_header = format!("    {cmd})\n");
            let start = bash_text
                .find(&case_header)
                .unwrap_or_else(|| panic!("completions/netledger.bash missing case for '{cmd}'"));
            let rest = &bash_text[start + case_header.len()..];
            let end = rest
                .find("      ;;")
                .unwrap_or_else(|| panic!("completions/netledger.bash missing ';;' for '{cmd}'"));
            let block = &rest[..end];

            for &(bit, short, long, _) in ALL_OPTIONS {
                if mask & bit != 0 {
                    assert!(
                        has_flag_token(block, long),
                        "completions/netledger.bash '{cmd}' missing {long}"
                    );
                    if let Some(s) = short {
                        assert!(
                            has_flag_token(block, s),
                            "completions/netledger.bash '{cmd}' missing {s}"
                        );
                    }
                } else {
                    assert!(
                        !has_flag_token(block, long),
                        "completions/netledger.bash '{cmd}' unexpectedly contains {long}"
                    );
                    if let Some(s) = short {
                        assert!(
                            !has_flag_token(block, s),
                            "completions/netledger.bash '{cmd}' unexpectedly contains {s}"
                        );
                    }
                }
            }
            assert!(
                has_flag_token(block, "-h") && has_flag_token(block, "--help"),
                "completions/netledger.bash '{cmd}' missing -h/--help"
            );
        }

        // 4. Check completions/_netledger (zsh) global options, '=' suffixes, and per-subcommand cases.
        for flag in ["-c", "--config", "-V", "--version", "-h", "--help"] {
            assert!(
                has_flag_token(&zsh_text, flag),
                "completions/_netledger missing global option {flag}"
            );
        }
        let zsh_args_start = zsh_text
            .find("  case \"$state\" in")
            .expect("completions/_netledger missing state dispatch");
        let zsh_global_block = &zsh_text[..zsh_args_start];
        assert!(
            zsh_global_block.contains("--config="),
            "completions/_netledger global --config missing '=' suffix"
        );
        assert!(
            !zsh_text.contains(":_describe "),
            "completions/_netledger must not use unspaced :_describe action in _arguments"
        );
        for &(cmd, mask) in SUBCOMMANDS {
            let case_header = format!("        {cmd})\n");
            let start = zsh_text
                .find(&case_header)
                .unwrap_or_else(|| panic!("completions/_netledger missing case for '{cmd}'"));
            let rest = &zsh_text[start + case_header.len()..];
            let end = rest
                .find("          ;;")
                .unwrap_or_else(|| panic!("completions/_netledger missing ';;' for '{cmd}'"));
            let block = &rest[..end];

            for &(bit, short, long, takes_value) in ALL_OPTIONS {
                if mask & bit != 0 {
                    assert!(
                        has_flag_token(block, long),
                        "completions/_netledger '{cmd}' missing {long}"
                    );
                    let long_eq = format!("{long}=");
                    if takes_value {
                        assert!(
                            block.contains(&long_eq),
                            "completions/_netledger '{cmd}' value-taking option missing '=' suffix: {long_eq}"
                        );
                    } else {
                        assert!(
                            !block.contains(&long_eq),
                            "completions/_netledger '{cmd}' boolean flag must not have '=' suffix: {long_eq}"
                        );
                    }
                    if let Some(s) = short {
                        assert!(
                            has_flag_token(block, s),
                            "completions/_netledger '{cmd}' missing {s}"
                        );
                    }
                } else {
                    assert!(
                        !has_flag_token(block, long),
                        "completions/_netledger '{cmd}' unexpectedly contains {long}"
                    );
                    if let Some(s) = short {
                        assert!(
                            !has_flag_token(block, s),
                            "completions/_netledger '{cmd}' unexpectedly contains {s}"
                        );
                    }
                }
            }
            assert!(
                has_flag_token(block, "-h") && has_flag_token(block, "--help"),
                "completions/_netledger '{cmd}' missing -h/--help"
            );
            if cmd == "help" {
                assert!(
                    block.contains("'1:command:->help_topic'"),
                    "completions/_netledger 'help' must use '1:command:->help_topic' state"
                );
                assert!(
                    block.contains("_describe -t commands 'netledger command' commands"),
                    "completions/_netledger 'help' missing _describe call for help_topic state"
                );
            }
        }

        // 5. Check completions/netledger.fish global options, strict subcommand helpers, and per-subcommand rules.
        assert!(
            !fish_text.contains("__fish_seen_subcommand_from"),
            "completions/netledger.fish must not use broad __fish_seen_subcommand_from"
        );
        for helper in [
            "function __netledger_subcommand",
            "function __netledger_using_command",
            "function __netledger_needs_command",
            "function __netledger_has_opt",
            "function __netledger_help_needs_topic",
        ] {
            assert!(
                fish_text.contains(helper),
                "completions/netledger.fish missing helper '{helper}'"
            );
        }
        let fish_global_lines: Vec<&str> = fish_text
            .lines()
            .filter(|line| line.contains("'__netledger_needs_command'"))
            .collect();
        let fish_global_joined = fish_global_lines.join("\n");
        for (short, long) in [("c", "config"), ("V", "version"), ("h", "help")] {
            assert!(
                has_fish_flag(&fish_global_joined, "-s", short)
                    && has_fish_flag(&fish_global_joined, "-l", long),
                "completions/netledger.fish missing global option -s {short}/-l {long}"
            );
        }
        for &(cmd, mask) in SUBCOMMANDS {
            let exact_marker = format!("-n '__netledger_using_command {cmd}'");
            let compound_marker = format!("-n '__netledger_using_command {cmd};");
            let lines: Vec<&str> = fish_text
                .lines()
                .filter(|line| line.contains(&exact_marker) || line.contains(&compound_marker))
                .collect();
            assert!(
                !lines.is_empty(),
                "completions/netledger.fish missing completions for '{cmd}'"
            );
            let joined = lines.join("\n");

            for &(bit, short, long, _) in ALL_OPTIONS {
                let long_name = long.trim_start_matches("--");
                if mask & bit != 0 {
                    assert!(
                        has_fish_flag(&joined, "-l", long_name),
                        "completions/netledger.fish '{cmd}' missing -l {long_name}"
                    );
                    if let Some(s) = short {
                        let short_name = s.trim_start_matches('-');
                        assert!(
                            has_fish_flag(&joined, "-s", short_name),
                            "completions/netledger.fish '{cmd}' missing -s {short_name}"
                        );
                    }
                } else {
                    assert!(
                        !has_fish_flag(&joined, "-l", long_name),
                        "completions/netledger.fish '{cmd}' unexpectedly contains -l {long_name}"
                    );
                    if let Some(s) = short {
                        let short_name = s.trim_start_matches('-');
                        assert!(
                            !has_fish_flag(&joined, "-s", short_name),
                            "completions/netledger.fish '{cmd}' unexpectedly contains -s {short_name}"
                        );
                    }
                }
            }
            assert!(
                has_fish_flag(&joined, "-s", "h") && has_fish_flag(&joined, "-l", "help"),
                "completions/netledger.fish '{cmd}' missing -s h / -l help"
            );
        }
        assert!(
            fish_text.lines().any(|line| {
                line.contains("-n '__netledger_help_needs_topic'")
                    && line.contains("-a \"$__netledger_commands\"")
            }),
            "completions/netledger.fish help topic completion must be guarded by __netledger_help_needs_topic"
        );

        // 6. Verify semantic mutual-exclusion guards stay synchronized in Zsh and Fish completions.
        for (cmd, opt_needle, excluded) in [
            ("status", "{-i,--interface=}", &["--all"][..]),
            ("status", "--all[", &["-i", "--interface", "--check-quota"]),
            ("status", "--compact[", &["--oneline", "--csv", "--json"]),
            ("status", "--oneline[", &["--compact", "--csv", "--json"]),
            ("status", "--csv[", &["--compact", "--oneline", "--json"]),
            ("status", "--json[", &["--compact", "--oneline", "--csv"]),
            ("status", "--check-quota[", &["--all"]),
            ("alert", "--quiet[", &["--json"]),
            ("alert", "--json[", &["--quiet"]),
            ("history", "{-i,--interface=}", &["--all"]),
            ("history", "--all[", &["-i", "--interface", "--by-service"]),
            ("history", "--by-service[", &["--all"]),
            ("history", "--csv[", &["--json"]),
            ("history", "--json[", &["--csv"]),
            (
                "history",
                "--days=[",
                &[
                    "--weeks", "--months", "--years", "--begin", "--end", "--top",
                ],
            ),
            (
                "history",
                "--weeks=[",
                &["--days", "--months", "--years", "--begin", "--end", "--top"],
            ),
            (
                "history",
                "--months=[",
                &["--days", "--weeks", "--years", "--begin", "--end", "--top"],
            ),
            (
                "history",
                "--years=[",
                &["--days", "--weeks", "--months", "--begin", "--end", "--top"],
            ),
            (
                "history",
                "--begin=[",
                &["--days", "--weeks", "--months", "--years"],
            ),
            (
                "history",
                "--end=[",
                &["--days", "--weeks", "--months", "--years"],
            ),
            (
                "history",
                "--top=[",
                &["--days", "--weeks", "--months", "--years"],
            ),
            ("live", "--stream[", &["--json"]),
            ("live", "--json[", &["--stream"]),
        ] {
            let case_header = format!("        {cmd})\n");
            let start = zsh_text.find(&case_header).unwrap();
            let rest = &zsh_text[start + case_header.len()..];
            let end = rest.find("          ;;").unwrap();
            let block = &rest[..end];
            let opt_line = block
                .lines()
                .find(|line| line.contains(opt_needle))
                .unwrap_or_else(|| {
                    panic!("completions/_netledger '{cmd}' missing spec '{opt_needle}'")
                });
            let excl_start = opt_line.find('(').unwrap_or_else(|| {
                panic!("completions/_netledger '{cmd}' '{opt_needle}' missing exclusion list")
            });
            let excl_end = opt_line[excl_start..].find(')').unwrap() + excl_start;
            let excl_list = &opt_line[excl_start..=excl_end];
            for flag in excluded {
                assert!(
                    has_flag_token(excl_list, flag),
                    "completions/_netledger '{cmd}' '{opt_needle}' missing exclusion for {flag}"
                );
            }
        }

        for (cmd, long_name, excluded) in [
            ("status", "interface", &["--all"][..]),
            ("status", "all", &["-i", "--interface", "--check-quota"]),
            ("status", "compact", &["--oneline", "--csv", "--json"]),
            ("status", "oneline", &["--compact", "--csv", "--json"]),
            ("status", "csv", &["--compact", "--oneline", "--json"]),
            ("status", "json", &["--compact", "--oneline", "--csv"]),
            ("status", "check-quota", &["--all"]),
            ("alert", "quiet", &["--json"]),
            ("alert", "json", &["--quiet"]),
            ("history", "interface", &["--all"]),
            ("history", "all", &["-i", "--interface", "--by-service"]),
            ("history", "by-service", &["--all"]),
            ("history", "csv", &["--json"]),
            ("history", "json", &["--csv"]),
            (
                "history",
                "days",
                &[
                    "--weeks", "--months", "--years", "--begin", "--end", "--top",
                ],
            ),
            (
                "history",
                "weeks",
                &["--days", "--months", "--years", "--begin", "--end", "--top"],
            ),
            (
                "history",
                "months",
                &["--days", "--weeks", "--years", "--begin", "--end", "--top"],
            ),
            (
                "history",
                "years",
                &["--days", "--weeks", "--months", "--begin", "--end", "--top"],
            ),
            (
                "history",
                "begin",
                &["--days", "--weeks", "--months", "--years"],
            ),
            (
                "history",
                "end",
                &["--days", "--weeks", "--months", "--years"],
            ),
            (
                "history",
                "top",
                &["--days", "--weeks", "--months", "--years"],
            ),
            ("live", "stream", &["--json"]),
            ("live", "json", &["--stream"]),
        ] {
            let compound_marker = format!("-n '__netledger_using_command {cmd};");
            let flag_marker = format!("-l {long_name} ");
            let line = fish_text
                .lines()
                .find(|l| l.contains(&compound_marker) && l.contains(&flag_marker))
                .unwrap_or_else(|| {
                    panic!(
                        "completions/netledger.fish '{cmd}' missing mutual-exclusion guard for -l {long_name}"
                    )
                });
            let guard_start = line
                .find("not __netledger_has_opt ")
                .unwrap_or_else(|| {
                    panic!(
                        "completions/netledger.fish '{cmd}' -l {long_name} missing __netledger_has_opt guard"
                    )
                });
            let guard_end = line[guard_start..].find('\'').unwrap() + guard_start;
            let guard = &line[guard_start..guard_end];
            for flag in excluded {
                assert!(
                    has_flag_token(guard, flag),
                    "completions/netledger.fish '{cmd}' -l {long_name} guard missing {flag}"
                );
            }
        }
    }

    #[test]
    fn parses_metrics_command_and_rejects_invalid_options() {
        assert_eq!(
            parse_args(["metrics"]).unwrap(),
            Command::Metrics {
                config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
                interface: None,
                output: None,
            }
        );
        assert_eq!(
            parse_args([
                "metrics",
                "-c",
                "/tmp/cfg.toml",
                "-i",
                "eth0",
                "--output=/tmp/netledger.prom",
            ])
            .unwrap(),
            Command::Metrics {
                config_path: PathBuf::from("/tmp/cfg.toml"),
                interface: Some("eth0".to_string()),
                output: Some(PathBuf::from("/tmp/netledger.prom")),
            }
        );
        assert_eq!(
            parse_args(["help", "metrics"]).unwrap(),
            Command::Help(Some("metrics".to_string()))
        );
        assert!(parse_args(["metrics", "--json"]).is_err());
        assert!(parse_args(["metrics", "--all"]).is_err());
        assert!(parse_args(["metrics", "--output"]).is_err());
        assert!(parse_args(["metrics", "--output="]).is_err());
        assert!(parse_args(["status", "--output", "/tmp/a.prom"]).is_err());
    }

    #[test]
    fn metrics_command_exports_stdout_filters_interface_and_writes_atomically() {
        let dir = temp_dir("cli-metrics");
        let data_dir = dir.join("data");
        let cfg_path = dir.join("config.toml");
        fs::create_dir_all(&data_dir).unwrap();
        fs::write(
            &cfg_path,
            format!(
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
                data_dir.display()
            ),
        )
        .unwrap();

        let store = LedgerStore::new(&data_dir);
        let lock = store.lock_exclusive().unwrap();
        let mut day = crate::ledger::DayBucket::new(Date::constant(2026, 12, 4));
        day.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            crate::source::TrafficBytes::new(1_024, 2_048),
        );
        day.add_traffic(
            &EntityKey::Interface("wg0".to_string()),
            crate::source::TrafficBytes::new(512, 256),
        );
        let mut state = crate::ledger::CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2026-12-04T12:00:00Z".to_string());
        state.active_day = Some(day);
        store
            .commit(&lock, &std::collections::BTreeMap::new(), &state)
            .unwrap();
        drop(lock);

        let rt = MockRuntime::new("2026-12-04T12:00:30Z", 100, Vec::new());
        let cfg_str = cfg_path.to_string_lossy().to_string();

        // 1. Default stdout exports all configured interfaces.
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(["metrics", "-c", &cfg_str], &rt, &mut out, &mut err);
        let stdout = String::from_utf8(out).unwrap();
        let stderr = String::from_utf8(err).unwrap();
        assert_eq!(code, 0, "stderr: {stderr}");
        assert!(stderr.is_empty());
        assert!(stdout.contains("# HELP netledger_interface_today_rx_bytes"));
        assert!(stdout.contains("netledger_interface_today_rx_bytes{interface=\"eth0\"} 1024\n"));
        assert!(stdout.contains("netledger_interface_today_rx_bytes{interface=\"wg0\"} 512\n"));
        assert!(stdout.contains("netledger_quota_limit_bytes{interface=\"eth0\"} "));

        // 2. -i filters to a single configured interface.
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(
            ["metrics", "-c", &cfg_str, "-i", "wg0"],
            &rt,
            &mut out,
            &mut err,
        );
        let stdout = String::from_utf8(out).unwrap();
        let stderr = String::from_utf8(err).unwrap();
        assert_eq!(code, 0, "stderr: {stderr}");
        assert!(stdout.contains("netledger_interface_today_rx_bytes{interface=\"wg0\"} 512\n"));
        assert!(!stdout.contains("interface=\"eth0\""));

        // 3. Unconfigured interface fails with exit code 1 and lists configured interfaces.
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(
            ["metrics", "-c", &cfg_str, "-i", "eth9"],
            &rt,
            &mut out,
            &mut err,
        );
        let stderr = String::from_utf8(err).unwrap();
        assert_eq!(code, 1);
        assert!(out.is_empty());
        assert!(stderr.contains("eth9"), "{stderr}");
        assert!(stderr.contains("eth0, wg0"), "{stderr}");

        // 4. --output writes atomically to file and leaves stdout empty and no temp files behind.
        let prom_dir = dir.join("textfile");
        fs::create_dir_all(&prom_dir).unwrap();
        let prom_path = prom_dir.join("netledger.prom");
        let prom_str = prom_path.to_string_lossy().to_string();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(
            ["metrics", "-c", &cfg_str, "--output", &prom_str],
            &rt,
            &mut out,
            &mut err,
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        assert!(out.is_empty());
        let written = fs::read_to_string(&prom_path).unwrap();
        assert!(
            written.contains("netledger_interface_today_total_bytes{interface=\"eth0\"} 3072\n")
        );
        assert!(written.contains("netledger_interface_today_total_bytes{interface=\"wg0\"} 768\n"));
        let entries: Vec<String> = fs::read_dir(&prom_dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
            .collect();
        assert_eq!(entries, vec!["netledger.prom".to_string()]);

        // 5. --output to missing parent directory fails with exit code 1 and clear error.
        let missing_parent = dir.join("no-such-dir").join("netledger.prom");
        let missing_str = missing_parent.to_string_lossy().to_string();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(
            ["metrics", "-c", &cfg_str, "--output", &missing_str],
            &rt,
            &mut out,
            &mut err,
        );
        let stderr = String::from_utf8(err).unwrap();
        assert_eq!(code, 1);
        assert!(out.is_empty());
        assert!(stderr.contains("failed to write metrics"), "{stderr}");
        assert!(stderr.contains("does not exist"), "{stderr}");
        assert!(stderr.contains("omit '--output'"), "{stderr}");

        // 6. --output pointing to an existing directory fails with exit code 1.
        let dir_str = prom_dir.to_string_lossy().to_string();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(
            ["metrics", "-c", &cfg_str, "--output", &dir_str],
            &rt,
            &mut out,
            &mut err,
        );
        let stderr = String::from_utf8(err).unwrap();
        assert_eq!(code, 1);
        assert!(out.is_empty());
        assert!(stderr.contains("failed to write metrics"), "{stderr}");
        assert!(stderr.contains("not a directory"), "{stderr}");
        assert!(
            stderr.contains(&prom_dir.join("netledger.prom").display().to_string()),
            "{stderr}"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn metrics_output_writes_0644_under_restrictive_umask() {
        use std::os::unix::fs::PermissionsExt;

        const CHILD_CFG_ENV: &str = "NETLEDGER_TEST_METRICS_UMASK_CFG";
        const CHILD_OUT_ENV: &str = "NETLEDGER_TEST_METRICS_UMASK_OUT";

        if let (Some(cfg_str), Some(out_str)) = (
            std::env::var_os(CHILD_CFG_ENV),
            std::env::var_os(CHILD_OUT_ENV),
        ) {
            let rt = MockRuntime::new("2026-12-04T12:00:30Z", 100, Vec::new());
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(
                [
                    "metrics",
                    "-c",
                    cfg_str.to_str().unwrap(),
                    "--output",
                    out_str.to_str().unwrap(),
                ],
                &rt,
                &mut out,
                &mut err,
            );
            assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
            assert!(out.is_empty());
            return;
        }

        let dir = temp_dir("cli-metrics-umask");
        let data_dir = dir.join("data");
        let prom_dir = dir.join("textfile");
        fs::create_dir_all(&data_dir).unwrap();
        fs::create_dir_all(&prom_dir).unwrap();
        let cfg_path = dir.join("config.toml");
        fs::write(
            &cfg_path,
            format!(
                "[general]\ndata_dir = \"{}\"\ntimezone = \"UTC\"\n\n[[interfaces]]\nname = \"eth0\"\nprimary = true\n",
                data_dir.display()
            ),
        )
        .unwrap();

        let prom_path = prom_dir.join("netledger.prom");
        let exe = std::env::current_exe().unwrap();

        for umask_val in ["0027", "0077"] {
            let _ = fs::remove_file(&prom_path);
            let output = std::process::Command::new("sh")
                .arg("-c")
                .arg(format!(
                    "umask {umask_val} && exec \"$1\" --exact cli::tests::metrics_output_writes_0644_under_restrictive_umask"
                ))
                .arg("sh")
                .arg(&exe)
                .env(CHILD_CFG_ENV, &cfg_path)
                .env(CHILD_OUT_ENV, &prom_path)
                .output()
                .unwrap();
            assert!(
                output.status.success(),
                "umask {umask_val} child failed:\nstdout: {}\nstderr: {}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
            let mode = fs::metadata(&prom_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o644, "umask {umask_val} produced mode {mode:04o}");
            let entries: Vec<String> = fs::read_dir(&prom_dir)
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().to_string())
                .collect();
            assert_eq!(entries, vec!["netledger.prom".to_string()]);
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn metrics_output_directory_and_permission_errors_provide_recovery_hints() {
        use std::os::unix::fs::PermissionsExt;

        struct RestoreModeOnDrop {
            path: PathBuf,
            mode: u32,
        }
        impl Drop for RestoreModeOnDrop {
            fn drop(&mut self) {
                let _ = fs::set_permissions(&self.path, fs::Permissions::from_mode(self.mode));
            }
        }

        let dir = temp_dir("cli-metrics-errors");
        let data_dir = dir.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let cfg_path = dir.join("config.toml");
        fs::write(
            &cfg_path,
            format!(
                "[general]\ndata_dir = \"{}\"\ntimezone = \"UTC\"\n\n[[interfaces]]\nname = \"eth0\"\nprimary = true\n",
                data_dir.display()
            ),
        )
        .unwrap();
        let cfg_str = cfg_path.to_string_lossy().to_string();
        let rt = MockRuntime::new("2026-12-04T12:00:30Z", 100, Vec::new());

        // 1. Existing directory under writable parent (without and with trailing slash).
        let writable_sub = dir.join("writable-sub");
        fs::create_dir(&writable_sub).unwrap();
        let expected_writable_example = writable_sub.join("netledger.prom").display().to_string();
        for target_str in [
            writable_sub.to_string_lossy().to_string(),
            format!("{}/", writable_sub.display()),
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(
                ["metrics", "-c", &cfg_str, "--output", &target_str],
                &rt,
                &mut out,
                &mut err,
            );
            let stderr = String::from_utf8(err).unwrap();
            assert_eq!(code, 1, "target: {target_str}");
            assert!(out.is_empty());
            assert!(stderr.contains("not a directory"), "{stderr}");
            assert!(stderr.contains(&expected_writable_example), "{stderr}");
            assert!(!stderr.contains("Permission denied"), "{stderr}");
            assert!(!stderr.contains("Not a directory"), "{stderr}");
        }

        // 2. Existing writable subdir (0755) under read-only parent (0555), without and with trailing slash.
        let ro_parent = dir.join("ro-parent");
        let ro_sub = ro_parent.join("textfile");
        fs::create_dir_all(&ro_sub).unwrap();
        fs::set_permissions(&ro_sub, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(&ro_parent, fs::Permissions::from_mode(0o555)).unwrap();
        let _restore = RestoreModeOnDrop {
            path: ro_parent.clone(),
            mode: 0o755,
        };
        let expected_ro_example = ro_sub.join("netledger.prom").display().to_string();
        for target_str in [
            ro_sub.to_string_lossy().to_string(),
            format!("{}/", ro_sub.display()),
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(
                ["metrics", "-c", &cfg_str, "--output", &target_str],
                &rt,
                &mut out,
                &mut err,
            );
            let stderr = String::from_utf8(err).unwrap();
            assert_eq!(code, 1, "target: {target_str}");
            assert!(out.is_empty());
            assert!(stderr.contains("not a directory"), "{stderr}");
            assert!(stderr.contains(&expected_ro_example), "{stderr}");
            assert!(!stderr.contains("Permission denied"), "{stderr}");
            assert!(!stderr.contains("Not a directory"), "{stderr}");
        }

        // 3. File inside read-only parent triggers PermissionDenied hint (when running non-root).
        let ro_file = ro_parent.join("netledger.prom");
        let ro_file_str = ro_file.to_string_lossy().to_string();
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(
            ["metrics", "-c", &cfg_str, "--output", &ro_file_str],
            &rt,
            &mut out,
            &mut err,
        );
        if code == 1 {
            let stderr = String::from_utf8(err).unwrap();
            assert!(out.is_empty());
            assert!(stderr.contains("failed to write metrics"), "{stderr}");
            assert!(stderr.contains("check write permissions"), "{stderr}");
            assert!(stderr.contains("omit '--output'"), "{stderr}");
        }

        // 4. Direct formatter checks for deterministic coverage of all error kinds.
        let perm_msg = format_write_metrics_error(
            Path::new("/var/lib/node_exporter/textfile_collector/netledger.prom"),
            &io::Error::new(io::ErrorKind::PermissionDenied, "permission denied"),
        );
        assert!(perm_msg.contains("check write permissions"), "{perm_msg}");
        assert!(
            perm_msg.contains("/var/lib/node_exporter/textfile_collector"),
            "{perm_msg}"
        );
        assert!(perm_msg.contains("omit '--output'"), "{perm_msg}");

        let not_found_msg = format_write_metrics_error(
            Path::new("/var/lib/node_exporter/missing/netledger.prom"),
            &io::Error::new(io::ErrorKind::NotFound, "no such file"),
        );
        assert!(not_found_msg.contains("does not exist"), "{not_found_msg}");
        assert!(
            not_found_msg.contains("/var/lib/node_exporter/missing"),
            "{not_found_msg}"
        );
        assert!(not_found_msg.contains("omit '--output'"), "{not_found_msg}");

        let dir_msg = format_write_metrics_error(
            Path::new("/var/lib/node_exporter/textfile_collector/"),
            &io::Error::new(io::ErrorKind::IsADirectory, "is a directory"),
        );
        assert!(dir_msg.contains("not a directory"), "{dir_msg}");
        assert!(
            dir_msg.contains("--output /var/lib/node_exporter/textfile_collector/netledger.prom"),
            "{dir_msg}"
        );

        drop(_restore);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn history_parses_weeks_and_years_with_bounds_and_mutual_exclusion() {
        // Normal parsing (space-separated and inline '=')
        assert_eq!(
            parse_args(["history", "--weeks", "8", "--json"]).unwrap(),
            Command::History {
                config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
                interface: None,
                all: false,
                granularity: HistoryGranularity::Weekly,
                limit: 8,
                begin: None,
                end: None,
                top: None,
                csv: false,
                json: true,
                by_service: false,
            }
        );
        assert_eq!(
            parse_args(["history", "--weeks=520"]).unwrap(),
            parse_args(["history", "--weeks", "520"]).unwrap()
        );
        assert_eq!(
            parse_args(["history", "--years", "3", "--all", "--json"]).unwrap(),
            Command::History {
                config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
                interface: None,
                all: true,
                granularity: HistoryGranularity::Yearly,
                limit: 3,
                begin: None,
                end: None,
                top: None,
                csv: false,
                json: true,
                by_service: false,
            }
        );
        assert_eq!(
            parse_args(["history", "--years=10"]).unwrap(),
            parse_args(["history", "--years", "10"]).unwrap()
        );
        assert_eq!(
            parse_args(["history", "--weeks", "4", "--by-service"]).unwrap(),
            Command::History {
                config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
                interface: None,
                all: false,
                granularity: HistoryGranularity::Weekly,
                limit: 4,
                begin: None,
                end: None,
                top: None,
                csv: false,
                json: false,
                by_service: true,
            }
        );

        // Bounds validation: 0, negative, above max, non-numeric, missing value
        let rt = MockRuntime::new("2026-01-02T12:00:00Z", 10, Vec::new());
        for (args, expected_substr) in [
            (
                vec!["history", "--weeks", "0"],
                "invalid value '0' for '--weeks' (expected 1..=520)",
            ),
            (
                vec!["history", "--weeks", "-3"],
                "invalid value '-3' for '--weeks' (expected 1..=520)",
            ),
            (
                vec!["history", "--weeks", "521"],
                "invalid value '521' for '--weeks' (expected 1..=520)",
            ),
            (
                vec!["history", "--weeks", "abc"],
                "invalid value 'abc' for '--weeks' (expected 1..=520)",
            ),
            (
                vec!["history", "--weeks", "--json"],
                "missing value for '--weeks'",
            ),
            (vec!["history", "--weeks="], "missing value for '--weeks'"),
            (
                vec!["history", "--years", "0"],
                "invalid value '0' for '--years' (expected 1..=10)",
            ),
            (
                vec!["history", "--years", "-1"],
                "invalid value '-1' for '--years' (expected 1..=10)",
            ),
            (
                vec!["history", "--years", "11"],
                "invalid value '11' for '--years' (expected 1..=10)",
            ),
            (
                vec!["history", "--years", "abc"],
                "invalid value 'abc' for '--years' (expected 1..=10)",
            ),
            (
                vec!["history", "--years", "--json"],
                "missing value for '--years'",
            ),
            (vec!["history", "--years="], "missing value for '--years'"),
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(args.clone(), &rt, &mut out, &mut err);
            let stderr = String::from_utf8(err).unwrap();
            assert_eq!(code, 2, "expected exit 2 for {args:?}, stderr: {stderr}");
            assert!(
                stderr.contains(expected_substr),
                "unexpected stderr for {args:?}: {stderr}"
            );
        }

        // Pairwise mutual exclusion across all four granularities
        for args in [
            vec!["history", "--days", "7", "--weeks", "2"],
            vec!["history", "--days", "7", "--months", "2"],
            vec!["history", "--days", "7", "--years", "2"],
            vec!["history", "--weeks", "2", "--months", "2"],
            vec!["history", "--weeks", "2", "--years", "2"],
            vec!["history", "--months", "2", "--years", "2"],
        ] {
            let err = parse_args(args.clone()).unwrap_err();
            assert!(
                err.contains("cannot be used together"),
                "unexpected error for {args:?}: {err}"
            );
        }

        // Rejection when combined with --begin, --end, or --top
        for args in [
            vec!["history", "--weeks", "2", "--begin", "2026-01-01"],
            vec!["history", "--weeks", "2", "--end", "2026-01-31"],
            vec!["history", "--weeks", "2", "--top", "5"],
            vec!["history", "--years", "2", "--begin", "2026-01-01"],
            vec!["history", "--years", "2", "--end", "2026-01-31"],
            vec!["history", "--years", "2", "--top", "5"],
        ] {
            let err = parse_args(args.clone()).unwrap_err();
            assert!(
                err.contains("cannot be used together"),
                "unexpected error for {args:?}: {err}"
            );
        }
    }

    #[test]
    fn history_cli_renders_weekly_and_yearly_tables_and_json() {
        let dir = temp_dir("cli-history-weeks-years");
        let data_dir = dir.join("data");
        fs::create_dir_all(&data_dir).unwrap();
        let cfg_path = dir.join("config.toml");
        fs::write(
            &cfg_path,
            format!(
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
                "#,
                data_dir.display()
            ),
        )
        .unwrap();

        let store = LedgerStore::new(&data_dir);
        let lock = store.lock_exclusive().unwrap();
        let mut flushed = std::collections::BTreeMap::new();
        for (date, rx, tx) in [
            (Date::constant(2024, 6, 15), 100, 200),
            (Date::constant(2025, 12, 30), 300, 400),
        ] {
            let mut b = crate::ledger::DayBucket::new(date);
            b.add_traffic(
                &EntityKey::Interface("eth0".to_string()),
                crate::source::TrafficBytes::new(rx, tx),
            );
            flushed.insert(date, b);
        }
        let mut active = crate::ledger::DayBucket::new(Date::constant(2026, 1, 2));
        active.add_traffic(
            &EntityKey::Interface("eth0".to_string()),
            crate::source::TrafficBytes::new(500, 600),
        );
        let mut state = crate::ledger::CurrentState::empty();
        state.seq = 1;
        state.updated_at = Some("2026-01-02T12:00:00Z".to_string());
        state.active_day = Some(active);
        store.commit(&lock, &flushed, &state).unwrap();
        drop(lock);

        let rt = MockRuntime::new("2026-01-02T12:00:00Z", 10, Vec::new());
        let cfg_str = cfg_path.to_string_lossy().to_string();

        // Weekly table
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(
            ["history", "-c", &cfg_str, "--weeks", "2"],
            &rt,
            &mut out,
            &mut err,
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let stdout = String::from_utf8(out).unwrap();
        assert!(stdout.contains("eth0 weekly 2025-W52..2026-W01 (UTC)"));
        assert!(stdout.contains("week "));
        assert!(stdout.contains("2026-W01"));

        // Yearly JSON
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(
            ["history", "-c", &cfg_str, "--years", "3", "--json"],
            &rt,
            &mut out,
            &mut err,
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let json: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert_eq!(json["granularity"], "yearly");
        assert_eq!(json["window_start"], "2024");
        assert_eq!(json["window_end"], "2026");
        assert_eq!(json["rows"].as_array().unwrap().len(), 3);
        assert_eq!(json["rows"][0]["period"], "2024");
        assert_eq!(json["rows"][1]["period"], "2025");
        assert_eq!(json["rows"][2]["period"], "2026");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn live_mode_parsing_and_execution() {
        assert_eq!(
            parse_args(["live", "-i", "eth0"]).unwrap(),
            Command::Live {
                config_path: None,
                interface: Some("eth0".to_string()),
                interval_secs: DEFAULT_LIVE_INTERVAL_SECS,
                duration_secs: None,
                mode: LiveMode::Rate,
                stream: false,
                json: false,
            }
        );
        assert_eq!(
            parse_args(["live", "-i", "eth0", "--mode", "transfer"]).unwrap(),
            Command::Live {
                config_path: None,
                interface: Some("eth0".to_string()),
                interval_secs: DEFAULT_LIVE_INTERVAL_SECS,
                duration_secs: None,
                mode: LiveMode::Transfer,
                stream: false,
                json: false,
            }
        );
        assert_eq!(
            parse_args(["live", "-i", "eth0", "--mode=rate"]).unwrap(),
            Command::Live {
                config_path: None,
                interface: Some("eth0".to_string()),
                interval_secs: DEFAULT_LIVE_INTERVAL_SECS,
                duration_secs: None,
                mode: LiveMode::Rate,
                stream: false,
                json: false,
            }
        );
        assert_eq!(
            parse_args(["live", "-i", "eth0", "--mode=transfer", "--json"]).unwrap(),
            Command::Live {
                config_path: None,
                interface: Some("eth0".to_string()),
                interval_secs: DEFAULT_LIVE_INTERVAL_SECS,
                duration_secs: None,
                mode: LiveMode::Transfer,
                stream: false,
                json: true,
            }
        );

        // Invalid --mode value exits with code 2.
        let rt = MockRuntime::new("2026-12-04T04:00:00Z", 100, vec![]);
        for bad_args in [
            vec!["live", "-i", "eth0", "--mode", "bytes"],
            vec!["live", "-i", "eth0", "--mode=0"],
            vec!["live", "-i", "eth0", "--mode"],
            vec!["status", "--mode", "rate"],
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(bad_args.iter().copied(), &rt, &mut out, &mut err);
            assert_eq!(
                code,
                2,
                "expected exit 2 for {bad_args:?}, stderr: {}",
                String::from_utf8_lossy(&err)
            );
            assert!(out.is_empty());
        }

        // End-to-end live --mode transfer emits session cumulative bytes.
        let rt_live = MockRuntime::new(
            "2026-12-04T04:00:00Z",
            100,
            vec![RawCounterSample {
                entity: EntityKey::Interface("eth0".to_string()),
                rx_bytes: 1_000,
                tx_bytes: 2_000,
                rx_packets: 10,
                tx_packets: 20,
                generation_id: 2,
            }],
        );
        rt_live.push_live_step(
            "2026-12-04T04:00:01Z",
            101,
            vec![RawCounterSample {
                entity: EntityKey::Interface("eth0".to_string()),
                rx_bytes: 2_024,
                tx_bytes: 4_048,
                rx_packets: 25,
                tx_packets: 50,
                generation_id: 2,
            }],
            false,
        );
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(
            [
                "live",
                "-i",
                "eth0",
                "--duration",
                "1",
                "--mode",
                "transfer",
                "--stream",
            ],
            &rt_live,
            &mut out,
            &mut err,
        );
        assert_eq!(code, 0, "stderr: {}", String::from_utf8_lossy(&err));
        let stdout = String::from_utf8(out).unwrap();
        assert!(stdout.contains("1.00 KiB/s (  1.00 KiB)"), "{stdout}");
        assert!(stdout.contains("2.00 KiB/s (  2.00 KiB)"), "{stdout}");
        assert!(stdout.contains("pkt avg:"), "{stdout}");
        assert!(stdout.contains("15 p/s"), "{stdout}");
        assert!(stdout.contains("30 p/s"), "{stdout}");
    }

    #[test]
    fn parses_oneline_and_csv_flags_and_enforces_mutual_exclusion() {
        assert_eq!(
            parse_args(["status", "--oneline"]).unwrap(),
            Command::Status {
                config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
                interface: None,
                all: false,
                compact: false,
                oneline: true,
                csv: false,
                json: false,
                check_quota: false,
            }
        );
        assert_eq!(
            parse_args(["status", "--all", "--csv"]).unwrap(),
            Command::Status {
                config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
                interface: None,
                all: true,
                compact: false,
                oneline: false,
                csv: true,
                json: false,
                check_quota: false,
            }
        );
        assert_eq!(
            parse_args(["history", "--days", "14", "--by-service", "--csv"]).unwrap(),
            Command::History {
                config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
                interface: None,
                all: false,
                granularity: HistoryGranularity::Daily,
                limit: 14,
                begin: None,
                end: None,
                top: None,
                csv: true,
                json: false,
                by_service: true,
            }
        );
        assert_eq!(
            parse_args(["history", "--all", "--months", "3", "--csv"]).unwrap(),
            Command::History {
                config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
                interface: None,
                all: true,
                granularity: HistoryGranularity::Monthly,
                limit: 3,
                begin: None,
                end: None,
                top: None,
                csv: true,
                json: false,
                by_service: false,
            }
        );

        let rt = MockRuntime::new("2026-12-04T04:00:00Z", 100, vec![]);
        let conflict_cases: &[(&[&str], &str)] = &[
            (
                &["status", "--compact", "--oneline"],
                "'--compact' and '--oneline' cannot be used together",
            ),
            (
                &["status", "--compact", "--csv"],
                "'--compact' and '--csv' cannot be used together",
            ),
            (
                &["status", "--compact", "--json"],
                "'--compact' and '--json' cannot be used together",
            ),
            (
                &["status", "--oneline", "--csv"],
                "'--oneline' and '--csv' cannot be used together",
            ),
            (
                &["status", "--oneline", "--json"],
                "'--oneline' and '--json' cannot be used together",
            ),
            (
                &["status", "--csv", "--json"],
                "'--csv' and '--json' cannot be used together",
            ),
            (
                &["status", "--all", "--oneline", "--csv"],
                "'--oneline' and '--csv' cannot be used together",
            ),
            (
                &["history", "--csv", "--json"],
                "'--csv' and '--json' cannot be used together",
            ),
            (
                &["history", "--oneline"],
                "'--oneline' is not valid for 'history'",
            ),
            (
                &["status", "--oneline=1"],
                "'--oneline' does not take a value",
            ),
            (&["status", "--csv=true"], "'--csv' does not take a value"),
            (&["history", "--csv="], "'--csv' does not take a value"),
        ];

        for &(args, expected_err) in conflict_cases {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(args.iter().copied(), &rt, &mut out, &mut err);
            assert_eq!(code, 2, "expected exit code 2 for {args:?}");
            assert!(out.is_empty(), "expected empty stdout for {args:?}");
            let stderr = String::from_utf8(err).unwrap();
            assert!(
                stderr.contains(expected_err),
                "expected '{expected_err}' for {args:?}: {stderr}"
            );
        }
    }

    #[test]
    fn status_and_history_cli_render_oneline_csv_and_preserve_check_quota_exit_codes() {
        use crate::config::BYTES_PER_GIB;
        use crate::ledger::{CurrentState, DayBucket, EntityCursor};
        use crate::source::TrafficBytes;
        use std::collections::BTreeMap;

        let dir = temp_dir("cli-oneline-csv");
        let data_dir = dir.join("data");
        fs::create_dir_all(&data_dir).unwrap();

        let cfg_path = dir.join("config.toml");
        fs::write(
            &cfg_path,
            format!(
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
                data_dir.display()
            ),
        )
        .unwrap();

        let store = LedgerStore::new(&data_dir);
        let write_usage = |eth0_gib: u64| {
            let lock = store.lock_exclusive().unwrap();
            let d = Date::constant(2026, 12, 4);
            let mut bucket = DayBucket::new(d);
            bucket.add_traffic(
                &EntityKey::Interface("eth0".to_string()),
                TrafficBytes::new(eth0_gib * BYTES_PER_GIB / 2, eth0_gib * BYTES_PER_GIB / 2),
            );
            bucket.add_traffic(
                &EntityKey::Interface("wg0".to_string()),
                TrafficBytes::new(100, 200),
            );
            let mut state = CurrentState::empty();
            state.seq = 1;
            state.updated_at = Some("2026-12-04T12:00:00Z".to_string());
            state.active_day = Some(bucket);
            state.cursors.interfaces.insert(
                "eth0".to_string(),
                EntityCursor {
                    boot_id: "b1".to_string(),
                    generation_id: 1,
                    boot_time_ns: 100,
                    wall_time: "2026-12-04T12:00:00Z".to_string(),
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
                    wall_time: "2026-12-04T12:00:00Z".to_string(),
                    rx_bytes: 0,
                    tx_bytes: 0,
                    missing: true,
                },
            );
            store.commit(&lock, &BTreeMap::new(), &state).unwrap();
        };

        let rt = MockRuntime::new("2026-12-04T12:00:00Z", 100, Vec::new());
        let cfg_str = cfg_path.to_string_lossy().to_string();

        // Check quota exit codes 0 (ok), 3 (warning), 4 (exceeded) with --oneline and --csv.
        for (gib, expected_code) in [(10, 0), (85, 3), (120, 4)] {
            write_usage(gib);
            for flag in ["--oneline", "--csv"] {
                let mut out = Vec::new();
                let mut err = Vec::new();
                let code = run(
                    ["status", "-c", &cfg_str, "--check-quota", flag],
                    &rt,
                    &mut out,
                    &mut err,
                );
                assert_eq!(
                    code,
                    expected_code,
                    "flag={flag} gib={gib} stderr={}",
                    String::from_utf8_lossy(&err)
                );
                assert!(err.is_empty());
                let stdout = String::from_utf8(out).unwrap();
                if flag == "--oneline" {
                    let lines: Vec<&str> = stdout.lines().collect();
                    assert_eq!(lines.len(), 1);
                    let cols: Vec<&str> = lines[0].split(';').collect();
                    assert_eq!(cols.len(), 15);
                    assert_eq!(cols[0], "1");
                    assert_eq!(cols[1], "eth0");
                    assert_eq!(cols[5], (gib * BYTES_PER_GIB).to_string());
                } else {
                    let lines: Vec<&str> = stdout.lines().collect();
                    assert_eq!(lines.len(), 2);
                    assert!(lines[0].starts_with("interface,timezone,updated_at,"));
                    assert!(lines[1].starts_with("eth0,UTC,2026-12-04T12:00:00Z,0,0,"));
                }
            }
        }

        // status --all --oneline and --all --csv
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(
            ["status", "-c", &cfg_str, "--all", "--oneline"],
            &rt,
            &mut out,
            &mut err,
        );
        assert_eq!(code, 0);
        let stdout = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = stdout.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].starts_with("1;eth0;"));
        assert!(lines[1].starts_with("1;wg0;"));
        assert!(lines[1].ends_with(";1;0"));

        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(
            ["status", "-c", &cfg_str, "--all", "--csv"],
            &rt,
            &mut out,
            &mut err,
        );
        assert_eq!(code, 0);
        let stdout = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = stdout.lines().collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(
            lines[0],
            "interface,timezone,updated_at,missing,stale,today_date,today_rx_bytes,today_tx_bytes,today_total_bytes,today_estimated_bytes,month_period,month_rx_bytes,month_tx_bytes,month_total_bytes,month_daily_avg_bytes,month_estimated_bytes"
        );
        assert!(lines[1].starts_with("eth0,UTC,"));
        assert!(lines[2].starts_with("wg0,UTC,"));

        // history --all --csv
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(
            ["history", "-c", &cfg_str, "--all", "--days", "7", "--csv"],
            &rt,
            &mut out,
            &mut err,
        );
        assert_eq!(code, 0);
        let stdout = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = stdout.lines().collect();
        assert_eq!(lines.len(), 3);
        assert_eq!(
            lines[0],
            "interface,granularity,period,rx_bytes,tx_bytes,total_bytes"
        );
        assert!(lines[1].starts_with("eth0,daily,2026-12-04,"));
        assert_eq!(lines[2], "wg0,daily,2026-12-04,100,200,300");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_inline_values_for_all_boolean_and_meta_flags() {
        const BOOL_FLAGS: [&str; 15] = [
            "--help",
            "--version",
            "--write",
            "--force",
            "--all",
            "--compact",
            "--oneline",
            "--csv",
            "--by-service",
            "--quiet",
            "--stream",
            "--json",
            "--check-quota",
            "--estimate",
            "--fail-on-unhealthy",
        ];

        for flag in BOOL_FLAGS {
            for suffix in ["=true", "="] {
                let token = format!("{flag}{suffix}");
                let err = parse_args_with_context(["status", token.as_str()]).unwrap_err();
                assert_eq!(err.message, format!("'{flag}' does not take a value"));
                assert_eq!(err.help_command.as_deref(), Some("status"));
            }
        }

        for short in ["-h=1", "-V=1"] {
            let err = parse_args_with_context(["status", short]).unwrap_err();
            assert_eq!(err.message, format!("unknown option '{short}'"));
            assert_eq!(err.help_command.as_deref(), Some("status"));
        }
    }

    #[test]
    fn negative_number_values_distinguish_positive_u32_and_other_options() {
        const POSITIVE_U32_CASES: [(&str, &str, u32); 7] = [
            ("history", "--days", MAX_HISTORY_DAYS),
            ("history", "--weeks", MAX_HISTORY_WEEKS),
            ("history", "--months", MAX_HISTORY_MONTHS),
            ("history", "--years", MAX_HISTORY_YEARS),
            ("history", "--top", MAX_HISTORY_DAYS),
            ("live", "--interval", MAX_LIVE_INTERVAL_SECS),
            ("live", "--duration", MAX_LIVE_DURATION_SECS),
        ];

        for (subcmd, flag, max) in POSITIVE_U32_CASES {
            let err = parse_args_with_context([subcmd, flag, "-1"]).unwrap_err();
            assert_eq!(
                err.message,
                format!("invalid value '-1' for '{flag}' (expected 1..={max})")
            );
            assert_eq!(err.help_command.as_deref(), Some(subcmd));

            let inline = format!("{flag}=-1");
            let inline_err = parse_args_with_context([subcmd, inline.as_str()]).unwrap_err();
            assert_eq!(
                inline_err.message,
                format!("invalid value '-1' for '{flag}' (expected 1..={max})")
            );
            assert_eq!(inline_err.help_command.as_deref(), Some(subcmd));

            let flag_next = parse_args_with_context([subcmd, flag, "--json"]).unwrap_err();
            assert_eq!(flag_next.message, format!("missing value for '{flag}'"));
            assert_eq!(flag_next.help_command.as_deref(), Some(subcmd));
        }

        const NON_NUMERIC_CASES: [(&str, &str); 3] = [
            ("history", "--begin"),
            ("history", "--end"),
            ("status", "-i"),
        ];

        for (subcmd, flag) in NON_NUMERIC_CASES {
            let err = parse_args_with_context([subcmd, flag, "-1"]).unwrap_err();
            assert_eq!(err.message, format!("missing value for '{flag}'"));
            assert_eq!(err.help_command.as_deref(), Some(subcmd));
        }
    }
}

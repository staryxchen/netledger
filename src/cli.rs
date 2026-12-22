use std::io::Write;
use std::path::PathBuf;

use jiff::civil::Date;

use crate::check::{EnvProbe, LinuxEnvProbe, run_check};
use crate::clock::{Clock, LinuxClock};
use crate::collect;
use crate::config::{Config, ConfigError, DEFAULT_CONFIG_PATH};
use crate::init::{InitOptions, run_init};
use crate::ledger::LedgerStore;
use crate::live::{
    DEFAULT_LIVE_INTERVAL_SECS, LinuxLiveSleeper, LiveOptions, LiveSleeper, MAX_LIVE_DURATION_SECS,
    MAX_LIVE_INTERVAL_SECS, run_live,
};
use crate::report::{
    DEFAULT_HISTORY_DAYS, HistoryGranularity, HistoryQuery, MAX_HISTORY_DAYS, MAX_HISTORY_MONTHS,
    build_all_history_with_query, build_all_status, build_history_with_query, build_status,
    format_local_minute, resolve_interface,
};
use crate::sampler::sample_once;
use crate::source::{CounterSource, EntityKey, ProcNetDevSource};
use crate::units::format_bytes;

const VERSION: &str = env!("NETLEDGER_VERSION");
const COMMIT: &str = env!("NETLEDGER_COMMIT");
const BUILD_TIME: &str = env!("NETLEDGER_BUILD_TIME");

pub trait Runtime {
    fn env_probe(&self) -> &dyn EnvProbe;
    fn clock(&self) -> &dyn Clock;
    fn counter_source(&self, interfaces: &[String]) -> Box<dyn CounterSource>;
    fn live_sleeper(&self) -> Result<Box<dyn LiveSleeper>, String>;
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
        json: bool,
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
        json: bool,
        by_service: bool,
    },
    Live {
        config_path: PathBuf,
        interface: Option<String>,
        interval_secs: u32,
        duration_secs: Option<u32>,
        json: bool,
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
     \x20   status          Show today and current-month traffic summary\n\
     \x20   history         Show daily or monthly traffic history\n\
     \x20   live            Stream live interface throughput rates\n\
     \x20   check-config    Validate config file and runtime environment\n\
     \x20   version         Print version information\n\
     \x20   help [COMMAND]  Print global or command-specific help\n\
     \n\
     OPTIONS:\n\
     \x20   -c, --config <PATH>      Path to config file (default: /etc/netledger/config.toml)\n\
     \x20   -i, --interface <NAME>   Target interface (for init/status/history/live; status/history accept iface1+iface2)\n\
     \x20   --all                    Show all configured interfaces (for status/history)\n\
     \x20   --write                  Write generated config to target path (for init)\n\
     \x20   --force                  Overwrite existing config file (for init, requires --write)\n\
     \x20   --timezone <IANA>        Override detected IANA timezone (for init)\n\
     \x20   --data-dir <PATH>        Override data_dir path (for init)\n\
     \x20   --interval <SECS>        Polling interval in seconds (for live, default: 1, 1..=60)\n\
     \x20   --duration <SECS>        Stop live monitoring after N seconds (for live)\n\
     \x20   --days <N>               Show last N days (for history, default: 7)\n\
     \x20   --months <N>             Show last N months (for history)\n\
     \x20   --begin <YYYY-MM-DD>     Start date for history (inclusive)\n\
     \x20   --end <YYYY-MM-DD>       End date for history (inclusive)\n\
     \x20   --top <N>                Show top N days by total traffic (for history)\n\
     \x20   --by-service             Show services and unattributed (for history)\n\
     \x20   --compact                Single-line summary output (for status)\n\
     \x20   --quiet                  Suppress normal output (for sample/collect)\n\
     \x20   --json                   Emit JSON output (for check-config/status/history/live)\n\
     \x20   -V, --version            Print version information\n\
     \x20   -h, --help               Print this help message\n"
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
            "netledger status - show today and current-month traffic summary\n\
             \n\
             USAGE:\n\
             \x20   netledger status [OPTIONS]\n\
             \n\
             OPTIONS:\n\
             \x20   -c, --config <PATH>      Path to config file (default: /etc/netledger/config.toml)\n\
             \x20   -i, --interface <NAME>   Target configured interface (supports iface1+iface2 merge)\n\
             \x20   --all                    Show all configured interfaces (cannot be combined with -i/--interface)\n\
             \x20   --compact                Single-line summary output\n\
             \x20   --json                   Emit JSON output (cannot be combined with --compact)\n\
             \x20   -h, --help               Print this help message\n",
        ),
        "history" => Some(
            "netledger history - show daily or monthly traffic history\n\
             \n\
             USAGE:\n\
             \x20   netledger history [OPTIONS]\n\
             \n\
             OPTIONS:\n\
             \x20   -c, --config <PATH>      Path to config file (default: /etc/netledger/config.toml)\n\
             \x20   -i, --interface <NAME>   Target configured interface (supports iface1+iface2 merge)\n\
             \x20   --all                    Show all configured interfaces (cannot be combined with -i/--interface or --by-service)\n\
             \x20   --days <N>               Show last N days (1..=3650, default: 7)\n\
             \x20   --months <N>             Show last N months (1..=120, cannot be combined with --days)\n\
             \x20   --begin <YYYY-MM-DD>     Start date for history (inclusive)\n\
             \x20   --end <YYYY-MM-DD>       End date for history (inclusive)\n\
             \x20   --top <N>                Show top N days by total traffic (1..=3650)\n\
             \x20   --by-service             Show services and unattributed (requires [services] enabled = true)\n\
             \x20   --json                   Emit JSON output\n\
             \x20   -h, --help               Print this help message\n",
        ),
        "live" => Some(
            "netledger live - stream live interface throughput rates\n\
             \n\
             USAGE:\n\
             \x20   netledger live [OPTIONS]\n\
             \n\
             OPTIONS:\n\
             \x20   -c, --config <PATH>      Path to config file (default: /etc/netledger/config.toml)\n\
             \x20   -i, --interface <NAME>   Target configured interface\n\
             \x20   --interval <SECS>        Polling interval in seconds (1..=60, default: 1)\n\
             \x20   --duration <SECS>        Stop live monitoring after N seconds (1..=86400)\n\
             \x20   --json                   Emit newline-delimited JSON (NDJSON) output\n\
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

pub fn parse_args<I, S>(args: I) -> Result<Command, String>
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
    let mut timezone: Option<String> = None;
    let mut data_dir: Option<String> = None;
    let mut subcommand: Option<String> = None;
    let mut help_topic: Option<String> = None;
    let mut days: Option<u32> = None;
    let mut months: Option<u32> = None;
    let mut all = false;
    let mut write = false;
    let mut force = false;
    let mut begin: Option<Date> = None;
    let mut end: Option<Date> = None;
    let mut top: Option<u32> = None;
    let mut interval: Option<u32> = None;
    let mut duration: Option<u32> = None;
    let mut compact = false;
    let mut quiet = false;
    let mut json = false;
    let mut by_service = false;
    let mut help = false;
    let mut version = false;

    let mut i = 0;
    while i < items.len() {
        let arg = items[i].as_str();
        match arg {
            "-h" | "--help" => {
                help = true;
                i += 1;
            }
            "-V" | "--version" => {
                version = true;
                i += 1;
            }
            "-c" | "--config" => {
                let val = take_value(&items, i, arg)?;
                config_path = Some(PathBuf::from(val));
                i += 2;
            }
            _ if arg.starts_with("--config=") => {
                let val = take_inline_value(arg, "--config=")?;
                config_path = Some(PathBuf::from(val));
                i += 1;
            }
            "-i" | "--interface" => {
                let val = take_value(&items, i, arg)?;
                interface = Some(val.to_string());
                i += 2;
            }
            _ if arg.starts_with("--interface=") => {
                let val = take_inline_value(arg, "--interface=")?;
                interface = Some(val.to_string());
                i += 1;
            }
            "--timezone" => {
                let val = take_value(&items, i, arg)?;
                timezone = Some(val.to_string());
                i += 2;
            }
            _ if arg.starts_with("--timezone=") => {
                let val = take_inline_value(arg, "--timezone=")?;
                timezone = Some(val.to_string());
                i += 1;
            }
            "--data-dir" => {
                let val = take_value(&items, i, arg)?;
                data_dir = Some(val.to_string());
                i += 2;
            }
            _ if arg.starts_with("--data-dir=") => {
                let val = take_inline_value(arg, "--data-dir=")?;
                data_dir = Some(val.to_string());
                i += 1;
            }
            "--write" => {
                write = true;
                i += 1;
            }
            "--force" => {
                force = true;
                i += 1;
            }
            "--days" => {
                let val = take_value(&items, i, arg)?;
                days = Some(parse_positive_u32(val, "--days", MAX_HISTORY_DAYS)?);
                i += 2;
            }
            _ if arg.starts_with("--days=") => {
                let val = take_inline_value(arg, "--days=")?;
                days = Some(parse_positive_u32(val, "--days", MAX_HISTORY_DAYS)?);
                i += 1;
            }
            "--months" => {
                let val = take_value(&items, i, arg)?;
                months = Some(parse_positive_u32(val, "--months", MAX_HISTORY_MONTHS)?);
                i += 2;
            }
            _ if arg.starts_with("--months=") => {
                let val = take_inline_value(arg, "--months=")?;
                months = Some(parse_positive_u32(val, "--months", MAX_HISTORY_MONTHS)?);
                i += 1;
            }
            "--all" => {
                all = true;
                i += 1;
            }
            "--begin" => {
                let val = take_value(&items, i, arg)?;
                begin = Some(parse_date(val, "--begin")?);
                i += 2;
            }
            _ if arg.starts_with("--begin=") => {
                let val = take_inline_value(arg, "--begin=")?;
                begin = Some(parse_date(val, "--begin")?);
                i += 1;
            }
            "--end" => {
                let val = take_value(&items, i, arg)?;
                end = Some(parse_date(val, "--end")?);
                i += 2;
            }
            _ if arg.starts_with("--end=") => {
                let val = take_inline_value(arg, "--end=")?;
                end = Some(parse_date(val, "--end")?);
                i += 1;
            }
            "--top" => {
                let val = take_value(&items, i, arg)?;
                top = Some(parse_positive_u32(val, "--top", MAX_HISTORY_DAYS)?);
                i += 2;
            }
            _ if arg.starts_with("--top=") => {
                let val = take_inline_value(arg, "--top=")?;
                top = Some(parse_positive_u32(val, "--top", MAX_HISTORY_DAYS)?);
                i += 1;
            }
            "--interval" => {
                let val = take_value(&items, i, arg)?;
                interval = Some(parse_positive_u32(
                    val,
                    "--interval",
                    MAX_LIVE_INTERVAL_SECS,
                )?);
                i += 2;
            }
            _ if arg.starts_with("--interval=") => {
                let val = take_inline_value(arg, "--interval=")?;
                interval = Some(parse_positive_u32(
                    val,
                    "--interval",
                    MAX_LIVE_INTERVAL_SECS,
                )?);
                i += 1;
            }
            "--duration" => {
                let val = take_value(&items, i, arg)?;
                duration = Some(parse_positive_u32(
                    val,
                    "--duration",
                    MAX_LIVE_DURATION_SECS,
                )?);
                i += 2;
            }
            _ if arg.starts_with("--duration=") => {
                let val = take_inline_value(arg, "--duration=")?;
                duration = Some(parse_positive_u32(
                    val,
                    "--duration",
                    MAX_LIVE_DURATION_SECS,
                )?);
                i += 1;
            }
            "--compact" => {
                compact = true;
                i += 1;
            }
            "--by-service" => {
                by_service = true;
                i += 1;
            }
            "--quiet" => {
                quiet = true;
                i += 1;
            }
            "--json" => {
                json = true;
                i += 1;
            }
            _ if arg.starts_with('-') => {
                return Err(format!("unknown option '{arg}'"));
            }
            _ => {
                if subcommand.is_none() {
                    subcommand = Some(arg.to_string());
                    i += 1;
                } else if subcommand.as_deref() == Some("help") && help_topic.is_none() {
                    help_topic = Some(arg.to_string());
                    i += 1;
                } else {
                    return Err(format!("unexpected argument '{arg}'"));
                }
            }
        }
    }

    if help {
        let target = if subcommand.as_deref() == Some("help") {
            help_topic.or(subcommand)
        } else {
            subcommand
        };
        if let Some(cmd) = target {
            if subcommand_usage_text(&cmd).is_none() {
                return Err(format!("unknown command '{cmd}'"));
            }
            return Ok(Command::Help(Some(cmd)));
        }
        return Ok(Command::Help(None));
    }

    let has_init_only_opt = write || force || timezone.is_some() || data_dir.is_some();
    let has_range_or_top = begin.is_some() || end.is_some() || top.is_some();
    let has_any_opt = config_path.is_some()
        || interface.is_some()
        || all
        || has_init_only_opt
        || days.is_some()
        || months.is_some()
        || has_range_or_top
        || interval.is_some()
        || duration.is_some()
        || compact
        || quiet
        || json
        || by_service;

    let cmd = match subcommand.as_deref() {
        None if version => {
            if has_any_opt {
                return Err("'--version' does not accept extra options".to_string());
            }
            return Ok(Command::Version);
        }
        None => return Err("missing command".to_string()),
        Some("help") => {
            if has_any_opt {
                return Err("'help' does not accept extra options".to_string());
            }
            if let Some(topic) = help_topic {
                if subcommand_usage_text(&topic).is_none() {
                    return Err(format!("unknown command '{topic}'"));
                }
                Command::Help(Some(topic))
            } else {
                Command::Help(None)
            }
        }
        Some("version") => {
            if has_any_opt {
                return Err("'version' does not accept extra options".to_string());
            }
            Command::Version
        }
        Some("init") => {
            if all
                || days.is_some()
                || months.is_some()
                || has_range_or_top
                || interval.is_some()
                || duration.is_some()
                || compact
                || quiet
                || json
                || by_service
            {
                return Err(
                    "'init' only accepts '-c/--config', '--write', '--force', '-i/--interface', '--timezone', and '--data-dir'"
                        .to_string(),
                );
            }
            if force && !write {
                return Err("'--force' requires '--write'".to_string());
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
            if interface.is_some()
                || all
                || has_init_only_opt
                || days.is_some()
                || months.is_some()
                || has_range_or_top
                || interval.is_some()
                || duration.is_some()
                || compact
                || quiet
                || by_service
            {
                return Err("'check-config' only accepts '-c/--config' and '--json'".to_string());
            }
            Command::CheckConfig {
                config_path: config_path.unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH)),
                json,
            }
        }
        Some("sample") => {
            if interface.is_some()
                || all
                || has_init_only_opt
                || days.is_some()
                || months.is_some()
                || has_range_or_top
                || interval.is_some()
                || duration.is_some()
                || compact
                || json
                || by_service
            {
                return Err("'sample' only accepts '-c/--config' and '--quiet'".to_string());
            }
            Command::Sample {
                config_path: config_path.unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH)),
                quiet,
            }
        }
        Some("collect") => {
            if interface.is_some()
                || all
                || has_init_only_opt
                || days.is_some()
                || months.is_some()
                || has_range_or_top
                || interval.is_some()
                || duration.is_some()
                || compact
                || json
                || by_service
            {
                return Err("'collect' only accepts '-c/--config' and '--quiet'".to_string());
            }
            Command::Collect {
                config_path: config_path.unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH)),
                quiet,
            }
        }
        Some("status") => {
            if has_init_only_opt
                || days.is_some()
                || months.is_some()
                || has_range_or_top
                || interval.is_some()
                || duration.is_some()
                || quiet
                || by_service
            {
                return Err(
                    "'status' only accepts '-c/--config', '-i/--interface', '--all', '--compact', and '--json'"
                        .to_string(),
                );
            }
            if all && interface.is_some() {
                return Err("'--all' and '-i/--interface' cannot be used together".to_string());
            }
            if compact && json {
                return Err("'--compact' and '--json' cannot be used together".to_string());
            }
            Command::Status {
                config_path: config_path.unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH)),
                interface,
                all,
                compact,
                json,
            }
        }
        Some("history") => {
            if has_init_only_opt || interval.is_some() || duration.is_some() || compact || quiet {
                return Err(
                    "'history' only accepts '-c/--config', '-i/--interface', '--all', '--days', '--months', '--begin', '--end', '--top', '--by-service', and '--json'"
                        .to_string(),
                );
            }
            if all && interface.is_some() {
                return Err("'--all' and '-i/--interface' cannot be used together".to_string());
            }
            if all && by_service {
                return Err("'--all' and '--by-service' cannot be used together".to_string());
            }
            if (days.is_some() || months.is_some()) && has_range_or_top {
                return Err(
                    "'--days' and '--months' cannot be used together with '--begin', '--end', or '--top'"
                        .to_string(),
                );
            }
            if let (Some(b), Some(e)) = (begin, end) {
                if b > e {
                    return Err(format!(
                        "'--begin' ({b}) cannot be later than '--end' ({e})"
                    ));
                }
            }
            let (granularity, limit) = match (days, months) {
                (Some(_), Some(_)) => {
                    return Err("'--days' and '--months' cannot be used together".to_string());
                }
                (Some(d), None) => (HistoryGranularity::Daily, d),
                (None, Some(m)) => (HistoryGranularity::Monthly, m),
                (None, None) => (HistoryGranularity::Daily, DEFAULT_HISTORY_DAYS),
            };
            Command::History {
                config_path: config_path.unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH)),
                interface,
                all,
                granularity,
                limit,
                begin,
                end,
                top,
                json,
                by_service,
            }
        }
        Some("live") => {
            if all
                || has_init_only_opt
                || days.is_some()
                || months.is_some()
                || has_range_or_top
                || compact
                || quiet
                || by_service
            {
                return Err(
                    "'live' only accepts '-c/--config', '-i/--interface', '--interval', '--duration', and '--json'"
                        .to_string(),
                );
            }
            Command::Live {
                config_path: config_path.unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH)),
                interface,
                interval_secs: interval.unwrap_or(DEFAULT_LIVE_INTERVAL_SECS),
                duration_secs: duration,
                json,
            }
        }
        Some(other) => return Err(format!("unknown command '{other}'")),
    };

    if version {
        return Ok(Command::Version);
    }

    Ok(cmd)
}

fn is_negative_number(token: &str) -> bool {
    let Some(rest) = token.strip_prefix('-') else {
        return false;
    };
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
}

fn take_value<'a>(items: &'a [String], idx: usize, flag: &str) -> Result<&'a str, String> {
    let next = items
        .get(idx + 1)
        .ok_or_else(|| format!("missing value for '{flag}'"))?;
    let allow_negative_num = matches!(
        flag,
        "--days" | "--months" | "--top" | "--interval" | "--duration"
    ) && is_negative_number(next);
    if next.is_empty() || (next.starts_with('-') && !allow_negative_num) {
        return Err(format!("missing value for '{flag}'"));
    }
    Ok(next.as_str())
}

fn take_inline_value<'a>(arg: &'a str, prefix: &str) -> Result<&'a str, String> {
    let val = &arg[prefix.len()..];
    if val.is_empty() {
        let flag = prefix.trim_end_matches('=');
        return Err(format!("missing value for '{flag}'"));
    }
    Ok(val)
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

fn write_config_error<E: Write>(err: &mut E, e: &ConfigError) {
    if matches!(
        e,
        ConfigError::Io {
            not_found: true,
            ..
        }
    ) {
        let _ = writeln!(
            err,
            "error: {e} (hint: pass '-c <PATH>' to specify a config file)"
        );
    } else {
        let _ = writeln!(err, "error: {e}");
    }
}

pub fn run<I, S, W, E>(args: I, runtime: &dyn Runtime, mut out: W, mut err: E) -> u8
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
    W: Write,
    E: Write,
{
    let cmd = match parse_args(args) {
        Ok(cmd) => cmd,
        Err(msg) => {
            let _ = writeln!(err, "error: {msg}\n\nRun 'netledger --help' for usage.");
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
                    } else {
                        let _ = out.write_all(outcome.toml.as_bytes());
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
            json,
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
            if all {
                match build_all_status(&cfg, snap.wall_time, &store) {
                    Ok(report) => {
                        if json {
                            let _ = writeln!(out, "{}", report.render_json());
                        } else if compact {
                            let _ = out.write_all(report.render_compact().as_bytes());
                        } else {
                            let _ = out.write_all(report.render_table(&cfg.timezone()).as_bytes());
                        }
                        0
                    }
                    Err(e) => {
                        let _ = writeln!(err, "error: {e}");
                        1
                    }
                }
            } else {
                match build_status(&cfg, interface.as_deref(), snap.wall_time, &store) {
                    Ok(report) => {
                        if json {
                            let _ = writeln!(out, "{}", report.render_json());
                        } else if compact {
                            let _ = out.write_all(report.render_compact().as_bytes());
                        } else {
                            let _ = out.write_all(report.render_table(&cfg.timezone()).as_bytes());
                        }
                        0
                    }
                    Err(e) => {
                        let _ = writeln!(err, "error: {e}");
                        1
                    }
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
            if all {
                match build_all_history_with_query(&cfg, query, snap.wall_time, &store) {
                    Ok(report) => {
                        if json {
                            let _ = writeln!(out, "{}", report.render_json());
                        } else {
                            let _ = out.write_all(report.render_table().as_bytes());
                        }
                        0
                    }
                    Err(e) => {
                        let _ = writeln!(err, "error: {e}");
                        1
                    }
                }
            } else {
                match build_history_with_query(
                    &cfg,
                    interface.as_deref(),
                    query,
                    snap.wall_time,
                    &store,
                ) {
                    Ok(report) => {
                        if json {
                            let _ = writeln!(out, "{}", report.render_json());
                        } else {
                            let _ = out.write_all(report.render_table().as_bytes());
                        }
                        0
                    }
                    Err(e) => {
                        let _ = writeln!(err, "error: {e}");
                        1
                    }
                }
            }
        }
        Command::Live {
            config_path,
            interface,
            interval_secs,
            duration_secs,
            json,
        } => {
            let cfg = match Config::load(&config_path) {
                Ok(cfg) => cfg,
                Err(e) => {
                    write_config_error(&mut err, &e);
                    return 1;
                }
            };
            let iface = match resolve_interface(&cfg, interface.as_deref()) {
                Ok(iface) => iface.to_string(),
                Err(e) => {
                    let _ = writeln!(err, "error: {e}");
                    return 1;
                }
            };
            let mut sleeper = match runtime.live_sleeper() {
                Ok(sleeper) => sleeper,
                Err(e) => {
                    let _ = writeln!(err, "error: {e}");
                    return 1;
                }
            };
            let source = runtime.counter_source(std::slice::from_ref(&iface));
            let opts = LiveOptions {
                interface: iface,
                interval_secs,
                duration_secs,
                json,
            };
            match run_live(
                &opts,
                source.as_ref(),
                runtime.clock(),
                sleeper.as_mut(),
                &mut out,
            ) {
                Ok(_) => 0,
                Err(e) => {
                    let _ = writeln!(err, "error: {e}");
                    1
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::DataDirStatus;
    use crate::clock::{ClockError, ClockSnapshot};
    use crate::source::{RawCounterSample, SourceError};
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::fs;
    use std::path::Path;
    use std::rc::Rc;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    struct HealthyProbe;

    impl EnvProbe for HealthyProbe {
        fn proc_net_dev_readable(&self) -> Result<(), String> {
            Ok(())
        }
        fn interface_exists(&self, _name: &str) -> bool {
            true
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
    }

    impl MockRuntime {
        fn new(wall: &str, boot_secs: u64, samples: Vec<RawCounterSample>) -> Self {
            Self {
                probe: HealthyProbe,
                clock: MockClock {
                    snap: Rc::new(RefCell::new(ClockSnapshot {
                        wall_time: wall.parse().unwrap(),
                        boot_time_ns: boot_secs * 1_000_000_000,
                        boot_id: "boot-1".to_string(),
                    })),
                },
                samples: Rc::new(RefCell::new(samples)),
                live_steps: Rc::new(RefCell::new(VecDeque::new())),
            }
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
    }

    fn iface_sample(name: &str, rx: u64, tx: u64) -> RawCounterSample {
        RawCounterSample {
            entity: EntityKey::Interface(name.to_string()),
            rx_bytes: rx,
            tx_bytes: tx,
            generation_id: 2,
        }
    }

    #[test]
    fn prints_version_for_flag_and_subcommand() {
        let rt = MockRuntime::new("2026-12-04T04:00:00Z", 100, vec![]);
        for args in [
            vec!["--version"],
            vec!["-V"],
            vec!["version"],
            vec!["status", "--version"],
            vec!["status", "-V"],
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(args, &rt, &mut out, &mut err);
            assert_eq!(code, 0);
            assert!(err.is_empty());
            assert_eq!(String::from_utf8(out).unwrap().trim_end(), version_line());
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
            assert!(String::from_utf8(out).unwrap().contains("USAGE:"));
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
    fn missing_config_hint_is_only_emitted_by_cli_not_check_config_report() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "netledger-cli-missing-cfg-{}-{nanos}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        let missing = dir.join("missing.toml");
        let missing_str = missing.to_string_lossy().to_string();
        let dir_str = dir.to_string_lossy().to_string();
        let rt = MockRuntime::new("2026-12-04T04:00:00Z", 100, vec![]);

        // Non-check-config subcommands get a CLI hint to pass -c <PATH>, without suggesting check-config.
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(["status", "-c", &missing_str], &rt, &mut out, &mut err);
        assert_eq!(code, 1);
        assert!(out.is_empty());
        let stderr = String::from_utf8(err).unwrap();
        assert!(stderr.contains("failed to read config"), "{stderr}");
        assert!(stderr.contains("-c <PATH>"), "{stderr}");
        assert!(!stderr.contains("netledger check-config"), "{stderr}");

        // Non-NotFound I/O errors (e.g. reading a directory) do not emit the missing-file hint.
        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(["status", "-c", &dir_str], &rt, &mut out, &mut err);
        assert_eq!(code, 1);
        let dir_stderr = String::from_utf8(err).unwrap();
        assert!(dir_stderr.contains("failed to read config"), "{dir_stderr}");
        assert!(!dir_stderr.contains("-c <PATH>"), "{dir_stderr}");

        // check-config (text and JSON) keeps the concise library error without CLI hints.
        for args in [
            vec!["check-config", "-c", &missing_str],
            vec!["check-config", "-c", &missing_str, "--json"],
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(args, &rt, &mut out, &mut err);
            assert_eq!(code, 1);
            assert!(err.is_empty());
            let stdout = String::from_utf8(out).unwrap();
            assert!(stdout.contains("failed to read config"), "{stdout}");
            assert!(!stdout.contains("-c <PATH>"), "{stdout}");
            assert!(!stdout.contains("netledger check-config"), "{stdout}");
        }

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
                json: false,
            }
        );
        assert_eq!(
            parse_args(["status", "--all"]).unwrap(),
            Command::Status {
                config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
                interface: None,
                all: true,
                compact: false,
                json: false,
            }
        );
        assert_eq!(
            parse_args(["status", "--all", "--compact"]).unwrap(),
            Command::Status {
                config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
                interface: None,
                all: true,
                compact: true,
                json: false,
            }
        );
        assert_eq!(
            parse_args(["status", "--all", "--json"]).unwrap(),
            Command::Status {
                config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
                interface: None,
                all: true,
                compact: false,
                json: true,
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
                json: false,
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
                json: false,
                by_service: false,
            }
        );
        assert_eq!(
            parse_args(["live"]).unwrap(),
            Command::Live {
                config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
                interface: None,
                interval_secs: DEFAULT_LIVE_INTERVAL_SECS,
                duration_secs: None,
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
                config_path: PathBuf::from("/tmp/live.toml"),
                interface: Some("wg0".to_string()),
                interval_secs: 2,
                duration_secs: Some(6),
                json: true,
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
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("netledger-cli-e2e-{}-{nanos}", std::process::id()));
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
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "netledger-cli-missing-{}-{nanos}",
            std::process::id()
        ));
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

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "netledger-cli-sample-svc-{}-{nanos}",
            std::process::id()
        ));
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
                    generation_id: 10,
                },
                RawCounterSample {
                    entity: EntityKey::Service("edge-proxy.service".to_string()),
                    rx_bytes: 5,
                    tx_bytes: 6,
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
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "netledger-cli-reconcile-{}-{nanos}",
            std::process::id()
        ));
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
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("netledger-cli-init-{}-{nanos}", std::process::id()));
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

        // 4. --write --force overwrites file.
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
        assert!(err.is_empty());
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
    fn status_all_cli_renders_multi_interface_table_compact_and_json() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "netledger-cli-status-all-{}-{nanos}",
            std::process::id()
        ));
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
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "netledger-cli-history-range-{}-{nanos}",
            std::process::id()
        ));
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
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("netledger-cli-live-{}-{nanos}", std::process::id()));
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

        // 3. Unconfigured interface fails with exit code 1
        let mut out = Vec::new();
        let mut err = Vec::new();
        assert_eq!(
            run(
                ["live", "-c", &cfg_str, "-i", "eth9", "--duration", "1"],
                &rt,
                &mut out,
                &mut err
            ),
            1
        );
        assert!(out.is_empty());
        assert!(String::from_utf8(err).unwrap().contains("not configured"));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn status_and_history_cli_support_merged_queries_and_history_all() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "netledger-cli-merged-all-{}-{nanos}",
            std::process::id()
        ));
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
}

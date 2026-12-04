use std::io::Write;
use std::path::PathBuf;

use crate::check::{EnvProbe, run_check};
use crate::config::DEFAULT_CONFIG_PATH;

const VERSION: &str = env!("NETLEDGER_VERSION");
const COMMIT: &str = env!("NETLEDGER_COMMIT");
const BUILD_TIME: &str = env!("NETLEDGER_BUILD_TIME");

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    Help,
    Version,
    CheckConfig { config_path: PathBuf, json: bool },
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
     \x20   check-config    Validate config file and runtime environment\n\
     \x20   version         Print version information\n\
     \x20   help            Print this help message\n\
     \n\
     OPTIONS:\n\
     \x20   -c, --config <PATH>  Path to config file (default: /etc/netledger/config.toml)\n\
     \x20   --json               Emit JSON output (for check-config)\n\
     \x20   -V, --version        Print version information\n\
     \x20   -h, --help           Print this help message\n"
}

pub fn parse_args<I, S>(args: I) -> Result<Command, String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let items: Vec<String> = args.into_iter().map(|s| s.as_ref().to_string()).collect();
    if items.is_empty() {
        return Ok(Command::Help);
    }

    let mut config_path: Option<PathBuf> = None;
    let mut subcommand: Option<String> = None;
    let mut json = false;

    let mut i = 0;
    while i < items.len() {
        let arg = items[i].as_str();
        match arg {
            "-h" | "--help" => return Ok(Command::Help),
            "-V" | "--version"
                if subcommand.is_none() && config_path.is_none() && items.len() == 1 =>
            {
                return Ok(Command::Version);
            }
            "-c" | "--config" => {
                let next = items
                    .get(i + 1)
                    .ok_or_else(|| format!("missing value for '{arg}'"))?;
                if next.is_empty() || next.starts_with('-') {
                    return Err(format!("missing value for '{arg}'"));
                }
                config_path = Some(PathBuf::from(next));
                i += 2;
            }
            _ if arg.starts_with("--config=") => {
                let val = &arg["--config=".len()..];
                if val.is_empty() {
                    return Err("missing value for '--config'".to_string());
                }
                config_path = Some(PathBuf::from(val));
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
                } else {
                    return Err(format!("unexpected argument '{arg}'"));
                }
            }
        }
    }

    match subcommand.as_deref() {
        None => Err("missing command".to_string()),
        Some("help") => {
            if config_path.is_some() || json {
                return Err("'help' does not accept extra options".to_string());
            }
            Ok(Command::Help)
        }
        Some("version") => {
            if config_path.is_some() || json {
                return Err("'version' does not accept extra options".to_string());
            }
            Ok(Command::Version)
        }
        Some("check-config") => Ok(Command::CheckConfig {
            config_path: config_path.unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH)),
            json,
        }),
        Some(other) => Err(format!("unknown command '{other}'")),
    }
}

pub fn run<I, S, W, E>(args: I, probe: &dyn EnvProbe, mut out: W, mut err: E) -> u8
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
        Command::Help => {
            let _ = out.write_all(usage_text().as_bytes());
            0
        }
        Command::Version => {
            let _ = writeln!(out, "{}", version_line());
            0
        }
        Command::CheckConfig { config_path, json } => {
            let report = run_check(&config_path, probe);
            if json {
                let _ = writeln!(out, "{}", report.render_json());
            } else {
                let _ = out.write_all(report.render_text().as_bytes());
            }
            if report.ok { 0 } else { 1 }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::DataDirStatus;
    use std::fs;
    use std::path::Path;
    use std::time::{SystemTime, UNIX_EPOCH};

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

    #[test]
    fn prints_version_for_flag_and_subcommand() {
        for arg in ["--version", "-V", "version"] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run([arg], &HealthyProbe, &mut out, &mut err);
            assert_eq!(code, 0);
            assert!(err.is_empty());
            assert_eq!(String::from_utf8(out).unwrap().trim_end(), version_line());
        }
    }

    #[test]
    fn prints_help_for_empty_and_help_args() {
        for args in [vec![], vec!["--help"], vec!["-h"], vec!["help"]] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(args, &HealthyProbe, &mut out, &mut err);
            assert_eq!(code, 0);
            assert!(err.is_empty());
            assert!(String::from_utf8(out).unwrap().contains("USAGE:"));
        }
    }

    #[test]
    fn parses_check_config_flag_positions() {
        assert_eq!(
            parse_args(["check-config"]).unwrap(),
            Command::CheckConfig {
                config_path: PathBuf::from(DEFAULT_CONFIG_PATH),
                json: false,
            }
        );
        assert_eq!(
            parse_args(["-c", "/tmp/a.toml", "check-config", "--json"]).unwrap(),
            Command::CheckConfig {
                config_path: PathBuf::from("/tmp/a.toml"),
                json: true,
            }
        );
        assert_eq!(
            parse_args(["check-config", "--config=/tmp/b.toml"]).unwrap(),
            Command::CheckConfig {
                config_path: PathBuf::from("/tmp/b.toml"),
                json: false,
            }
        );
    }

    #[test]
    fn rejects_invalid_cli_arguments_with_exit_code_2() {
        for args in [
            vec!["--unknown-flag"],
            vec!["unknown-cmd"],
            vec!["-c"],
            vec!["--config="],
            vec!["-c", "/tmp/a.toml"],
            vec!["help", "--json"],
            vec!["version", "--json"],
            vec!["check-config", "extra"],
        ] {
            let mut out = Vec::new();
            let mut err = Vec::new();
            let code = run(args, &HealthyProbe, &mut out, &mut err);
            assert_eq!(code, 2);
            assert!(out.is_empty());
            assert!(String::from_utf8(err).unwrap().contains("error:"));
        }
    }

    #[test]
    fn runs_check_config_end_to_end_text_and_json() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("netledger-cli-{}-{nanos}.toml", std::process::id()));
        fs::write(&path, "[[interfaces]]\nname = \"eth0\"\n").unwrap();
        let path_str = path.to_string_lossy().to_string();

        let mut out = Vec::new();
        let mut err = Vec::new();
        let code = run(
            ["check-config", "-c", &path_str],
            &HealthyProbe,
            &mut out,
            &mut err,
        );
        assert_eq!(code, 0);
        assert!(err.is_empty());
        assert!(String::from_utf8(out).unwrap().contains("status: OK"));

        let mut out_json = Vec::new();
        let mut err_json = Vec::new();
        let code_json = run(
            ["-c", &path_str, "check-config", "--json"],
            &HealthyProbe,
            &mut out_json,
            &mut err_json,
        );
        assert_eq!(code_json, 0);
        assert!(err_json.is_empty());
        let val: serde_json::Value = serde_json::from_slice(&out_json).unwrap();
        assert_eq!(val["ok"], true);

        let _ = fs::remove_file(&path);

        // Missing file -> exit code 1
        let mut out_fail = Vec::new();
        let mut err_fail = Vec::new();
        let code_fail = run(
            ["check-config", "-c", "/nonexistent/netledger.toml"],
            &HealthyProbe,
            &mut out_fail,
            &mut err_fail,
        );
        assert_eq!(code_fail, 1);
        assert!(
            String::from_utf8(out_fail)
                .unwrap()
                .contains("status: ERROR")
        );
    }
}

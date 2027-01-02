use std::fmt::Write as _;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use jiff::tz::TimeZone;

use crate::check::{EnvProbe, format_missing_interface_warning, format_relative_data_dir_warning};
use crate::config::{Config, DEFAULT_CONFIG_PATH, DEFAULT_DATA_DIR, DEFAULT_TIMEZONE};

const CONFIG_FILE_MODE: u32 = 0o644;
const CONFIG_DIR_MODE: u32 = 0o755;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitOptions {
    pub config_path: PathBuf,
    pub write: bool,
    pub force: bool,
    pub interface: Option<String>,
    pub timezone: Option<String>,
    pub data_dir: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InitOutcome {
    pub config_path: PathBuf,
    pub interface: String,
    pub timezone: String,
    pub data_dir: String,
    pub toml: String,
    pub wrote: bool,
    pub warnings: Vec<String>,
}

pub(crate) fn missing_config_hint(path: &Path) -> String {
    if path == Path::new(DEFAULT_CONFIG_PATH) {
        "run 'netledger init --write' to create a default config, or pass '-c <PATH>' to specify an existing config file".to_string()
    } else {
        format!(
            "run 'netledger init --write -c {}' to create a config here, or pass '-c <PATH>' to specify an existing config file",
            path.display()
        )
    }
}

pub(crate) fn unreadable_config_hint(path: &Path) -> String {
    format!(
        "ensure '{}' is readable by the current user and netledger (for example, mode 0644)",
        path.display()
    )
}

fn format_toml_basic_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\u{08}' => out.push_str("\\b"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\u{0c}' => out.push_str("\\f"),
            '\r' => out.push_str("\\r"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// Renders a commented `config.toml` matching `deploy/config.toml.example` with
/// `services.enabled = false` and optional `[billing]` commented out by default.
pub fn render_config_toml(data_dir: &str, timezone: &str, interface: &str) -> String {
    let data_dir_toml = format_toml_basic_string(data_dir);
    let timezone_toml = format_toml_basic_string(timezone);
    let interface_toml = format_toml_basic_string(interface);

    format!(
        "[general]\n\
         data_dir = {data_dir_toml}\n\
         timezone = {timezone_toml}\n\
         \n\
         [[interfaces]]\n\
         name = {interface_toml}\n\
         primary = true\n\
         \n\
         # Optional secondary interface:\n\
         # [[interfaces]]\n\
         # name = \"wg0\"\n\
         # primary = false\n\
         \n\
         # Service attribution is off by default. Set enabled = true, then\n\
         # systemctl restart netledger.service. Each unit is one cgroup directory\n\
         # and one row: *.service or *.socket. On Ubuntu 24.04, sshd traffic stays\n\
         # on ssh.socket. Names below are placeholders.\n\
         # [services]\n\
         # enabled = false\n\
         # units = [\"edge-proxy.service\", \"ssh.socket\"]\n\
         \n\
         # Optional billing cycle and monthly quota (IEC GiB, 1024^3 bytes).\n\
         # reset_day accepts 1..=28 (default: 1, calendar month).\n\
         # warn_percent accepts 1..=100 (default: 80 when monthly_quota_gib is set).\n\
         # [billing]\n\
         # reset_day = 14\n\
         # monthly_quota_gib = 1000\n\
         # warn_percent = 80\n"
    )
}

pub fn run_init(opts: &InitOptions, probe: &dyn EnvProbe) -> Result<InitOutcome, String> {
    let interface = match &opts.interface {
        Some(name) => name.clone(),
        None => probe.detect_primary_interface().ok_or_else(|| {
            "could not detect a primary network interface; specify one manually with '-i <NAME>'"
                .to_string()
        })?,
    };

    let mut timezone_fell_back = false;
    let timezone = match &opts.timezone {
        Some(tz) => {
            let trimmed = tz.trim();
            if trimmed.is_empty() || TimeZone::get(trimmed).is_err() {
                return Err(format!(
                    "invalid config: general.timezone '{tz}' is not a valid IANA timezone"
                ));
            }
            trimmed.to_string()
        }
        None => match probe
            .detect_timezone()
            .filter(|tz| TimeZone::get(tz).is_ok())
        {
            Some(tz) => tz,
            None => {
                timezone_fell_back = true;
                DEFAULT_TIMEZONE.to_string()
            }
        },
    };

    let data_dir = match &opts.data_dir {
        Some(dir) => {
            if dir.contains('\0') {
                return Err(
                    "invalid config: general.data_dir must not contain NUL bytes".to_string(),
                );
            }
            dir.trim().to_string()
        }
        None => DEFAULT_DATA_DIR.to_string(),
    };

    let toml_text = render_config_toml(&data_dir, &timezone, &interface);

    // Round-trip validate the rendered TOML before printing or writing anything.
    let validated = Config::from_toml_str(&toml_text).map_err(|err| err.to_string())?;

    let mut warnings = Vec::new();
    let validated_iface = validated.primary_interface().name.as_str();
    if opts.interface.is_some() && !probe.interface_exists(validated_iface) {
        let mut available = probe.available_interfaces();
        available.sort();
        available.dedup();
        warnings.push(format_missing_interface_warning(
            validated_iface,
            &available,
        ));
    }
    if validated.general.data_dir.is_relative() {
        warnings.push(format_relative_data_dir_warning(
            &validated.general.data_dir,
        ));
    }
    if timezone_fell_back {
        warnings.push(format!(
            "could not detect host timezone; falling back to '{DEFAULT_TIMEZONE}' (pass '--timezone <IANA>' to override)"
        ));
    }

    if opts.write {
        if fs::symlink_metadata(&opts.config_path).is_ok() && !opts.force {
            return Err(format!(
                "config file '{}' already exists (use --force to overwrite)",
                opts.config_path.display()
            ));
        }
        atomic_write_config(&opts.config_path, toml_text.as_bytes())?;
    }

    Ok(InitOutcome {
        config_path: opts.config_path.clone(),
        interface: validated.primary_interface().name.clone(),
        timezone: validated.general.timezone,
        data_dir: validated.general.data_dir.display().to_string(),
        toml: toml_text,
        wrote: opts.write,
        warnings,
    })
}

fn format_write_config_error(base: String, err: &io::Error) -> String {
    if err.kind() == io::ErrorKind::PermissionDenied {
        format!(
            "{base} (hint: re-run with 'sudo', pass '-c <PATH>' to write to a user-writable path, or omit '--write' to preview to stdout)"
        )
    } else {
        base
    }
}

fn atomic_write_config(target: &Path, payload: &[u8]) -> Result<(), String> {
    if target.file_name().and_then(|n| n.to_str()).is_none() {
        return Err(format!("invalid config path '{}'", target.display()));
    }

    let parent = match target.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };

    if !parent.exists() {
        create_dir_all_with_mode(parent, CONFIG_DIR_MODE).map_err(|err| {
            format_write_config_error(
                format!(
                    "failed to create parent directory '{}': {err}",
                    parent.display()
                ),
                &err,
            )
        })?;
    }

    crate::ledger::atomic_write_bytes(target, payload, Some(CONFIG_FILE_MODE)).map_err(|err| {
        format_write_config_error(
            format!("failed to write config '{}': {err}", target.display()),
            &err,
        )
    })
}

fn create_dir_all_with_mode(dir: &Path, mode: u32) -> io::Result<()> {
    let mut missing = Vec::new();
    let mut cur = dir;
    while !cur.exists() {
        missing.push(cur.to_path_buf());
        match cur.parent() {
            Some(parent) if !parent.as_os_str().is_empty() && parent != cur => {
                cur = parent;
            }
            _ => break,
        }
    }
    for path in missing.into_iter().rev() {
        match fs::create_dir(&path) {
            Ok(()) => {
                fs::set_permissions(&path, fs::Permissions::from_mode(mode))?;
            }
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check::{DataDirStatus, run_check};
    use crate::test_support::temp_dir;

    struct StaticProbe {
        iface: Option<String>,
        tz: Option<String>,
        existing_iface: Option<String>,
        available_ifaces: Vec<String>,
    }

    impl EnvProbe for StaticProbe {
        fn proc_net_dev_readable(&self) -> Result<(), String> {
            Ok(())
        }

        fn interface_exists(&self, name: &str) -> bool {
            self.existing_iface.as_deref() == Some(name)
        }

        fn available_interfaces(&self) -> Vec<String> {
            self.available_ifaces.clone()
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

    #[test]
    fn render_config_toml_matches_example_file() {
        let expected = include_str!("../deploy/config.toml.example");
        let rendered = render_config_toml("/var/lib/netledger", "Asia/Shanghai", "eth0");
        assert_eq!(rendered, expected);
    }

    #[test]
    fn renders_valid_toml_with_services_commented_out_and_no_disk_writes_by_default() {
        let dir = temp_dir("init-preview");
        let cfg_path = dir.join("nested").join("config.toml");
        let probe = StaticProbe {
            iface: Some("ens3".to_string()),
            tz: Some("America/New_York".to_string()),
            existing_iface: Some("ens3".to_string()),
            available_ifaces: vec!["ens3".to_string()],
        };
        let opts = InitOptions {
            config_path: cfg_path.clone(),
            write: false,
            force: false,
            interface: None,
            timezone: None,
            data_dir: None,
        };

        let outcome = run_init(&opts, &probe).unwrap();
        assert!(!outcome.wrote);
        assert!(outcome.warnings.is_empty(), "{:?}", outcome.warnings);
        assert_eq!(outcome.interface, "ens3");
        assert_eq!(outcome.timezone, "America/New_York");
        assert_eq!(outcome.data_dir, DEFAULT_DATA_DIR);
        assert!(outcome.toml.contains("name = \"ens3\""));
        assert!(outcome.toml.contains("timezone = \"America/New_York\""));
        assert!(outcome.toml.contains("# [services]\n# enabled = false"));
        assert!(outcome.toml.contains("# [billing]\n# reset_day = 14"));
        assert!(
            !dir.exists(),
            "preview mode must not create any directories"
        );

        let parsed = Config::from_toml_str(&outcome.toml).unwrap();
        assert_eq!(parsed.primary_interface().name, "ens3");
        assert_eq!(parsed.general.timezone, "America/New_York");
        assert!(!parsed.services.enabled);
    }

    #[test]
    fn defaults_timezone_to_utc_when_probe_returns_none() {
        let probe = StaticProbe {
            iface: Some("enp1s0".to_string()),
            tz: None,
            existing_iface: Some("enp1s0".to_string()),
            available_ifaces: vec!["enp1s0".to_string()],
        };
        let opts = InitOptions {
            config_path: PathBuf::from("/etc/netledger/config.toml"),
            write: false,
            force: false,
            interface: None,
            timezone: None,
            data_dir: None,
        };

        let outcome = run_init(&opts, &probe).unwrap();
        assert_eq!(outcome.timezone, DEFAULT_TIMEZONE);
        assert!(outcome.toml.contains("timezone = \"UTC\""));
        assert_eq!(outcome.warnings.len(), 1, "{:?}", outcome.warnings);
        assert!(
            outcome.warnings[0].contains("UTC"),
            "{}",
            outcome.warnings[0]
        );
        assert!(
            outcome.warnings[0].contains("--timezone <IANA>"),
            "{}",
            outcome.warnings[0]
        );
    }

    #[test]
    fn precheck_warnings_cover_missing_interface_relative_data_dir_and_timezone_fallback() {
        let probe = StaticProbe {
            iface: Some("eth0".to_string()),
            tz: Some("Mars/Olympus".to_string()),
            existing_iface: Some("eth0".to_string()),
            available_ifaces: vec!["wg0".to_string(), "eth0".to_string(), "eth0".to_string()],
        };
        let opts = InitOptions {
            config_path: PathBuf::from("/etc/netledger/config.toml"),
            write: false,
            force: false,
            interface: Some("ens99".to_string()),
            timezone: None,
            data_dir: Some("./data".to_string()),
        };

        let outcome = run_init(&opts, &probe).unwrap();
        assert_eq!(outcome.warnings.len(), 3, "{:?}", outcome.warnings);
        assert!(
            outcome.warnings[0].contains(
                "interface 'ens99' not found under /sys/class/net (available: eth0, wg0)"
            ),
            "{}",
            outcome.warnings[0]
        );
        assert!(
            outcome.warnings[1].contains("data_dir './data' is a relative path"),
            "{}",
            outcome.warnings[1]
        );
        assert!(
            outcome.warnings[1].contains("netledger.service does not inherit"),
            "{}",
            outcome.warnings[1]
        );
        assert!(
            outcome.warnings[2].contains("falling back to 'UTC'"),
            "{}",
            outcome.warnings[2]
        );
        assert!(
            outcome.warnings[2].contains("--timezone <IANA>"),
            "{}",
            outcome.warnings[2]
        );

        // No available interfaces omits the "(available: ...)" suffix.
        let empty_probe = StaticProbe {
            iface: None,
            tz: Some("UTC".to_string()),
            existing_iface: None,
            available_ifaces: Vec::new(),
        };
        let no_avail_opts = InitOptions {
            config_path: PathBuf::from("/etc/netledger/config.toml"),
            write: false,
            force: false,
            interface: Some("ens99".to_string()),
            timezone: None,
            data_dir: None,
        };
        let no_avail = run_init(&no_avail_opts, &empty_probe).unwrap();
        assert_eq!(
            no_avail.warnings,
            vec!["interface 'ens99' not found under /sys/class/net".to_string()]
        );

        // Explicit --timezone UTC does not warn even when probe returns None.
        let explicit_tz_opts = InitOptions {
            config_path: PathBuf::from("/etc/netledger/config.toml"),
            write: false,
            force: false,
            interface: None,
            timezone: Some("UTC".to_string()),
            data_dir: None,
        };
        let utc_probe = StaticProbe {
            iface: Some("eth0".to_string()),
            tz: None,
            existing_iface: Some("eth0".to_string()),
            available_ifaces: vec!["eth0".to_string()],
        };
        let explicit_tz = run_init(&explicit_tz_opts, &utc_probe).unwrap();
        assert!(
            explicit_tz.warnings.is_empty(),
            "{:?}",
            explicit_tz.warnings
        );
    }

    #[test]
    fn fails_with_actionable_hint_when_no_interface_detected() {
        let probe = StaticProbe {
            iface: None,
            tz: Some("UTC".to_string()),
            existing_iface: None,
            available_ifaces: Vec::new(),
        };
        let opts = InitOptions {
            config_path: PathBuf::from("/etc/netledger/config.toml"),
            write: false,
            force: false,
            interface: None,
            timezone: None,
            data_dir: None,
        };

        let err = run_init(&opts, &probe).unwrap_err();
        assert!(err.contains("-i <NAME>"), "unexpected error: {err}");
    }

    #[test]
    fn writes_atomically_with_0644_mode_and_passes_check_config() {
        let dir = temp_dir("init-write");
        let cfg_path = dir.join("etc").join("config.toml");
        let data_dir = dir.join("data");
        fs::create_dir_all(&data_dir).unwrap();

        let probe = StaticProbe {
            iface: Some("ens3".to_string()),
            tz: Some("America/New_York".to_string()),
            existing_iface: Some("ens3".to_string()),
            available_ifaces: vec!["ens3".to_string()],
        };
        let opts = InitOptions {
            config_path: cfg_path.clone(),
            write: true,
            force: false,
            interface: None,
            timezone: None,
            data_dir: Some(data_dir.display().to_string()),
        };

        let outcome = run_init(&opts, &probe).unwrap();
        assert!(outcome.wrote);
        assert!(cfg_path.is_file());

        let mode = fs::metadata(&cfg_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o644);
        let parent_mode = fs::metadata(cfg_path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(parent_mode, 0o755);

        let report = run_check(&cfg_path, &probe);
        assert!(report.ok);
        assert!(report.errors.is_empty(), "{:?}", report.errors);
        assert_eq!(report.warnings.len(), 1, "{:?}", report.warnings);
        let warn = &report.warnings[0];
        assert!(warn.contains("ProtectSystem=strict"), "{warn}");
        assert!(
            warn.contains(&format!("ReadWritePaths={}", data_dir.display())),
            "{warn}"
        );
        if data_dir.starts_with("/tmp") || data_dir.starts_with("/var/tmp") {
            assert!(warn.contains("PrivateTmp=yes"), "{warn}");
        }

        // Default data_dir (/var/lib/netledger) keeps zero warnings.
        let default_cfg_path = dir.join("etc").join("default-config.toml");
        let default_opts = InitOptions {
            config_path: default_cfg_path.clone(),
            write: true,
            force: false,
            interface: None,
            timezone: None,
            data_dir: None,
        };
        let default_outcome = run_init(&default_opts, &probe).unwrap();
        assert!(default_outcome.wrote);
        let default_report = run_check(&default_cfg_path, &probe);
        assert!(default_report.ok);
        assert!(
            default_report.warnings.is_empty(),
            "{:?}",
            default_report.warnings
        );
        assert!(
            default_report.errors.is_empty(),
            "{:?}",
            default_report.errors
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn refuses_overwrite_without_force_and_overwrites_with_force() {
        let dir = temp_dir("init-overwrite");
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.toml");
        fs::write(&cfg_path, "# sentinel\n").unwrap();

        let probe = StaticProbe {
            iface: Some("ens3".to_string()),
            tz: Some("UTC".to_string()),
            existing_iface: Some("ens3".to_string()),
            available_ifaces: vec!["ens3".to_string()],
        };

        let no_force = InitOptions {
            config_path: cfg_path.clone(),
            write: true,
            force: false,
            interface: None,
            timezone: None,
            data_dir: None,
        };
        let err = run_init(&no_force, &probe).unwrap_err();
        assert!(err.contains("already exists"), "{err}");
        assert!(err.contains("--force"), "{err}");
        assert_eq!(fs::read_to_string(&cfg_path).unwrap(), "# sentinel\n");

        let with_force = InitOptions {
            force: true,
            ..no_force
        };
        let outcome = run_init(&with_force, &probe).unwrap();
        assert!(outcome.wrote);
        let written = fs::read_to_string(&cfg_path).unwrap();
        assert!(written.contains("name = \"ens3\""));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_invalid_overrides_without_creating_files() {
        let dir = temp_dir("init-invalid");
        let cfg_path = dir.join("config.toml");
        let probe = StaticProbe {
            iface: Some("ens3".to_string()),
            tz: Some("UTC".to_string()),
            existing_iface: Some("ens3".to_string()),
            available_ifaces: vec!["ens3".to_string()],
        };

        // Invalid timezone
        let bad_tz = InitOptions {
            config_path: cfg_path.clone(),
            write: true,
            force: false,
            interface: None,
            timezone: Some("Mars/Olympus".to_string()),
            data_dir: None,
        };
        assert!(run_init(&bad_tz, &probe).is_err());
        assert!(!dir.exists());

        // Interface name > 15 bytes
        let long_iface = InitOptions {
            config_path: cfg_path.clone(),
            write: true,
            force: false,
            interface: Some("thisnameistoolong16".to_string()),
            timezone: None,
            data_dir: None,
        };
        assert!(run_init(&long_iface, &probe).is_err());
        assert!(!dir.exists());

        // Blank data_dir
        let blank_dir = InitOptions {
            config_path: cfg_path,
            write: true,
            force: false,
            interface: None,
            timezone: None,
            data_dir: Some("   ".to_string()),
        };
        assert!(run_init(&blank_dir, &probe).is_err());
        assert!(!dir.exists());
    }

    #[test]
    fn round_trips_data_dir_with_quotes_and_backslashes() {
        let probe = StaticProbe {
            iface: Some("ens3".to_string()),
            tz: Some("UTC".to_string()),
            existing_iface: Some("ens3".to_string()),
            available_ifaces: vec!["ens3".to_string()],
        };
        let special_dir = r#"/var/lib/net"ledger\data"#;
        let opts = InitOptions {
            config_path: PathBuf::from("/etc/netledger/config.toml"),
            write: false,
            force: false,
            interface: None,
            timezone: None,
            data_dir: Some(special_dir.to_string()),
        };

        let outcome = run_init(&opts, &probe).unwrap();
        assert_eq!(outcome.data_dir, special_dir);
        assert!(
            outcome
                .toml
                .contains(r#"data_dir = "/var/lib/net\"ledger\\data""#),
            "unexpected TOML:\n{}",
            outcome.toml
        );

        let parsed = Config::from_toml_str(&outcome.toml).unwrap();
        assert_eq!(parsed.general.data_dir, PathBuf::from(special_dir));
    }

    #[test]
    fn permission_denied_write_errors_include_recovery_hints() {
        let perm_err = io::Error::from(io::ErrorKind::PermissionDenied);
        let decorated = format_write_config_error(
            format!("failed to write config '/etc/netledger/config.toml': {perm_err}"),
            &perm_err,
        );
        assert!(decorated.contains("failed to write config"), "{decorated}");
        assert!(decorated.contains("sudo"), "{decorated}");
        assert!(decorated.contains("-c <PATH>"), "{decorated}");
        assert!(decorated.contains("--write"), "{decorated}");
        assert!(decorated.contains("stdout"), "{decorated}");

        let other_err = io::Error::other("disk full");
        let plain = format_write_config_error(
            format!("failed to write config '/etc/netledger/config.toml': {other_err}"),
            &other_err,
        );
        assert!(plain.contains("disk full"), "{plain}");
        assert!(!plain.contains("sudo"), "{plain}");
        assert!(!plain.contains("hint:"), "{plain}");

        // Real filesystem read-only directory checks (skipped only when running as root).
        if crate::check::LinuxEnvProbe.effective_uid() != Some(0) {
            let dir = temp_dir("init-perm-denied");
            fs::create_dir_all(&dir).unwrap();
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o555)).unwrap();

            let probe = StaticProbe {
                iface: Some("ens3".to_string()),
                tz: Some("UTC".to_string()),
                existing_iface: Some("ens3".to_string()),
                available_ifaces: vec!["ens3".to_string()],
            };

            // 1. Parent directory does not exist inside read-only ancestor.
            let nested_opts = InitOptions {
                config_path: dir.join("nested").join("config.toml"),
                write: true,
                force: false,
                interface: None,
                timezone: None,
                data_dir: None,
            };
            let nested_err = run_init(&nested_opts, &probe).unwrap_err();
            assert!(
                nested_err.contains("failed to create parent directory"),
                "{nested_err}"
            );
            assert!(nested_err.contains("sudo"), "{nested_err}");
            assert!(nested_err.contains("-c <PATH>"), "{nested_err}");
            assert!(nested_err.contains("--write"), "{nested_err}");

            // 2. Parent directory exists but is read-only.
            let direct_opts = InitOptions {
                config_path: dir.join("config.toml"),
                write: true,
                force: false,
                interface: None,
                timezone: None,
                data_dir: None,
            };
            let direct_err = run_init(&direct_opts, &probe).unwrap_err();
            assert!(
                direct_err.contains("failed to write config"),
                "{direct_err}"
            );
            assert!(direct_err.contains("sudo"), "{direct_err}");
            assert!(direct_err.contains("-c <PATH>"), "{direct_err}");
            assert!(direct_err.contains("--write"), "{direct_err}");

            let _ = fs::set_permissions(&dir, fs::Permissions::from_mode(0o755));
            let _ = fs::remove_dir_all(&dir);
        }
    }
}

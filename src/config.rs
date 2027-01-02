use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use jiff::tz::TimeZone;
use serde::Deserialize;

pub const DEFAULT_CONFIG_PATH: &str = "/etc/netledger/config.toml";
pub const DEFAULT_DATA_DIR: &str = "/var/lib/netledger";
pub const DEFAULT_TIMEZONE: &str = "UTC";
pub const DEFAULT_CYCLE_RESET_DAY: u8 = 1;
pub const MAX_CYCLE_RESET_DAY: u8 = 28;
pub const DEFAULT_CYCLE_WARN_PERCENT: u8 = 80;
pub const BYTES_PER_GIB: u64 = 1024 * 1024 * 1024;

const LINUX_IFNAMSIZ_MAX: usize = 15;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub general: GeneralConfig,
    pub interfaces: Vec<InterfaceConfig>,
    pub services: ServicesConfig,
    pub cycle: CycleConfig,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CycleConfig {
    pub reset_day: u8,
    pub monthly_quota_gib: Option<u64>,
    pub warn_percent: Option<u8>,
}

impl Default for CycleConfig {
    fn default() -> Self {
        Self {
            reset_day: DEFAULT_CYCLE_RESET_DAY,
            monthly_quota_gib: None,
            warn_percent: None,
        }
    }
}

impl CycleConfig {
    pub fn monthly_quota_bytes(&self) -> Option<u64> {
        self.monthly_quota_gib
            .and_then(|gib| gib.checked_mul(BYTES_PER_GIB))
    }

    pub fn is_default(&self) -> bool {
        self.reset_day == DEFAULT_CYCLE_RESET_DAY
            && self.monthly_quota_gib.is_none()
            && self.warn_percent.is_none()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneralConfig {
    pub data_dir: PathBuf,
    pub timezone: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceConfig {
    pub name: String,
    pub primary: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServicesConfig {
    pub enabled: bool,
    /// `*.service` or `*.socket`, one cgroup directory each.
    pub units: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    Io {
        path: PathBuf,
        message: String,
        not_found: bool,
        permission_denied: bool,
    },
    Parse(String),
    Validation(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, message, .. } => {
                write!(f, "failed to read config '{}': {message}", path.display())
            }
            Self::Parse(msg) => write!(f, "invalid TOML config: {msg}"),
            Self::Validation(msg) => write!(f, "invalid config: {msg}"),
        }
    }
}

impl std::error::Error for ConfigError {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default)]
    general: RawGeneralConfig,
    #[serde(default)]
    interfaces: Vec<RawInterfaceConfig>,
    #[serde(default)]
    services: RawServicesConfig,
    #[serde(default, rename = "billing")]
    cycle: RawCycleConfig,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGeneralConfig {
    #[serde(default = "default_data_dir")]
    data_dir: String,
    #[serde(default = "default_timezone")]
    timezone: String,
}

impl Default for RawGeneralConfig {
    fn default() -> Self {
        Self {
            data_dir: default_data_dir(),
            timezone: default_timezone(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawInterfaceConfig {
    name: String,
    primary: Option<bool>,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawServicesConfig {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    units: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCycleConfig {
    #[serde(default = "default_cycle_reset_day")]
    reset_day: u8,
    monthly_quota_gib: Option<u64>,
    warn_percent: Option<u8>,
}

impl Default for RawCycleConfig {
    fn default() -> Self {
        Self {
            reset_day: default_cycle_reset_day(),
            monthly_quota_gib: None,
            warn_percent: None,
        }
    }
}

fn default_cycle_reset_day() -> u8 {
    DEFAULT_CYCLE_RESET_DAY
}

fn default_data_dir() -> String {
    DEFAULT_DATA_DIR.to_string()
}

fn default_timezone() -> String {
    DEFAULT_TIMEZONE.to_string()
}

impl Config {
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let content = fs::read_to_string(path).map_err(|err| ConfigError::Io {
            path: path.to_path_buf(),
            not_found: err.kind() == std::io::ErrorKind::NotFound,
            permission_denied: err.kind() == std::io::ErrorKind::PermissionDenied,
            message: err.to_string(),
        })?;
        Self::from_toml_str(&content)
    }

    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        let raw: RawConfig =
            toml::from_str(input).map_err(|err| ConfigError::Parse(err.to_string()))?;
        Self::validate(raw)
    }

    pub fn primary_interface(&self) -> &InterfaceConfig {
        self.interfaces
            .iter()
            .find(|iface| iface.primary)
            .expect("validated config always has exactly one primary interface")
    }

    pub fn timezone(&self) -> TimeZone {
        TimeZone::get(&self.general.timezone).expect("validated config always has a valid timezone")
    }

    fn validate(raw: RawConfig) -> Result<Self, ConfigError> {
        let data_dir_str = raw.general.data_dir.trim();
        if data_dir_str.is_empty() {
            return Err(ConfigError::Validation(
                "general.data_dir must not be empty".to_string(),
            ));
        }

        let tz_str = raw.general.timezone.trim();
        if tz_str.is_empty() {
            return Err(ConfigError::Validation(
                "general.timezone must not be empty".to_string(),
            ));
        }
        if TimeZone::get(tz_str).is_err() {
            return Err(ConfigError::Validation(format!(
                "general.timezone '{tz_str}' is not a valid IANA timezone"
            )));
        }

        if raw.interfaces.is_empty() {
            return Err(ConfigError::Validation(
                "at least one [[interfaces]] entry is required".to_string(),
            ));
        }

        let single_iface = raw.interfaces.len() == 1;
        let mut seen_ifaces = HashSet::new();
        let mut interfaces = Vec::with_capacity(raw.interfaces.len());
        let mut primary_count = 0usize;

        for iface in raw.interfaces {
            validate_interface_name(&iface.name)?;
            if !seen_ifaces.insert(iface.name.clone()) {
                return Err(ConfigError::Validation(format!(
                    "duplicate interface name '{}'",
                    iface.name
                )));
            }
            let primary = match iface.primary {
                Some(flag) => flag,
                None => single_iface,
            };
            if primary {
                primary_count += 1;
            }
            interfaces.push(InterfaceConfig {
                name: iface.name,
                primary,
            });
        }

        if primary_count != 1 {
            return Err(ConfigError::Validation(format!(
                "exactly one interface must have primary = true, found {primary_count}"
            )));
        }

        crate::cgroup::check_unit_limit(raw.services.units.len())
            .map_err(|err| ConfigError::Validation(err.to_string()))?;

        let mut seen_units = HashSet::new();
        for unit in &raw.services.units {
            validate_service_unit(unit)?;
            if !seen_units.insert(unit.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "duplicate systemd unit '{unit}' in services.units"
                )));
            }
        }

        let cycle = validate_cycle(raw.cycle)?;

        Ok(Self {
            general: GeneralConfig {
                data_dir: PathBuf::from(data_dir_str),
                timezone: tz_str.to_string(),
            },
            interfaces,
            services: ServicesConfig {
                enabled: raw.services.enabled,
                units: raw.services.units,
            },
            cycle,
        })
    }
}

fn validate_cycle(raw: RawCycleConfig) -> Result<CycleConfig, ConfigError> {
    if raw.reset_day == 0 || raw.reset_day > MAX_CYCLE_RESET_DAY {
        return Err(ConfigError::Validation(format!(
            "billing.reset_day must be between 1 and {MAX_CYCLE_RESET_DAY}, got {}",
            raw.reset_day
        )));
    }

    if let Some(quota_gib) = raw.monthly_quota_gib {
        if quota_gib == 0 {
            return Err(ConfigError::Validation(
                "billing.monthly_quota_gib must be a positive integer".to_string(),
            ));
        }
        if quota_gib.checked_mul(BYTES_PER_GIB).is_none() {
            return Err(ConfigError::Validation(format!(
                "billing.monthly_quota_gib ({quota_gib}) overflows 64-bit byte count"
            )));
        }
    } else if raw.warn_percent.is_some() {
        return Err(ConfigError::Validation(
            "billing.warn_percent requires billing.monthly_quota_gib to be set".to_string(),
        ));
    }

    let warn_percent = match (raw.monthly_quota_gib, raw.warn_percent) {
        (Some(_), Some(pct)) => {
            if pct == 0 || pct > 100 {
                return Err(ConfigError::Validation(format!(
                    "billing.warn_percent must be between 1 and 100, got {pct}"
                )));
            }
            Some(pct)
        }
        (Some(_), None) => Some(DEFAULT_CYCLE_WARN_PERCENT),
        (None, None) => None,
        (None, Some(_)) => unreachable!("checked above"),
    };

    Ok(CycleConfig {
        reset_day: raw.reset_day,
        monthly_quota_gib: raw.monthly_quota_gib,
        warn_percent,
    })
}

pub(crate) fn validate_interface_name(name: &str) -> Result<(), ConfigError> {
    if name.is_empty() || name.len() > LINUX_IFNAMSIZ_MAX {
        return Err(ConfigError::Validation(format!(
            "interface name '{name}' must be 1..={LINUX_IFNAMSIZ_MAX} bytes"
        )));
    }
    if name == "."
        || name == ".."
        || name.contains('/')
        || name.contains(':')
        || !name.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(ConfigError::Validation(format!(
            "interface name '{name}' contains invalid characters"
        )));
    }
    Ok(())
}

pub(crate) fn split_merged_interfaces(raw: &str) -> Result<Vec<&str>, String> {
    let mut parts = Vec::new();
    let mut seen = HashSet::new();
    for part in raw.split('+') {
        if part.is_empty() {
            return Err(format!(
                "invalid merged interface query '{raw}': empty interface name"
            ));
        }
        if !seen.insert(part) {
            return Err(format!("duplicate interface '{part}' in '{raw}'"));
        }
        parts.push(part);
    }
    Ok(parts)
}

fn validate_service_unit(unit: &str) -> Result<(), ConfigError> {
    crate::cgroup::validate_unit_name(unit)
        .map_err(|err| ConfigError::Validation(format!("{err} in services.units")))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_minimal_config_with_defaults() {
        let cfg = Config::from_toml_str(
            r#"
            [[interfaces]]
            name = "eth0"
            "#,
        )
        .unwrap();

        assert_eq!(cfg.general.data_dir, PathBuf::from(DEFAULT_DATA_DIR));
        assert_eq!(cfg.general.timezone, "UTC");
        assert_eq!(cfg.primary_interface().name, "eth0");
        assert!(!cfg.services.enabled);
        assert!(cfg.services.units.is_empty());
        assert_eq!(cfg.timezone(), TimeZone::get("UTC").unwrap());
    }

    #[test]
    fn parses_full_multi_interface_config() {
        let cfg = Config::from_toml_str(
            r#"
            [general]
            data_dir = "/srv/netledger"
            timezone = "Asia/Shanghai"

            [[interfaces]]
            name = "eth0"
            primary = true

            [[interfaces]]
            name = "wg0"
            primary = false

            [services]
            enabled = false
            units = ["caddy.service", "gitrelay.service"]
            "#,
        )
        .unwrap();

        assert_eq!(cfg.general.data_dir, PathBuf::from("/srv/netledger"));
        assert_eq!(cfg.general.timezone, "Asia/Shanghai");
        assert_eq!(cfg.interfaces.len(), 2);
        assert_eq!(cfg.primary_interface().name, "eth0");
        assert_eq!(
            cfg.services.units,
            vec!["caddy.service", "gitrelay.service"]
        );
    }

    #[test]
    fn rejects_unknown_fields() {
        let err = Config::from_toml_str(
            r#"
            [unknown_section]
            enabled = true

            [[interfaces]]
            name = "eth0"
            "#,
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::Parse(_)));
        assert!(err.to_string().contains("unknown field"));

        let err_cycle = Config::from_toml_str(
            r#"
            [billing]
            reset_day = 14
            unknown_key = 1

            [[interfaces]]
            name = "eth0"
            "#,
        )
        .unwrap_err();
        assert!(matches!(err_cycle, ConfigError::Parse(_)));
        assert!(err_cycle.to_string().contains("unknown field"));

        let err_width = Config::from_toml_str(
            r#"
            [[interfaces]]
            name = "eth0"
            counter_width = 32
            "#,
        )
        .unwrap_err();
        assert!(matches!(err_width, ConfigError::Parse(_)));
    }

    #[test]
    fn parses_and_validates_billing_config() {
        // Missing [billing] defaults to reset_day = 1 and no quota
        let default_cfg = Config::from_toml_str(
            r#"
            [[interfaces]]
            name = "eth0"
            "#,
        )
        .unwrap();
        assert_eq!(default_cfg.cycle, CycleConfig::default());
        assert_eq!(default_cfg.cycle.reset_day, 1);
        assert_eq!(default_cfg.cycle.monthly_quota_gib, None);
        assert_eq!(default_cfg.cycle.warn_percent, None);
        assert_eq!(default_cfg.cycle.monthly_quota_bytes(), None);
        assert!(default_cfg.cycle.is_default());

        // Custom reset_day without quota
        let reset_only = Config::from_toml_str(
            r#"
            [[interfaces]]
            name = "eth0"

            [billing]
            reset_day = 14
            "#,
        )
        .unwrap();
        assert_eq!(reset_only.cycle.reset_day, 14);
        assert_eq!(reset_only.cycle.monthly_quota_gib, None);
        assert_eq!(reset_only.cycle.warn_percent, None);
        assert!(!reset_only.cycle.is_default());

        // Quota without warn_percent defaults warn_percent to 80
        let quota_default_warn = Config::from_toml_str(
            r#"
            [[interfaces]]
            name = "eth0"

            [billing]
            monthly_quota_gib = 1000
            "#,
        )
        .unwrap();
        assert_eq!(quota_default_warn.cycle.reset_day, 1);
        assert_eq!(quota_default_warn.cycle.monthly_quota_gib, Some(1000));
        assert_eq!(quota_default_warn.cycle.warn_percent, Some(80));
        assert_eq!(
            quota_default_warn.cycle.monthly_quota_bytes(),
            Some(1000 * BYTES_PER_GIB)
        );
        assert!(!quota_default_warn.cycle.is_default());

        // Full billing config at boundary values (reset_day = 28, warn_percent = 100)
        let full = Config::from_toml_str(
            r#"
            [[interfaces]]
            name = "eth0"

            [billing]
            reset_day = 28
            monthly_quota_gib = 500
            warn_percent = 100
            "#,
        )
        .unwrap();
        assert_eq!(full.cycle.reset_day, 28);
        assert_eq!(full.cycle.monthly_quota_gib, Some(500));
        assert_eq!(full.cycle.warn_percent, Some(100));

        // Reject invalid values
        for (toml_snippet, expected_substr) in [
            ("reset_day = 0", "reset_day"),
            ("reset_day = 29", "reset_day"),
            ("monthly_quota_gib = 0", "monthly_quota_gib"),
            ("monthly_quota_gib = 18000000000", "overflows"),
            ("warn_percent = 80", "requires billing.monthly_quota_gib"),
            ("monthly_quota_gib = 100\nwarn_percent = 0", "warn_percent"),
            (
                "monthly_quota_gib = 100\nwarn_percent = 101",
                "warn_percent",
            ),
        ] {
            let err = Config::from_toml_str(&format!(
                "[[interfaces]]\nname = \"eth0\"\n\n[billing]\n{toml_snippet}\n"
            ))
            .unwrap_err();
            assert!(
                matches!(err, ConfigError::Validation(_))
                    && err.to_string().contains(expected_substr),
                "snippet '{toml_snippet}' produced unexpected error: {err}"
            );
        }
    }

    #[test]
    fn rejects_invalid_timezone_and_empty_data_dir() {
        let err_tz = Config::from_toml_str(
            r#"
            [general]
            timezone = "Mars/Olympus"

            [[interfaces]]
            name = "eth0"
            "#,
        )
        .unwrap_err();
        assert!(err_tz.to_string().contains("IANA timezone"));

        let err_dir = Config::from_toml_str(
            r#"
            [general]
            data_dir = "   "

            [[interfaces]]
            name = "eth0"
            "#,
        )
        .unwrap_err();
        assert!(err_dir.to_string().contains("data_dir"));
    }

    #[test]
    fn rejects_invalid_interface_lists_and_names() {
        assert!(Config::from_toml_str("[general]\ntimezone = \"UTC\"").is_err());

        let err = Config::from_toml_str(
            r#"
            [[interfaces]]
            name = "eth0"
            primary = false
            "#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("exactly one interface"));

        assert!(
            Config::from_toml_str(
                r#"
                [[interfaces]]
                name = "eth0"
                [[interfaces]]
                name = "eth1"
                "#
            )
            .is_err()
        );

        assert!(
            Config::from_toml_str(
                r#"
                [[interfaces]]
                name = "eth0"
                primary = true
                [[interfaces]]
                name = "eth1"
                primary = true
                "#
            )
            .is_err()
        );

        assert!(
            Config::from_toml_str(
                r#"
                [[interfaces]]
                name = "eth0"
                primary = true
                [[interfaces]]
                name = "eth0"
                primary = false
                "#
            )
            .is_err()
        );

        for bad in ["", "eth/0", "eth0:0", "eth 0", "..", "thisnameistoolong16"] {
            assert!(
                Config::from_toml_str(&format!(
                    r#"
                    [[interfaces]]
                    name = "{bad}"
                    "#
                ))
                .is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn rejects_invalid_phase2_services() {
        let cfg = Config::from_toml_str(
            r#"
            [[interfaces]]
            name = "eth0"

            [services]
            enabled = true
            units = ["edge-proxy.service"]
            "#,
        )
        .unwrap();
        assert!(cfg.services.enabled);
        assert_eq!(cfg.services.units, ["edge-proxy.service"]);

        assert!(
            Config::from_toml_str(
                r#"
                [[interfaces]]
                name = "eth0"

                [services]
                enabled = true
                units = ["edge-proxy"]
                "#
            )
            .is_err()
        );

        assert!(
            Config::from_toml_str(
                r#"
                [[interfaces]]
                name = "eth0"

                [services]
                enabled = false
                units = ["app.service", "app.service"]
                "#
            )
            .is_err()
        );

        let max_units = (0..crate::cgroup::MAX_UNITS)
            .map(|i| format!("\"u{i}.service\""))
            .collect::<Vec<_>>()
            .join(", ");
        let ok_cfg = Config::from_toml_str(&format!(
            r#"
            [[interfaces]]
            name = "eth0"

            [services]
            enabled = true
            units = [{max_units}]
            "#
        ))
        .unwrap();
        assert_eq!(ok_cfg.services.units.len(), crate::cgroup::MAX_UNITS);

        let too_many_units = (0..=crate::cgroup::MAX_UNITS)
            .map(|i| format!("\"u{i}.service\""))
            .collect::<Vec<_>>()
            .join(", ");
        for enabled in [true, false] {
            let err = Config::from_toml_str(&format!(
                r#"
                [[interfaces]]
                name = "eth0"

                [services]
                enabled = {enabled}
                units = [{too_many_units}]
                "#
            ))
            .unwrap_err();
            assert!(err.to_string().contains("32"));
        }
    }

    #[test]
    fn accepts_socket_units_beside_services_and_rejects_invalid_names() {
        let cfg = Config::from_toml_str(
            r#"
            [[interfaces]]
            name = "eth0"

            [services]
            enabled = true
            units = ["haproxy.service", "ssh.socket"]
            "#,
        )
        .unwrap();
        assert_eq!(cfg.services.units, ["haproxy.service", "ssh.socket"]);

        for unit in [
            ".socket",
            ".service",
            "ssh",
            "ssh.scope",
            "system.slice/ssh.socket",
            "foo..socket",
            "ssh.socket ",
        ] {
            let err = Config::from_toml_str(&format!(
                r#"
                [[interfaces]]
                name = "eth0"

                [services]
                enabled = true
                units = ["{unit}"]
                "#
            ))
            .unwrap_err();
            assert!(
                err.to_string().contains("invalid systemd unit")
                    && err.to_string().contains("services.units"),
                "{unit}: {err}"
            );
        }
    }

    #[test]
    fn trims_fields_and_rejects_blank_timezone() {
        let cfg = Config::from_toml_str(
            r#"
            [general]
            data_dir = "  /srv/netledger  "
            timezone = "  Asia/Shanghai  "

            [[interfaces]]
            name = "eth0"
            "#,
        )
        .unwrap();
        assert_eq!(cfg.general.data_dir, PathBuf::from("/srv/netledger"));
        assert_eq!(cfg.general.timezone, "Asia/Shanghai");
        assert_eq!(cfg.timezone(), TimeZone::get("Asia/Shanghai").unwrap());

        let err = Config::from_toml_str(
            r#"
            [general]
            timezone = "   "

            [[interfaces]]
            name = "eth0"
            "#,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("timezone must not be empty"),
            "{err}"
        );
    }

    #[test]
    fn checks_interface_length_primary_default_and_duplicate_units() {
        let ok = Config::from_toml_str(
            r#"
            [[interfaces]]
            name = "abcdefghijklmno"
            "#,
        )
        .unwrap();
        assert_eq!(ok.primary_interface().name, "abcdefghijklmno");
        assert!(ok.primary_interface().primary);

        let omitted = Config::from_toml_str(
            r#"
            [[interfaces]]
            name = "eth0"
            primary = true

            [[interfaces]]
            name = "wg0"
            "#,
        )
        .unwrap();
        assert!(omitted.interfaces[0].primary);
        assert!(!omitted.interfaces[1].primary);

        let err = Config::from_toml_str(
            r#"
            [[interfaces]]
            name = "eth0"

            [[interfaces]]
            name = "wg0"
            "#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("found 0"), "{err}");

        for bad in [".", "äth0"] {
            let err = Config::from_toml_str(&format!(
                r#"
                [[interfaces]]
                name = "{bad}"
                "#
            ))
            .unwrap_err();
            assert!(
                err.to_string().contains("invalid characters"),
                "{bad}: {err}"
            );
        }

        let enabled = Config::from_toml_str(
            r#"
            [[interfaces]]
            name = "eth0"

            [services]
            enabled = true
            "#,
        )
        .unwrap();
        assert!(enabled.services.enabled);
        assert!(enabled.services.units.is_empty());

        let err = Config::from_toml_str(
            r#"
            [[interfaces]]
            name = "eth0"

            [services]
            units = ["app.service", "app.service"]
            "#,
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("duplicate systemd unit 'app.service'"),
            "{err}"
        );
    }

    #[test]
    fn loads_a_config_file_and_reports_io_errors() {
        let dir = crate::test_support::temp_dir("config");
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join("config.toml");
        fs::write(&path, "[[interfaces]]\nname = \"eth0\"\n").unwrap();
        let cfg = Config::load(&path).unwrap();
        assert_eq!(cfg.primary_interface().name, "eth0");
        assert_eq!(cfg.general.timezone, "UTC");

        let missing = dir.join("missing.toml");
        let err = Config::load(&missing).unwrap_err();
        assert!(matches!(
            err,
            ConfigError::Io {
                not_found: true,
                permission_denied: false,
                ..
            }
        ));
        let rendered = err.to_string();
        assert!(rendered.contains("failed to read config"), "{rendered}");
        assert!(rendered.contains("missing.toml"), "{rendered}");
        assert!(!rendered.contains("-c <PATH>"), "{rendered}");
        assert!(!rendered.contains("netledger check-config"), "{rendered}");

        let dir_err = Config::load(&dir).unwrap_err();
        assert!(matches!(
            dir_err,
            ConfigError::Io {
                not_found: false,
                permission_denied: false,
                ..
            }
        ));
        let dir_rendered = dir_err.to_string();
        assert!(
            dir_rendered.contains("failed to read config"),
            "{dir_rendered}"
        );
        assert!(!dir_rendered.contains("-c <PATH>"), "{dir_rendered}");

        if crate::check::EnvProbe::effective_uid(&crate::check::LinuxEnvProbe) != Some(0) {
            use std::os::unix::fs::PermissionsExt;

            let unreadable = dir.join("unreadable.toml");
            fs::write(&unreadable, "[[interfaces]]\nname = \"eth0\"\n").unwrap();
            fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o000)).unwrap();
            let perm_err = Config::load(&unreadable).unwrap_err();
            let _ = fs::set_permissions(&unreadable, fs::Permissions::from_mode(0o644));

            assert!(matches!(
                perm_err,
                ConfigError::Io {
                    not_found: false,
                    permission_denied: true,
                    ..
                }
            ));
            let perm_rendered = perm_err.to_string();
            assert!(
                perm_rendered.contains("failed to read config"),
                "{perm_rendered}"
            );
            assert!(perm_rendered.contains("unreadable.toml"), "{perm_rendered}");
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn splits_merged_interfaces_and_rejects_empty_or_duplicate_segments() {
        assert_eq!(split_merged_interfaces("eth0").unwrap(), vec!["eth0"]);
        assert_eq!(
            split_merged_interfaces("eth0+wg0").unwrap(),
            vec!["eth0", "wg0"]
        );
        assert_eq!(
            split_merged_interfaces("wg0+eth0+docker0").unwrap(),
            vec!["wg0", "eth0", "docker0"]
        );

        for empty_case in ["", "+", "+eth0", "eth0+", "eth0++wg0"] {
            assert_eq!(
                split_merged_interfaces(empty_case).unwrap_err(),
                format!("invalid merged interface query '{empty_case}': empty interface name")
            );
        }

        assert_eq!(
            split_merged_interfaces("eth0+eth0").unwrap_err(),
            "duplicate interface 'eth0' in 'eth0+eth0'"
        );
        assert_eq!(
            split_merged_interfaces("eth0+wg0+eth0").unwrap_err(),
            "duplicate interface 'eth0' in 'eth0+wg0+eth0'"
        );
    }
}

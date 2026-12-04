use std::collections::HashSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use jiff::tz::TimeZone;
use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

pub const DEFAULT_CONFIG_PATH: &str = "/etc/netledger/config.toml";
pub const DEFAULT_DATA_DIR: &str = "/var/lib/netledger";
pub const DEFAULT_TIMEZONE: &str = "UTC";

const LINUX_IFNAMSIZ_MAX: usize = 15;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    pub general: GeneralConfig,
    pub interfaces: Vec<InterfaceConfig>,
    pub services: ServicesConfig,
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
    pub counter_width: CounterWidth,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CounterWidth {
    #[default]
    Auto,
    Bits32,
    Bits64,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ServicesConfig {
    pub enabled: bool,
    pub units: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    Io { path: PathBuf, message: String },
    Parse(String),
    Validation(String),
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, message } => {
                write!(f, "failed to read config '{}': {message}", path.display())
            }
            Self::Parse(msg) => write!(f, "invalid TOML config: {msg}"),
            Self::Validation(msg) => write!(f, "invalid config: {msg}"),
        }
    }
}

impl std::error::Error for ConfigError {}

impl fmt::Display for CounterWidth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Auto => write!(f, "auto"),
            Self::Bits32 => write!(f, "32"),
            Self::Bits64 => write!(f, "64"),
        }
    }
}

impl Serialize for CounterWidth {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Auto => serializer.serialize_str("auto"),
            Self::Bits32 => serializer.serialize_u8(32),
            Self::Bits64 => serializer.serialize_u8(64),
        }
    }
}

impl<'de> Deserialize<'de> for CounterWidth {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct CounterWidthVisitor;

        impl<'de> de::Visitor<'de> for CounterWidthVisitor {
            type Value = CounterWidth;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "\"auto\", 32, or 64")
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                match v {
                    32 => Ok(CounterWidth::Bits32),
                    64 => Ok(CounterWidth::Bits64),
                    _ => Err(E::custom(format!(
                        "counter_width must be \"auto\", 32, or 64, got {v}"
                    ))),
                }
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                if v <= i64::MAX as u64 {
                    self.visit_i64(v as i64)
                } else {
                    Err(E::custom(format!(
                        "counter_width must be \"auto\", 32, or 64, got {v}"
                    )))
                }
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
            where
                E: de::Error,
            {
                if v == "auto" {
                    Ok(CounterWidth::Auto)
                } else {
                    Err(E::custom(format!(
                        "counter_width must be \"auto\", 32, or 64, got \"{v}\""
                    )))
                }
            }
        }

        deserializer.deserialize_any(CounterWidthVisitor)
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    #[serde(default)]
    general: RawGeneralConfig,
    #[serde(default)]
    interfaces: Vec<RawInterfaceConfig>,
    #[serde(default)]
    services: RawServicesConfig,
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
    #[serde(default)]
    counter_width: CounterWidth,
}

#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawServicesConfig {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    units: Vec<String>,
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
                counter_width: iface.counter_width,
            });
        }

        if primary_count != 1 {
            return Err(ConfigError::Validation(format!(
                "exactly one interface must have primary = true, found {primary_count}"
            )));
        }

        if raw.services.enabled {
            return Err(ConfigError::Validation(
                "services.enabled is reserved for Phase 2 and not yet supported".to_string(),
            ));
        }

        let mut seen_units = HashSet::new();
        for unit in &raw.services.units {
            validate_service_unit(unit)?;
            if !seen_units.insert(unit.as_str()) {
                return Err(ConfigError::Validation(format!(
                    "duplicate systemd unit '{unit}' in services.units"
                )));
            }
        }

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
        })
    }
}

fn validate_interface_name(name: &str) -> Result<(), ConfigError> {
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

fn validate_service_unit(unit: &str) -> Result<(), ConfigError> {
    if !unit.ends_with(".service")
        || unit.len() <= ".service".len()
        || unit.contains('/')
        || unit.contains("..")
        || !unit.bytes().all(|b| b.is_ascii_graphic())
    {
        return Err(ConfigError::Validation(format!(
            "invalid systemd service unit '{unit}' in services.units"
        )));
    }
    Ok(())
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
        assert_eq!(cfg.primary_interface().counter_width, CounterWidth::Auto);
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
            counter_width = 64

            [[interfaces]]
            name = "wg0"
            primary = false
            counter_width = 32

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
        assert_eq!(cfg.interfaces[0].counter_width, CounterWidth::Bits64);
        assert_eq!(cfg.interfaces[1].counter_width, CounterWidth::Bits32);
        assert_eq!(cfg.interfaces[0].counter_width.to_string(), "64");
        assert_eq!(cfg.interfaces[1].counter_width.to_string(), "32");
        assert_eq!(CounterWidth::Auto.to_string(), "auto");
        assert_eq!(
            cfg.services.units,
            vec!["caddy.service", "gitrelay.service"]
        );
    }

    #[test]
    fn rejects_unknown_fields() {
        let err = Config::from_toml_str(
            r#"
            [billing]
            reset_day = 14

            [[interfaces]]
            name = "eth0"
            "#,
        )
        .unwrap_err();
        assert!(matches!(err, ConfigError::Parse(_)));
        assert!(err.to_string().contains("unknown field"));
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
    fn rejects_invalid_counter_width_and_phase2_services() {
        assert!(
            Config::from_toml_str(
                r#"
                [[interfaces]]
                name = "eth0"
                counter_width = 16
                "#
            )
            .is_err()
        );

        let err = Config::from_toml_str(
            r#"
            [[interfaces]]
            name = "eth0"

            [services]
            enabled = true
            units = ["caddy.service"]
            "#,
        )
        .unwrap_err();
        assert!(err.to_string().contains("Phase 2"));

        assert!(
            Config::from_toml_str(
                r#"
                [[interfaces]]
                name = "eth0"

                [services]
                enabled = false
                units = ["caddy"]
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
                units = ["caddy.service", "caddy.service"]
                "#
            )
            .is_err()
        );
    }
}

use std::collections::BTreeSet;
use std::ffi::CString;
use std::fmt::Write as _;
use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::path::{Component, Path, PathBuf};

use jiff::tz::TimeZone;
use serde::Serialize;

use crate::cgroup::{self, CGROUP_MOUNT, CgroupTree};
use crate::collect::{self, CgroupLayout, FsCgroupTree};
use crate::config::{Config, ConfigError, DEFAULT_CONFIG_PATH, DEFAULT_DATA_DIR};

pub const REPORT_SCHEMA_VERSION: u32 = 1;
const DEFAULT_BINARY_PATH: &str = "/usr/local/bin/netledger";

const AT_FDCWD: std::ffi::c_int = -100;
const AT_EACCESS: std::ffi::c_int = 0x200;
const W_OK: std::ffi::c_int = 2;
const X_OK: std::ffi::c_int = 1;

unsafe extern "C" {
    fn faccessat(
        dirfd: std::ffi::c_int,
        pathname: *const std::ffi::c_char,
        mode: std::ffi::c_int,
        flags: std::ffi::c_int,
    ) -> std::ffi::c_int;
    fn geteuid() -> std::ffi::c_uint;
}

fn check_effective_dir_writable(path: &Path) -> Result<(), std::io::Error> {
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "path contains interior NUL byte",
        )
    })?;
    // SAFETY: `c_path` is a valid NUL-terminated string for the duration of the syscall.
    let rc = unsafe { faccessat(AT_FDCWD, c_path.as_ptr(), W_OK | X_OK, AT_EACCESS) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataDirStatus {
    Writable,
    Creatable {
        parent: PathBuf,
    },
    NotADirectory,
    NotWritable {
        reason: String,
        permission_denied: bool,
    },
}

/// Read-only facts for `services.enabled = true`. Nothing here loads a BPF program.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributionFacts {
    pub kernel_release: String,
    pub kernel_ok: bool,
    pub cgroup_v2: bool,
    pub ifindex: Option<u32>,
    pub cap_inh: String,
    pub cap_prm: String,
    pub cap_eff: String,
    pub cap_amb: String,
    pub unprivileged_bpf_disabled: Option<String>,
    pub bpf_jit_enable: Option<String>,
    pub btf_present: bool,
}

impl AttributionFacts {
    pub fn unprobed() -> Self {
        Self {
            kernel_release: "unreadable".to_string(),
            kernel_ok: false,
            cgroup_v2: false,
            ifindex: None,
            cap_inh: "unreadable".to_string(),
            cap_prm: "unreadable".to_string(),
            cap_eff: "unreadable".to_string(),
            cap_amb: "unreadable".to_string(),
            unprivileged_bpf_disabled: None,
            bpf_jit_enable: None,
            btf_present: false,
        }
    }
}

pub trait EnvProbe {
    fn proc_net_dev_readable(&self) -> Result<(), String>;
    fn interface_exists(&self, name: &str) -> bool;
    fn check_data_dir(&self, path: &Path) -> DataDirStatus;

    /// Available interface names (e.g. from `/sys/class/net`). Defaults to empty for
    /// minimal test probes.
    fn available_interfaces(&self) -> Vec<String> {
        Vec::new()
    }

    /// Host facts used only when service attribution is enabled. The default is a
    /// deterministic stand-in for tests. [`LinuxEnvProbe`] reads `/proc` and sysfs.
    fn attribution_facts(&self, _primary_interface: &str) -> AttributionFacts {
        AttributionFacts::unprobed()
    }

    /// Read-only cgroup tree used to probe configured `services.units` when unified
    /// cgroup v2 is mounted. Defaults to `None` for minimal test probes.
    fn cgroup_tree(&self) -> Option<&dyn CgroupTree> {
        None
    }

    /// Detects the host's primary network interface in read-only mode (IPv4 default route,
    /// IPv6 default route, then sysfs fallback). Defaults to `None` for minimal test probes.
    fn detect_primary_interface(&self) -> Option<String> {
        None
    }

    /// Detects the host's IANA timezone in read-only mode (`/etc/localtime` symlink target,
    /// then `/etc/timezone`). Defaults to `None` for minimal test probes.
    fn detect_timezone(&self) -> Option<String> {
        None
    }

    /// Effective UID of the current process. Defaults to `None` for minimal test probes.
    fn effective_uid(&self) -> Option<u32> {
        None
    }

    /// Path to the current `netledger` executable used when formatting root re-verify commands.
    /// Defaults to `None` for minimal test probes (which falls back to `/usr/local/bin/netledger`).
    fn current_exe(&self) -> Option<PathBuf> {
        None
    }
}

#[derive(Debug, Default)]
pub struct LinuxEnvProbe;

impl EnvProbe for LinuxEnvProbe {
    fn proc_net_dev_readable(&self) -> Result<(), String> {
        fs::File::open("/proc/net/dev")
            .map(|_| ())
            .map_err(|err| err.to_string())
    }

    fn interface_exists(&self, name: &str) -> bool {
        Path::new("/sys/class/net").join(name).is_dir()
    }

    fn check_data_dir(&self, path: &Path) -> DataDirStatus {
        probe_data_dir(path)
    }

    fn available_interfaces(&self) -> Vec<String> {
        list_sys_class_net(Path::new("/sys/class/net"))
    }

    fn attribution_facts(&self, primary_interface: &str) -> AttributionFacts {
        read_host_attribution(primary_interface)
    }

    fn cgroup_tree(&self) -> Option<&dyn CgroupTree> {
        Some(&FsCgroupTree)
    }

    fn detect_primary_interface(&self) -> Option<String> {
        detect_primary_interface_from_paths(
            Path::new("/proc/net/route"),
            Path::new("/proc/net/ipv6_route"),
            Path::new("/sys/class/net"),
        )
    }

    fn detect_timezone(&self) -> Option<String> {
        detect_timezone_from_paths(Path::new("/etc/localtime"), Path::new("/etc/timezone"))
    }

    fn effective_uid(&self) -> Option<u32> {
        // SAFETY: `geteuid` has no preconditions and always succeeds on Linux.
        Some(unsafe { geteuid() })
    }

    fn current_exe(&self) -> Option<PathBuf> {
        std::env::current_exe().ok()
    }
}

const RTF_UP: u32 = 0x0001;
const RTF_REJECT: u32 = 0x0200;

fn is_excluded_default_interface(name: &str) -> bool {
    name.is_empty() || matches!(name, "lo" | "sit0" | "*")
}

/// Parses `/proc/net/route` for active IPv4 default routes (`Destination == 00000000`,
/// `Mask == 00000000`, `RTF_UP` set, and `RTF_REJECT` clear) and returns the interface with
/// the lowest metric.
fn parse_ipv4_default_route(text: &str) -> Option<String> {
    let mut best: Option<(u32, String)> = None;
    for (idx, line) in text.lines().enumerate() {
        if idx == 0 && line.trim_start().starts_with("Iface") {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 {
            continue;
        }
        let iface = cols[0];
        if is_excluded_default_interface(iface) {
            continue;
        }
        let Ok(dest) = u32::from_str_radix(cols[1], 16) else {
            continue;
        };
        if dest != 0 {
            continue;
        }
        let Ok(mask) = u32::from_str_radix(cols[7], 16) else {
            continue;
        };
        if mask != 0 {
            continue;
        }
        let Ok(flags) = u32::from_str_radix(cols[3], 16) else {
            continue;
        };
        if (flags & RTF_UP) == 0 || (flags & RTF_REJECT) != 0 {
            continue;
        }
        let Ok(metric) = cols[6].parse::<u32>() else {
            continue;
        };
        if best.as_ref().is_none_or(|(m, _)| metric < *m) {
            best = Some((metric, iface.to_string()));
        }
    }
    best.map(|(_, iface)| iface)
}

/// Parses `/proc/net/ipv6_route` for active IPv6 default routes (`::/0` with `RTF_UP` set
/// and `RTF_REJECT` clear) and returns the interface with the lowest metric.
fn parse_ipv6_default_route(text: &str) -> Option<String> {
    let mut best: Option<(u32, String)> = None;
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 {
            continue;
        }
        if cols[0] != "00000000000000000000000000000000" {
            continue;
        }
        let Ok(prefix_len) = u32::from_str_radix(cols[1], 16) else {
            continue;
        };
        if prefix_len != 0 {
            continue;
        }
        let Ok(metric) = u32::from_str_radix(cols[5], 16) else {
            continue;
        };
        let Ok(flags) = u32::from_str_radix(cols[8], 16) else {
            continue;
        };
        if (flags & RTF_UP) == 0 || (flags & RTF_REJECT) != 0 {
            continue;
        }
        let iface = cols[9];
        if is_excluded_default_interface(iface) {
            continue;
        }
        if best.as_ref().is_none_or(|(m, _)| metric < *m) {
            best = Some((metric, iface.to_string()));
        }
    }
    best.map(|(_, iface)| iface)
}

/// Fallback interface discovery under `/sys/class/net`: chooses the first sorted
/// non-loopback interface (excluding `lo`, `sit0`, and `*`) that has a `device` symlink.
fn detect_sysfs_fallback_interface(sys_class_net: &Path) -> Option<String> {
    for name in list_sys_class_net(sys_class_net) {
        if is_excluded_default_interface(&name) {
            continue;
        }
        let iface_dir = sys_class_net.join(&name);
        if let Ok(iface_type) = fs::read_to_string(iface_dir.join("type")) {
            if iface_type.trim() == "772" {
                continue;
            }
        }
        let device_link = iface_dir.join("device");
        let is_device_symlink = fs::symlink_metadata(&device_link)
            .map(|meta| meta.file_type().is_symlink())
            .unwrap_or(false);
        if is_device_symlink {
            return Some(name);
        }
    }
    None
}

fn detect_primary_interface_from_paths(
    ipv4_route: &Path,
    ipv6_route: &Path,
    sys_class_net: &Path,
) -> Option<String> {
    if let Ok(text) = fs::read_to_string(ipv4_route) {
        if let Some(iface) = parse_ipv4_default_route(&text) {
            return Some(iface);
        }
    }
    if let Ok(text) = fs::read_to_string(ipv6_route) {
        if let Some(iface) = parse_ipv6_default_route(&text) {
            return Some(iface);
        }
    }
    detect_sysfs_fallback_interface(sys_class_net)
}

fn validate_iana_timezone(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_start_matches('/');
    if trimmed.is_empty() {
        return None;
    }
    if TimeZone::get(trimmed).is_ok() {
        return Some(trimmed.to_string());
    }
    for prefix in ["posix/", "right/"] {
        if let Some(stripped) = trimmed.strip_prefix(prefix) {
            if !stripped.is_empty() && TimeZone::get(stripped).is_ok() {
                return Some(stripped.to_string());
            }
        }
    }
    None
}

fn extract_zoneinfo_timezone(target: &Path) -> Option<String> {
    let text = target.to_str()?;
    let (_, after) = text.rsplit_once("zoneinfo/")?;
    validate_iana_timezone(after)
}

fn detect_timezone_from_paths(localtime_path: &Path, etc_timezone_path: &Path) -> Option<String> {
    if let Ok(target) = fs::read_link(localtime_path) {
        if let Some(tz) = extract_zoneinfo_timezone(&target) {
            return Some(tz);
        }
    }
    if let Ok(canonical) = fs::canonicalize(localtime_path) {
        if let Some(tz) = extract_zoneinfo_timezone(&canonical) {
            return Some(tz);
        }
    }
    if let Ok(text) = fs::read_to_string(etc_timezone_path) {
        if let Some(tz) = validate_iana_timezone(&text) {
            return Some(tz);
        }
    }
    None
}

fn list_sys_class_net(dir: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names = Vec::new();
    for entry in entries.flatten() {
        if !entry.path().is_dir() {
            continue;
        }
        let file_name = entry.file_name();
        let Some(name) = file_name.to_str() else {
            continue;
        };
        if name.is_empty() || name == "." || name == ".." {
            continue;
        }
        names.push(name.to_string());
    }
    names.sort();
    names.dedup();
    names
}

/// Reads kernel, cgroup, ifindex, capability bits, and BPF sysctls. Does not call `bpf(2)`.
pub fn read_host_attribution(primary_interface: &str) -> AttributionFacts {
    let kernel_release =
        read_trimmed("/proc/sys/kernel/osrelease").unwrap_or_else(|| "unreadable".to_string());
    let kernel_ok =
        kernel_release != "unreadable" && collect::kernel_at_least(&kernel_release, 5, 10);
    let self_cgroup = fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
    let controllers = Path::new(CGROUP_MOUNT).join("cgroup.controllers").is_file();
    let cgroup_v2 = collect::classify_cgroup(&self_cgroup, controllers) == CgroupLayout::UnifiedV2;
    let (cap_inh, cap_prm, cap_eff, cap_amb) = fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|text| parse_proc_status_caps(&text))
        .unwrap_or_else(|| {
            (
                "unreadable".to_string(),
                "unreadable".to_string(),
                "unreadable".to_string(),
                "unreadable".to_string(),
            )
        });
    AttributionFacts {
        kernel_release,
        kernel_ok,
        cgroup_v2,
        ifindex: read_ifindex(primary_interface),
        cap_inh,
        cap_prm,
        cap_eff,
        cap_amb,
        unprivileged_bpf_disabled: read_trimmed("/proc/sys/kernel/unprivileged_bpf_disabled"),
        bpf_jit_enable: read_trimmed("/proc/sys/net/core/bpf_jit_enable"),
        btf_present: Path::new("/sys/kernel/btf/vmlinux").is_file(),
    }
}

fn read_trimmed(path: &str) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn read_ifindex(name: &str) -> Option<u32> {
    let path = Path::new("/sys/class/net").join(name).join("ifindex");
    let value = read_trimmed(path.to_str()?)?.parse::<u32>().ok()?;
    if value == 0 { None } else { Some(value) }
}

/// Parses `CapInh`, `CapPrm`, `CapEff`, and `CapAmb` from `/proc/self/status`.
pub fn parse_proc_status_caps(text: &str) -> Option<(String, String, String, String)> {
    let mut inh = None;
    let mut prm = None;
    let mut eff = None;
    let mut amb = None;
    for line in text.lines() {
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if value.is_empty() {
            continue;
        }
        match key.trim() {
            "CapInh" => inh = Some(value.to_string()),
            "CapPrm" => prm = Some(value.to_string()),
            "CapEff" => eff = Some(value.to_string()),
            "CapAmb" => amb = Some(value.to_string()),
            _ => {}
        }
    }
    Some((inh?, prm?, eff?, amb?))
}

fn probe_data_dir(path: &Path) -> DataDirStatus {
    let resolved = if path.is_relative() {
        match std::env::current_dir() {
            Ok(cwd) => cwd.join(path),
            Err(err) => {
                return DataDirStatus::NotWritable {
                    reason: format!("cannot resolve relative path: {err}"),
                    permission_denied: false,
                };
            }
        }
    } else {
        path.to_path_buf()
    };

    match fs::metadata(&resolved) {
        Ok(meta) => {
            if !meta.is_dir() {
                return DataDirStatus::NotADirectory;
            }
            if let Err(err) = fs::read_dir(&resolved) {
                return DataDirStatus::NotWritable {
                    reason: format!("directory is not readable: {err}"),
                    permission_denied: err.kind() == std::io::ErrorKind::PermissionDenied,
                };
            }
            if let Err(err) = check_effective_dir_writable(&resolved) {
                return DataDirStatus::NotWritable {
                    reason: err.to_string(),
                    permission_denied: err.kind() == std::io::ErrorKind::PermissionDenied,
                };
            }
            DataDirStatus::Writable
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            if fs::symlink_metadata(&resolved).is_ok() {
                return DataDirStatus::NotWritable {
                    reason: "path is a dangling symlink".to_string(),
                    permission_denied: false,
                };
            }
            let mut ancestor = resolved.parent();
            while let Some(parent) = ancestor {
                if parent.as_os_str().is_empty() {
                    break;
                }
                match fs::metadata(parent) {
                    Ok(meta) => {
                        if !meta.is_dir() {
                            return DataDirStatus::NotWritable {
                                reason: format!(
                                    "ancestor '{}' is not a directory",
                                    parent.display()
                                ),
                                permission_denied: false,
                            };
                        }
                        if let Err(err) = check_effective_dir_writable(parent) {
                            return DataDirStatus::NotWritable {
                                reason: format!(
                                    "ancestor '{}' is not writable: {err}",
                                    parent.display()
                                ),
                                permission_denied: err.kind()
                                    == std::io::ErrorKind::PermissionDenied,
                            };
                        }
                        return DataDirStatus::Creatable {
                            parent: parent.to_path_buf(),
                        };
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        if fs::symlink_metadata(parent).is_ok() {
                            return DataDirStatus::NotWritable {
                                reason: format!(
                                    "ancestor '{}' is a dangling symlink",
                                    parent.display()
                                ),
                                permission_denied: false,
                            };
                        }
                        ancestor = parent.parent();
                    }
                    Err(e) => {
                        return DataDirStatus::NotWritable {
                            reason: format!("cannot inspect '{}': {e}", parent.display()),
                            permission_denied: e.kind() == std::io::ErrorKind::PermissionDenied,
                        };
                    }
                }
            }
            DataDirStatus::NotWritable {
                reason: "no existing parent directory found".to_string(),
                permission_denied: false,
            }
        }
        Err(err) => DataDirStatus::NotWritable {
            reason: err.to_string(),
            permission_denied: err.kind() == std::io::ErrorKind::PermissionDenied,
        },
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AttributionCheck {
    pub kernel_release: String,
    pub kernel_ok: bool,
    pub cgroup_v2: bool,
    pub primary_interface: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ifindex: Option<u32>,
    pub cap_inh: String,
    pub cap_prm: String,
    pub cap_eff: String,
    pub cap_amb: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CheckReport {
    pub schema_version: u32,
    pub ok: bool,
    pub config_path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<ConfigSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attribution: Option<AttributionCheck>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
    pub warnings: Vec<String>,
    pub errors: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ServicesSummary {
    pub enabled: bool,
    pub units: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CycleSummary {
    pub reset_day: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub monthly_quota_gib: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub warn_percent: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ConfigSummary {
    pub data_dir: String,
    pub timezone: String,
    pub primary_interface: String,
    pub interfaces: Vec<String>,
    pub services: ServicesSummary,
    #[serde(rename = "billing", skip_serializing_if = "Option::is_none")]
    pub cycle: Option<CycleSummary>,
}

fn format_missing_interface_warning(name: &str, available: &[String]) -> String {
    if available.is_empty() {
        format!("interface '{name}' not found under /sys/class/net")
    } else {
        format!(
            "interface '{name}' not found under /sys/class/net (available: {})",
            available.join(", ")
        )
    }
}

pub(crate) fn missing_interface_warnings<'a>(
    probe: &dyn EnvProbe,
    interfaces: impl IntoIterator<Item = &'a str>,
) -> Vec<String> {
    let mut available_ifaces: Option<Vec<String>> = None;
    let mut warnings = Vec::new();
    for iface in interfaces {
        if !probe.interface_exists(iface) {
            let available = available_ifaces.get_or_insert_with(|| {
                let mut names = probe.available_interfaces();
                names.sort();
                names.dedup();
                names
            });
            warnings.push(format_missing_interface_warning(iface, available));
        }
    }
    warnings
}

pub(crate) fn format_relative_data_dir_warning(data_dir: &Path) -> String {
    match std::env::current_dir() {
        Ok(cwd) => {
            let resolved = cwd.join(data_dir);
            format!(
                "data_dir '{}' is a relative path (resolved to '{}'); netledger.service does not inherit your interactive shell's working directory",
                data_dir.display(),
                resolved.display()
            )
        }
        Err(err) => format!(
            "data_dir '{}' is a relative path (could not resolve current working directory: {err}); netledger.service does not inherit your interactive shell's working directory",
            data_dir.display()
        ),
    }
}

fn is_shell_safe_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || matches!(ch, '_' | '.' | '/' | ':' | '@' | '+' | ',' | '-')
}

pub(crate) fn shell_quote(arg: &str) -> String {
    if !arg.is_empty() && arg.chars().all(is_shell_safe_char) {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}

pub(crate) fn format_check_config_cmd(bin: &str, config_path: &Path) -> String {
    let quoted_bin = shell_quote(bin);
    if config_path == Path::new(DEFAULT_CONFIG_PATH) {
        format!("{quoted_bin} check-config")
    } else {
        let path_str = config_path.display().to_string();
        format!("{quoted_bin} check-config -c {}", shell_quote(&path_str))
    }
}

pub(crate) fn format_root_reverify_cmd(bin: &Path, config_path: &Path) -> String {
    let bin_str = bin.display().to_string();
    let check_cmd = format_check_config_cmd(&bin_str, config_path);
    format!("su -s /bin/sh netledger -c {}", shell_quote(&check_cmd))
}

pub(crate) fn format_install_data_dir_cmd(data_dir: &Path) -> String {
    let dir_str = data_dir.display().to_string();
    format!(
        "install -d -o netledger -g netledger -m 0755 {}",
        shell_quote(&dir_str)
    )
}

fn reverify_cmd_for_probe(probe: &dyn EnvProbe, config_path: &Path) -> String {
    let exe = probe
        .current_exe()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| PathBuf::from(DEFAULT_BINARY_PATH));
    format_root_reverify_cmd(&exe, config_path)
}

pub fn run_check(path: &Path, probe: &dyn EnvProbe) -> CheckReport {
    let config_path = path.display().to_string();
    let cfg = match Config::load(path) {
        Ok(cfg) => cfg,
        Err(err) => {
            let notes = match &err {
                ConfigError::Io {
                    path,
                    not_found: true,
                    ..
                } => vec![crate::init::missing_config_hint(path)],
                ConfigError::Io {
                    path,
                    permission_denied: true,
                    ..
                } => vec![crate::init::unreadable_config_hint(path)],
                _ => Vec::new(),
            };
            return CheckReport {
                schema_version: REPORT_SCHEMA_VERSION,
                ok: false,
                config_path,
                summary: None,
                attribution: None,
                notes,
                warnings: Vec::new(),
                errors: vec![err.to_string()],
            };
        }
    };

    let mut notes = Vec::new();
    let mut warnings = Vec::new();
    let mut errors = Vec::new();

    if let Err(err) = probe.proc_net_dev_readable() {
        errors.push(format!("/proc/net/dev is not readable: {err}"));
    }

    warnings.extend(missing_interface_warnings(
        probe,
        cfg.interfaces.iter().map(|iface| iface.name.as_str()),
    ));

    if cfg.general.data_dir.is_relative() {
        warnings.push(format_relative_data_dir_warning(&cfg.general.data_dir));
    } else if let Some(warning) = systemd_data_dir_sandbox_warning(&cfg.general.data_dir) {
        warnings.push(warning);
    }

    if probe.effective_uid() == Some(0) {
        let reverify_cmd = reverify_cmd_for_probe(probe, path);
        warnings.push(format!(
            "running as root (euid=0); data_dir write permissions were checked as root, not as netledger.service's User=netledger; re-verify with: {reverify_cmd}"
        ));
    }

    match probe.check_data_dir(&cfg.general.data_dir) {
        DataDirStatus::Writable => {}
        DataDirStatus::Creatable { parent } => {
            let install_cmd = format_install_data_dir_cmd(&cfg.general.data_dir);
            warnings.push(format!(
                "data_dir '{}' does not exist yet (nearest existing parent: '{}'); create it with: {install_cmd}",
                cfg.general.data_dir.display(),
                parent.display()
            ));
        }
        DataDirStatus::NotADirectory => errors.push(format!(
            "data_dir '{}' exists but is not a directory",
            cfg.general.data_dir.display()
        )),
        DataDirStatus::NotWritable {
            reason,
            permission_denied,
        } => {
            errors.push(format!(
                "data_dir '{}' is not writable: {reason}",
                cfg.general.data_dir.display()
            ));
            if permission_denied && matches!(probe.effective_uid(), Some(uid) if uid != 0) {
                let reverify_cmd = reverify_cmd_for_probe(probe, path);
                notes.push(format!(
                    "production data_dir is owned by netledger:netledger (0755); avoid relaxing directory permissions and re-verify as netledger.service's User=netledger with: {reverify_cmd}"
                ));
            }
        }
    }

    let cycle = if cfg.cycle.is_default() {
        None
    } else {
        Some(CycleSummary {
            reset_day: cfg.cycle.reset_day,
            monthly_quota_gib: cfg.cycle.monthly_quota_gib,
            warn_percent: cfg.cycle.warn_percent,
        })
    };
    let summary = ConfigSummary {
        data_dir: cfg.general.data_dir.display().to_string(),
        timezone: cfg.general.timezone.clone(),
        primary_interface: cfg.primary_interface().name.clone(),
        interfaces: cfg.interfaces.iter().map(|i| i.name.clone()).collect(),
        services: ServicesSummary {
            enabled: cfg.services.enabled,
            units: cfg.services.units.clone(),
        },
        cycle,
    };
    let (attribution, attribution_notes) = attribution_check(&cfg, probe, &mut warnings);
    notes.extend(attribution_notes);

    CheckReport {
        schema_version: REPORT_SCHEMA_VERSION,
        ok: errors.is_empty(),
        config_path,
        summary: Some(summary),
        attribution,
        notes,
        warnings,
        errors,
    }
}

const CAP_NET_ADMIN_BIT: u32 = 12;
const CAP_PERFMON_BIT: u32 = 38;
const CAP_BPF_BIT: u32 = 39;

fn normalize_lexical_absolute_path(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => normalized.push(component.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                if normalized.parent().is_some() {
                    normalized.pop();
                }
            }
            Component::Normal(segment) => normalized.push(segment),
        }
    }
    normalized
}

fn systemd_data_dir_sandbox_warning(data_dir: &Path) -> Option<String> {
    if !data_dir.is_absolute() {
        return None;
    }
    let normalized = normalize_lexical_absolute_path(data_dir);
    let default_dir = Path::new(DEFAULT_DATA_DIR);
    if normalized.starts_with(default_dir) {
        return None;
    }

    let path_display = normalized.display();
    if normalized.starts_with("/home") || normalized.starts_with("/root") {
        Some(format!(
            "data_dir '{path_display}' is outside netledger.service's default StateDirectory ({DEFAULT_DATA_DIR}); ProtectSystem=strict only allows writes to {DEFAULT_DATA_DIR} by default, and ProtectHome=yes hides host home directories (/home, /root) — add a drop-in via `systemctl edit netledger.service` with `ReadWritePaths={path_display}` (and override ProtectHome=no or move data_dir outside /home and /root)"
        ))
    } else if normalized.starts_with("/tmp") || normalized.starts_with("/var/tmp") {
        Some(format!(
            "data_dir '{path_display}' is outside netledger.service's default StateDirectory ({DEFAULT_DATA_DIR}); ProtectSystem=strict only allows writes to {DEFAULT_DATA_DIR} by default, and PrivateTmp=yes mounts an isolated temporary directory so data cannot be shared with the host or persisted — add a drop-in via `systemctl edit netledger.service` with `ReadWritePaths={path_display}` (and move data_dir to a persistent path or override PrivateTmp=no)"
        ))
    } else {
        Some(format!(
            "data_dir '{path_display}' is outside netledger.service's default StateDirectory ({DEFAULT_DATA_DIR}); ProtectSystem=strict only allows writes to {DEFAULT_DATA_DIR} by default — add a drop-in via `systemctl edit netledger.service` with `ReadWritePaths={path_display}`"
        ))
    }
}

const REQUIRED_CAPABILITIES: [(&str, u32); 3] = [
    ("CAP_BPF", CAP_BPF_BIT),
    ("CAP_PERFMON", CAP_PERFMON_BIT),
    ("CAP_NET_ADMIN", CAP_NET_ADMIN_BIT),
];

/// Decodes a 64-bit hexadecimal Linux capability mask from `/proc/self/status`
/// into presence booleans for the capabilities required by `netledger.service`.
fn decode_required_capabilities(mask_hex: &str) -> Option<[(&'static str, bool); 3]> {
    let bits = u64::from_str_radix(mask_hex.trim(), 16).ok()?;
    Some(REQUIRED_CAPABILITIES.map(|(name, bit)| (name, (bits & (1u64 << bit)) != 0)))
}

fn format_required_capabilities(mask_hex: &str) -> String {
    match decode_required_capabilities(mask_hex) {
        Some(caps) => {
            let decoded: Vec<String> = caps
                .into_iter()
                .map(|(name, present)| {
                    let state = if present { "present" } else { "missing" };
                    format!("{name}={state}")
                })
                .collect();
            format!("{} (CapEff={})", decoded.join(", "), mask_hex.trim())
        }
        None => {
            "unreadable (CAP_BPF=unknown, CAP_PERFMON=unknown, CAP_NET_ADMIN=unknown)".to_string()
        }
    }
}

fn explain_unprivileged_bpf_disabled(value: Option<&str>) -> String {
    match value {
        Some("0") => {
            "unprivileged_bpf_disabled=0 (unprivileged BPF allowed; netledger.service uses CAP_BPF)"
                .to_string()
        }
        Some("1") => {
            "unprivileged_bpf_disabled=1 (unprivileged BPF disabled until reboot; OK for netledger.service with CAP_BPF)"
                .to_string()
        }
        Some("2") => {
            "unprivileged_bpf_disabled=2 (unprivileged BPF disabled; OK for netledger.service with CAP_BPF)"
                .to_string()
        }
        Some(other) => format!(
            "unprivileged_bpf_disabled={other} (unrecognized sysctl value; netledger.service uses CAP_BPF)"
        ),
        None => {
            "unprivileged_bpf_disabled=unreadable (could not read /proc/sys/kernel/unprivileged_bpf_disabled)"
                .to_string()
        }
    }
}

fn explain_bpf_jit_enable(value: Option<&str>) -> String {
    match value {
        Some("0") => {
            "bpf_jit_enable=0 (BPF JIT disabled; programs run in the kernel interpreter with higher overhead)"
                .to_string()
        }
        Some("1") => {
            "bpf_jit_enable=1 (BPF JIT enabled; recommended for low packet-accounting overhead)"
                .to_string()
        }
        Some("2") => {
            "bpf_jit_enable=2 (BPF JIT enabled with kernel debug output)".to_string()
        }
        Some(other) => format!("bpf_jit_enable={other} (unrecognized sysctl value)"),
        None => {
            "bpf_jit_enable=unreadable (could not read /proc/sys/net/core/bpf_jit_enable)"
                .to_string()
        }
    }
}

fn explain_btf(present: bool) -> String {
    if present {
        "btf=present (kernel exposes /sys/kernel/btf/vmlinux)".to_string()
    } else {
        "btf=absent (/sys/kernel/btf/vmlinux not found; not required by netledger's fixed-ABI eBPF programs)"
            .to_string()
    }
}

const EBPF_BINARY_WARNING: &str = "services.enabled is true, but this binary was built without the ebpf feature; collect will enter degraded and keep sampling configured interfaces";

fn attribution_check(
    cfg: &Config,
    probe: &dyn EnvProbe,
    warnings: &mut Vec<String>,
) -> (Option<AttributionCheck>, Vec<String>) {
    if !cfg.services.enabled {
        return (None, Vec::new());
    }
    if !cfg!(feature = "ebpf") {
        warnings.push(EBPF_BINARY_WARNING.to_string());
    }
    if cfg.services.units.is_empty() {
        warnings.push(
            "services.enabled is true, but services.units is empty; no systemd services will be attributed"
                .to_string(),
        );
    }
    let primary = cfg.primary_interface().name.as_str();
    let facts = probe.attribution_facts(primary);
    if facts.kernel_release == "unreadable" || facts.kernel_release.is_empty() {
        warnings.push("kernel release is not readable".to_string());
    } else if !facts.kernel_ok {
        warnings.push(format!("kernel {} is below 5.10", facts.kernel_release));
    }
    if !facts.cgroup_v2 {
        warnings.push("cgroup v2 unified hierarchy is not mounted".to_string());
    }
    if facts.ifindex.is_none() {
        warnings.push(format!(
            "primary interface '{primary}' was not found or has no valid interface index; check the configured interface name and link state"
        ));
    }
    if facts.cgroup_v2 && !cfg.services.units.is_empty() {
        if let Some(tree) = probe.cgroup_tree() {
            let unit_refs: Vec<&str> = cfg.services.units.iter().map(String::as_str).collect();
            match cgroup::resolve_units(tree, &unit_refs) {
                Ok(resolution) => {
                    let search_limited: BTreeSet<&str> = resolution
                        .search_limited
                        .iter()
                        .map(String::as_str)
                        .collect();
                    for (unit, found) in cfg.services.units.iter().zip(resolution.resolved) {
                        if found.is_some() {
                            continue;
                        }
                        if search_limited.contains(unit.as_str()) {
                            warnings.push(format!(
                                "service unit '{unit}' could not be resolved under {CGROUP_MOUNT} (cgroup search reached the {} directory limit); the unit may be stopped, not yet started, or socket-activated under another unit name (for example, ssh.socket)",
                                cgroup::MAX_RESOLVE_NODES
                            ));
                        } else {
                            warnings.push(format!(
                                "service unit '{unit}' not found under {CGROUP_MOUNT}; the unit may be stopped, not yet started, or socket-activated under another unit name (for example, ssh.socket)"
                            ));
                        }
                    }
                }
                Err(err) => {
                    warnings.push(format!(
                        "failed to probe services.units under {CGROUP_MOUNT}: {err}"
                    ));
                }
            }
        }
    }
    let notes = vec![
        explain_unprivileged_bpf_disabled(facts.unprivileged_bpf_disabled.as_deref()),
        explain_bpf_jit_enable(facts.bpf_jit_enable.as_deref()),
        explain_btf(facts.btf_present),
    ];
    let attribution = AttributionCheck {
        kernel_release: facts.kernel_release,
        kernel_ok: facts.kernel_ok,
        cgroup_v2: facts.cgroup_v2,
        primary_interface: primary.to_string(),
        ifindex: facts.ifindex,
        cap_inh: facts.cap_inh,
        cap_prm: facts.cap_prm,
        cap_eff: facts.cap_eff,
        cap_amb: facts.cap_amb,
    };
    (Some(attribution), notes)
}

impl CheckReport {
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(out, "config: {}", self.config_path);
        if let Some(summary) = &self.summary {
            let _ = writeln!(out, "data_dir: {}", summary.data_dir);
            let _ = writeln!(out, "timezone: {}", summary.timezone);
            let formatted_ifaces: Vec<String> = summary
                .interfaces
                .iter()
                .map(|name| {
                    if name == &summary.primary_interface {
                        format!("{name} (primary)")
                    } else {
                        name.clone()
                    }
                })
                .collect();
            let _ = writeln!(out, "interfaces: {}", formatted_ifaces.join(", "));
            let services_line = if summary.services.enabled {
                if summary.services.units.is_empty() {
                    "enabled (none)".to_string()
                } else {
                    format!("enabled ({})", summary.services.units.join(", "))
                }
            } else if summary.services.units.is_empty() {
                "disabled".to_string()
            } else {
                format!("disabled ({})", summary.services.units.join(", "))
            };
            let _ = writeln!(out, "services: {services_line}");
            if let Some(cycle) = &summary.cycle {
                match (cycle.monthly_quota_gib, cycle.warn_percent) {
                    (Some(quota_gib), Some(warn_percent)) => {
                        let _ = writeln!(
                            out,
                            "billing: reset_day={}, monthly_quota={quota_gib} GiB, warn_percent={warn_percent}%",
                            cycle.reset_day
                        );
                    }
                    _ => {
                        let _ = writeln!(
                            out,
                            "billing: reset_day={}, monthly_quota=none",
                            cycle.reset_day
                        );
                    }
                }
            }
        }
        if let Some(attr) = &self.attribution {
            let cgroup = if attr.cgroup_v2 {
                "unified v2"
            } else {
                "not a unified v2 hierarchy"
            };
            let kernel_line =
                if attr.kernel_release.is_empty() || attr.kernel_release == "unreadable" {
                    "kernel: unreadable".to_string()
                } else {
                    let kernel_state = if attr.kernel_ok {
                        ">= 5.10"
                    } else {
                        "below 5.10"
                    };
                    format!("kernel: {} ({kernel_state})", attr.kernel_release)
                };
            let _ = writeln!(out, "attribution:");
            let _ = writeln!(out, "  {kernel_line}");
            let _ = writeln!(out, "  cgroup: {cgroup}");
            match attr.ifindex {
                Some(index) => {
                    let _ = writeln!(out, "  primary ifindex: {}={index}", attr.primary_interface);
                }
                None => {
                    let _ = writeln!(
                        out,
                        "  primary ifindex: {} unreadable",
                        attr.primary_interface
                    );
                }
            }
            let _ = writeln!(
                out,
                "  capabilities: {}",
                format_required_capabilities(&attr.cap_eff)
            );
            let _ = writeln!(
                out,
                "  capability hint: this command does not call bpf(2) and runs unprivileged; netledger.service requires CAP_BPF, CAP_PERFMON, and CAP_NET_ADMIN"
            );
        }
        if !self.notes.is_empty() {
            let _ = writeln!(out, "notes:");
            for note in &self.notes {
                let _ = writeln!(out, "  - {note}");
            }
        }
        if !self.warnings.is_empty() {
            let _ = writeln!(out, "warnings:");
            for warning in &self.warnings {
                let _ = writeln!(out, "  - {warning}");
            }
        }
        if !self.errors.is_empty() {
            let _ = writeln!(out, "errors:");
            for error in &self.errors {
                let _ = writeln!(out, "  - {error}");
            }
        }
        let status = if !self.ok {
            "ERROR"
        } else if !self.warnings.is_empty() {
            "OK (with warnings)"
        } else {
            "OK"
        };
        let _ = writeln!(out, "status: {status}");
        out
    }

    pub fn render_json(&self) -> String {
        serde_json::to_string_pretty(self).expect("CheckReport serialization never fails")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::temp_dir;
    use std::collections::HashSet;

    struct MockProbe {
        proc_ok: Result<(), String>,
        existing_ifaces: HashSet<String>,
        data_dir_status: DataDirStatus,
    }

    impl EnvProbe for MockProbe {
        fn proc_net_dev_readable(&self) -> Result<(), String> {
            self.proc_ok.clone()
        }

        fn interface_exists(&self, name: &str) -> bool {
            self.existing_ifaces.contains(name)
        }

        fn check_data_dir(&self, _path: &Path) -> DataDirStatus {
            self.data_dir_status.clone()
        }
    }

    fn write_temp_config(name: &str, content: &str) -> PathBuf {
        let mut path = temp_dir(&format!("test-{name}")).into_os_string();
        path.push(".toml");
        let path = PathBuf::from(path);
        fs::write(&path, content).unwrap();
        path
    }

    #[test]
    fn reports_ok_when_config_and_env_are_healthy() {
        let path = write_temp_config(
            "ok",
            r#"
            [general]
            data_dir = "/var/lib/netledger"
            timezone = "Asia/Shanghai"

            [[interfaces]]
            name = "eth0"
            "#,
        );
        let probe = MockProbe {
            proc_ok: Ok(()),
            existing_ifaces: HashSet::from(["eth0".to_string()]),
            data_dir_status: DataDirStatus::Writable,
        };

        let report = run_check(&path, &probe);
        let _ = fs::remove_file(&path);

        assert!(report.ok);
        assert!(report.warnings.is_empty());
        assert!(report.errors.is_empty());
        let text = report.render_text();
        assert!(text.contains("timezone: Asia/Shanghai"));
        assert!(text.contains("interfaces: eth0 (primary)"));
        assert!(text.contains("status: OK\n"));

        let parsed: serde_json::Value = serde_json::from_str(&report.render_json()).unwrap();
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["summary"]["timezone"], "Asia/Shanghai");
        assert_eq!(parsed["summary"]["primary_interface"], "eth0");
        assert!(parsed.get("attribution").is_none());
        assert!(parsed.get("notes").is_none());
        assert!(!text.contains("attribution:"));
    }

    #[test]
    fn reports_warnings_for_missing_interface_and_creatable_dir() {
        let path = write_temp_config(
            "warn",
            r#"
            [[interfaces]]
            name = "eth0"
            "#,
        );
        let probe = MockProbe {
            proc_ok: Ok(()),
            existing_ifaces: HashSet::new(),
            data_dir_status: DataDirStatus::Creatable {
                parent: PathBuf::from("/var/lib"),
            },
        };

        let report = run_check(&path, &probe);
        let _ = fs::remove_file(&path);

        assert!(report.ok);
        assert_eq!(report.warnings.len(), 2);
        assert!(report.errors.is_empty());
        let text = report.render_text();
        assert!(text.contains("status: OK (with warnings)"));
        assert!(text.contains("not found under /sys/class/net"));
        assert!(
            text.contains("install -d -o netledger -g netledger -m 0755 /var/lib/netledger"),
            "{text}"
        );
        let json: serde_json::Value = serde_json::from_str(&report.render_json()).unwrap();
        assert_eq!(json["schema_version"], 1);
        let json_warnings = json["warnings"].as_array().unwrap();
        assert!(json_warnings.iter().any(|w| {
            w.as_str().is_some_and(|s| {
                s.contains("install -d -o netledger -g netledger -m 0755 /var/lib/netledger")
            })
        }));
    }

    #[test]
    fn reports_errors_for_unreadable_proc_and_bad_data_dir() {
        let path = write_temp_config(
            "env-err",
            r#"
            [[interfaces]]
            name = "eth0"
            "#,
        );
        let probe = MockProbe {
            proc_ok: Err("permission denied".to_string()),
            existing_ifaces: HashSet::from(["eth0".to_string()]),
            data_dir_status: DataDirStatus::NotADirectory,
        };

        let report = run_check(&path, &probe);
        let _ = fs::remove_file(&path);

        assert!(!report.ok);
        assert_eq!(report.errors.len(), 2);
        assert!(report.render_text().contains("status: ERROR"));
    }

    #[test]
    fn reports_error_for_missing_config_file() {
        let probe = MockProbe {
            proc_ok: Ok(()),
            existing_ifaces: HashSet::new(),
            data_dir_status: DataDirStatus::Writable,
        };
        let report = run_check(Path::new("/nonexistent/netledger/config.toml"), &probe);
        assert!(!report.ok);
        assert!(report.summary.is_none());
        assert_eq!(report.errors.len(), 1);
        assert_eq!(report.notes.len(), 1, "{:?}", report.notes);
        assert!(
            report.notes[0]
                .contains("netledger init --write -c /nonexistent/netledger/config.toml"),
            "{}",
            report.notes[0]
        );
        assert!(report.notes[0].contains("-c <PATH>"), "{}", report.notes[0]);
        let text = report.render_text();
        assert!(text.contains("notes:\n"), "{text}");
        let json: serde_json::Value = serde_json::from_str(&report.render_json()).unwrap();
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["ok"], false);
        assert_eq!(json["notes"].as_array().unwrap().len(), 1);

        // Non-NotFound I/O error (e.g. reading a directory) keeps notes empty.
        let dir = temp_dir("check-dir-err");
        fs::create_dir_all(&dir).unwrap();
        let dir_report = run_check(&dir, &probe);
        assert!(!dir_report.ok);
        assert!(dir_report.notes.is_empty(), "{:?}", dir_report.notes);
        let dir_json: serde_json::Value = serde_json::from_str(&dir_report.render_json()).unwrap();
        assert!(dir_json.get("notes").is_none(), "{dir_json}");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn probes_real_temp_directory_statuses() {
        let base = temp_dir("probe");
        fs::create_dir_all(&base).unwrap();
        assert_eq!(probe_data_dir(&base), DataDirStatus::Writable);

        let nested = base.join("nested").join("ledger");
        assert_eq!(
            probe_data_dir(&nested),
            DataDirStatus::Creatable {
                parent: base.clone()
            }
        );

        let file_path = base.join("not-a-dir");
        fs::write(&file_path, b"x").unwrap();
        assert_eq!(probe_data_dir(&file_path), DataDirStatus::NotADirectory);

        let dangling = base.join("dangling-link");
        std::os::unix::fs::symlink(base.join("missing-target"), &dangling).unwrap();
        assert!(matches!(
            probe_data_dir(&dangling),
            DataDirStatus::NotWritable {
                reason,
                permission_denied: false,
            } if reason.contains("dangling symlink")
        ));
        assert!(matches!(
            probe_data_dir(&dangling.join("child")),
            DataDirStatus::NotWritable {
                reason,
                permission_denied: false,
            } if reason.contains("dangling symlink")
        ));
        assert!(matches!(
            probe_data_dir(&file_path.join("child")),
            DataDirStatus::NotWritable {
                reason,
                permission_denied: false,
            } if reason.to_ascii_lowercase().contains("not a directory")
        ));

        if LinuxEnvProbe.effective_uid() != Some(0) {
            use std::os::unix::fs::PermissionsExt;

            let ro_dir = base.join("ro-dir");
            fs::create_dir_all(&ro_dir).unwrap();
            fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o555)).unwrap();
            let ro_status = probe_data_dir(&ro_dir);
            let ro_child_status = probe_data_dir(&ro_dir.join("child"));
            let _ = fs::set_permissions(&ro_dir, fs::Permissions::from_mode(0o755));

            assert!(
                matches!(
                    ro_status,
                    DataDirStatus::NotWritable {
                        permission_denied: true,
                        ..
                    }
                ),
                "{ro_status:?}"
            );
            assert!(
                matches!(
                    ro_child_status,
                    DataDirStatus::NotWritable {
                        permission_denied: true,
                        ..
                    }
                ),
                "{ro_child_status:?}"
            );
        }

        let relative_missing = PathBuf::from(temp_dir("nonexistent-rel").file_name().unwrap());
        assert_eq!(
            probe_data_dir(&relative_missing),
            DataDirStatus::Creatable {
                parent: std::env::current_dir().unwrap(),
            }
        );

        let _ = fs::remove_dir_all(&base);
    }

    struct AttributedProbe {
        facts: AttributionFacts,
    }

    impl EnvProbe for AttributedProbe {
        fn proc_net_dev_readable(&self) -> Result<(), String> {
            Ok(())
        }
        fn interface_exists(&self, _name: &str) -> bool {
            true
        }
        fn check_data_dir(&self, _path: &Path) -> DataDirStatus {
            DataDirStatus::Writable
        }
        fn attribution_facts(&self, _primary_interface: &str) -> AttributionFacts {
            self.facts.clone()
        }
    }

    fn enabled_config(data_dir: &str) -> String {
        format!(
            r#"
            [general]
            data_dir = "{data_dir}"
            timezone = "UTC"

            [[interfaces]]
            name = "eth0"
            primary = true

            [services]
            enabled = true
            units = ["edge-proxy.service", "app.service"]
            "#
        )
    }

    #[test]
    fn parses_capability_bits_from_proc_status() {
        let text = "\
Name:\tnetledger\n\
CapInh:\t0000000000000000\n\
CapPrm:\t0000000000000000\n\
CapEff:\t0000000000001000\n\
CapBnd:\t000001ffffffffff\n\
CapAmb:\t0000000000000000\n";
        let (inh, prm, eff, amb) = parse_proc_status_caps(text).unwrap();
        assert_eq!(inh, "0000000000000000");
        assert_eq!(prm, "0000000000000000");
        assert_eq!(eff, "0000000000001000");
        assert_eq!(amb, "0000000000000000");
        assert!(parse_proc_status_caps("CapEff:\t1\n").is_none());
    }

    #[test]
    fn check_config_records_attribution_notes_without_loading_bpf() {
        let path = write_temp_config("attr-ok", &enabled_config("/var/lib/netledger"));
        let probe = AttributedProbe {
            facts: AttributionFacts {
                kernel_release: "6.8.0".to_string(),
                kernel_ok: true,
                cgroup_v2: true,
                ifindex: Some(2),
                cap_inh: "0000000000000000".to_string(),
                cap_prm: "0000000000000000".to_string(),
                cap_eff: "0000000000000000".to_string(),
                cap_amb: "0000000000000000".to_string(),
                unprivileged_bpf_disabled: Some("2".to_string()),
                bpf_jit_enable: Some("1".to_string()),
                btf_present: true,
            },
        };
        let report = run_check(&path, &probe);
        let _ = fs::remove_file(&path);

        assert!(report.ok);
        assert!(report.errors.is_empty());
        let text = report.render_text();
        if cfg!(feature = "ebpf") {
            assert!(report.warnings.is_empty());
            assert!(text.contains("status: OK\n"));
        } else {
            assert_eq!(report.warnings, vec![EBPF_BINARY_WARNING.to_string()]);
            assert!(text.contains(EBPF_BINARY_WARNING));
            assert!(text.contains("status: OK (with warnings)"));
        }
        assert!(text.contains("kernel: 6.8.0 (>= 5.10)"));
        assert!(text.contains("cgroup: unified v2"));
        assert!(text.contains("primary ifindex: eth0=2"));
        assert!(text.contains("CAP_BPF=missing, CAP_PERFMON=missing, CAP_NET_ADMIN=missing"));
        assert!(text.contains("CapEff=0000000000000000"));
        assert!(text.contains("capability hint: this command does not call bpf(2)"));
        assert!(text.contains("runs unprivileged"));
        assert!(text.contains("unprivileged_bpf_disabled=2 (unprivileged BPF disabled"));
        assert!(text.contains("bpf_jit_enable=1 (BPF JIT enabled"));
        assert!(text.contains("btf=present (kernel exposes /sys/kernel/btf/vmlinux)"));
        let parsed: serde_json::Value = serde_json::from_str(&report.render_json()).unwrap();
        assert_eq!(parsed["attribution"]["kernel_ok"], true);
        assert_eq!(parsed["attribution"]["ifindex"], 2);
        assert_eq!(parsed["attribution"]["cap_inh"], "0000000000000000");
        assert_eq!(parsed["attribution"]["cap_prm"], "0000000000000000");
        assert_eq!(parsed["attribution"]["cap_eff"], "0000000000000000");
        assert_eq!(parsed["attribution"]["cap_amb"], "0000000000000000");
        assert!(
            parsed["notes"][0]
                .as_str()
                .unwrap()
                .starts_with("unprivileged_bpf_disabled=2 (")
        );
        assert!(
            parsed["notes"][1]
                .as_str()
                .unwrap()
                .starts_with("bpf_jit_enable=1 (")
        );
        assert!(
            parsed["notes"][2]
                .as_str()
                .unwrap()
                .starts_with("btf=present (")
        );
        if cfg!(feature = "ebpf") {
            assert!(parsed["warnings"].as_array().unwrap().is_empty());
        } else {
            assert_eq!(parsed["warnings"][0], EBPF_BINARY_WARNING);
        }
    }

    #[test]
    fn check_config_warns_when_attribution_prerequisites_are_missing() {
        let path = write_temp_config("attr-warn", &enabled_config("/var/lib/netledger"));
        let probe = AttributedProbe {
            facts: AttributionFacts {
                kernel_release: "4.19.0".to_string(),
                kernel_ok: false,
                cgroup_v2: false,
                ifindex: None,
                cap_inh: "unreadable".to_string(),
                cap_prm: "unreadable".to_string(),
                cap_eff: "unreadable".to_string(),
                cap_amb: "unreadable".to_string(),
                unprivileged_bpf_disabled: None,
                bpf_jit_enable: None,
                btf_present: false,
            },
        };
        let report = run_check(&path, &probe);
        let _ = fs::remove_file(&path);

        assert!(report.ok, "probe gaps are warnings, not config errors");
        assert!(report.errors.is_empty());
        let mut expected = vec![
            "kernel 4.19.0 is below 5.10".to_string(),
            "cgroup v2 unified hierarchy is not mounted".to_string(),
            "primary interface 'eth0' was not found or has no valid interface index; check the configured interface name and link state".to_string(),
        ];
        if !cfg!(feature = "ebpf") {
            expected.insert(0, EBPF_BINARY_WARNING.to_string());
        }
        assert_eq!(report.warnings, expected);
        let text = report.render_text();
        assert!(text.contains("kernel 4.19.0 is below 5.10"));
        assert!(text.contains("cgroup v2 unified hierarchy is not mounted"));
        assert!(text.contains("primary interface 'eth0' was not found or has no valid interface index; check the configured interface name and link state"));
        assert!(text.contains(
            "capabilities: unreadable (CAP_BPF=unknown, CAP_PERFMON=unknown, CAP_NET_ADMIN=unknown)"
        ));
        assert!(text.contains("status: OK (with warnings)"));
        assert!(text.contains("unprivileged_bpf_disabled=unreadable ("));
        assert!(text.contains("btf=absent ("));
        assert!(text.contains("primary ifindex: eth0 unreadable"));
        assert!(text.contains("kernel: 4.19.0 (below 5.10)"));
    }

    #[test]
    fn unreadable_kernel_is_not_labeled_below_5_10() {
        let path = write_temp_config("attr-kernel", &enabled_config("/var/lib/netledger"));
        let report = run_check(
            &path,
            &AttributedProbe {
                facts: AttributionFacts::unprobed(),
            },
        );
        let _ = fs::remove_file(&path);
        let text = report.render_text();
        assert!(text.contains("\n  kernel: unreadable\n"));
        assert!(!text.contains("kernel: unreadable (below 5.10)"));
    }

    #[test]
    fn host_attribution_probe_reads_proc_and_does_not_panic() {
        let facts = read_host_attribution("lo");
        assert!(!facts.kernel_release.is_empty());
        assert!(!facts.cap_eff.is_empty());
        let path = write_temp_config("attr-host", &enabled_config("/tmp/netledger-check-host"));
        let report = run_check(&path, &LinuxEnvProbe);
        let _ = fs::remove_file(&path);
        assert!(report.errors.iter().all(|err| !err.contains("bpf")));
        assert!(report.attribution.is_some());
        let notes = report.notes.join("\n");
        assert!(notes.contains("unprivileged_bpf_disabled="));
        assert!(notes.contains("bpf_jit_enable="));
        assert!(notes.contains("btf="));
        assert!(report.render_text().contains("does not call bpf(2)"));
    }

    #[test]
    fn decodes_required_capability_masks_and_explains_sysctl_values() {
        assert_eq!(
            decode_required_capabilities("0000000000000000"),
            Some([
                ("CAP_BPF", false),
                ("CAP_PERFMON", false),
                ("CAP_NET_ADMIN", false),
            ])
        );
        // CAP_NET_ADMIN (12) only: 1 << 12 = 0x1000
        assert_eq!(
            decode_required_capabilities("0000000000001000"),
            Some([
                ("CAP_BPF", false),
                ("CAP_PERFMON", false),
                ("CAP_NET_ADMIN", true),
            ])
        );
        // CAP_BPF (39) | CAP_PERFMON (38) | CAP_NET_ADMIN (12) = 0x000000c000001000
        assert_eq!(
            decode_required_capabilities("000000c000001000"),
            Some([
                ("CAP_BPF", true),
                ("CAP_PERFMON", true),
                ("CAP_NET_ADMIN", true),
            ])
        );
        assert!(decode_required_capabilities("unreadable").is_none());
        assert!(decode_required_capabilities("").is_none());

        assert_eq!(
            format_required_capabilities("000000c000001000"),
            "CAP_BPF=present, CAP_PERFMON=present, CAP_NET_ADMIN=present (CapEff=000000c000001000)"
        );
        assert_eq!(
            format_required_capabilities("0000008000000000"),
            "CAP_BPF=present, CAP_PERFMON=missing, CAP_NET_ADMIN=missing (CapEff=0000008000000000)"
        );
        assert_eq!(
            format_required_capabilities("unreadable"),
            "unreadable (CAP_BPF=unknown, CAP_PERFMON=unknown, CAP_NET_ADMIN=unknown)"
        );

        assert!(explain_unprivileged_bpf_disabled(Some("0")).contains("unprivileged BPF allowed"));
        assert!(
            explain_unprivileged_bpf_disabled(Some("1"))
                .contains("unprivileged BPF disabled until reboot")
        );
        assert!(explain_unprivileged_bpf_disabled(Some("2")).contains("unprivileged BPF disabled"));
        assert!(explain_unprivileged_bpf_disabled(Some("9")).contains("unrecognized sysctl value"));
        assert!(
            explain_unprivileged_bpf_disabled(None)
                .starts_with("unprivileged_bpf_disabled=unreadable (")
        );

        assert!(explain_bpf_jit_enable(Some("0")).contains("BPF JIT disabled"));
        assert!(explain_bpf_jit_enable(Some("1")).contains("BPF JIT enabled"));
        assert!(explain_bpf_jit_enable(Some("2")).contains("kernel debug output"));
        assert!(explain_bpf_jit_enable(Some("7")).contains("unrecognized sysctl value"));
        assert!(explain_bpf_jit_enable(None).starts_with("bpf_jit_enable=unreadable ("));

        assert!(explain_btf(true).starts_with("btf=present ("));
        assert!(explain_btf(false).starts_with("btf=absent ("));
    }

    #[test]
    fn reports_error_when_services_units_exceeds_limit() {
        let units = (0..=crate::cgroup::MAX_UNITS)
            .map(|i| format!("\"u{i}.service\""))
            .collect::<Vec<_>>()
            .join(", ");
        let path = write_temp_config(
            "too-many-units",
            &format!(
                r#"
                [general]
                data_dir = "/var/lib/netledger"
                timezone = "UTC"

                [[interfaces]]
                name = "eth0"

                [services]
                enabled = true
                units = [{units}]
                "#
            ),
        );
        let probe = MockProbe {
            proc_ok: Ok(()),
            existing_ifaces: HashSet::from(["eth0".to_string()]),
            data_dir_status: DataDirStatus::Writable,
        };
        let report = run_check(&path, &probe);
        let _ = fs::remove_file(&path);
        assert!(!report.ok);
        assert!(report.errors.iter().any(|err| err.contains("32")));
    }

    struct CgroupMockProbe {
        facts: AttributionFacts,
        tree: crate::cgroup::MemoryCgroupTree,
    }

    impl EnvProbe for CgroupMockProbe {
        fn proc_net_dev_readable(&self) -> Result<(), String> {
            Ok(())
        }
        fn interface_exists(&self, _name: &str) -> bool {
            true
        }
        fn check_data_dir(&self, _path: &Path) -> DataDirStatus {
            DataDirStatus::Writable
        }
        fn attribution_facts(&self, _primary_interface: &str) -> AttributionFacts {
            self.facts.clone()
        }
        fn cgroup_tree(&self) -> Option<&dyn CgroupTree> {
            Some(&self.tree)
        }
    }

    fn healthy_attribution_facts() -> AttributionFacts {
        AttributionFacts {
            kernel_release: "6.8.0".to_string(),
            kernel_ok: true,
            cgroup_v2: true,
            ifindex: Some(2),
            cap_inh: "0000000000000000".to_string(),
            cap_prm: "0000000000000000".to_string(),
            cap_eff: "0000000000000000".to_string(),
            cap_amb: "0000000000000000".to_string(),
            unprivileged_bpf_disabled: Some("2".to_string()),
            bpf_jit_enable: Some("1".to_string()),
            btf_present: true,
        }
    }

    #[test]
    fn warns_when_services_enabled_with_empty_units() {
        let path = write_temp_config(
            "empty-units",
            r#"
            [general]
            data_dir = "/var/lib/netledger"
            timezone = "UTC"

            [[interfaces]]
            name = "eth0"

            [services]
            enabled = true
            units = []
            "#,
        );
        let probe = CgroupMockProbe {
            facts: healthy_attribution_facts(),
            tree: crate::cgroup::MemoryCgroupTree::default(),
        };
        let report = run_check(&path, &probe);
        let _ = fs::remove_file(&path);

        assert!(report.ok);
        assert!(report.errors.is_empty());
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("services.units is empty"))
        );
        let text = report.render_text();
        assert!(text.contains("services: enabled (none)\n"));
        assert!(text.contains("status: OK (with warnings)\n"));

        let parsed: serde_json::Value = serde_json::from_str(&report.render_json()).unwrap();
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["summary"]["services"]["enabled"], true);
        assert_eq!(
            parsed["summary"]["services"]["units"],
            serde_json::json!([])
        );
    }

    #[test]
    fn probes_configured_service_units_under_cgroup_tree_and_skips_user_slice() {
        let path = write_temp_config(
            "cgroup-units",
            r#"
            [general]
            data_dir = "/var/lib/netledger"
            timezone = "UTC"

            [[interfaces]]
            name = "eth0"

            [services]
            enabled = true
            units = ["edge-proxy.service", "ssh.service", "user-only.service"]
            "#,
        );
        let mut tree = crate::cgroup::MemoryCgroupTree::default();
        tree.insert("system.slice/edge-proxy.service", 10).unwrap();
        tree.insert("user.slice/user-only.service", 20).unwrap();
        let probe = CgroupMockProbe {
            facts: healthy_attribution_facts(),
            tree,
        };
        let report = run_check(&path, &probe);
        let _ = fs::remove_file(&path);

        assert!(report.ok);
        assert!(report.errors.is_empty());
        assert!(
            !report
                .warnings
                .iter()
                .any(|w| w.contains("edge-proxy.service"))
        );
        let ssh_warn = report
            .warnings
            .iter()
            .find(|w| w.contains("ssh.service"))
            .expect("missing ssh.service should warn");
        assert!(ssh_warn.contains("/sys/fs/cgroup"));
        assert!(ssh_warn.contains("stopped"));
        assert!(ssh_warn.contains("ssh.socket"));
        assert!(
            report
                .warnings
                .iter()
                .any(|w| w.contains("user-only.service") && w.contains("/sys/fs/cgroup")),
            "user.slice must be skipped during unit resolution"
        );

        let text = report.render_text();
        assert!(
            text.contains(
                "services: enabled (edge-proxy.service, ssh.service, user-only.service)\n"
            )
        );
        assert!(text.contains("status: OK (with warnings)\n"));

        let parsed: serde_json::Value = serde_json::from_str(&report.render_json()).unwrap();
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["summary"]["services"]["enabled"], true);
        assert_eq!(
            parsed["summary"]["services"]["units"],
            serde_json::json!(["edge-proxy.service", "ssh.service", "user-only.service"])
        );
    }

    #[test]
    fn warns_when_cgroup_unit_probe_hits_search_limit() {
        let path = write_temp_config(
            "cgroup-limit",
            r#"
            [general]
            data_dir = "/var/lib/netledger"
            timezone = "UTC"

            [[interfaces]]
            name = "eth0"

            [services]
            enabled = true
            units = ["missing.service"]
            "#,
        );
        let mut tree = crate::cgroup::MemoryCgroupTree::default();
        for idx in 0..=crate::cgroup::MAX_RESOLVE_NODES {
            tree.insert(&format!("other.slice/dir-{idx:04}"), (idx as u64) + 1)
                .unwrap();
        }
        let probe = CgroupMockProbe {
            facts: healthy_attribution_facts(),
            tree,
        };
        let report = run_check(&path, &probe);
        let _ = fs::remove_file(&path);

        assert!(report.ok);
        assert!(report.errors.is_empty());
        let warn = report
            .warnings
            .iter()
            .find(|w| w.contains("missing.service"))
            .expect("search-limited unit should warn");
        assert!(warn.contains("/sys/fs/cgroup"));
        assert!(warn.contains(&crate::cgroup::MAX_RESOLVE_NODES.to_string()));
        assert!(warn.contains("socket-activated"));
    }

    #[test]
    fn warns_on_relative_data_dir_with_resolved_absolute_path() {
        let path = write_temp_config(
            "rel-data-dir",
            r#"
            [general]
            data_dir = "rel-data"
            timezone = "UTC"

            [[interfaces]]
            name = "eth0"
            "#,
        );
        let probe = MockProbe {
            proc_ok: Ok(()),
            existing_ifaces: HashSet::from(["eth0".to_string()]),
            data_dir_status: DataDirStatus::Writable,
        };
        let report = run_check(&path, &probe);
        let _ = fs::remove_file(&path);

        let expected_abs = std::env::current_dir().unwrap().join("rel-data");
        assert!(report.ok);
        assert!(report.errors.is_empty());
        assert_eq!(report.warnings.len(), 1);
        let warn = &report.warnings[0];
        assert!(warn.contains("rel-data"));
        assert!(warn.contains(&expected_abs.display().to_string()));
        assert!(warn.contains("netledger.service"));
        assert!(
            report
                .render_text()
                .contains("status: OK (with warnings)\n")
        );
    }

    struct AvailableIfaceProbe {
        existing: HashSet<String>,
        available: Vec<String>,
    }

    impl EnvProbe for AvailableIfaceProbe {
        fn proc_net_dev_readable(&self) -> Result<(), String> {
            Ok(())
        }
        fn interface_exists(&self, name: &str) -> bool {
            self.existing.contains(name)
        }
        fn check_data_dir(&self, _path: &Path) -> DataDirStatus {
            DataDirStatus::Writable
        }
        fn available_interfaces(&self) -> Vec<String> {
            self.available.clone()
        }
    }

    #[test]
    fn missing_interface_warning_lists_sorted_available_interfaces() {
        let path = write_temp_config(
            "missing-iface-avail",
            r#"
            [general]
            data_dir = "/var/lib/netledger"
            timezone = "UTC"

            [[interfaces]]
            name = "eth99"
            "#,
        );
        let probe = AvailableIfaceProbe {
            existing: HashSet::from(["lo".to_string(), "eth0".to_string()]),
            available: vec!["wg0".to_string(), "lo".to_string(), "eth0".to_string()],
        };
        let report = run_check(&path, &probe);
        let _ = fs::remove_file(&path);

        assert!(report.ok);
        assert!(report.errors.is_empty());
        assert_eq!(
            report.warnings,
            vec!["interface 'eth99' not found under /sys/class/net (available: eth0, lo, wg0)"]
        );
    }

    #[test]
    fn list_sys_class_net_returns_sorted_dir_and_symlink_names() {
        let base = temp_dir("sys-net");
        let target_lo = base.join("target-lo");
        let sys_net = base.join("net");
        fs::create_dir_all(&target_lo).unwrap();
        fs::create_dir_all(sys_net.join("wg0")).unwrap();
        fs::create_dir_all(sys_net.join("eth0")).unwrap();
        std::os::unix::fs::symlink(&target_lo, sys_net.join("lo")).unwrap();
        fs::write(sys_net.join("bonding_masters"), b"").unwrap();

        assert_eq!(list_sys_class_net(&sys_net), vec!["eth0", "lo", "wg0"]);
        assert!(list_sys_class_net(&base.join("nonexistent")).is_empty());

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn summary_renders_disabled_services_with_and_without_units() {
        let probe = MockProbe {
            proc_ok: Ok(()),
            existing_ifaces: HashSet::from(["eth0".to_string()]),
            data_dir_status: DataDirStatus::Writable,
        };

        let path_empty = write_temp_config(
            "svc-disabled-empty",
            r#"
            [general]
            data_dir = "/var/lib/netledger"
            timezone = "UTC"

            [[interfaces]]
            name = "eth0"
            "#,
        );
        let report_empty = run_check(&path_empty, &probe);
        let _ = fs::remove_file(&path_empty);
        assert!(report_empty.render_text().contains("services: disabled\n"));
        let json_empty: serde_json::Value =
            serde_json::from_str(&report_empty.render_json()).unwrap();
        assert_eq!(json_empty["schema_version"], 1);
        assert_eq!(json_empty["summary"]["services"]["enabled"], false);
        assert_eq!(
            json_empty["summary"]["services"]["units"],
            serde_json::json!([])
        );

        let path_with_units = write_temp_config(
            "svc-disabled-units",
            r#"
            [general]
            data_dir = "/var/lib/netledger"
            timezone = "UTC"

            [[interfaces]]
            name = "eth0"

            [services]
            enabled = false
            units = ["app.service", "ssh.socket"]
            "#,
        );
        let report_with_units = run_check(&path_with_units, &probe);
        let _ = fs::remove_file(&path_with_units);
        assert!(
            report_with_units
                .render_text()
                .contains("services: disabled (app.service, ssh.socket)\n")
        );
        let json_with_units: serde_json::Value =
            serde_json::from_str(&report_with_units.render_json()).unwrap();
        assert_eq!(json_with_units["schema_version"], 1);
        assert_eq!(json_with_units["summary"]["services"]["enabled"], false);
        assert_eq!(
            json_with_units["summary"]["services"]["units"],
            serde_json::json!(["app.service", "ssh.socket"])
        );
    }

    #[test]
    fn parses_ipv4_default_route_with_lowest_metric_and_rtf_up() {
        let route = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
eth0\t00000000\t0100A8C0\t0002\t0\t0\t10\t00000000\t0\t0\t0
lo\t00000000\t00000000\t0001\t0\t0\t1\t00000000\t0\t0\t0
enp1s0\t00000000\t0100A8C0\t0003\t0\t0\t200\t00000000\t0\t0\t0
ens3\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
wg0\t00000000\t00000000\t0001\t0\t0\t50\tFF000000\t0\t0\t0
ens3\t0000A8C0\t00000000\t0001\t0\t0\t10\t00FFFFFF\t0\t0\t0
";
        assert_eq!(parse_ipv4_default_route(route).as_deref(), Some("ens3"));

        let no_default = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
ens3\t0000A8C0\t00000000\t0001\t0\t0\t10\t00FFFFFF\t0\t0\t0
";
        assert_eq!(parse_ipv4_default_route(no_default), None);
    }

    #[test]
    fn ignores_ipv4_reject_deviceless_and_truncated_default_routes() {
        let route = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
*\t00000000\t00000000\t0201\t0\t0\t1\t00000000\t0\t0\t0
*\t00000000\t00000000\t0001\t0\t0\t2\t00000000\t0\t0\t0
eth0\t00000000\t00000000\t0201\t0\t0\t5\t00000000\t0\t0\t0
eth1\t00000000\t0100A8C0\t0003\t0\t0\t10
ens3\t00000000\t0100A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0
";
        assert_eq!(parse_ipv4_default_route(route).as_deref(), Some("ens3"));

        let reject_only = "\
Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
*\t00000000\t00000000\t0201\t0\t0\t1\t00000000\t0\t0\t0
eth0\t00000000\t00000000\t0201\t0\t0\t5\t00000000\t0\t0\t0
eth1\t00000000\t0100A8C0\t0003\t0\t0\t10
";
        assert_eq!(parse_ipv4_default_route(reject_only), None);
    }

    #[test]
    fn parses_ipv6_default_route_fallback() {
        let ipv6_route = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000001 00200201 lo
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000100 00000001 00000000 00050003 enp1s0
00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000001 00000000 00050003 ens3
20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000010 00000001 00000000 00000001 eth0
";
        assert_eq!(
            parse_ipv6_default_route(ipv6_route).as_deref(),
            Some("ens3")
        );

        let rejected_only = "\
00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 00000001 00000001 00000000 00000201 ens3
";
        assert_eq!(parse_ipv6_default_route(rejected_only), None);
    }

    #[test]
    fn falls_back_to_sysfs_device_symlink_excluding_lo_and_sit0() {
        let dir = temp_dir("sysfs-fallback");
        let sys_net = dir.join("sys_class_net");
        let dev_target = dir.join("pci_dev");
        fs::create_dir_all(&dev_target).unwrap();

        // lo and sit0 even with device symlink must be ignored; wg0 has no device symlink.
        for name in ["lo", "sit0", "wg0", "ens3", "enp1s0"] {
            fs::create_dir_all(sys_net.join(name)).unwrap();
        }
        std::os::unix::fs::symlink(&dev_target, sys_net.join("lo").join("device")).unwrap();
        std::os::unix::fs::symlink(&dev_target, sys_net.join("sit0").join("device")).unwrap();
        std::os::unix::fs::symlink(&dev_target, sys_net.join("ens3").join("device")).unwrap();
        std::os::unix::fs::symlink(&dev_target, sys_net.join("enp1s0").join("device")).unwrap();

        // Sorted alphabetically: enp1s0 comes before ens3.
        assert_eq!(
            detect_sysfs_fallback_interface(&sys_net).as_deref(),
            Some("enp1s0")
        );

        // When no routes exist, detect_primary_interface_from_paths uses sysfs fallback.
        let missing_v4 = dir.join("missing_v4");
        let missing_v6 = dir.join("missing_v6");
        assert_eq!(
            detect_primary_interface_from_paths(&missing_v4, &missing_v6, &sys_net).as_deref(),
            Some("enp1s0")
        );

        // Remove device symlinks from enp1s0 and ens3 -> returns None.
        fs::remove_file(sys_net.join("enp1s0").join("device")).unwrap();
        fs::remove_file(sys_net.join("ens3").join("device")).unwrap();
        assert_eq!(detect_sysfs_fallback_interface(&sys_net), None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn detects_timezone_from_localtime_symlink_and_etc_timezone_fallback() {
        let dir = temp_dir("tz-detect");
        fs::create_dir_all(&dir).unwrap();
        let localtime = dir.join("localtime");
        let etc_tz = dir.join("timezone");

        // 1. /etc/localtime symlink pointing to zoneinfo/America/New_York
        std::os::unix::fs::symlink("/usr/share/zoneinfo/America/New_York", &localtime).unwrap();
        fs::write(&etc_tz, "Asia/Shanghai\n").unwrap();
        assert_eq!(
            detect_timezone_from_paths(&localtime, &etc_tz).as_deref(),
            Some("America/New_York")
        );

        // 2. Relative symlink ../usr/share/zoneinfo/Asia/Tokyo
        fs::remove_file(&localtime).unwrap();
        std::os::unix::fs::symlink("../usr/share/zoneinfo/Asia/Tokyo", &localtime).unwrap();
        assert_eq!(
            detect_timezone_from_paths(&localtime, &etc_tz).as_deref(),
            Some("Asia/Tokyo")
        );

        // 3. Invalid symlink target falls back to /etc/timezone
        fs::remove_file(&localtime).unwrap();
        std::os::unix::fs::symlink("/usr/share/zoneinfo/Mars/Olympus", &localtime).unwrap();
        assert_eq!(
            detect_timezone_from_paths(&localtime, &etc_tz).as_deref(),
            Some("Asia/Shanghai")
        );

        // 4. Missing localtime + invalid /etc/timezone returns None
        fs::remove_file(&localtime).unwrap();
        fs::write(&etc_tz, "Not/A_Timezone\n").unwrap();
        assert_eq!(detect_timezone_from_paths(&localtime, &etc_tz), None);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn check_config_reports_valid_billing_and_rejects_invalid_billing() {
        let probe = MockProbe {
            proc_ok: Ok(()),
            existing_ifaces: HashSet::from(["eth0".to_string()]),
            data_dir_status: DataDirStatus::Writable,
        };

        let valid_path = write_temp_config(
            "billing-valid",
            r#"
            [general]
            data_dir = "/var/lib/netledger"
            timezone = "Asia/Shanghai"

            [[interfaces]]
            name = "eth0"

            [billing]
            reset_day = 14
            monthly_quota_gib = 1000
            warn_percent = 80
            "#,
        );
        let report = run_check(&valid_path, &probe);
        let _ = fs::remove_file(&valid_path);
        assert!(report.ok);
        let text = report.render_text();
        assert!(
            text.contains("billing: reset_day=14, monthly_quota=1000 GiB, warn_percent=80%"),
            "{text}"
        );
        let parsed: serde_json::Value = serde_json::from_str(&report.render_json()).unwrap();
        assert_eq!(parsed["summary"]["billing"]["reset_day"], 14);
        assert_eq!(parsed["summary"]["billing"]["monthly_quota_gib"], 1000);
        assert_eq!(parsed["summary"]["billing"]["warn_percent"], 80);

        for (name, body, needle) in [
            (
                "billing-bad-day",
                "[[interfaces]]\nname = \"eth0\"\n[billing]\nreset_day = 29\n",
                "reset_day",
            ),
            (
                "billing-warn-no-quota",
                "[[interfaces]]\nname = \"eth0\"\n[billing]\nwarn_percent = 80\n",
                "monthly_quota_gib",
            ),
            (
                "billing-unknown-key",
                "[[interfaces]]\nname = \"eth0\"\n[billing]\nfoo = 1\n",
                "unknown field",
            ),
        ] {
            let bad_path = write_temp_config(name, body);
            let bad_report = run_check(&bad_path, &probe);
            let _ = fs::remove_file(&bad_path);
            assert!(!bad_report.ok, "expected failure for {name}");
            assert!(
                bad_report.errors.iter().any(|e| e.contains(needle)),
                "expected '{needle}' in {:?}",
                bad_report.errors
            );
        }
    }

    struct UidMockProbe {
        uid: Option<u32>,
    }

    impl EnvProbe for UidMockProbe {
        fn proc_net_dev_readable(&self) -> Result<(), String> {
            Ok(())
        }
        fn interface_exists(&self, name: &str) -> bool {
            name == "eth0"
        }
        fn check_data_dir(&self, _path: &Path) -> DataDirStatus {
            DataDirStatus::Writable
        }
        fn effective_uid(&self) -> Option<u32> {
            self.uid
        }
    }

    #[test]
    fn warns_when_running_as_root_with_netledger_user_reverify_command() {
        let path = write_temp_config(
            "root-uid",
            r#"
            [general]
            data_dir = "/var/lib/netledger"
            timezone = "UTC"

            [[interfaces]]
            name = "eth0"
            "#,
        );
        let probe = UidMockProbe { uid: Some(0) };
        let report = run_check(&path, &probe);
        let _ = fs::remove_file(&path);

        assert!(report.ok);
        assert!(report.errors.is_empty());
        assert!(report.notes.is_empty());
        assert_eq!(report.warnings.len(), 1);
        let warn = &report.warnings[0];
        assert!(warn.contains("root"), "{warn}");
        assert!(warn.contains("User=netledger"), "{warn}");
        let expected_cmd = format!(
            "su -s /bin/sh netledger -c '/usr/local/bin/netledger check-config -c {}'",
            path.display()
        );
        assert!(warn.contains(&expected_cmd), "{warn}");
        let text = report.render_text();
        assert!(text.contains("status: OK (with warnings)\n"), "{text}");
    }

    #[test]
    fn formats_shell_quoted_check_config_root_reverify_and_install_cmds() {
        assert_eq!(shell_quote("/var/lib/netledger"), "/var/lib/netledger");
        assert_eq!(shell_quote(""), "''");
        assert_eq!(
            shell_quote("/tmp/my dir/config.toml"),
            "'/tmp/my dir/config.toml'"
        );
        assert_eq!(
            shell_quote("/tmp/it's/config.toml"),
            "'/tmp/it'\\''s/config.toml'"
        );

        assert_eq!(
            format_check_config_cmd("netledger", Path::new(DEFAULT_CONFIG_PATH)),
            "netledger check-config"
        );
        assert_eq!(
            format_check_config_cmd("netledger", Path::new("/custom/config.toml")),
            "netledger check-config -c /custom/config.toml"
        );
        assert_eq!(
            format_check_config_cmd("netledger", Path::new("/custom dir/my config.toml")),
            "netledger check-config -c '/custom dir/my config.toml'"
        );

        assert_eq!(
            format_root_reverify_cmd(
                Path::new("/usr/local/bin/netledger"),
                Path::new(DEFAULT_CONFIG_PATH)
            ),
            "su -s /bin/sh netledger -c '/usr/local/bin/netledger check-config'"
        );
        assert_eq!(
            format_root_reverify_cmd(
                Path::new("/opt/bin/netledger"),
                Path::new("/custom/config.toml")
            ),
            "su -s /bin/sh netledger -c '/opt/bin/netledger check-config -c /custom/config.toml'"
        );
        assert_eq!(
            format_root_reverify_cmd(
                Path::new("/opt/my bin/netledger"),
                Path::new("/custom dir/config.toml")
            ),
            "su -s /bin/sh netledger -c ''\\''/opt/my bin/netledger'\\'' check-config -c '\\''/custom dir/config.toml'\\'''"
        );

        assert_eq!(
            format_install_data_dir_cmd(Path::new("/var/lib/netledger")),
            "install -d -o netledger -g netledger -m 0755 /var/lib/netledger"
        );
        assert_eq!(
            format_install_data_dir_cmd(Path::new("/var/lib/net ledger")),
            "install -d -o netledger -g netledger -m 0755 '/var/lib/net ledger'"
        );
    }

    #[test]
    fn warns_as_root_with_custom_exe_quoted_paths_and_creatable_data_dir() {
        struct RootExeMockProbe {
            exe: PathBuf,
            data_dir_status: DataDirStatus,
        }

        impl EnvProbe for RootExeMockProbe {
            fn proc_net_dev_readable(&self) -> Result<(), String> {
                Ok(())
            }
            fn interface_exists(&self, name: &str) -> bool {
                name == "eth0"
            }
            fn check_data_dir(&self, _path: &Path) -> DataDirStatus {
                self.data_dir_status.clone()
            }
            fn effective_uid(&self) -> Option<u32> {
                Some(0)
            }
            fn current_exe(&self) -> Option<PathBuf> {
                Some(self.exe.clone())
            }
        }

        let dir = temp_dir("root-quoted").join("dir with spaces");
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("my config.toml");
        fs::write(
            &cfg_path,
            r#"
            [general]
            data_dir = "/var/lib/netledger/sub dir"
            timezone = "UTC"

            [[interfaces]]
            name = "eth0"
            "#,
        )
        .unwrap();

        let exe = PathBuf::from("/opt/netledger bin/netledger");
        let probe = RootExeMockProbe {
            exe: exe.clone(),
            data_dir_status: DataDirStatus::Creatable {
                parent: PathBuf::from("/var/lib"),
            },
        };
        let report = run_check(&cfg_path, &probe);
        let _ = fs::remove_dir_all(dir.parent().unwrap());

        assert!(report.ok);
        assert!(report.errors.is_empty());
        assert_eq!(report.warnings.len(), 2, "{:?}", report.warnings);

        let expected_reverify = format_root_reverify_cmd(&exe, &cfg_path);
        assert!(
            report.warnings[0].contains(&expected_reverify),
            "{}",
            report.warnings[0]
        );
        let expected_install =
            "install -d -o netledger -g netledger -m 0755 '/var/lib/netledger/sub dir'";
        assert!(
            report.warnings[1].contains("does not exist yet (nearest existing parent: '/var/lib')"),
            "{}",
            report.warnings[1]
        );
        assert!(
            report.warnings[1].contains(expected_install),
            "{}",
            report.warnings[1]
        );

        let json: serde_json::Value = serde_json::from_str(&report.render_json()).unwrap();
        assert_eq!(json["schema_version"], 1);
        let warnings = json["warnings"].as_array().unwrap();
        assert!(
            warnings
                .iter()
                .any(|w| w.as_str().is_some_and(|s| s.contains(&expected_reverify)))
        );
        assert!(
            warnings
                .iter()
                .any(|w| w.as_str().is_some_and(|s| s.contains(expected_install)))
        );
    }

    #[test]
    fn default_data_dir_and_subdirs_have_no_sandbox_or_root_warnings_for_non_root() {
        let probe = UidMockProbe { uid: Some(1000) };
        for (name, data_dir) in [
            ("default-exact", "/var/lib/netledger"),
            ("default-trailing", "/var/lib/netledger/"),
            ("default-subdir", "/var/lib/netledger/sub"),
            ("default-curdir", "/var/lib/./netledger/"),
            ("default-dotdot", "/var/lib/netledger/../netledger/nested"),
        ] {
            let path = write_temp_config(
                name,
                &format!(
                    r#"
                    [general]
                    data_dir = "{data_dir}"
                    timezone = "UTC"

                    [[interfaces]]
                    name = "eth0"
                    "#
                ),
            );
            let report = run_check(&path, &probe);
            let _ = fs::remove_file(&path);

            assert!(report.ok, "case {name}");
            assert!(report.errors.is_empty(), "case {name}: {:?}", report.errors);
            assert!(
                report.warnings.is_empty(),
                "case {name}: {:?}",
                report.warnings
            );
            assert!(report.notes.is_empty(), "case {name}: {:?}", report.notes);
            assert!(report.render_text().contains("status: OK\n"), "case {name}");
        }
    }

    #[test]
    fn warns_for_non_default_absolute_data_dir_systemd_sandbox_rules() {
        let probe = UidMockProbe { uid: Some(1000) };

        // 1. /srv/netledger -> ProtectSystem=strict only
        let srv_path = write_temp_config(
            "sandbox-srv",
            r#"
            [general]
            data_dir = "/srv/netledger"
            timezone = "UTC"

            [[interfaces]]
            name = "eth0"
            "#,
        );
        let srv_report = run_check(&srv_path, &probe);
        let _ = fs::remove_file(&srv_path);
        assert!(srv_report.ok);
        assert!(srv_report.errors.is_empty());
        assert_eq!(srv_report.warnings.len(), 1);
        let srv_warn = &srv_report.warnings[0];
        assert!(srv_warn.contains("ProtectSystem=strict"), "{srv_warn}");
        assert!(
            srv_warn.contains("systemctl edit netledger.service"),
            "{srv_warn}"
        );
        assert!(
            srv_warn.contains("ReadWritePaths=/srv/netledger"),
            "{srv_warn}"
        );
        assert!(!srv_warn.contains("ProtectHome=yes"), "{srv_warn}");
        assert!(!srv_warn.contains("PrivateTmp=yes"), "{srv_warn}");
        assert!(
            srv_report
                .render_text()
                .contains("status: OK (with warnings)\n")
        );

        // 2. /home/ops/netledger and /root/netledger -> ProtectSystem=strict + ProtectHome=yes
        for (name, data_dir) in [
            ("sandbox-home", "/home/ops/netledger"),
            ("sandbox-root-home", "/root/netledger"),
        ] {
            let path = write_temp_config(
                name,
                &format!(
                    r#"
                    [general]
                    data_dir = "{data_dir}"
                    timezone = "UTC"

                    [[interfaces]]
                    name = "eth0"
                    "#
                ),
            );
            let report = run_check(&path, &probe);
            let _ = fs::remove_file(&path);
            assert!(report.ok, "case {name}");
            assert!(report.errors.is_empty(), "case {name}");
            assert_eq!(report.warnings.len(), 1, "case {name}");
            let warn = &report.warnings[0];
            assert!(warn.contains("ProtectSystem=strict"), "{warn}");
            assert!(warn.contains("ProtectHome=yes"), "{warn}");
            assert!(
                warn.contains(&format!("ReadWritePaths={data_dir}")),
                "{warn}"
            );
            assert!(!warn.contains("PrivateTmp=yes"), "{warn}");
        }

        // 3. /tmp/netledger and /var/tmp/netledger -> ProtectSystem=strict + PrivateTmp=yes
        for (name, data_dir) in [
            ("sandbox-tmp", "/tmp/netledger"),
            ("sandbox-var-tmp", "/var/tmp/netledger"),
        ] {
            let path = write_temp_config(
                name,
                &format!(
                    r#"
                    [general]
                    data_dir = "{data_dir}"
                    timezone = "UTC"

                    [[interfaces]]
                    name = "eth0"
                    "#
                ),
            );
            let report = run_check(&path, &probe);
            let _ = fs::remove_file(&path);
            assert!(report.ok, "case {name}");
            assert!(report.errors.is_empty(), "case {name}");
            assert_eq!(report.warnings.len(), 1, "case {name}");
            let warn = &report.warnings[0];
            assert!(warn.contains("ProtectSystem=strict"), "{warn}");
            assert!(warn.contains("PrivateTmp=yes"), "{warn}");
            assert!(
                warn.contains(&format!("ReadWritePaths={data_dir}")),
                "{warn}"
            );
            assert!(!warn.contains("ProtectHome=yes"), "{warn}");
        }

        // 4. Lexical edge cases: sibling prefix and escaping via `..`
        for (name, data_dir, expected_rw_path) in [
            (
                "sandbox-sibling",
                "/var/lib/netledger2",
                "/var/lib/netledger2",
            ),
            ("sandbox-escape", "/var/lib/netledger/..", "/var/lib"),
        ] {
            let path = write_temp_config(
                name,
                &format!(
                    r#"
                    [general]
                    data_dir = "{data_dir}"
                    timezone = "UTC"

                    [[interfaces]]
                    name = "eth0"
                    "#
                ),
            );
            let report = run_check(&path, &probe);
            let _ = fs::remove_file(&path);
            assert!(report.ok, "case {name}");
            assert_eq!(report.warnings.len(), 1, "case {name}");
            let warn = &report.warnings[0];
            assert!(warn.contains("ProtectSystem=strict"), "{warn}");
            assert!(
                warn.contains(&format!("ReadWritePaths={expected_rw_path}")),
                "{warn}"
            );
        }
    }

    #[test]
    fn non_root_permission_denied_data_dir_emits_reverify_note_and_preserves_attribution_notes() {
        struct DataDirUidProbe {
            uid: Option<u32>,
            exe: Option<PathBuf>,
            status: DataDirStatus,
        }

        impl EnvProbe for DataDirUidProbe {
            fn proc_net_dev_readable(&self) -> Result<(), String> {
                Ok(())
            }
            fn interface_exists(&self, name: &str) -> bool {
                name == "eth0"
            }
            fn check_data_dir(&self, _path: &Path) -> DataDirStatus {
                self.status.clone()
            }
            fn effective_uid(&self) -> Option<u32> {
                self.uid
            }
            fn current_exe(&self) -> Option<PathBuf> {
                self.exe.clone()
            }
        }

        let cfg_path = write_temp_config(
            "nonroot-perm-denied",
            r#"
            [general]
            data_dir = "/var/lib/netledger"
            timezone = "UTC"

            [[interfaces]]
            name = "eth0"
            "#,
        );
        let exe = PathBuf::from("/opt/netledger bin/netledger");
        let expected_reverify = format_root_reverify_cmd(&exe, &cfg_path);

        // 1. Non-root + permission_denied: true -> ok=false, error intact, note with User=netledger reverify cmd.
        let nonroot_probe = DataDirUidProbe {
            uid: Some(1000),
            exe: Some(exe.clone()),
            status: DataDirStatus::NotWritable {
                reason: "Permission denied (os error 13)".to_string(),
                permission_denied: true,
            },
        };
        let report = run_check(&cfg_path, &nonroot_probe);
        assert!(!report.ok);
        assert_eq!(report.errors.len(), 1);
        assert!(
            report.errors[0].contains("Permission denied (os error 13)"),
            "{:?}",
            report.errors
        );
        assert_eq!(report.notes.len(), 1, "{:?}", report.notes);
        assert!(
            report.notes[0].contains("netledger:netledger (0755)"),
            "{}",
            report.notes[0]
        );
        assert!(
            report.notes[0].contains(&expected_reverify),
            "{}",
            report.notes[0]
        );

        let text = report.render_text();
        assert!(text.contains("notes:\n"), "{text}");
        assert!(text.contains(&expected_reverify), "{text}");
        assert!(text.contains("status: ERROR\n"), "{text}");

        let json: serde_json::Value = serde_json::from_str(&report.render_json()).unwrap();
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["ok"], false);
        assert_eq!(json["notes"].as_array().unwrap().len(), 1);
        assert!(
            json["notes"][0]
                .as_str()
                .unwrap()
                .contains(&expected_reverify)
        );

        // 2. Non-permission NotWritable (e.g. EROFS) -> no non-root reverify note.
        let erofs_probe = DataDirUidProbe {
            uid: Some(1000),
            exe: Some(exe.clone()),
            status: DataDirStatus::NotWritable {
                reason: "Read-only file system (os error 30)".to_string(),
                permission_denied: false,
            },
        };
        let erofs_report = run_check(&cfg_path, &erofs_probe);
        assert!(!erofs_report.ok);
        assert!(erofs_report.notes.is_empty(), "{:?}", erofs_report.notes);

        // 3. Root (euid=0) with permission_denied: true -> root warning only, no non-root note.
        let root_probe = DataDirUidProbe {
            uid: Some(0),
            exe: Some(exe.clone()),
            status: DataDirStatus::NotWritable {
                reason: "Permission denied (os error 13)".to_string(),
                permission_denied: true,
            },
        };
        let root_report = run_check(&cfg_path, &root_probe);
        assert!(!root_report.ok);
        assert!(root_report.notes.is_empty(), "{:?}", root_report.notes);
        assert!(
            root_report
                .warnings
                .iter()
                .any(|w| w.contains(&expected_reverify)),
            "{:?}",
            root_report.warnings
        );

        // 4. Unknown UID (None, like MockProbe default) -> no non-root note.
        let unknown_probe = DataDirUidProbe {
            uid: None,
            exe: Some(exe.clone()),
            status: DataDirStatus::NotWritable {
                reason: "Permission denied (os error 13)".to_string(),
                permission_denied: true,
            },
        };
        let unknown_report = run_check(&cfg_path, &unknown_probe);
        assert!(!unknown_report.ok);
        assert!(
            unknown_report.notes.is_empty(),
            "{:?}",
            unknown_report.notes
        );

        let _ = fs::remove_file(&cfg_path);

        // 5. services.enabled = true merges non-root reverify note with attribution notes.
        let attr_cfg_path = write_temp_config(
            "nonroot-perm-denied-attr",
            r#"
            [general]
            data_dir = "/var/lib/netledger"
            timezone = "UTC"

            [[interfaces]]
            name = "eth0"

            [services]
            enabled = true
            units = ["edge-proxy.service"]
            "#,
        );
        let attr_report = run_check(&attr_cfg_path, &nonroot_probe);
        let _ = fs::remove_file(&attr_cfg_path);
        assert!(!attr_report.ok);
        assert!(attr_report.notes.len() >= 4, "{:?}", attr_report.notes);
        assert!(
            attr_report
                .notes
                .iter()
                .any(|n| n.contains("netledger:netledger (0755)")),
            "{:?}",
            attr_report.notes
        );
        assert!(
            attr_report
                .notes
                .iter()
                .any(|n| n.contains("unprivileged_bpf_disabled")),
            "{:?}",
            attr_report.notes
        );
    }

    #[test]
    fn unreadable_config_file_emits_permission_hint_note() {
        if LinuxEnvProbe.effective_uid() == Some(0) {
            return;
        }
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("check-unreadable-cfg");
        fs::create_dir_all(&dir).unwrap();
        let cfg_path = dir.join("config.toml");
        fs::write(&cfg_path, "[[interfaces]]\nname = \"eth0\"\n").unwrap();
        fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o000)).unwrap();

        let probe = UidMockProbe { uid: Some(1000) };
        let report = run_check(&cfg_path, &probe);

        let _ = fs::set_permissions(&cfg_path, fs::Permissions::from_mode(0o644));
        let _ = fs::remove_dir_all(&dir);

        assert!(!report.ok);
        assert!(report.summary.is_none());
        assert_eq!(report.errors.len(), 1);
        assert!(
            report.errors[0].contains("failed to read config"),
            "{:?}",
            report.errors
        );
        assert_eq!(report.notes.len(), 1, "{:?}", report.notes);
        assert!(report.notes[0].contains("0644"), "{}", report.notes[0]);
        assert!(report.notes[0].contains("netledger"), "{}", report.notes[0]);

        let text = report.render_text();
        assert!(text.contains("notes:\n"), "{text}");
        assert!(text.contains("0644"), "{text}");
        assert!(text.contains("status: ERROR\n"), "{text}");

        let json: serde_json::Value = serde_json::from_str(&report.render_json()).unwrap();
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["ok"], false);
        assert_eq!(json["notes"].as_array().unwrap().len(), 1);
        assert!(json["notes"][0].as_str().unwrap().contains("0644"));
    }
}

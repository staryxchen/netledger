use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};

use jiff::Timestamp;

const DEFAULT_BOOT_ID_PATH: &str = "/proc/sys/kernel/random/boot_id";
const CLOCK_BOOTTIME: std::ffi::c_int = 7;

#[repr(C)]
struct Timespec {
    tv_sec: std::ffi::c_long,
    tv_nsec: std::ffi::c_long,
}

unsafe extern "C" {
    fn clock_gettime(clk_id: std::ffi::c_int, tp: *mut Timespec) -> std::ffi::c_int;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClockSnapshot {
    pub wall_time: Timestamp,
    pub boot_time_ns: u64,
    pub boot_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClockError {
    pub message: String,
}

impl ClockError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for ClockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ClockError {}

pub trait Clock {
    fn now(&self) -> Result<ClockSnapshot, ClockError>;
}

#[derive(Debug, Clone)]
pub struct LinuxClock {
    boot_id_path: PathBuf,
}

impl Default for LinuxClock {
    fn default() -> Self {
        Self::new()
    }
}

impl LinuxClock {
    pub fn new() -> Self {
        Self {
            boot_id_path: PathBuf::from(DEFAULT_BOOT_ID_PATH),
        }
    }

    #[cfg(test)]
    pub fn with_boot_id_path(boot_id_path: PathBuf) -> Self {
        Self { boot_id_path }
    }
}

impl Clock for LinuxClock {
    fn now(&self) -> Result<ClockSnapshot, ClockError> {
        let wall_time = Timestamp::now();
        let boot_time_ns = read_boot_time_ns()?;
        let boot_id = read_boot_id(&self.boot_id_path)?;
        Ok(ClockSnapshot {
            wall_time,
            boot_time_ns,
            boot_id,
        })
    }
}

fn read_boot_time_ns() -> Result<u64, ClockError> {
    let mut ts = Timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is a valid, properly aligned pointer to `Timespec`.
    let rc = unsafe { clock_gettime(CLOCK_BOOTTIME, &mut ts) };
    if rc != 0 {
        return Err(ClockError::new(format!(
            "clock_gettime(CLOCK_BOOTTIME) failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let (secs, nanos) = match (u64::try_from(ts.tv_sec), u64::try_from(ts.tv_nsec)) {
        (Ok(secs), Ok(nanos)) => (secs, nanos),
        _ => {
            return Err(ClockError::new(format!(
                "clock_gettime(CLOCK_BOOTTIME) returned negative timestamp ({}, {})",
                ts.tv_sec, ts.tv_nsec
            )));
        }
    };
    secs.checked_mul(1_000_000_000)
        .and_then(|s| s.checked_add(nanos))
        .ok_or_else(|| ClockError::new("CLOCK_BOOTTIME nanoseconds overflowed u64"))
}

fn read_boot_id(path: &Path) -> Result<String, ClockError> {
    let raw = fs::read_to_string(path).map_err(|err| {
        ClockError::new(format!(
            "failed to read boot_id from '{}': {err}",
            path.display()
        ))
    })?;
    parse_boot_id(&raw)
}

fn parse_boot_id(raw: &str) -> Result<String, ClockError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(ClockError::new("boot_id is empty"));
    }
    Ok(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    #[test]
    fn parses_valid_boot_id_and_rejects_empty() {
        assert_eq!(
            parse_boot_id("00000000-0000-0000-0000-000000000001\n").unwrap(),
            "00000000-0000-0000-0000-000000000001"
        );
        assert!(parse_boot_id("   \n").is_err());
    }

    #[test]
    fn reads_linux_clock_and_custom_boot_id_file() {
        let snap = LinuxClock::new().now().unwrap();
        assert!(!snap.boot_id.is_empty());
        assert!(snap.boot_time_ns > 0);

        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("netledger-bootid-{}-{nanos}", std::process::id()));
        fs::write(&path, "11111111-2222-3333-4444-555555555555\n").unwrap();
        let custom = LinuxClock::with_boot_id_path(path.clone()).now().unwrap();
        let _ = fs::remove_file(&path);
        assert_eq!(custom.boot_id, "11111111-2222-3333-4444-555555555555");

        let missing = LinuxClock::with_boot_id_path(PathBuf::from("/nonexistent/boot_id")).now();
        assert!(missing.is_err());
    }
}

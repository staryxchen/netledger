use std::fmt;
use std::io;

const PR_CAPBSET_READ: std::ffi::c_int = 23;
const PR_CAPBSET_DROP: std::ffi::c_int = 24;
const PR_CAP_AMBIENT: std::ffi::c_int = 47;
const PR_CAP_AMBIENT_CLEAR_ALL: std::ffi::c_ulong = 4;
const LINUX_CAPABILITY_VERSION_3: u32 = 0x2008_0522;
const EINVAL: i32 = 22;
const EPERM: i32 = 1;

#[repr(C)]
struct CapUserHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
struct CapUserData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

unsafe extern "C" {
    fn prctl(option: std::ffi::c_int, ...) -> std::ffi::c_int;
    fn capset(header: *mut CapUserHeader, data: *mut CapUserData) -> std::ffi::c_int;
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CapsError {
    pub message: String,
}

impl CapsError {
    pub fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for CapsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CapsError {}

pub trait CapabilitySyscalls {
    fn clear_ambient(&mut self) -> Result<(), CapsError>;
    fn capset_zero(&mut self) -> Result<(), CapsError>;
    fn last_cap(&mut self) -> Result<u32, CapsError>;
    fn drop_bounding(&mut self, cap: u32) -> Result<(), CapsError>;
}

/// Drop every capability when service attribution is off.
///
/// Bounding-set drops need `CAP_SETPCAP`, so they run before the zero `capset`
/// removes that capability. Clearing ambient capabilities and zeroing
/// `effective`/`permitted`/`inheritable` fail closed on error. An enabled
/// collector calls none of them.
pub fn apply_capability_policy(
    enabled: bool,
    sys: &mut dyn CapabilitySyscalls,
) -> Result<(), CapsError> {
    if enabled {
        return Ok(());
    }
    sys.clear_ambient()?;
    let last = sys.last_cap()?;
    for cap in 0..=last {
        sys.drop_bounding(cap)?;
    }
    sys.capset_zero()?;
    Ok(())
}

const CAPS_DROP_HINT: &str =
    "check container seccomp/capability restrictions or systemd unit settings";

fn check_clear_ambient(rc: std::ffi::c_int, err: io::Error) -> Result<(), CapsError> {
    if rc == 0 {
        return Ok(());
    }
    Err(CapsError::new(format!(
        "failed to clear ambient capabilities during startup capability drop: {err}; {CAPS_DROP_HINT}"
    )))
}

fn check_capset_zero(rc: std::ffi::c_int, err: io::Error) -> Result<(), CapsError> {
    if rc == 0 {
        return Ok(());
    }
    Err(CapsError::new(format!(
        "failed to clear process capabilities during startup capability drop: {err}; {CAPS_DROP_HINT}"
    )))
}

fn check_drop_bounding(cap: u32, rc: std::ffi::c_int, err: io::Error) -> Result<(), CapsError> {
    if rc == 0 || err.raw_os_error() == Some(EPERM) {
        return Ok(());
    }
    Err(CapsError::new(format!(
        "failed to drop capability {cap} from bounding set during startup capability drop: {err}; {CAPS_DROP_HINT}"
    )))
}

fn read_bounding_error(cap: u32, err: io::Error) -> CapsError {
    CapsError::new(format!(
        "failed to read bounding set capability {cap} during startup capability drop: {err}; {CAPS_DROP_HINT}"
    ))
}

fn empty_bounding_error() -> CapsError {
    CapsError::new(format!(
        "failed to determine bounding set capabilities during startup capability drop: kernel reported no capabilities; {CAPS_DROP_HINT}"
    ))
}

#[derive(Debug, Default)]
pub struct LinuxCaps;

impl CapabilitySyscalls for LinuxCaps {
    fn clear_ambient(&mut self) -> Result<(), CapsError> {
        // SAFETY: variadic `prctl` receives four `c_ulong` arguments; `PR_CAP_AMBIENT_CLEAR_ALL`
        // takes no pointers.
        let rc = unsafe {
            prctl(
                PR_CAP_AMBIENT,
                PR_CAP_AMBIENT_CLEAR_ALL,
                0 as std::ffi::c_ulong,
                0 as std::ffi::c_ulong,
                0 as std::ffi::c_ulong,
            )
        };
        check_clear_ambient(rc, io::Error::last_os_error())
    }

    fn capset_zero(&mut self) -> Result<(), CapsError> {
        let mut header = CapUserHeader {
            version: LINUX_CAPABILITY_VERSION_3,
            pid: 0,
        };
        let mut data = [
            CapUserData {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            },
            CapUserData {
                effective: 0,
                permitted: 0,
                inheritable: 0,
            },
        ];
        // SAFETY: header and data are valid, aligned, and live for the call.
        // Version 3 takes two data records. Both are zero.
        let rc = unsafe { capset(&raw mut header, data.as_mut_ptr()) };
        check_capset_zero(rc, io::Error::last_os_error())
    }

    fn last_cap(&mut self) -> Result<u32, CapsError> {
        let mut last = None;
        for cap in 0..256u32 {
            // SAFETY: variadic `prctl` receives four `c_ulong` arguments; `PR_CAPBSET_READ`
            // reads one capability index and writes nothing.
            let rc = unsafe {
                prctl(
                    PR_CAPBSET_READ,
                    cap as std::ffi::c_ulong,
                    0 as std::ffi::c_ulong,
                    0 as std::ffi::c_ulong,
                    0 as std::ffi::c_ulong,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(EINVAL) {
                    break;
                }
                return Err(read_bounding_error(cap, err));
            }
            last = Some(cap);
        }
        last.ok_or_else(empty_bounding_error)
    }

    fn drop_bounding(&mut self, cap: u32) -> Result<(), CapsError> {
        // SAFETY: variadic `prctl` receives four `c_ulong` arguments; `PR_CAPBSET_DROP`
        // takes a capability index and no pointers.
        let rc = unsafe {
            prctl(
                PR_CAPBSET_DROP,
                cap as std::ffi::c_ulong,
                0 as std::ffi::c_ulong,
                0 as std::ffi::c_ulong,
                0 as std::ffi::c_ulong,
            )
        };
        check_drop_bounding(cap, rc, io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Call {
        Ambient,
        Capset,
        Drop(u32),
    }

    struct Recorder {
        last: u32,
        calls: Vec<Call>,
        fail_at: Option<usize>,
    }

    impl Recorder {
        fn new(last: u32) -> Self {
            Self {
                last,
                calls: Vec::new(),
                fail_at: None,
            }
        }
    }

    impl CapabilitySyscalls for Recorder {
        fn clear_ambient(&mut self) -> Result<(), CapsError> {
            self.note(Call::Ambient)
        }

        fn capset_zero(&mut self) -> Result<(), CapsError> {
            self.note(Call::Capset)
        }

        fn last_cap(&mut self) -> Result<u32, CapsError> {
            Ok(self.last)
        }

        fn drop_bounding(&mut self, cap: u32) -> Result<(), CapsError> {
            self.note(Call::Drop(cap))
        }
    }

    impl Recorder {
        fn note(&mut self, call: Call) -> Result<(), CapsError> {
            if self.fail_at == Some(self.calls.len()) {
                return Err(CapsError::new("injected failure"));
            }
            self.calls.push(call);
            Ok(())
        }
    }

    #[test]
    fn disabled_startup_records_ambient_capset_and_bounding_drops() {
        let mut disabled = Recorder::new(3);
        apply_capability_policy(false, &mut disabled).unwrap();
        let mut expected = vec![Call::Ambient];
        expected.extend((0..=3).map(Call::Drop));
        expected.push(Call::Capset);
        assert_eq!(disabled.calls, expected);

        let mut enabled = Recorder::new(3);
        apply_capability_policy(true, &mut enabled).unwrap();
        assert!(enabled.calls.is_empty());
    }

    #[test]
    fn capability_drop_stops_on_the_first_failure() {
        let mut sys = Recorder::new(2);
        sys.fail_at = Some(1);
        let err = apply_capability_policy(false, &mut sys).unwrap_err();
        assert_eq!(err.to_string(), "injected failure");
        assert_eq!(sys.calls, vec![Call::Ambient]);
    }

    #[test]
    fn linux_last_cap_is_within_the_u32_capability_words() {
        let mut caps = LinuxCaps;
        let last = caps.last_cap().unwrap();
        assert!(last >= 8);
        assert!(last < 64);
    }

    #[test]
    fn clear_ambient_and_capset_fail_closed_on_eperm_while_bounding_drop_allows_it() {
        let eperm = || io::Error::from_raw_os_error(EPERM);
        let einval = || io::Error::from_raw_os_error(EINVAL);

        assert!(check_clear_ambient(0, eperm()).is_ok());
        assert!(check_clear_ambient(-1, eperm()).is_err());

        assert!(check_capset_zero(0, eperm()).is_ok());
        assert!(check_capset_zero(-1, eperm()).is_err());

        assert!(check_drop_bounding(0, 0, einval()).is_ok());
        assert!(check_drop_bounding(0, -1, eperm()).is_ok());
        assert!(check_drop_bounding(0, -1, einval()).is_err());
    }

    #[test]
    fn capability_drop_errors_describe_failing_stage_and_os_error() {
        let eperm = || io::Error::from_raw_os_error(EPERM);
        let einval = || io::Error::from_raw_os_error(EINVAL);

        let ambient = check_clear_ambient(-1, eperm()).unwrap_err().to_string();
        assert!(ambient.contains("clear ambient capabilities"));
        assert!(ambient.contains("os error 1"));
        assert!(ambient.contains("systemd"));
        assert!(!ambient.contains("PR_CAP_AMBIENT"));

        let capset = check_capset_zero(-1, eperm()).unwrap_err().to_string();
        assert!(capset.contains("clear process capabilities"));
        assert!(capset.contains("os error 1"));
        assert!(capset.contains("systemd"));

        let drop_bnd = check_drop_bounding(12, -1, einval())
            .unwrap_err()
            .to_string();
        assert!(drop_bnd.contains("drop capability 12 from bounding set"));
        assert!(drop_bnd.contains("os error 22"));
        assert!(drop_bnd.contains("systemd"));
        assert!(!drop_bnd.contains("PR_CAPBSET_DROP"));

        let read_bnd = read_bounding_error(7, eperm()).to_string();
        assert!(read_bnd.contains("read bounding set capability 7"));
        assert!(read_bnd.contains("os error 1"));
        assert!(!read_bnd.contains("PR_CAPBSET_READ"));

        let empty_bnd = empty_bounding_error().to_string();
        assert!(empty_bnd.contains("bounding set capabilities"));
        assert!(empty_bnd.contains("kernel reported no capabilities"));
        assert!(!empty_bnd.contains("PR_CAPBSET_READ"));
    }
}

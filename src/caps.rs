use std::fmt;
use std::io;

const PR_CAPBSET_READ: i32 = 23;
const PR_CAPBSET_DROP: i32 = 24;
const PR_CAP_AMBIENT: i32 = 47;
const PR_CAP_AMBIENT_CLEAR_ALL: i32 = 4;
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
    fn prctl(
        option: i32,
        arg2: std::ffi::c_ulong,
        arg3: std::ffi::c_ulong,
        arg4: std::ffi::c_ulong,
        arg5: std::ffi::c_ulong,
    ) -> i32;
    fn capset(header: *mut CapUserHeader, data: *mut CapUserData) -> i32;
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
/// Ambient clear and bounding-set drops need `CAP_SETPCAP`. They run before the
/// zero `capset`, which removes that capability. An enabled collector calls none
/// of them.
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

#[derive(Debug, Default)]
pub struct LinuxCaps;

impl CapabilitySyscalls for LinuxCaps {
    fn clear_ambient(&mut self) -> Result<(), CapsError> {
        // SAFETY: PR_CAP_AMBIENT_CLEAR_ALL takes no pointer. The remaining args are unused.
        let rc = unsafe {
            prctl(
                PR_CAP_AMBIENT,
                PR_CAP_AMBIENT_CLEAR_ALL as std::ffi::c_ulong,
                0,
                0,
                0,
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(EPERM) {
                return Ok(());
            }
            return Err(CapsError::new(format!(
                "prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL) failed: {err}"
            )));
        }
        Ok(())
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
        let rc = unsafe { capset(&mut header, data.as_mut_ptr()) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(EPERM) {
                return Ok(());
            }
            return Err(CapsError::new(format!("capset failed: {err}")));
        }
        Ok(())
    }

    fn last_cap(&mut self) -> Result<u32, CapsError> {
        let mut last = None;
        for cap in 0..256u32 {
            // SAFETY: PR_CAPBSET_READ reads one capability index and writes nothing.
            let rc = unsafe { prctl(PR_CAPBSET_READ, cap as std::ffi::c_ulong, 0, 0, 0) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.raw_os_error() == Some(EINVAL) {
                    break;
                }
                return Err(CapsError::new(format!(
                    "prctl(PR_CAPBSET_READ, {cap}) failed: {err}"
                )));
            }
            last = Some(cap);
        }
        last.ok_or_else(|| CapsError::new("prctl(PR_CAPBSET_READ) returned no capabilities"))
    }

    fn drop_bounding(&mut self, cap: u32) -> Result<(), CapsError> {
        // SAFETY: PR_CAPBSET_DROP takes a capability index and no pointer.
        let rc = unsafe { prctl(PR_CAPBSET_DROP, cap as std::ffi::c_ulong, 0, 0, 0) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(EPERM) {
                return Ok(());
            }
            return Err(CapsError::new(format!(
                "prctl(PR_CAPBSET_DROP, {cap}) failed: {err}"
            )));
        }
        Ok(())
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
}

//! Pure-Rust Linux `signalfd(2)` and `poll(2)` bindings and RAII handle.
//!
//! Shared internally by `live` (restoring process signal mask on drop) and
//! `collect::driver` (permanently blocking daemon signals).

use std::io;

pub(crate) const SIGHUP: i32 = 1;
pub(crate) const SIGINT: i32 = 2;
pub(crate) const SIGTERM: i32 = 15;

pub(crate) const POLLIN: i16 = 0x1;
pub(crate) const POLLERR: i16 = 0x8;
pub(crate) const POLLHUP: i16 = 0x10;
pub(crate) const POLLNVAL: i16 = 0x20;

pub(crate) const SIGNALFD_SIGINFO_SIZE: usize = 128;

const SIG_BLOCK: i32 = 0;
const SIG_SETMASK: i32 = 2;
const SFD_CLOEXEC: i32 = 0x80000;
const SFD_NONBLOCK: i32 = 0x800;

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct SigSet([std::ffi::c_ulong; 16]);

const _: () = assert!(std::mem::size_of::<SigSet>() == 128);
const _: () = assert!(std::mem::align_of::<SigSet>() >= std::mem::align_of::<std::ffi::c_ulong>());

#[repr(C)]
pub(crate) struct PollFd {
    pub(crate) fd: i32,
    pub(crate) events: i16,
    pub(crate) revents: i16,
}

unsafe extern "C" {
    fn sigemptyset(set: *mut SigSet) -> i32;
    fn sigaddset(set: *mut SigSet, signum: i32) -> i32;
    #[cfg(test)]
    fn sigismember(set: *const SigSet, signum: i32) -> i32;
    fn sigprocmask(how: i32, set: *const SigSet, oldset: *mut SigSet) -> i32;
    fn signalfd(fd: i32, mask: *const SigSet, flags: i32) -> i32;
    fn poll(fds: *mut PollFd, nfds: u64, timeout: i32) -> i32;
    #[link_name = "read"]
    fn c_read(fd: i32, buf: *mut std::ffi::c_void, count: usize) -> isize;
    #[link_name = "close"]
    fn c_close(fd: i32) -> i32;
}

pub(crate) fn build_sigset(signals: &[i32]) -> Result<SigSet, String> {
    let mut mask = SigSet([0; 16]);
    // SAFETY: `mask` is properly aligned and sized for Linux `sigset_t`.
    let rc = unsafe { sigemptyset(&raw mut mask) };
    if rc != 0 {
        return Err(format!(
            "sigemptyset failed: {}",
            io::Error::last_os_error()
        ));
    }
    for &sig in signals {
        // SAFETY: `mask` was initialized by `sigemptyset` above.
        let rc = unsafe { sigaddset(&raw mut mask, sig) };
        if rc != 0 {
            return Err(format!(
                "sigaddset({sig}) failed: {}",
                io::Error::last_os_error()
            ));
        }
    }
    Ok(mask)
}

#[cfg(test)]
pub(crate) fn sigset_contains(mask: &SigSet, sig: i32) -> bool {
    // SAFETY: `mask` is a valid `sigset_t` initialized by `build_sigset`.
    unsafe { sigismember(&raw const *mask, sig) == 1 }
}

/// Owned Linux `signalfd` file descriptor with optional signal mask restoration on drop.
pub(crate) struct SignalFdHandle {
    fd: i32,
    prev_mask: Option<SigSet>,
}

impl SignalFdHandle {
    /// Blocks `signals`, saves the previous process signal mask, and opens a non-blocking
    /// close-on-exec `signalfd`.
    ///
    /// If `signalfd` creation fails, restores `prev_mask` before returning the error.
    /// On [`Drop`], closes the descriptor first and then restores `prev_mask`.
    pub(crate) fn install_restoring(signals: &[i32]) -> Result<Self, String> {
        let mask = build_sigset(signals)?;
        let mut prev_mask = SigSet([0; 16]);
        // SAFETY: `mask` and `prev_mask` are valid aligned `sigset_t` buffers.
        let rc = unsafe { sigprocmask(SIG_BLOCK, &raw const mask, &raw mut prev_mask) };
        if rc != 0 {
            return Err(format!(
                "sigprocmask failed: {}",
                io::Error::last_os_error()
            ));
        }
        // SAFETY: `mask` is an initialized, aligned `sigset_t`.
        let fd = unsafe { signalfd(-1, &raw const mask, SFD_CLOEXEC | SFD_NONBLOCK) };
        if fd < 0 {
            let err = io::Error::last_os_error();
            // SAFETY: `prev_mask` was populated by `sigprocmask` above.
            let _ = unsafe { sigprocmask(SIG_SETMASK, &raw const prev_mask, std::ptr::null_mut()) };
            return Err(format!("signalfd failed: {err}"));
        }
        Ok(Self {
            fd,
            prev_mask: Some(prev_mask),
        })
    }

    /// Permanently blocks `signals` without saving the previous signal mask and opens a
    /// non-blocking close-on-exec `signalfd`.
    ///
    /// Neither `signalfd` failure nor [`Drop`] modifies the process signal mask.
    pub(crate) fn install_permanent(signals: &[i32]) -> Result<Self, String> {
        let mask = build_sigset(signals)?;
        // SAFETY: `mask` is an initialized, aligned `sigset_t`.
        let rc = unsafe { sigprocmask(SIG_BLOCK, &raw const mask, std::ptr::null_mut()) };
        if rc != 0 {
            return Err(format!(
                "sigprocmask failed: {}",
                io::Error::last_os_error()
            ));
        }
        // SAFETY: `mask` is an initialized, aligned `sigset_t`.
        let fd = unsafe { signalfd(-1, &raw const mask, SFD_CLOEXEC | SFD_NONBLOCK) };
        if fd < 0 {
            return Err(format!("signalfd failed: {}", io::Error::last_os_error()));
        }
        Ok(Self {
            fd,
            prev_mask: None,
        })
    }

    pub(crate) fn raw_fd(&self) -> i32 {
        self.fd
    }

    /// Reads all currently pending `signalfd_siginfo` chunks from the non-blocking descriptor,
    /// passing each read slice to `on_chunk`.
    pub(crate) fn drain_chunks(&self, mut on_chunk: impl FnMut(&[u8])) {
        let mut buf = [0u8; SIGNALFD_SIGINFO_SIZE * 8];
        loop {
            // SAFETY: `self.fd` is an open non-blocking signalfd and `buf` is a valid writable buffer.
            let n = unsafe { c_read(self.fd, buf.as_mut_ptr().cast(), buf.len()) };
            if n <= 0 {
                break;
            }
            let Ok(len) = usize::try_from(n) else {
                break;
            };
            on_chunk(&buf[..len]);
        }
    }

    /// Reads and discards all currently pending `signalfd_siginfo` records.
    pub(crate) fn drain(&self) {
        self.drain_chunks(|_| {});
    }
}

impl Drop for SignalFdHandle {
    fn drop(&mut self) {
        // SAFETY: `self.fd` is an open signalfd owned exclusively by this handle.
        unsafe { c_close(self.fd) };
        if let Some(prev_mask) = &self.prev_mask {
            // SAFETY: `prev_mask` was populated by `sigprocmask` in `install_restoring`.
            let _ =
                unsafe { sigprocmask(SIG_SETMASK, &raw const *prev_mask, std::ptr::null_mut()) };
        }
    }
}

/// Calls Linux `poll(2)`, automatically retrying on `EINTR`.
pub(crate) fn poll_fds(fds: &mut [PollFd], timeout_ms: i32) -> Result<i32, String> {
    let nfds = u64::try_from(fds.len()).map_err(|_| "poll fd count overflow".to_string())?;
    loop {
        // SAFETY: `fds` is a valid mutable slice of `PollFd` with length `nfds`.
        let rc = unsafe { poll(fds.as_mut_ptr(), nfds, timeout_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(format!("poll failed: {err}"));
        }
        return Ok(rc);
    }
}

#[cfg(test)]
mod tests {
    use super::{
        POLLIN, PollFd, SIGHUP, SIGINT, SIGTERM, SignalFdHandle, build_sigset, poll_fds,
        sigset_contains,
    };

    #[test]
    fn build_sigset_sets_sigterm_sigint_and_sighup() {
        let mask = build_sigset(&[SIGTERM, SIGINT, SIGHUP]).unwrap();
        assert!(sigset_contains(&mask, SIGTERM));
        assert!(sigset_contains(&mask, SIGINT));
        assert!(sigset_contains(&mask, SIGHUP));
    }

    #[test]
    fn build_sigset_for_shutdown_signals_excludes_sighup() {
        let mask = build_sigset(&[SIGTERM, SIGINT]).unwrap();
        assert!(sigset_contains(&mask, SIGTERM));
        assert!(sigset_contains(&mask, SIGINT));
        assert!(!sigset_contains(&mask, SIGHUP));
    }

    #[test]
    fn install_restoring_and_poll_fds_times_out_cleanly() {
        let handle = SignalFdHandle::install_restoring(&[SIGTERM, SIGINT]).unwrap();
        let mut fds = [PollFd {
            fd: handle.raw_fd(),
            events: POLLIN,
            revents: 0,
        }];
        let rc = poll_fds(&mut fds, 5).unwrap();
        assert_eq!(rc, 0);
        assert_eq!(fds[0].revents, 0);
        handle.drain();
    }
}
